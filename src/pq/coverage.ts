import { z } from "zod";
import register from "./data/coverage.json" with { type: "json" };

export type CoverageStatus =
  | "covered"
  | "visible-but-algorithm-unknown"
  | "access-denied"
  | "not-looked-at"
  | "not-applicable";

export type CollectorStatus = CoverageStatus | "partial" | "unavailable";

export type ManagedEndpoint = {
  readonly service: string;
  readonly region: string;
  readonly partition: string;
  readonly host: string;
  readonly operation: string;
};

export type CoverageLocation =
  | { readonly scope: "global" }
  | { readonly scope: "regional"; readonly region: string }
  | { readonly scope: "cluster"; readonly region: string; readonly cluster: string }
  | ({ readonly scope: "endpoint" } & ManagedEndpoint);

interface ScopedService {
  readonly account: string;
  readonly service: string;
  readonly location: CoverageLocation;
}

export interface CollectorOutcome extends ScopedService {
  readonly surfaceId: string;
  readonly operation: string;
  readonly status: CollectorStatus;
  /** Required for an affirmative not-applicable result. Retained for gaps and failures. */
  readonly reason?: string;
  /** Lower bound when an upstream listing prevents enumerating all inputs. */
  readonly unreadInputs?: number;
}

export type Eligibility = ScopedService &
  (
    | { readonly status: "eligible" | "unknown"; readonly evidence?: string }
    | { readonly status: "ineligible"; readonly evidence: string }
  );

export interface CoverageInput {
  readonly account: string;
  readonly requestedSurfaceIds?: readonly string[];
  readonly eligibility: readonly Eligibility[];
  readonly regions: readonly string[];
  readonly clustersRequested: readonly { readonly region: string; readonly cluster: string }[];
  readonly endpointsRequested?: readonly ManagedEndpoint[];
  readonly outcomes: readonly CollectorOutcome[];
}

const inputFields = {
  service: z.string().min(1),
  scope: z.enum(["global", "regional", "cluster", "endpoint"]),
  operation: z.string().min(1),
};

const OperationSchema = z.discriminatedUnion("requirement", [
  z.strictObject({ ...inputFields, requirement: z.literal("required") }).readonly(),
  z.strictObject({ ...inputFields, requirement: z.literal("conditional") }).readonly(),
  z.strictObject({ ...inputFields, requirement: z.literal("alternative"), alternative: z.string().min(1) }).readonly(),
]);

const CoverageSurfaceSchema = z
  .strictObject({
    id: z.string().regex(/^\d{2}$/),
    surface: z.string().min(1),
    role: z.string().min(1),
    inputs: z.array(OperationSchema).min(1).readonly(),
    fields: z.array(z.string().min(1)).min(1).readonly(),
    evidenceKinds: z
      .array(z.enum(["configuration", "negotiation", "public-material", "log-event"]))
      .min(1)
      .readonly(),
    remedy: z.enum(["automated-candidate", "guided", "none-yet"]),
    remedyCondition: z.string().min(1).optional(),
  })
  .readonly();

export type CoverageSurface = z.infer<typeof CoverageSurfaceSchema>;
export const coverageVersion = z.literal(1).parse(register.version);
export const coverageSurfaces = z.array(CoverageSurfaceSchema).readonly().parse(register.surfaces);

function locationKey(location: CoverageLocation): string {
  switch (location.scope) {
    case "global":
      return JSON.stringify(["global"]);
    case "regional":
      return JSON.stringify(["regional", location.region]);
    case "cluster":
      return JSON.stringify(["cluster", location.region, location.cluster]);
    case "endpoint":
      return JSON.stringify([
        "endpoint",
        location.service,
        location.region,
        location.partition,
        location.host,
        location.operation,
      ]);
  }
}

function locations(scope: CoverageLocation["scope"], input: CoverageInput): readonly CoverageLocation[] {
  switch (scope) {
    case "global":
      return [{ scope }];
    case "regional":
      return input.regions.map((region) => ({ scope, region }));
    case "cluster":
      return input.clustersRequested.map(({ region, cluster }) => ({ scope, region, cluster }));
    case "endpoint":
      return (input.endpointsRequested ?? []).map((endpoint) => ({ ...endpoint, scope }));
  }
}

function outcomeStatus(outcome: CollectorOutcome): CoverageStatus {
  switch (outcome.status) {
    case "covered":
    case "visible-but-algorithm-unknown":
    case "access-denied":
    case "not-looked-at":
      return outcome.status;
    case "not-applicable":
      return outcome.reason?.trim() ? "not-applicable" : "not-looked-at";
    case "partial":
    case "unavailable":
      return "not-looked-at";
  }
}

function priority(status: CoverageStatus): number {
  switch (status) {
    case "access-denied":
      return 4;
    case "not-looked-at":
      return 3;
    case "visible-but-algorithm-unknown":
      return 2;
    case "covered":
      return 1;
    case "not-applicable":
      return 0;
  }
}

function combine(statuses: readonly CoverageStatus[]): CoverageStatus {
  return statuses.reduce<CoverageStatus>(
    (current, next) => (priority(next) > priority(current) ? next : current),
    "not-applicable",
  );
}

function serviceKey({ account, service, location }: ScopedService): string {
  return JSON.stringify([account, service, locationKey(location)]);
}

function outcomeKey(outcome: Omit<CollectorOutcome, "status" | "reason">): string {
  return JSON.stringify([outcome.surfaceId, serviceKey(outcome), outcome.operation]);
}

function resolveEligibility(entries: readonly Eligibility[]): Eligibility["status"] {
  if (entries.some(({ status }) => status === "eligible")) return "eligible";
  if (entries.length > 0 && entries.every(({ status, evidence }) => status === "ineligible" && evidence.trim())) {
    return "ineligible";
  }
  return "unknown";
}

function groupBy<T>(entries: readonly T[], keyOf: (entry: T) => string): Map<string, T[]> {
  const groups = new Map<string, T[]>();
  for (const entry of entries) {
    const key = keyOf(entry);
    const group = groups.get(key);
    if (group) group.push(entry);
    else groups.set(key, [entry]);
  }
  return groups;
}

/** One rollup per requested surface. Negative eligibility is scoped to the account, service and location.
 * An operation receipt describes its full applicable scope, including pagination and referenced assets.
 */
export function assessCoverage(input: CoverageInput) {
  const requested = input.requestedSurfaceIds === undefined ? undefined : new Set(input.requestedSurfaceIds);
  const eligibility = groupBy(input.eligibility, serviceKey);
  const outcomes = groupBy(input.outcomes, outcomeKey);
  const matched = new Set<string>();

  const surfaces = coverageSurfaces
    .filter(({ id }) => !requested || requested.has(id))
    .map((surface) => {
      const cells = surface.inputs.flatMap((operation) => {
        const scoped = new Map(locations(operation.scope, input).map((location) => [locationKey(location), location]));
        return Array.from(scoped.values(), (location) => {
          const service = { account: input.account, service: operation.service, location };
          const key = outcomeKey({ ...service, surfaceId: surface.id, operation: operation.operation });
          matched.add(key);
          const records = outcomes.get(key) ?? [];
          const eligibilityStatus = resolveEligibility(eligibility.get(serviceKey(service)) ?? []);
          const status =
            records.length > 0
              ? combine(records.map(outcomeStatus))
              : eligibilityStatus === "ineligible"
                ? "not-applicable"
                : "not-looked-at";
          const unreadInputs = records.reduce((sum, record) => sum + (record.unreadInputs ?? 0), 0);
          return { ...operation, location, eligibility: eligibilityStatus, status, outcomes: records, unreadInputs };
        });
      });

      // Alternative operations can both apply to distinct references in the same location.
      // An unused alternative needs affirmative inapplicability just like a conditional input.
      const status =
        cells.length === 0 && surface.inputs.some(({ scope }) => scope === "endpoint")
          ? "not-looked-at"
          : combine(cells.map((cell) => cell.status));
      const gaps = cells.filter((cell) => cell.status !== "covered" && cell.status !== "not-applicable");
      const unreadInputs = cells.reduce((sum, cell) => sum + cell.unreadInputs, 0);
      return { surface, cells, status, gaps, unreadInputs };
    });
  return {
    version: coverageVersion,
    denominator: surfaces.filter((row) => row.status !== "not-applicable").length,
    surfaces,
    unmatchedOutcomes: input.outcomes.filter((outcome) => !matched.has(outcomeKey(outcome))),
    unknownSurfaceIds: Array.from(requested ?? []).filter(
      (id) => !coverageSurfaces.some((surface) => surface.id === id),
    ),
  };
}

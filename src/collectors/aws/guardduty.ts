import {
  DescribePublishingDestinationCommand,
  type FindingCriteria,
  GetAdministratorAccountCommand,
  GetDetectorCommand,
  GetFilterCommand,
  GetFindingsCommand,
  GetFindingsStatisticsCommand,
  GetIPSetCommand,
  GetThreatIntelSetCommand,
  type GuardDutyClient,
  ListDetectorsCommand,
  ListFiltersCommand,
  ListFindingsCommand,
  ListIPSetsCommand,
  ListPublishingDestinationsCommand,
  ListThreatIntelSetsCommand,
  type SortCriteria,
} from "@aws-sdk/client-guardduty";
import { z } from "zod";
import type { ControlResult } from "../../model/control.js";
import { LISTING_WINDOWS } from "../../model/evidence.js";
import { PROBE_FINDING_TYPES } from "../../model/guardduty.js";
import type { AccountId, ApiName, IamAction, IsoDateTime, Region } from "../../model/primitives.js";
import { evalC6 } from "../controls-c6.js";
import { ReceiptBuilder } from "../receipt.js";
import { withoutMetadata } from "./json.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  type PageEnvelope,
  paginate,
  type RequestParams,
  rawPage,
  type SingleSpec,
  type StopReason,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";
import { ECS_RUNTIME_ID, lambdaVersionArn } from "./workload-identity.js";

// guardduty collector (catalog, per account × region): ListDetectors, GetDetector (features), GetAdministratorAccount,
// filters, IP sets, threat-intel sets, publishing destinations, GetFindingsStatistics and ListFindings under three
// criteria sets — the severe pass (severity >= 7, unarchived, regardless of age), the probe pass (the port-probe
// and brute-force families below that severity, updated in the last 24 h: a partition) and the archived pass (severity
// >= 7, archived, same window: an archive is itself a row) — GetFindings for those ids.

// High (7.0–8.9) and Critical (9.0+).
export const FINDING_SEVERITY_MIN = 7;
// The probe and archived passes have a window; open severe findings do not age out of the listing.
export const FINDING_WINDOW_HOURS = LISTING_WINDOWS["guardduty.finding"].hours;
// ListDetectors/ListFindings MaxResults ceiling; GetFindings takes at most 50 ids per call.
export const LIST_PAGE_SIZE = 50;
export const DEFAULT_MAX_FINDING_PAGES = 20;
export const STATISTICS_GROUP_MAX = 100;

export interface GuardDutyClients {
  guardduty(account: AccountId, region: Region): GuardDutyClient;
}

export interface GuardDutyDeps {
  clients: GuardDutyClients;
}

export interface GuardDutyOptions {
  now?: IsoDateTime;
  // ListFindings pages per detector; past it the scope is PARTIAL(PaginationIncomplete) and the statistics count says
  // how many pages were left unread.
  max_finding_pages?: number;
  // guardduty:DescribePublishingDestination sits outside the ceiling (Get*/List*); off until the ceiling carries it.
  describe_destinations?: boolean;
}

export interface DetectorSummary {
  detector_id: string;
  status: string | null;
  features: { name: string; status: string }[];
  administrator_account: string | null;
  // A null count is a list read that did not answer.
  filters: number | null;
  ip_sets: number | null;
  threat_intel_sets: number | null;
  publishing_destinations: number | null;
  statistics_total: number | null;
  findings_listed: number | null;
  findings_fetched: number;
  // The probe pass, kept apart so the summary says which pass an absence belongs to; reads the sums.
  probes_counted: number | null;
  probes_listed: number | null;
  probes_fetched: number;
  // The archived pass: severe findings someone or a filter archived in the window.
  archived_counted: number | null;
  archived_listed: number | null;
  archived_fetched: number;
}

export interface GuardDutyResult extends CollectorResult {
  detectors: DetectorSummary[];
  c6: ControlResult;
  criteria: {
    updated_since: null;
    probe_updated_since: IsoDateTime;
    severity_min: number;
    archived: false;
    probe_types: readonly string[];
    // The archived pass reads the severe floor again, archived findings only.
    archived_pass: { severity_min: number; archived: true; updated_since: IsoDateTime };
  };
}

// Boundary schemas: loose so the page keeps every field, typed where the collector reads.
const Paged = { NextToken: z.string().optional() };
const DetectorsPage = z.looseObject({ DetectorIds: z.array(z.string()).optional(), ...Paged });
type DetectorsPage = z.infer<typeof DetectorsPage>;
const Detector = z.looseObject({
  Status: z.string().optional(),
  Features: z.array(z.looseObject({ Name: z.string().optional(), Status: z.string().optional() })).optional(),
});
const Administrator = z.looseObject({
  Administrator: z.looseObject({ AccountId: z.string().optional() }).optional(),
});
const FiltersPage = z.looseObject({ FilterNames: z.array(z.string()).optional(), ...Paged });
type FiltersPage = z.infer<typeof FiltersPage>;
const IpSetsPage = z.looseObject({ IpSetIds: z.array(z.string()).optional(), ...Paged });
type IpSetsPage = z.infer<typeof IpSetsPage>;
const ThreatIntelSetsPage = z.looseObject({ ThreatIntelSetIds: z.array(z.string()).optional(), ...Paged });
type ThreatIntelSetsPage = z.infer<typeof ThreatIntelSetsPage>;
const DestinationsPage = z.looseObject({
  Destinations: z.array(z.looseObject({ DestinationId: z.string().optional() })).optional(),
  ...Paged,
});
type DestinationsPage = z.infer<typeof DestinationsPage>;
const Detail = z.looseObject({});
const Statistics = z.looseObject({
  FindingStatistics: z
    .looseObject({
      CountBySeverity: z.record(z.string(), z.number()).optional(),
      GroupedBySeverity: z.array(z.looseObject({ TotalFindings: z.number().optional() })).optional(),
    })
    .optional(),
});
type Statistics = z.infer<typeof Statistics>;
const FindingIdsPage = z.looseObject({ FindingIds: z.array(z.string()).optional(), ...Paged });
type FindingIdsPage = z.infer<typeof FindingIdsPage>;
const FindingRow = z.looseObject({
  Id: z.string().min(1),
  Arn: z.string().optional(),
  Type: z.string().min(1),
  Severity: z.number(),
  Confidence: z.number().optional(),
  Region: z.string().optional(),
  AccountId: z.string().optional(),
  CreatedAt: z.string().optional(),
  UpdatedAt: z.string().optional(),
  Title: z.string().optional(),
  Description: z.string().optional(),
  Resource: z
    .looseObject({
      ResourceType: z.string().optional(),
      EksClusterDetails: z.looseObject({ Name: z.string().optional() }).optional(),
      InstanceDetails: z.looseObject({ InstanceId: z.string().optional() }).optional(),
      EcsClusterDetails: z
        .looseObject({
          Arn: z.string().optional(),
          TaskDetails: z.looseObject({ Arn: z.string().optional(), TaskCreatedAt: z.date().optional() }).optional(),
        })
        .optional(),
      ContainerDetails: z.looseObject({ Id: z.string().optional() }).optional(),
      LambdaDetails: z
        .looseObject({
          FunctionArn: z.string().optional(),
          FunctionVersion: z.string().optional(),
          LastModifiedAt: z.date().optional(),
        })
        .optional(),
    })
    .optional(),
  Service: z.looseObject({
    ServiceName: z.string().optional(),
    DetectorId: z.string().optional(),
    Archived: z.boolean(),
    Count: z.number().optional(),
    EventFirstSeen: z.string().optional(),
    EventLastSeen: z.string().optional(),
    ResourceRole: z.string().optional(),
    FeatureName: z.string().optional(),
    Action: z
      .looseObject({
        ActionType: z.string().optional(),
        PortProbeAction: z
          .looseObject({
            Blocked: z.boolean().optional(),
            PortProbeDetails: z
              .array(z.looseObject({ LocalPortDetails: z.looseObject({ Port: z.number().optional() }).optional() }))
              .optional(),
          })
          .optional(),
        NetworkConnectionAction: z
          .looseObject({
            Blocked: z.boolean().optional(),
            LocalPortDetails: z.looseObject({ Port: z.number().optional() }).optional(),
          })
          .optional(),
      })
      .optional(),
  }),
});
// A malformed detail holds the scope partial without discarding independently readable siblings in its batch.
const FindingsPage = z.looseObject({ Findings: z.array(z.unknown()).optional() }).transform((o) => ({
  ...o,
  Findings: (o.Findings ?? []).flatMap((row) => {
    const parsed = FindingRow.safeParse(row);
    return parsed.success ? [parsed.data] : [];
  }),
}));

const SORT_NEWEST: SortCriteria = { AttributeName: "updatedAt", OrderBy: "DESC" };

// Open severe findings are current state, even when GuardDuty has not updated them recently. The counter and list
// use the same criteria so a bounded read still reports the full open backlog.
export function findingCriteria(): FindingCriteria {
  return {
    Criterion: {
      severity: { GreaterThanOrEqual: FINDING_SEVERITY_MIN },
      "service.archived": { Equals: ["false"] },
    },
  };
}

// The probe criteria set: the port-probe and brute-force families at any severity below the severe floor, the same
// window and archive state.
export function probeCriteria(sinceMs: number): FindingCriteria {
  return {
    Criterion: {
      type: { Equals: [...PROBE_FINDING_TYPES] },
      severity: { LessThan: FINDING_SEVERITY_MIN },
      "service.archived": { Equals: ["false"] },
      updatedAt: { GreaterThanOrEqual: sinceMs },
    },
  };
}

// The archived criteria set: severe findings archived and updated in the window.
export function archivedCriteria(sinceMs: number): FindingCriteria {
  return {
    Criterion: {
      severity: { GreaterThanOrEqual: FINDING_SEVERITY_MIN },
      "service.archived": { Equals: ["true"] },
      updatedAt: { GreaterThanOrEqual: sinceMs },
    },
  };
}

// One pass over one criteria set: what to ask for, and where the detector summary keeps its counts.
interface FindingPass {
  criteria: FindingCriteria;
  request: RequestParams;
  counted: (n: number | null) => void;
  listed: (n: number | null) => void;
  fetched: (n: number) => void;
  total: () => number | null;
}

function both(a: number | null, b: number | null): number | null {
  return a === null || b === null ? null : a + b;
}

// What projectFinding reads: the zod row above and the SDK Finding both satisfy it.
export interface FindingFields {
  Id?: string;
  Arn?: string;
  Type?: string;
  Severity?: number;
  Confidence?: number;
  Region?: string;
  AccountId?: string;
  CreatedAt?: string;
  UpdatedAt?: string;
  Title?: string;
  Description?: string;
  Resource?: {
    ResourceType?: string;
    EksClusterDetails?: { Name?: string };
    InstanceDetails?: { InstanceId?: string };
    EcsClusterDetails?: { Arn?: string; TaskDetails?: { Arn?: string; TaskCreatedAt?: Date } };
    ContainerDetails?: { Id?: string };
    LambdaDetails?: { FunctionArn?: string; FunctionVersion?: string; LastModifiedAt?: Date };
  };
  Service?: {
    ServiceName?: string;
    DetectorId?: string;
    Archived?: boolean;
    Count?: number;
    EventFirstSeen?: string;
    EventLastSeen?: string;
    ResourceRole?: string;
    FeatureName?: string;
    Action?: {
      ActionType?: string;
      PortProbeAction?: { Blocked?: boolean; PortProbeDetails?: { LocalPortDetails?: { Port?: number } }[] };
      NetworkConnectionAction?: { Blocked?: boolean; LocalPortDetails?: { Port?: number } };
    };
  };
}

// The finding as the page carries it: the fields normalise/kinds.ts reads plus scalar provenance.
function eksClusterName(f: FindingFields): string | undefined {
  const name = f.Resource?.EksClusterDetails?.Name;
  return name === undefined || name === "" ? undefined : name;
}

// The second exception is `Resource.InstanceDetails.InstanceId`: the instance a finding is about, the one field that
// lets V-014b set a probe beside the open port it was aimed at.
function instanceId(f: FindingFields): string | undefined {
  const id = f.Resource?.InstanceDetails?.InstanceId;
  return id === undefined || id === "" ? undefined : id;
}

function isPort(n: unknown): n is number {
  return typeof n === "number" && Number.isInteger(n) && n >= 0 && n <= 65535;
}

function portProbe(f: FindingFields): Record<string, unknown> | undefined {
  const a = f.Service?.Action?.PortProbeAction;
  if (a === undefined) return undefined;
  const ports = [...new Set((a.PortProbeDetails ?? []).map((d) => d.LocalPortDetails?.Port).filter(isPort))].sort(
    (x, y) => x - y,
  );
  return {
    ...(a.Blocked === undefined ? {} : { Blocked: a.Blocked }),
    PortProbeDetails: ports.map((p) => ({ LocalPortDetails: { Port: p } })),
  };
}

function networkConnection(f: FindingFields): Record<string, unknown> | undefined {
  const a = f.Service?.Action?.NetworkConnectionAction;
  if (a === undefined) return undefined;
  const port = a.LocalPortDetails?.Port;
  return {
    ...(a.Blocked === undefined ? {} : { Blocked: a.Blocked }),
    ...(isPort(port) ? { LocalPortDetails: { Port: port } } : {}),
  };
}

export function projectFinding(f: FindingFields): Record<string, unknown> {
  const cluster = eksClusterName(f);
  const instance = instanceId(f);
  const ecs = f.Resource?.EcsClusterDetails;
  const container = f.Resource?.ContainerDetails?.Id;
  const lambda = f.Resource?.LambdaDetails;
  const functionArn = lambdaVersionArn(lambda?.FunctionArn, lambda?.FunctionVersion, f.AccountId ?? "", f.Region ?? "");
  const probe = portProbe(f);
  const connection = networkConnection(f);
  return {
    Id: f.Id,
    Arn: f.Arn,
    Type: f.Type,
    Severity: f.Severity,
    Confidence: f.Confidence,
    Region: f.Region,
    AccountId: f.AccountId,
    CreatedAt: f.CreatedAt,
    UpdatedAt: f.UpdatedAt,
    Title: f.Title,
    Description: f.Description,
    // Omitted, not emptied, when the finding names no cluster: a finding about anything else keeps the page it has.
    Resource: {
      ResourceType: f.Resource?.ResourceType,
      ...(cluster === undefined ? {} : { EksClusterDetails: { Name: cluster } }),
      ...(instance === undefined ? {} : { InstanceDetails: { InstanceId: instance } }),
      ...(ecs?.Arn === undefined || ecs.TaskDetails?.Arn === undefined || ecs.TaskDetails.TaskCreatedAt === undefined
        ? {}
        : {
            EcsClusterDetails: {
              Arn: ecs.Arn,
              TaskDetails: { Arn: ecs.TaskDetails.Arn, TaskCreatedAt: ecs.TaskDetails.TaskCreatedAt.toISOString() },
            },
          }),
      ...(container === undefined || !ECS_RUNTIME_ID.test(container) ? {} : { ContainerDetails: { Id: container } }),
      ...(functionArn === undefined || lambda?.LastModifiedAt === undefined
        ? {}
        : { LambdaDetails: { FunctionArn: functionArn, LastModifiedAt: lambda.LastModifiedAt.toISOString() } }),
    },
    Service: {
      ServiceName: f.Service?.ServiceName,
      DetectorId: f.Service?.DetectorId,
      Archived: f.Service?.Archived,
      Count: f.Service?.Count,
      EventFirstSeen: f.Service?.EventFirstSeen,
      EventLastSeen: f.Service?.EventLastSeen,
      ResourceRole: f.Service?.ResourceRole,
      FeatureName: f.Service?.FeatureName,
      Action: {
        ActionType: f.Service?.Action?.ActionType,
        ...(probe === undefined ? {} : { PortProbeAction: probe }),
        ...(connection === undefined ? {} : { NetworkConnectionAction: connection }),
      },
    },
  };
}

// GroupBy SEVERITY answers in GroupedBySeverity; CountBySeverity is the deprecated shape an older endpoint may still send.
export function statisticsTotal(o: Statistics): number | null {
  const s = o.FindingStatistics;
  if (s === undefined) return null;
  if (s.GroupedBySeverity !== undefined) return s.GroupedBySeverity.reduce((n, g) => n + (g.TotalFindings ?? 0), 0);
  if (s.CountBySeverity !== undefined) return Object.values(s.CountBySeverity).reduce((n, c) => n + c, 0);
  return null;
}

function summaryOf(detector_id: string): DetectorSummary {
  return {
    detector_id,
    status: null,
    features: [],
    administrator_account: null,
    filters: null,
    ip_sets: null,
    threat_intel_sets: null,
    publishing_destinations: null,
    statistics_total: null,
    findings_listed: null,
    findings_fetched: 0,
    probes_counted: null,
    probes_listed: null,
    probes_fetched: 0,
    archived_counted: null,
    archived_listed: null,
    archived_fetched: 0,
  };
}

// Every per-detector page names its detector; per-entity reads name their entity as well.
function withDetector(o: object, detectorId: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { ...withoutMetadata(o), DetectorId: detectorId, ...extra };
}

function sumOrNull(detectors: readonly DetectorSummary[], pick: (s: DetectorSummary) => number | null): number | null {
  let total = 0;
  for (const s of detectors) {
    const v = pick(s);
    if (v === null) return null;
    total += v;
  }
  return total;
}

export async function collectGuardDuty(
  ctx: ScopeContext,
  deps: GuardDutyDeps,
  sink: PageSink,
  opts: GuardDutyOptions = {},
): Promise<GuardDutyResult> {
  if (ctx.region === "global") throw new RangeError("guardduty runs per region, never on the global scope");
  const region: Region = ctx.region;
  const client = deps.clients.guardduty(ctx.account, region);
  const receipt = new ReceiptBuilder("guardduty", { account: ctx.account, region }, ctx.clock);
  const bucket = `guardduty/${ctx.account}/${region}`;
  const nowMs = opts.now === undefined ? ctx.clock.now() : Date.parse(opts.now);
  const sinceMs = nowMs - FINDING_WINDOW_HOURS * 3_600_000;
  const criteria = findingCriteria();
  const criteriaRequest: RequestParams = {
    SeverityGte: FINDING_SEVERITY_MIN,
    ArchivedEquals: false,
  };
  const probeRequest: RequestParams = {
    ProbeTypes: PROBE_FINDING_TYPES.length,
    SeverityLt: FINDING_SEVERITY_MIN,
    ArchivedEquals: false,
    UpdatedAtGte: sinceMs,
  };
  const archivedRequest: RequestParams = {
    SeverityGte: FINDING_SEVERITY_MIN,
    ArchivedEquals: true,
    UpdatedAtGte: sinceMs,
  };
  const maxFindingPages = Math.max(1, Math.floor(opts.max_finding_pages ?? DEFAULT_MAX_FINDING_PAGES));
  const result = (detectors: DetectorSummary[], c6: ControlResult): GuardDutyResult => ({
    receipt: receipt.finish(),
    detectors,
    c6,
    criteria: {
      updated_since: null,
      probe_updated_since: new Date(sinceMs).toISOString(),
      severity_min: FINDING_SEVERITY_MIN,
      archived: false,
      probe_types: [...PROBE_FINDING_TYPES],
      archived_pass: {
        severity_min: FINDING_SEVERITY_MIN,
        archived: true,
        updated_since: new Date(sinceMs).toISOString(),
      },
    },
  });

  // Pages are numbered per API within the scope so per-entity single calls stay distinguishable.
  const pageNo = new Map<ApiName, number>();
  const emit = async <O>(api: ApiName, request: RequestParams, env: PageEnvelope<O>): Promise<void> => {
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    await sink(rawPage("guardduty", ctx, { api, request }, { ...env, page: n }));
  };
  // A halt (the budget, or a persistent throttle on a per-entity read — FANOUT_HALTING) ends every later read of the
  // scope; what a loop leaves unread is counted in pages_skipped.
  let halted: StopReason | undefined;
  const budgetLeft = (): boolean => {
    if (ctx.budget.api_calls.remaining > 0) return true;
    receipt.partial("BudgetExhausted");
    receipt.undrained();
    halted = "ApiBudget";
    return false;
  };
  // An entity gone between its listing and this read is an error entry on that entity alone; the loop goes on.
  const single = async <O extends object>(
    spec: SingleSpec<O>,
    action: IamAction,
    handle: (env: PageEnvelope<O>) => Promise<void> | void,
  ): Promise<"ok" | "not_found" | "failed"> => {
    if (halted !== undefined || !budgetLeft()) return "failed";
    const r = await callOnce(ctx, receipt, { ...spec, expectNotFound: spec.expectNotFound ?? true });
    if (r.ok) {
      await handle(r.env);
      return "ok";
    }
    if (r.stop === "NotFound" && spec.expectNotFound !== false) {
      receipt.error(spec.api, r.code ?? "NotFound");
      return "not_found";
    }
    absorbSingle(receipt, r, { action });
    if (FANOUT_HALTING.has(r.stop)) halted = r.stop;
    return "failed";
  };
  // One per-entity read per listed id; a stop that ends the loop leaves the remainder (the stopping read
  // included) counted.
  const eachEntity = async <T>(ids: readonly T[], read: (id: T) => Promise<"ok" | "not_found" | "failed">) => {
    for (const [i, id] of ids.entries()) {
      if (halted !== undefined || (await read(id)) === "failed") {
        receipt.pagesSkipped(ids.length - i);
        return;
      }
    }
  };
  // A per-detector inventory list: pages emitted with the detector id, entries collected; null when nothing answered.
  const listPages = async <O extends object, T>(
    api: ApiName,
    detectorId: string,
    send: (token: string | undefined) => Promise<O>,
    entries: (o: O) => T[],
    next: (o: O) => string | undefined,
  ): Promise<T[] | null> => {
    if (halted !== undefined || !budgetLeft()) return null;
    const request: RequestParams = { MaxResults: LIST_PAGE_SIZE };
    const out: T[] = [];
    const outcome = await paginate<O>(
      ctx,
      receipt,
      {
        api,
        bucket,
        request,
        send,
        nextToken: next,
        items: (o) => entries(o).length,
        body: (o) => ({ ...withoutMetadata(o), DetectorId: detectorId }),
      },
      async (env) => {
        out.push(...entries(env.out));
        await emit(api, request, env);
      },
    );
    absorb(receipt, outcome, { action: api });
    return outcome.pages > 0 ? out : null;
  };

  // 1. ListDetectors: the primary read; denied ⇒ FAILED(AccessDenied). A region without a detector answers an empty
  //    list: the receipt is OK with zero items and is NA — the absence is V-002's fact, not a collection error.
  const detectorIds: string[] = [];
  const listRequest: RequestParams = { MaxResults: LIST_PAGE_SIZE };
  const listed = await paginate<DetectorsPage>(
    ctx,
    receipt,
    {
      api: "guardduty:ListDetectors",
      bucket,
      request: listRequest,
      send: async (token) =>
        DetectorsPage.parse(
          await client.send(new ListDetectorsCommand({ MaxResults: LIST_PAGE_SIZE, NextToken: token })),
        ),
      nextToken: (o) => o.NextToken,
      items: (o) => o.DetectorIds?.length ?? 0,
    },
    async (env) => {
      detectorIds.push(...(env.out.DetectorIds ?? []));
      await emit("guardduty:ListDetectors", listRequest, env);
    },
  );
  absorb(receipt, listed, { primary: true, action: "guardduty:ListDetectors" });
  if (receipt.isFailed) {
    return result(
      [],
      evalC6({ account: ctx.account, region, detectors: null, statistics_total: null, findings_listed: null }),
    );
  }

  const detectors: DetectorSummary[] = [];
  for (const detectorId of detectorIds) {
    const s = summaryOf(detectorId);
    detectors.push(s);
    if (halted !== undefined || !budgetLeft()) break;

    // 2. Detector posture: status, features and their additional configuration, publishing frequency, service role.
    await single(
      {
        api: "guardduty:GetDetector",
        bucket,
        request: {},
        send: async () => Detector.parse(await client.send(new GetDetectorCommand({ DetectorId: detectorId }))),
        body: (o) => withDetector(o, detectorId),
      },
      "guardduty:GetDetector",
      (env) => {
        s.status = env.out.Status ?? null;
        s.features = (env.out.Features ?? []).flatMap((f) =>
          f.Name !== undefined && f.Status !== undefined ? [{ name: f.Name, status: f.Status }] : [],
        );
        return emit("guardduty:GetDetector", {}, env);
      },
    );

    // 3. Delegated-administrator relationship (empty on a standalone account).
    await single(
      {
        api: "guardduty:GetAdministratorAccount",
        bucket,
        request: {},
        send: async () =>
          Administrator.parse(await client.send(new GetAdministratorAccountCommand({ DetectorId: detectorId }))),
        body: (o) => withDetector(o, detectorId),
      },
      "guardduty:GetAdministratorAccount",
      (env) => {
        s.administrator_account = env.out.Administrator?.AccountId ?? null;
        return emit("guardduty:GetAdministratorAccount", {}, env);
      },
    );

    // 4. Filters: an ARCHIVE filter is a suppression; its criteria travel as a digest.
    const filterNames = await listPages<FiltersPage, string>(
      "guardduty:ListFilters",
      detectorId,
      async (token) =>
        FiltersPage.parse(
          await client.send(
            new ListFiltersCommand({ DetectorId: detectorId, MaxResults: LIST_PAGE_SIZE, NextToken: token }),
          ),
        ),
      (o) => o.FilterNames ?? [],
      (o) => o.NextToken,
    );
    s.filters = filterNames === null ? null : filterNames.length;
    await eachEntity(filterNames ?? [], (name) =>
      single(
        {
          api: "guardduty:GetFilter",
          bucket,
          request: {},
          send: async () =>
            Detail.parse(await client.send(new GetFilterCommand({ DetectorId: detectorId, FilterName: name }))),
          body: (o) => withDetector(o, detectorId),
        },
        "guardduty:GetFilter",
        (env) => emit("guardduty:GetFilter", {}, env),
      ),
    );

    // 5. Trusted IP sets: an added set silences findings for its addresses.
    const ipSetIds = await listPages<IpSetsPage, string>(
      "guardduty:ListIPSets",
      detectorId,
      async (token) =>
        IpSetsPage.parse(
          await client.send(
            new ListIPSetsCommand({ DetectorId: detectorId, MaxResults: LIST_PAGE_SIZE, NextToken: token }),
          ),
        ),
      (o) => o.IpSetIds ?? [],
      (o) => o.NextToken,
    );
    s.ip_sets = ipSetIds === null ? null : ipSetIds.length;
    await eachEntity(ipSetIds ?? [], (id) =>
      single(
        {
          api: "guardduty:GetIPSet",
          bucket,
          request: {},
          send: async () =>
            Detail.parse(await client.send(new GetIPSetCommand({ DetectorId: detectorId, IpSetId: id }))),
          body: (o) => withDetector(o, detectorId, { IpSetId: id }),
        },
        "guardduty:GetIPSet",
        (env) => emit("guardduty:GetIPSet", {}, env),
      ),
    );

    // 6. Threat-intel sets.
    const threatIntelSetIds = await listPages<ThreatIntelSetsPage, string>(
      "guardduty:ListThreatIntelSets",
      detectorId,
      async (token) =>
        ThreatIntelSetsPage.parse(
          await client.send(
            new ListThreatIntelSetsCommand({ DetectorId: detectorId, MaxResults: LIST_PAGE_SIZE, NextToken: token }),
          ),
        ),
      (o) => o.ThreatIntelSetIds ?? [],
      (o) => o.NextToken,
    );
    s.threat_intel_sets = threatIntelSetIds === null ? null : threatIntelSetIds.length;
    await eachEntity(threatIntelSetIds ?? [], (id) =>
      single(
        {
          api: "guardduty:GetThreatIntelSet",
          bucket,
          request: {},
          send: async () =>
            Detail.parse(
              await client.send(new GetThreatIntelSetCommand({ DetectorId: detectorId, ThreatIntelSetId: id })),
            ),
          body: (o) => withDetector(o, detectorId, { ThreatIntelSetId: id }),
        },
        "guardduty:GetThreatIntelSet",
        (env) => emit("guardduty:GetThreatIntelSet", {}, env),
      ),
    );

    // 7. Publishing destinations: id, type and status from the list; the ARN needs the Describe outside the ceiling.
    const destinations = await listPages<DestinationsPage, string>(
      "guardduty:ListPublishingDestinations",
      detectorId,
      async (token) =>
        DestinationsPage.parse(
          await client.send(
            new ListPublishingDestinationsCommand({
              DetectorId: detectorId,
              MaxResults: LIST_PAGE_SIZE,
              NextToken: token,
            }),
          ),
        ),
      (o) => (o.Destinations ?? []).flatMap((d) => (d.DestinationId === undefined ? [] : [d.DestinationId])),
      (o) => o.NextToken,
    );
    s.publishing_destinations = destinations === null ? null : destinations.length;
    if (opts.describe_destinations === true) {
      await eachEntity(destinations ?? [], (id) =>
        single(
          {
            api: "guardduty:DescribePublishingDestination",
            bucket,
            request: {},
            send: async () =>
              Detail.parse(
                await client.send(
                  new DescribePublishingDestinationCommand({ DetectorId: detectorId, DestinationId: id }),
                ),
              ),
            body: (o) => withDetector(o, detectorId),
          },
          "guardduty:DescribePublishingDestination",
          (env) => emit("guardduty:DescribePublishingDestination", {}, env),
        ),
      );
    }

    // 8/9.
    const passes: FindingPass[] = [
      {
        criteria,
        request: criteriaRequest,
        counted: (n) => {
          s.statistics_total = n;
        },
        listed: (n) => {
          s.findings_listed = n;
        },
        fetched: (n) => {
          s.findings_fetched += n;
        },
        total: () => s.statistics_total,
      },
      {
        criteria: probeCriteria(sinceMs),
        request: probeRequest,
        counted: (n) => {
          s.probes_counted = n;
        },
        listed: (n) => {
          s.probes_listed = n;
        },
        fetched: (n) => {
          s.probes_fetched += n;
        },
        total: () => s.probes_counted,
      },
      {
        criteria: archivedCriteria(sinceMs),
        request: archivedRequest,
        counted: (n) => {
          s.archived_counted = n;
        },
        listed: (n) => {
          s.archived_listed = n;
        },
        fetched: (n) => {
          s.archived_fetched += n;
        },
        total: () => s.archived_counted,
      },
    ];
    for (const pass of passes) {
      if (halted !== undefined || !budgetLeft()) break;
      const statsRequest: RequestParams = { ...pass.request, GroupBy: "SEVERITY", MaxResults: STATISTICS_GROUP_MAX };
      await single(
        {
          api: "guardduty:GetFindingsStatistics",
          bucket,
          request: statsRequest,
          send: async () =>
            Statistics.parse(
              await client.send(
                new GetFindingsStatisticsCommand({
                  DetectorId: detectorId,
                  FindingCriteria: pass.criteria,
                  GroupBy: "SEVERITY",
                  MaxResults: STATISTICS_GROUP_MAX,
                }),
              ),
            ),
          body: (o) => withDetector(o, detectorId),
        },
        "guardduty:GetFindingsStatistics",
        (env) => {
          pass.counted(statisticsTotal(env.out));
          return emit("guardduty:GetFindingsStatistics", statsRequest, env);
        },
      );

      if (halted !== undefined || !budgetLeft()) break;
      const ids = new Set<string>();
      const findingsRequest: RequestParams = {
        ...pass.request,
        SortBy: "updatedAt",
        OrderBy: "DESC",
        MaxResults: LIST_PAGE_SIZE,
      };
      const listedFindings = await paginate<FindingIdsPage>(
        ctx,
        receipt,
        {
          api: "guardduty:ListFindings",
          bucket,
          request: findingsRequest,
          maxPages: maxFindingPages,
          send: async (token) =>
            FindingIdsPage.parse(
              await client.send(
                new ListFindingsCommand({
                  DetectorId: detectorId,
                  FindingCriteria: pass.criteria,
                  SortCriteria: SORT_NEWEST,
                  MaxResults: LIST_PAGE_SIZE,
                  NextToken: token,
                }),
              ),
            ),
          nextToken: (o) => o.NextToken,
          items: (o) => o.FindingIds?.length ?? 0,
          body: (o) => withDetector(o, detectorId),
        },
        async (env) => {
          for (const id of env.out.FindingIds ?? []) ids.add(id);
          await emit("guardduty:ListFindings", findingsRequest, env);
        },
      );
      absorb(receipt, listedFindings, { action: "guardduty:ListFindings" });
      pass.listed(listedFindings.pages > 0 ? ids.size : null);
      const total = pass.total();
      if (listedFindings.stop === "PageBudget" && total !== null && total > ids.size) {
        receipt.pagesSkipped(Math.ceil((total - ids.size) / LIST_PAGE_SIZE));
      }
      const ordered = [...ids];
      const batches: string[][] = [];
      for (let i = 0; i < ordered.length; i += LIST_PAGE_SIZE) batches.push(ordered.slice(i, i + LIST_PAGE_SIZE));
      await eachEntity(batches, (batch) => {
        const request: RequestParams = { Ids: batch.length };
        const requested = new Set(batch);
        return single(
          {
            api: "guardduty:GetFindings",
            expectNotFound: false,
            bucket,
            request,
            send: async () => {
              const result = FindingsPage.parse(
                await client.send(
                  new GetFindingsCommand({ DetectorId: detectorId, FindingIds: batch, SortCriteria: SORT_NEWEST }),
                ),
              );
              const unique = new Map<string, (typeof result.Findings)[number]>();
              for (const row of result.Findings)
                if (requested.has(row.Id) && !unique.has(row.Id)) unique.set(row.Id, row);
              return { ...result, Findings: [...unique.values()] };
            },
            body: (o) => ({ DetectorId: detectorId, Findings: (o.Findings ?? []).map(projectFinding) }),
            items: (o) => o.Findings?.length ?? 0,
          },
          "guardduty:GetFindings",
          (env) => {
            // An incomplete detail response cannot prove an earlier finding was archived or resolved. Keep the
            // answered rows, but hold every absent baseline record through the scope's partial receipt.
            const returned = new Set((env.out.Findings ?? []).map((f) => f.Id));
            if (batch.some((id) => !returned.has(id))) {
              receipt.partial("ReadFailed");
              receipt.undrained();
              receipt.error("guardduty:GetFindings", "FindingsMissing");
            }
            pass.fetched(env.items);
            return emit("guardduty:GetFindings", request, env);
          },
        );
      });
    }
    if (halted !== undefined) break;
  }

  // the counter and the list agree under the same criteria, or the scope is SUSPECT_ZERO.
  const c6 = evalC6({
    account: ctx.account,
    region,
    detectors: detectorIds.length,
    statistics_total: sumOrNull(detectors, (s) => both(both(s.statistics_total, s.probes_counted), s.archived_counted)),
    findings_listed: sumOrNull(detectors, (s) => both(both(s.findings_listed, s.probes_listed), s.archived_listed)),
    open_severe: {
      open_severe_counted: sumOrNull(detectors, (s) => s.statistics_total),
      open_severe_listed: sumOrNull(detectors, (s) => s.findings_listed),
      open_severe_fetched: sumOrNull(detectors, (s) => s.findings_fetched),
    },
  });
  receipt.control(c6);
  return result(detectors, c6);
}

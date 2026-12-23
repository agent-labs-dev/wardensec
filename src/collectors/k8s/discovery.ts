import { z } from "zod";
import { K8sApiError, K8sByteBudgetError } from "./client.js";
import type { RunCtx } from "./collect.js";
import { countError, emptyStats, type ListStats } from "./types.js";

// `/apis` discovery: every served API group against the groups the ClusterRole covers. Uncovered groups are
// CRD_GROUPS_UNREADABLE — INFO by default, HIGH when named in security_relevant_crd_groups — and never a silent gap.

export const DISCOVERY_API = "k8s:apis";

// Only groups covered by the reader and its collectors count as read.
export const CLUSTERROLE_GROUPS: readonly string[] = [
  "apps",
  "batch",
  "networking.k8s.io",
  "rbac.authorization.k8s.io",
  "admissionregistration.k8s.io",
  "external-secrets.io",
  "elbv2.k8s.aws",
];

// Built-in groups with no listable, security-relevant read surface: write-only review APIs and pure aggregations.
const NON_READABLE_BUILTINS: ReadonlySet<string> = new Set([
  "authentication.k8s.io",
  "authorization.k8s.io",
  "metrics.k8s.io",
  "events.k8s.io",
  "internal.apiserver.k8s.io",
  "resource.k8s.io",
  "storagemigration.k8s.io",
]);

const ApiGroupList = z.looseObject({
  groups: z
    .array(
      z.looseObject({
        name: z.string(),
        versions: z.array(z.looseObject({ version: z.string() })).optional(),
        preferredVersion: z.looseObject({ version: z.string().optional() }).optional(),
      }),
    )
    .default([]),
});

export interface UnreadableGroup {
  group: string;
  security_relevant: boolean;
}

export interface DiscoveryResult {
  // Every served group, sorted.
  groups: string[];
  unreadable: UnreadableGroup[];
  external_secrets_version?: string;
}

export interface DiscoveryOutcome {
  stats: ListStats;
  result: DiscoveryResult | undefined;
}

export function classifyGroups(
  served: readonly { name: string; preferred?: string }[],
  _crdGroups: readonly string[],
  securityRelevant: readonly string[],
): DiscoveryResult {
  const covered = new Set(CLUSTERROLE_GROUPS);
  const relevant = new Set(securityRelevant);
  const groups = served.map((g) => g.name).sort();
  const unreadable = groups
    .filter((g) => !covered.has(g) && !NON_READABLE_BUILTINS.has(g))
    .map((g) => ({ group: g, security_relevant: relevant.has(g) }));
  const es = served.find((g) => g.name === "external-secrets.io")?.preferred;
  const out: DiscoveryResult = { groups, unreadable };
  if (es !== undefined) out.external_secrets_version = es;
  return out;
}

export async function collectDiscovery(
  ctx: RunCtx,
  crdGroups: readonly string[],
  securityRelevant: readonly string[],
): Promise<DiscoveryOutcome> {
  const stats = emptyStats(DISCOVERY_API);
  try {
    const res = await ctx.transport.get("/apis", undefined, { signal: ctx.signal });
    stats.api_calls = 1;
    stats.bytes = res.bytes;
    stats.pages = 1;
    ctx.budget.charge(res.bytes);
    if (res.status === 401 || res.status === 403) {
      stats.capped = "AccessDenied";
      stats.exhausted = false;
      countError(stats.errors, DISCOVERY_API, "Forbidden");
      return { stats, result: undefined };
    }
    const parsed = ApiGroupList.safeParse(res.body);
    if (res.status < 200 || res.status >= 300 || !parsed.success) {
      stats.capped = "ApiError";
      stats.exhausted = false;
      countError(stats.errors, DISCOVERY_API, parsed.success ? `HTTP${res.status}` : "MalformedList");
      return { stats, result: undefined };
    }
    stats.items = parsed.data.groups.length;
    const served = parsed.data.groups.map((g) => ({ name: g.name, preferred: g.preferredVersion?.version }));
    return { stats, result: classifyGroups(served, crdGroups, securityRelevant) };
  } catch (e) {
    stats.exhausted = false;
    if (e instanceof K8sByteBudgetError) {
      stats.capped = "ByteBudget";
      countError(stats.errors, DISCOVERY_API, "ByteBudget");
    } else if (e instanceof K8sApiError) {
      stats.capped = "ApiError";
      countError(stats.errors, DISCOVERY_API, e.reason);
    } else if (e instanceof Error && (e.name === "AbortError" || e.name === "TimeoutError")) {
      stats.capped = "Timeout";
      countError(stats.errors, DISCOVERY_API, "Timeout");
    } else {
      stats.capped = "ApiError";
      countError(stats.errors, DISCOVERY_API, e instanceof Error ? e.name : "Error");
    }
    return { stats, result: undefined };
  }
}

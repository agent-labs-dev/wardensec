import { AwsError } from "../awslite/http.js";
import type { CloudFormationClient, StackResourceSummary } from "../awslite/svc/cloudformation.js";
import { GATE_STACK_NAMES, type GateStack } from "./api.js";
import { type InstallStackObservation, STACK_OBSERVATION_MAX_RESOURCES } from "./journal.js";

const SETTLED_STACK_STATUSES: ReadonlySet<string> = new Set(["CREATE_COMPLETE", "UPDATE_COMPLETE", "IMPORT_COMPLETE"]);
const RESOURCE_OBSERVED_STACKS: ReadonlySet<GateStack> = new Set(["hub", "gate", "runtime"]);
// Five full pages fill the 500-row bound; six calls at 2.5 s each stay inside reconcile's 15 s reserve.
const MAX_STACK_RESOURCE_PAGES = 6;

export interface ObservedStackResource {
  readonly logical: string;
  readonly type: string;
}

function liveResources(rows: readonly StackResourceSummary[]): ObservedStackResource[] {
  return rows
    .filter((r) => r.physicalResourceId !== null && r.resourceStatus !== "DELETE_COMPLETE")
    .map((r) => ({ logical: r.logicalResourceId, type: r.resourceType }));
}

/** Pages ListStackResources to completion; falls back to the 100-item DescribeStackResources read if IAM refuses page 1. */
export async function readObservedStackResources(
  client: Pick<CloudFormationClient, "listStackResources" | "describeStackResourceList">,
  name: string,
): Promise<{ readonly count: number | null; readonly resources: readonly ObservedStackResource[] }> {
  const resources: ObservedStackResource[] = [];
  const seen = new Set<string>();
  let token: string | null = null;
  for (let pageIndex = 0; pageIndex < MAX_STACK_RESOURCE_PAGES; pageIndex++) {
    let page: Awaited<ReturnType<typeof client.listStackResources>>;
    try {
      page = await client.listStackResources(name, token);
    } catch (e) {
      if (pageIndex === 0 && e instanceof AwsError && e.code === "AccessDenied") {
        const rows = await client.describeStackResourceList(name).catch(() => null);
        if (rows === null) return { count: null, resources: [] };
        const fallback = liveResources(rows).slice(0, STACK_OBSERVATION_MAX_RESOURCES);
        return { count: rows.length < 100 ? fallback.length : null, resources: fallback };
      }
      return { count: null, resources };
    }
    for (const row of liveResources(page.items)) {
      if (resources.length >= STACK_OBSERVATION_MAX_RESOURCES) return { count: null, resources };
      resources.push(row);
    }
    if (page.next === null) return { count: resources.length, resources };
    if (seen.has(page.next)) return { count: null, resources };
    seen.add(page.next);
    token = page.next;
  }
  return { count: null, resources };
}

export interface ObserveInstallStacksDeps {
  readonly now: () => number;
  readonly onEcs: boolean;
  readonly region: string;
  readonly globalRegion: string;
  readonly readEnabledRegions: () => Promise<readonly string[]>;
  readonly clientFor: (region: string) => CloudFormationClient;
  readonly statusOf: (client: CloudFormationClient, stack: GateStack) => Promise<string | null>;
}

export async function observeInstallStacks(deps: ObserveInstallStacksDeps): Promise<InstallStackObservation> {
  const at_ms = deps.now();
  const names: readonly GateStack[] = [
    "base",
    "gate",
    "hub",
    "hubGlobal",
    "edge",
    "address",
    deps.onEcs ? "runtime" : "cluster",
  ];
  const enabled = deps.readEnabledRegions().catch(() => null);
  const reads = await Promise.all(
    names.map(async (stack) => {
      const client = deps.clientFor(stack === "hubGlobal" ? deps.globalRegion : deps.region);
      const status = await deps.statusOf(client, stack).catch(() => "unread");
      if (status === null || status === "unread" || !SETTLED_STACK_STATUSES.has(status)) {
        return { stack, status: status ?? "absent", count: null, resources: [] as readonly ObservedStackResource[] };
      }
      if (!RESOURCE_OBSERVED_STACKS.has(stack)) {
        return { stack, status, count: null, resources: [] as readonly ObservedStackResource[] };
      }
      const observed = await readObservedStackResources(client, GATE_STACK_NAMES[stack]);
      return { stack, status, ...observed };
    }),
  );
  const regions = await enabled;
  return {
    at_ms,
    ...(regions === null ? {} : { enabled_regions: regions }),
    states: Object.fromEntries(reads.map((r) => [r.stack, r.status])),
    resources: Object.fromEntries(reads.map((r) => [r.stack, r.resources])),
    resource_counts: Object.fromEntries(reads.map((r) => [r.stack, r.count])),
  };
}

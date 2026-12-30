import { DAEMONSET_HEALTH_LIMIT, type DaemonSetFault, type DaemonSetHealth } from "../../model/daemonset-health.js";
import {
  type CollectorReceipt,
  CollectorReceipt as CollectorReceiptSchema,
  type ControlResult,
} from "../../model/index.js";
import { mutatingWebhooksSpec, validatingWebhooksSpec, vapBindingsSpec, vapsSpec } from "./admission.js";
import { collectKind, type KindSpec, type RunCtx } from "./collect.js";
import { configMapsSpec } from "./configmaps.js";
import { collectDiscovery, type DiscoveryResult } from "./discovery.js";
import { externalSecretsSpecFor } from "./externalsecrets.js";
import { collectMetrics } from "./metrics.js";
import { namespacesSpec, nodesSpec } from "./namespaces.js";
import { ingressesSpec, networkPoliciesSpec } from "./network.js";
import { type PodCounts, podsSpecFor } from "./pods.js";
import { clusterRoleBindingsSpec, clusterRolesSpec, roleBindingsSpec, rolesSpec } from "./rbac.js";
import { type SelfK8sObservation, SelfView } from "./selfcheck.js";
import { serviceAccountsSpec } from "./serviceaccounts.js";
import { type EndpointIndex, endpointsSpecFor, servicesSpecFor } from "./services.js";
import { BindingObserver, type TargetGroupBindingView, TGB_API, TGB_GROUP } from "./targetgroupbindings.js";
import {
  ByteBudget,
  DEFAULT_BUDGET,
  DEFAULT_SELF,
  type K8sCollectorOptions,
  type K8sItem,
  type ListStats,
} from "./types.js";
import { cronJobsSpec, daemonSetsSpec, deploymentsSpec, statefulSetsSpec } from "./workloads.js";

// The resident `k8s` collector (catalog): every list drained with limit=500/continue, values scanned in memory, one
// receipt for the cluster scope with control, and the self-check view. Nothing here writes, watches, execs or reads a
// Secret; the transport refuses those paths before RBAC would.

export {
  assertReadablePath,
  InClusterTransport,
  K8sApiError,
  K8sByteBudgetError,
  K8sPathError,
  type K8sResponse,
  type K8sTransport,
  listAll,
} from "./client.js";
export { CLUSTERROLE_GROUPS, classifyGroups, type DiscoveryResult, type UnreadableGroup } from "./discovery.js";
export { roleFacts, type SubjectClass, subjectClass } from "./rbac.js";
export type { BindingSummary, SelfK8sObservation } from "./selfcheck.js";
export {
  type BindingDefect,
  EDGE_BINDING_NAMES,
  EDGE_BINDING_PORT,
  type EdgeReadStatus,
  edgeBindingSubject,
  type TargetGroupBindingView,
} from "./targetgroupbindings.js";
export * from "./types.js";

// The self view plus the console's TargetGroupBindings when console.edge named its target groups: bindings that can
// register a pod behind the console's front door are part of what Warden checks about itself.
export interface K8sSelfObservation extends SelfK8sObservation {
  daemonSets?: DaemonSetHealth;
  target_group_bindings?: TargetGroupBindingView;
}

export interface K8sCollectResult {
  receipt: CollectorReceipt;
  stats: ListStats[];
  discovery: DiscoveryResult | undefined;
  self: K8sSelfObservation;
  items: number;
  duration_ms: number;
}

const CONCURRENCY = 4;

async function pool<T>(tasks: readonly (() => Promise<T>)[], width: number): Promise<T[]> {
  const out: T[] = new Array<T>(tasks.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < tasks.length) {
      const i = next;
      next += 1;
      const task = tasks[i];
      if (task !== undefined) out[i] = await task();
    }
  };
  await Promise.all(Array.from({ length: Math.min(width, tasks.length) }, worker));
  return out;
}

function controlC5(
  scope: K8sCollectorOptions["scope"],
  pods: PodCounts,
  nodes: number,
  podsExhausted: boolean,
  nodesExhausted: boolean,
): ControlResult {
  const observed = { kube_system_pods: pods.kube_system, nodes };
  const na = !podsExhausted || !nodesExhausted;
  return {
    control_id: "C5",
    scope: { account: scope.account, cluster: scope.cluster },
    status: na ? "NA" : pods.kube_system >= 1 && nodes >= 1 ? "PASS" : "FAIL",
    observed,
    expected: { kube_system_pods: ">=1", nodes: ">=1" },
  };
}

export async function collectK8s(o: K8sCollectorOptions): Promise<K8sCollectResult> {
  const started = Date.now();
  const budget = { ...DEFAULT_BUDGET, ...o.budget };
  const self = { ...DEFAULT_SELF, ...o.self };
  const deadline = AbortSignal.timeout(budget.wall_ms);
  const signal = o.signal === undefined ? deadline : AbortSignal.any([o.signal, deadline]);
  const view = new SelfView(self);
  const nodeGroups = new Map<string, string>();
  const daemonFaults = new Map<string, { node: string; fault: DaemonSetFault }>();
  let faultCap = false;
  let items = 0;
  const ctx: RunCtx = {
    transport: o.transport,
    policy: o.policy,
    scope: o.scope,
    // Identity, from the platform: the CA the kubelet mounted into this pod (client.ts InClusterTransport).
    cluster_ca: o.cluster_ca ?? o.transport.clusterCa,
    self,
    budget: new ByteBudget(budget.bytes),
    page_limit: budget.page_limit,
    signal,
    remaining_ms: () => budget.wall_ms - (Date.now() - started),
    now: o.now ?? (() => new Date()),
    ...(o.clock === undefined ? {} : { clock: o.clock }),
    emit: (item: K8sItem) => {
      items += 1;
      view.observe(item);
      const node = item.untrusted["material.name"];
      const group = item.untrusted["material.node_group"];
      if (
        item.kind === "k8s.node" &&
        node !== undefined &&
        group !== undefined &&
        item.untrusted["material.nodegroup"] === group
      )
        nodeGroups.set(node, group);
      o.emit(item);
    },
  };

  const discovery = await collectDiscovery(ctx, o.crd_groups ?? [], o.security_relevant_crd_groups ?? []);
  const podCounts: PodCounts = { total: 0, kube_system: 0 };
  const endpoints: EndpointIndex = new Map();
  const podsSpec = podsSpecFor(podCounts, (node, fault) => {
    if (daemonFaults.size >= 2000) {
      faultCap = true;
      return;
    }
    daemonFaults.set(`${node}/${fault.namespace}/${fault.name}/${fault.reason}`, { node, fault });
  });

  // Who may do what, and what admission refuses, come before the lists that grow with the workloads.
  const independent: KindSpec<unknown>[] = [
    namespacesSpec,
    nodesSpec,
    clusterRoleBindingsSpec,
    roleBindingsSpec,
    clusterRolesSpec,
    rolesSpec,
    vapsSpec,
    vapBindingsSpec,
    validatingWebhooksSpec,
    mutatingWebhooksSpec,
    networkPoliciesSpec,
    ingressesSpec,
    podsSpec,
    serviceAccountsSpec,
    deploymentsSpec,
    statefulSetsSpec,
    daemonSetsSpec,
    cronJobsSpec,
  ];
  const esVersion = discovery.result?.external_secrets_version;
  if (esVersion !== undefined) independent.push(externalSecretsSpecFor(esVersion));
  // A group discovery says is not served cannot hold a binding, so nothing is listed; a served group, or a discovery
  // that did not answer, is listed, and a refusal there is a receipt the run reports.
  const tgbServed = discovery.result === undefined ? undefined : discovery.result.groups.includes(TGB_GROUP);
  const bindings = o.edge_bindings === undefined ? undefined : new BindingObserver(o.edge_bindings);
  if (bindings !== undefined && tgbServed !== false) independent.push(bindings.spec());

  const tasks: (() => Promise<ListStats>)[] = independent.map((spec) => () => collectKind(spec, ctx));
  // Endpoints index before Services so the address count folds into each Service record.
  tasks.push(async () => {
    const ep = await collectKind(endpointsSpecFor(endpoints), ctx);
    const svc = await collectKind(servicesSpecFor(endpoints), ctx);
    svc.pages += ep.pages;
    svc.bytes += ep.bytes;
    svc.api_calls += ep.api_calls;
    svc.exhausted = svc.exhausted && ep.exhausted;
    svc.errors.push(...ep.errors);
    if (svc.capped === undefined && ep.capped !== undefined) svc.capped = ep.capped;
    return svc;
  });
  tasks.push(() => collectMetrics(ctx));

  const stats = [discovery.stats, ...(await pool(tasks, CONCURRENCY))];
  // ConfigMaps carry whole files, so they are listed last and on a budget of their own: they never take bytes from
  // another read, and a large cluster's other lists never leave them short.
  stats.push(await collectKind(configMapsSpec, { ...ctx, budget: new ByteBudget(budget.bytes) }));
  const nodesStats = stats.find((s) => s.api === nodesSpec.api);
  const podsStats = stats.find((s) => s.api === podsSpec.api);
  const c5 = controlC5(
    o.scope,
    podCounts,
    nodesStats?.items ?? 0,
    podsStats?.exhausted === true,
    nodesStats?.exhausted === true,
  );

  const receipt = CollectorReceiptSchema.parse(buildReceipt(o, stats, c5, Date.now() - started));
  const observed: K8sSelfObservation = view.result();
  const group = observed.own_cronjob?.node_group;
  const ownFaults = new Map<string, DaemonSetFault>();
  for (const { node, fault } of daemonFaults.values()) {
    if (group != null && nodeGroups.get(node) === group)
      ownFaults.set(`${fault.namespace}/${fault.name}/${fault.reason}`, fault);
  }
  const complete = (stat: ListStats | undefined): boolean =>
    stat?.exhausted === true && stat.capped === undefined && stat.dropped === 0 && stat.malformed === 0;
  observed.daemonSets = {
    at: ctx.now().toISOString(),
    complete:
      group != null &&
      [...nodeGroups.values()].includes(group) &&
      complete(nodesStats) &&
      complete(podsStats) &&
      !faultCap &&
      ownFaults.size <= DAEMONSET_HEALTH_LIMIT,
    faults: [...ownFaults]
      .sort(([a], [b]) => a.localeCompare(b))
      .slice(0, DAEMONSET_HEALTH_LIMIT)
      .map(([, row]) => row),
  };
  const cmStats = stats.find((s) => s.api === configMapsSpec.api);
  // The drift check saw the list whole only when every page came back and no item was refused by the schema or the
  // reducer: a ConfigMap the collector could not read is one the check never compared.
  observed.egress_configs = view.egressConfigs(
    cmStats?.exhausted === true && cmStats.capped === undefined && cmStats.dropped === 0 && cmStats.malformed === 0,
  );
  if (bindings !== undefined) {
    observed.target_group_bindings = bindings.view(
      stats.find((s) => s.api === TGB_API),
      tgbServed,
    );
  }
  return { receipt, stats, discovery: discovery.result, self: observed, items, duration_ms: Date.now() - started };
}

function buildReceipt(
  o: K8sCollectorOptions,
  stats: ListStats[],
  c5: ControlResult,
  duration_ms: number,
): CollectorReceipt {
  const sum = (f: (s: ListStats) => number) => stats.reduce((n, s) => n + f(s), 0);
  const exhausted = stats.every((s) => s.exhausted);
  const capped = new Set(stats.map((s) => s.capped).filter((c) => c !== undefined));
  const dropped = sum((s) => s.dropped) > 0;
  const malformed = sum((s) => s.malformed) > 0;
  const status: Pick<CollectorReceipt, "status" | "reason"> = capped.has("AccessDenied")
    ? { status: "FAILED", reason: "AccessDenied" }
    : capped.has("Timeout")
      ? { status: "PARTIAL", reason: "Timeout" }
      : capped.has("ByteBudget")
        ? { status: "PARTIAL", reason: "ByteBudget" }
        : capped.has("ApiError") || capped.has("NotFound")
          ? { status: "PARTIAL", reason: "ReadFailed" }
          : capped.has("PaginationIncomplete") || !exhausted
            ? { status: "PARTIAL", reason: "PaginationIncomplete" }
            : dropped
              ? { status: "PARTIAL", reason: "FieldPolicy" }
              : malformed
                ? { status: "PARTIAL", reason: "SchemaRejected" }
                : c5.status === "FAIL"
                  ? { status: "SUSPECT_ZERO", reason: "ControlFailed" }
                  : { status: "OK" };
  const errors = new Map<string, { api: ListStats["api"]; code: string; count: number }>();
  for (const s of stats) {
    for (const e of s.errors) {
      const key = `${e.api}|${e.code}`;
      const cur = errors.get(key);
      if (cur !== undefined) cur.count += e.count;
      else errors.set(key, { ...e });
    }
  }
  return {
    collector: "k8s",
    account: o.scope.account,
    cluster: o.scope.cluster,
    ...status,
    pages: sum((s) => s.pages),
    next_token_exhausted: exhausted,
    items: sum((s) => s.items),
    bytes: sum((s) => s.bytes),
    api_calls: sum((s) => s.api_calls),
    duration_ms,
    errors: [...errors.values()].sort((a, b) => (a.api < b.api ? -1 : a.api > b.api ? 1 : a.code < b.code ? -1 : 1)),
    controls: [c5],
    expected_actions_denied: [],
  };
}

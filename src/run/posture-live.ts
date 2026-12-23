// The assurance panel's live rows: what a run reads of the account itself, never a value it was not given.

import { defendConfig } from "../authority/kernel/defend-on.js";
import type { FoldState } from "../authority/kernel/fold.js";
import type { HubSession } from "../aws/identity.js";
import { type BedrockClient, bedrockClient } from "../awslite/svc/bedrock.js";
import type { K8sSelfObservation } from "../collectors/k8s/index.js";
import { windowDeployRoleName } from "../install/deploy-window-fuse.js";
import { STATE_BUCKET_PATTERN } from "../model/config.js";
import type { AccountId, CollectorReceipt, EvidenceRecord } from "../model/index.js";
import type { ClusterRef } from "../model/manifest.js";
import { ORG_ADMIN_ONLY } from "../model/receipt.js";
import { normalisePolicyDocument } from "../normalise/evidence.js";
import type { KeyedHasher } from "../normalise/handles.js";
import { type LivePosture, NOTHING_LIVE } from "../posture/facts.js";
import { type DefendAuthorityView, defendAuthorityView } from "../selfcheck/defend.js";
import { hubStackOf } from "./agents/ports.js";
import type { Composition } from "./composition.js";
import type { DefendRunResult } from "./defend-checks.js";
import { RELEASE_GUARD } from "./guard-doc.js";
import type { RunArtifacts, Stage } from "./lifecycle.js";
import { scanRead } from "./scan-read.js";
import type { OrgResolution } from "./scope.js";

const SCP = "SERVICE_CONTROL_POLICY";
/** sha256 of the empty string: a signed ClusterAuditLogGroup of "" is the install choosing no audit log. */
const EMPTY_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj | null => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Obj) : null);
const strings = (v: unknown): string[] =>
  typeof v === "string" ? [v] : Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

/** The facts the run renders the release guard's placeholders with (infra/org/scp-wardensec-guard.json). */
export interface GuardFacts {
  readonly deployRoleGeneration?: "1" | "2" | null;
  readonly partition: string;
  readonly spoke_role_name: string;
  readonly state_bucket: string;
  /** The resident cluster's name; null when the run has none, and the guard is then not compared (row "not read"). */
  readonly cluster: string | null;
  /** The flow-log sensor's bucket; empty when it has none, and the guard then names none. */
  readonly flow_log_bucket: string;
}

export { DEPLOY_ROLE_NAME as DEPLOY_ROLE } from "../install/deploy-window-fuse.js";

const OPEN = "wd~open~slot";
/** Condition keys whose values are an install's list of unknown length: matched as one or more open values. */
const OPEN_LISTS = new Set(["aws:SourceVpce", "aws:SourceIp"]);

/** The release guard's statements with the run's facts in, through the orgs collector's own normaliser. */
export function releaseGuardStatements(
  f: GuardFacts & { readonly cluster: string },
  keyed: KeyedHasher,
): readonly Obj[] {
  // The guard names this install's own buckets by the hub account and install id, which the state bucket's name carries
  // (wardensec-state-<hub account>-<install id>); a name that is not that shape leaves them unrendered, so the guard
  // compares as not this release's.
  const [, hubAccount = "<HUB_ACCT>", installId = "<INSTALL_ID>"] = STATE_BUCKET_PATTERN.exec(f.state_bucket) ?? [];
  // With no flow-log bucket the org template leaves its two names out of the guard.
  const guard =
    f.flow_log_bucket === ""
      ? JSON.parse(JSON.stringify(RELEASE_GUARD), (_k, v: unknown) =>
          Array.isArray(v) ? v.filter((x) => !(typeof x === "string" && x.includes("<FLOWLOG_BUCKET>"))) : v,
        )
      : RELEASE_GUARD;
  const text = JSON.stringify(guard)
    .replaceAll("<FLOWLOG_BUCKET>", f.flow_log_bucket)
    .replaceAll("<P>", f.partition)
    .replaceAll("<spoke_role_name>", f.spoke_role_name)
    .replaceAll("<STATE_BUCKET>", f.state_bucket)
    .replaceAll("<HUB_ACCT>", hubAccount)
    .replaceAll("<INSTALL_ID>", installId)
    .replaceAll("<CLUSTER>", f.cluster)
    .replaceAll(
      "<IAC_DEPLOY_ROLE>",
      windowDeployRoleName(f.deployRoleGeneration === "2" ? { roleGeneration: "2" } : {}),
    )
    .replace(/<(NAT_EIP|VPCE_IDS)>/g, OPEN);
  const k = ((v: string) => (v.includes(OPEN) ? "open" : keyed(v))) as KeyedHasher;
  const out = normalisePolicyDocument(text, "guard", k);
  return (out?.policy.Statement ?? []) as unknown as Obj[];
}

const isOpen = (v: unknown): boolean => v === "open" || v === "wild:open";

/** Whether `got` holds exactly the expected values (as a multiset). */
function valuesMatch(want: readonly unknown[], got: readonly unknown[], openList: boolean): boolean {
  if (openList && want.length > 0 && want.every(isOpen)) return got.length >= 1;
  if (want.some(isOpen) || got.length !== want.length) return false;
  const rest = got.map((v) => JSON.stringify(v));
  for (const w of want.map((v) => JSON.stringify(v))) {
    const i = rest.indexOf(w);
    if (i < 0) return false;
    rest.splice(i, 1);
  }
  return true;
}

const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : v === undefined ? [] : [v]);

/** One live statement against one expected one: effect, actions, resources and every condition (Sids are ignored). */
function statementMatches(want: Obj, got: Obj): boolean {
  if (want.Effect !== got.Effect) return false;
  for (const f of ["Action", "NotAction"]) {
    if (JSON.stringify(strings(want[f]).sort()) !== JSON.stringify(strings(got[f]).sort())) return false;
  }
  for (const f of ["Resource", "NotResource"]) if (!valuesMatch(list(want[f]), list(got[f]), false)) return false;
  for (const f of ["Principal", "NotPrincipal"]) if (JSON.stringify(want[f]) !== JSON.stringify(got[f])) return false;
  const wc = list(want.Condition).map((c) => obj(c) ?? {});
  const gc = list(got.Condition).map((c) => obj(c) ?? {});
  if (wc.length !== gc.length) return false;
  const used = new Set<number>();
  for (const w of wc) {
    const i = gc.findIndex(
      (g, n) =>
        !used.has(n) &&
        g.op === w.op &&
        g.key === w.key &&
        JSON.stringify(g.key_prefix_h) === JSON.stringify(w.key_prefix_h) &&
        valuesMatch(list(w.values), list(g.values), OPEN_LISTS.has(String(w.key))),
    );
    if (i < 0) return false;
    used.add(i);
  }
  return true;
}

/** Whether a live SCP's normalised statements are this release's guard: one live statement for each, and no more. */
export function isReleaseGuard(statements: readonly unknown[], expected: readonly Obj[]): boolean {
  if (statements.length !== expected.length) return false;
  const used = new Set<number>();
  for (const w of expected) {
    const i = statements.findIndex((g, n) => !used.has(n) && statementMatches(w, obj(g) ?? {}));
    if (i < 0) return false;
    used.add(i);
  }
  return true;
}

export interface PostureReads {
  readonly hub: AccountId;
  readonly partition: string;
  readonly org: Pick<OrgResolution, "api_calls" | "mode" | "management_account" | "errors">;
  readonly evidence: readonly EvidenceRecord[];
  readonly receipts: readonly CollectorReceipt[];
  readonly keyed: KeyedHasher;
  /** What the release guard's placeholders are rendered with. */
  readonly guardFacts: GuardFacts;
  /** The run's Defend checks, or null when they did not run. */
  readonly defend: DefendRunResult | null;
  /** Defend's signed scope as the checks read it (holds per account); null while off. */
  readonly defendView: Pick<DefendAuthorityView, "enabled" | "scope" | "mgmt_account"> | null;
  readonly flowLogs?: "on" | "off";
  readonly stateLocked: boolean | null;
  readonly fold: FoldState | null;
  readonly resident: ClusterRef | null;
  readonly k8sSelf: Pick<K8sSelfObservation, "own_cronjob" | "node_groups" | "daemonSets"> | null;
}

function orgsReadOk(r: PostureReads): boolean {
  const own = r.receipts.filter((x) => x.collector === "orgs" && x.account === r.hub);
  return own.length > 0 && own.every((x) => x.status === "OK");
}

function guardOf(r: PostureReads): LivePosture["guard"] {
  const o = r.org;
  if (o.errors.some((e) => e.api === "organizations:DescribeOrganization")) return null;
  if (o.management_account === null) {
    // DescribeOrganization answered that the account is in no organisation.
    return o.mode === "none" && o.api_calls > 0 ? { live: "none", member_account: false } : null;
  }
  if (o.management_account === r.hub) return { live: "none", member_account: false };
  const own = r.receipts.filter((x) => x.collector === "orgs" && x.account === r.hub);
  if (
    o.mode === "member" &&
    !r.evidence.some((x) => x.kind === "orgs.policy" && x.source.account === r.hub) &&
    own.some(
      (x) =>
        x.status === "OK" && x.declared?.some((gap) => gap.subject === "org_policies" && gap.code === ORG_ADMIN_ONLY),
    )
  )
    return { live: null, member_account: true };
  if (!orgsReadOk(r) || own.some((x) => x.declared?.some((gap) => gap.subject === "org_policies"))) return null;
  // Without the cluster's name the guard's audit-log entry cannot be rendered, so the guard is not compared.
  const cluster = r.guardFacts.cluster;
  if (cluster === null || r.guardFacts.deployRoleGeneration === null) return null;
  const expected = releaseGuardStatements({ ...r.guardFacts, cluster }, r.keyed);
  const guarded = r.evidence.some((rec) => {
    if (rec.kind !== "orgs.policy" || rec.source.account !== r.hub) return false;
    const m = rec.material;
    if (obj(m.PolicySummary)?.Type !== SCP) return false;
    const targets = Array.isArray(m.Targets) ? m.Targets : [];
    if (!targets.some((t) => obj(t)?.Type === "ROOT")) return false;
    const statements = obj(m.Content)?.Statement;
    return Array.isArray(statements) && isReleaseGuard(statements, expected);
  });
  return { live: guarded ? "organisation" : "none", member_account: true };
}

function containmentOf(r: PostureReads): LivePosture["containment"] {
  const view = r.defendView;
  if (r.defend === null || !r.defend.enabled || view === null || !view.enabled) return null;
  const held = view.scope.filter((s) => s.hold === "organisation" && s.account !== view.mgmt_account);
  if (held.length === 0) return "reassertion";
  const walk = r.defend.selfcheck;
  if (walk === null) return null;
  const code = "DEFEND_GUARD_ABSENT";
  for (const { account } of held) {
    if (walk.gaps.some((g) => g.code === code && g.account === account)) return null;
  }
  const failed = held.some(({ account }) => walk.signals.some((s) => s.code === code && s.account === account));
  return failed ? "reassertion" : "organisation";
}

function auditLogOf(r: PostureReads): LivePosture["audit_log"] {
  const fold = r.fold;
  const res = r.resident;
  if (fold === null || fold.status !== "folded" || fold.degraded !== null || res === null) return null;
  const param = fold.install_records.params.find((p) => p.stack === "hub" && p.name === "ClusterAuditLogGroup");
  if (param === undefined) return null;
  const eksOk = r.receipts.some(
    (x) => x.collector === "eks" && x.account === res.account && x.region === res.region && x.status === "OK",
  );
  if (!eksOk) return null;
  const arn = r.keyed(`arn:${r.partition}:eks:${res.region}:${res.account}:cluster/${res.name}`);
  const cluster = r.evidence.find(
    (rec) => rec.kind === "eks.cluster" && rec.source.account === res.account && rec.material.arn_h === arn,
  );
  if (cluster === undefined) return null;
  const logging = obj(cluster.material.logging)?.clusterLogging;
  const on = (Array.isArray(logging) ? logging : []).some((l) => {
    const e = obj(l);
    return e?.enabled === true && strings(e.types).includes("audit");
  });
  return { signed: param.value_sha256 === EMPTY_SHA256 ? "off" : "on", live: on ? "on" : "off" };
}

function nodeOf(r: PostureReads): boolean | null {
  const job = r.k8sSelf?.own_cronjob;
  if (r.k8sSelf === null || job === undefined) return null;
  return job.node_group !== null && r.k8sSelf.node_groups.includes(job.node_group);
}

/** The live rows this run read; a row it did not read is null. Pure. */
export function livePostureOf(r: PostureReads): LivePosture {
  return {
    ...NOTHING_LIVE,
    guard: guardOf(r),
    containment: containmentOf(r),
    defend_code: r.defend?.path ?? null,
    ...(r.defend?.pathBaselineAbsent && { defend_baseline_absent: true }),
    records_locked: r.stateLocked,
    audit_log: auditLogOf(r),
    ...(r.flowLogs === undefined ? {} : { flow_logs: r.flowLogs }),
    node_dedicated: nodeOf(r),
    ...(r.k8sSelf?.daemonSets === undefined ? {} : { daemon_sets: r.k8sSelf.daemonSets }),
  };
}

/**
 * AgentsView's invocation logging: Bedrock's model-invocation logging configuration in the region the agents call, on
 * when any destination is set.
 */
export async function agentsLoggingOf(
  bedrock: Pick<BedrockClient, "getModelInvocationLoggingConfiguration">,
  ready: () => Promise<void>,
): Promise<"on" | "off" | "unknown"> {
  const res = await scanRead("defend_checks", async () => {
    await ready();
    return (await bedrock.getModelInvocationLoggingConfiguration()).enabled ? "on" : "off";
  });
  return res.kind === "ok" ? res.value : "unknown";
}

export async function readFlowLogs(
  ctx: Parameters<Stage>[0],
  hub: HubSession,
  install: string,
): Promise<"on" | "off" | undefined> {
  const stack = await hubStackOf(ctx, hub).catch(() => null);
  if (stack === null || stack.parameters.InstallId !== install) return undefined;
  const sensor = stack.parameters.FlowLogsSensor;
  return sensor === "on" || sensor === "off" ? sensor : undefined;
}

/** The reads a full run's composition holds for the live rows, gathered after the Defend checks and collection. */
export async function postureReadsOf(
  ctx: Parameters<Stage>[0],
  c: Composition,
  a: RunArtifacts,
  readSensor?: typeof readFlowLogs,
): Promise<PostureReads> {
  const plan = a.plan;
  const hub = (plan?.hub_account ?? a.hub?.account ?? "") as AccountId;
  const mgmt = plan?.org.management_account ?? null;
  const partition = a.hub?.partition ?? ctx.run.config.config.partition;
  const defendView =
    c.authority === null
      ? null
      : defendAuthorityView(defendConfig(c.authority.held), { hub, partition, mgmt_account: mgmt });
  // A full scan can precede genesis. The hub still has the install id and the sensor setting to cache.
  const install = ctx.run.config.config.instance_id;
  const flowLogs = a.hub === undefined ? undefined : await readSensor?.(ctx, a.hub, install);
  return {
    hub,
    partition,
    ...(flowLogs === undefined ? {} : { flowLogs }),
    org: plan?.org ?? { api_calls: 0, mode: "none", management_account: null, errors: [] },
    evidence: a.evidence,
    receipts: a.receipts,
    keyed: c.keyed,
    guardFacts: {
      deployRoleGeneration: c.deployRoleGeneration,
      partition,
      spoke_role_name: ctx.run.config.config.spoke_role_name,
      state_bucket: ctx.run.config.config.state.bucket,
      cluster: plan?.resident?.name ?? null,
      flow_log_bucket: ctx.run.config.config.flowlogs.buckets[0] ?? "",
    },
    defend: c.defend,
    defendView,
    stateLocked: c.stateLocked,
    fold: c.authority?.state ?? null,
    resident: plan?.resident ?? null,
    k8sSelf: c.k8sSelf,
  };
}

/**
 * The run's one read of the agents' invocation logging, shared by every snapshot write: the hub's session in the home
 * region, where the agents call Bedrock (run/agents/ports.ts).
 */
export function agentsLoggingFor(
  ctx: Parameters<Stage>[0],
  c: Composition,
  hub: AccountId | undefined,
): Promise<"on" | "off" | "unknown"> {
  if (c.agentsLogging === null) {
    const region = ctx.run.home_region;
    const scope = hub === undefined ? null : ctx.broker.scope(hub, region);
    if (scope === null) c.agentsLogging = Promise.resolve("unknown");
    else {
      const binding = ctx.clients.lite(scope);
      c.agentsLogging = agentsLoggingOf(bedrockClient(binding.options(region)), () => binding.ready());
    }
  }
  return c.agentsLogging;
}

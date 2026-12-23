// First import, before anything else can run: the kernel captures its crypto and buffer references here, before any
// other module evaluates (tools/entry-order.test.ts). Second, src/obs/boot.ts refuses a debug variable and guards
// stdout and stderr.
import "../authority/kernel/intrinsics.js";
import "../obs/boot.js";
import { FOLD_DEGRADED_CAUSES } from "../authority/kernel/fold.js";
import type { Transport } from "../awslite/http.js";
import { AwsError } from "../awslite/http.js";
import { lambdaCredentialSource, lambdaRegion } from "../awslite/lambda.js";
import { s3Client } from "../awslite/s3.js";
import {
  type FuseDriftNotice,
  fuseHostingFromArn,
  type StackRef,
  type WindowReport,
  windowStale,
} from "../install/deploy-window.js";
import { lambdaRemainingTime } from "../install/window-close-authority.js";
import { emfLine } from "../obs/emf.js";
import { closedMember, logId } from "../obs/fields.js";
import { obsLine, writeLine } from "../obs/line.js";
import {
  GATE_CODES,
  GATE_OPS,
  GATE_STACK_NAMES,
  type GateCode,
  type GateOp,
  type GateResponse,
  type GateStack,
  type ReconcileNotice,
  refused,
  SWEEP_CLOSE_CODES,
} from "./api.js";
import { defendReadKey } from "./defend-estate.js";
import { GATE_DRIFT_PARAMS, GATE_SEAL_PARAMS } from "./derived/index.js";
import { type FoldStage, foldDetail, foldFailure, logFoldFailure } from "./failure.js";
import { GATE_FUNCTIONS, type GateFunction } from "./functions.js";
import {
  accountOfContext,
  type FoldDegradedReport,
  firstAuthorityBucket,
  firstCode,
  type HeadHooks,
  headPorts,
} from "./head-wiring.js";
import { createHands, type HandsAnswer, handsFromEnv } from "./kube/hands.js";
import { type AuthorityReader, createGate, readGateConfig } from "./main.js";
import { TIME_BOXED_NAMES } from "./planned-params.js";
import { baseAdminPendingOf, driftParamOf } from "./reconcile.js";
import { createRetire, createRetireKube, type RetireCode, type RetireResponse } from "./retire/index.js";
import type { RetireUninstallAnswer } from "./retire/uninstall.js";
import { retireFromEnv, retireKubeFromEnv, retireUninstallFromEnv } from "./retire/wiring.js";
import type { StackPolicyOutcome } from "./stack-policy.js";
import { withLambdaWindowInvocation } from "./window-close-authority.js";

export { GATE_FUNCTION_ACTIONS, GATE_FUNCTIONS, type GateFunction } from "./functions.js";

// The gate zip's one Lambda entry. Four functions run this zip:
// wardensec-gate (the head), wardensec-gate-kube (the hands), wardensec-gate-retire and wardensec-gate-retire-kube.
// Each is told apart by its own function name from the Lambda context, which the runtime sets and no template or caller
// can, and an unknown name is refused. The head's status, plan, apply, sweep and reconcile are wired by one composition
// module, head-wiring.ts; the hands run as kube/hands.ts handsFromEnv builds them (their bucket, cluster and token from
// their own role), and the retire functions as retire/wiring.ts builds them. A configuration a function refuses answers
// a fixed refusal and writes nothing: the gate fails closed and never half-does a write.
//
// Every invocation writes one line through obsLine (component `gate`, codes only) and one count into its own log
// group (`Wardensec/Gate`). Nothing a caller sent is written. A refused bell or sweep is also counted under its
// own metric (GateBellRefused, GateSweepRefused), which a presence alarm pages on when the refusals do not stop: the
// bell's and the schedule's callers discard the answer, so a gate that keeps refusing would otherwise be quiet (B13).

export const GATE_NAMESPACE = "Wardensec/Gate";
export const GATE_ANSWERED = "GateAnswered";
export const GATE_REFUSED = "GateRefused";
/** One count per parameter a reconcile found drifted and reset (wardensec-gate-reconcile-drift pages on it). */
export const GATE_RECONCILE_DRIFT = "ReconcileDrift";
/** One count per refused reconcile and per refused or partly refused sweep (wardensec-gate-*-refusing page on them). */
export const GATE_BELL_REFUSED = "GateBellRefused";
export const GATE_SWEEP_REFUSED = "GateSweepRefused";
/**
 * One count per cluster-record write the release bucket refused (403): the hands and retire-kube keep the last
 * endpoint and CA, and the bell's callers discard its answer (wardensec-gate-cluster-record-refused pages).
 */
export const CLUSTER_RECORD_REFUSED = "ClusterRecordRefused";
/** One count when the signed install's expired bootstrap marker could not be closed. */
export const GATE_BOOTSTRAP_CLOSE_FAILED = "BootstrapCloseFailed";
/**
 * Per reconcile, the signed wardensec-base records still waiting on the administrator's own update
 * (wardensec-gate-base-admin-pending pages when every hour of a day carried one).
 */
export const GATE_BASE_ADMIN_PENDING = "BaseAdminActPending";
/**
 * One count per bell or sweep ring that found the deploy window still attached more than an hour after a closer first
 * found it with no live lease, whatever leases came and went since (wardensec-gate-deploy-window-stale pages): an
 * operation still running past an hour, a marked stack not read, or a detach that keeps failing.
 */
export const DEPLOY_WINDOW_STALE = "DeployWindowStale";
/**
 * One count per invocation a function's catch-all answered: its configuration, ports or operation threw, and the
 * refusal names the stage (wardensec-gate-fold-failed pages on the first).
 */
export const GATE_FOLD_FAILED = "GateFoldFailed";
const DEFEND_CLUSTER = GATE_STACK_NAMES.defendCluster;
const STACK_FAMILIES = Object.values(GATE_STACK_NAMES);

/**
 * A stale deploy window, told to someone: one DeployWindowStale count and one warn line naming the marked stacks still
 * in progress or not read, each `<stack> <Region>`, or none of them, which means the detach is failing, and how many
 * grants role/Wardensec-Deploy holds that the window never gives.
 */
// Keys fuse_expired info emission to the observed fuse version (warm Lambda container deduplication; cold starts emit once).
const reportedExpiredFuse = new Set<string>();
const MAX_REPORTED_EXPIRED = 64;

export function reportDeployWindow(
  report: WindowReport | null,
  nowMs: number,
  log: Pick<ReturnType<typeof obsLine>, "info" | "warn">,
  count: ReturnType<typeof emfLine>,
  seenExpired: Set<string> = reportedExpiredFuse,
): boolean {
  if (report === null) return false;
  if (report.settlingUntil !== undefined)
    log.info("install_gate.deploy_window_stale", {
      fn: "head",
      settling_until_ms: report.settlingUntil,
    });
  if (report.settledOtherHosting)
    log.info("install_gate.deploy_window_stale", { fn: "head", settled_other_hosting: true });
  const FUSE_HOSTINGS = ["eks", "ecs"] as const;
  if (report.roleGeneration !== "2" && report.fuse?.attached && report.fuse.expired && report.foreign === 0) {
    const fuseHosting = report.fuse.policyArn ? fuseHostingFromArn(report.fuse.policyArn) : null;
    const prefix = fuseHosting ? `${fuseHosting}:` : "";
    const key = report.fuse.versionId
      ? `${prefix}v:${report.fuse.versionId}`
      : report.fuse.deadlineS !== null
        ? `${prefix}d:${report.fuse.deadlineS}`
        : null;
    if (key === null || !seenExpired.has(key)) {
      if (key !== null) {
        if (seenExpired.size >= MAX_REPORTED_EXPIRED) seenExpired.clear();
        seenExpired.add(key);
      }
      log.info("install_gate.deploy_window_stale", {
        fn: "head",
        fuse_expired: true,
        fuse_deadline_s: report.fuse.deadlineS,
        ...(fuseHosting ? { fuse_hosting: closedMember(FUSE_HOSTINGS, fuseHosting) } : {}),
        ...(report.fuse.versionId ? { fuse_version_id: logId("evidence_ref", report.fuse.versionId) } : {}),
      });
    }
  }
  if (
    !report.unrecorded &&
    !report.outsideScope &&
    !report.unleasedAttachment &&
    !report.fuse?.extensionFailed &&
    !report.fuse?.missingAttachment &&
    !report.fuse?.unread &&
    !windowStale(report, nowMs)
  )
    return false;
  log.warn("install_gate.deploy_window_stale", {
    fn: "head",
    ...(report.fuse?.damaged ? { fuse_damaged: true } : {}),
    ...(report.fuse?.extensionFailed ? { fuse_extension_failed: true } : {}),
    ...(report.fuse?.missingAttachment ? { fuse_missing_attachment: true } : {}),
    ...(report.fuse?.unread ? { fuse_unread: true } : {}),
    ...(report.unrecorded
      ? { unrecorded_openers: report.unrecorded, restore_withheld: "attachment_record_missing_or_incomplete" }
      : {}),
    ...(report.outsideScope ? { scope_warning: "other_hosting_requires_administrator" } : {}),
    in_progress: named(report.inProgress),
    not_read: named(report.unread),
    unnamed_markers: report.unnamed,
    foreign_grants: report.foreign,
    ...(report.unleasedAttachment === true ? { unleased_attachment: true, detached: report.detached } : {}),
    detach_failing:
      !report.unrecorded &&
      !report.outsideScope &&
      report.attached &&
      report.liveLeases === 0 &&
      report.inProgress.length === 0 &&
      report.unread.length === 0 &&
      report.unnamed === 0,
  });
  count(DEPLOY_WINDOW_STALE, 1);
  return true;
}

/** Emits a structured warning when an opener lowers an above-window fuse deadline back into bounds. */
export function reportFuseDrift(notice: FuseDriftNotice, log: Pick<ReturnType<typeof obsLine>, "warn">): void {
  log.warn("install_gate.deploy_window_stale", {
    fn: "head",
    fuse_drift: true,
    previous_deadline_s: notice.previousDeadlineS,
    fuse_deadline_s: notice.deadlineS,
  });
}

/** Stacks by their family (a Defend cluster stack's cluster name is estate text) and their Region. */
function named(refs: readonly StackRef[]) {
  return refs.map((r) => ({
    stack: closedMember(STACK_FAMILIES, r.stack.startsWith(DEFEND_CLUSTER) ? DEFEND_CLUSTER : r.stack),
    region: logId("region", r.region),
  }));
}

/**
 * A stack the bell's ring could not read or give the permissive stack policy, told to someone: one warn line naming
 * each by its family and Region. Such a stack stays open to a stack refactor until a later ring protects it.
 */
export function reportStackPolicy(outcome: StackPolicyOutcome, log: Pick<ReturnType<typeof obsLine>, "warn">): boolean {
  if (outcome.failed.length === 0) return false;
  log.warn("install_gate.stack_policy_failed", { fn: "head", failed: named(outcome.failed) });
  return true;
}

/**
 * A signed base value the administrator has not applied, told to someone (principle 6): the bell's callers discard
 * the answer, so a GATE_BASE_ADMIN_ACT notice is one BaseAdminActPending count of its records and one warn line with
 * fixed words. A resolved base answers no notice and counts nothing, so the alarm clears.
 */
export function reportBaseAdminPending(
  answer: unknown,
  log: Pick<ReturnType<typeof obsLine>, "warn">,
  count: ReturnType<typeof emfLine>,
): number {
  const a = answer as { ok?: unknown; op?: unknown; notices?: unknown };
  if (a?.ok !== true || a.op !== "reconcile" || !Array.isArray(a.notices)) return 0;
  let pending = 0;
  for (const n of a.notices as ReconcileNotice[]) pending += baseAdminPendingOf(n);
  if (pending === 0) return 0;
  log.warn("install_gate.base_admin_pending", { fn: "head" });
  count(GATE_BASE_ADMIN_PENDING, pending);
  return pending;
}

/**
 * A reconcile's drift, told to someone: the bell's callers are asynchronous and discard the answer, so each GATE_DRIFT
 * notice is one ReconcileDrift count and one warn line naming the parameter from the closed list of derived parameters
 * (`other` for anything else). Never the value, never the notice's text.
 */
export function reportReconcile(
  answer: unknown,
  log: Pick<ReturnType<typeof obsLine>, "warn">,
  count: ReturnType<typeof emfLine>,
): number {
  const a = answer as { ok?: unknown; op?: unknown; notices?: unknown };
  if (a?.ok !== true || a.op !== "reconcile" || !Array.isArray(a.notices)) return 0;
  let drifted = 0;
  for (const n of a.notices as ReconcileNotice[]) {
    const param = driftParamOf(n);
    if (param === null) continue;
    drifted++;
    const labels = n.code === "GATE_SEAL_DRIFT" ? GATE_SEAL_PARAMS : GATE_DRIFT_PARAMS;
    log.warn("install_gate.drift", { fn: "head", code: n.code, param: closedMember(labels, param) });
  }
  if (drifted > 0) count(GATE_RECONCILE_DRIFT, drifted);
  for (const n of a.notices as ReconcileNotice[]) {
    if (n.code !== "GATE_PARAM_NOT_READ") continue;
    const param = n.detail.split(":")[0] ?? "";
    log.warn("install_gate.param_not_read", { fn: "head", param: closedMember(GATE_DRIFT_PARAMS, param) });
  }
  return drifted;
}

/** The Defend parameters the gate reads from the resident cluster, by name, for the log's closed list. */
const DEFEND_NETWORK_PARAMS = [
  "HubVpcId",
  "EnclaveCidr",
  "EstateEgressCidrs",
  "ClusterSubnetCidr1",
  "ClusterSubnetCidr2",
  "ClusterSubnetCidr3",
  "ClusterSubnetCidr4",
  "ClusterRouteTable1",
  "ClusterRouteTable2",
  "ClusterRouteTable3",
  "ClusterRouteTable4",
] as const;

/**
 * A plan refused GATE_PARAM_NOT_READ: one line per distinct failed read, naming the first parameter it starved and the
 * read, both closed (so the refusal names which read failed instead of returning an opaque error).
 */
export function reportParamNotRead(answer: unknown, log: Pick<ReturnType<typeof obsLine>, "warn">): number {
  const a = answer as { ok?: unknown; refusals?: unknown };
  if (a?.ok !== false || !Array.isArray(a.refusals)) return 0;
  const seen = new Set<string>();
  for (const r of a.refusals as { code?: unknown; detail?: unknown }[]) {
    if (r?.code !== "GATE_PARAM_NOT_READ" || typeof r.detail !== "string") continue;
    const at = r.detail.indexOf(": not read: ");
    const param = at < 0 ? "" : r.detail.slice(0, at);
    const read = defendReadKey(at < 0 ? "" : r.detail.slice(at + ": not read: ".length));
    if (seen.has(read)) continue;
    seen.add(read);
    log.warn("install_gate.param_not_read", {
      fn: "head",
      param: closedMember([...GATE_DRIFT_PARAMS, ...DEFEND_NETWORK_PARAMS], param),
      read,
    });
  }
  return seen.size;
}

const SWEEP_WHY = new Map<string, "not_read" | "plan_refused" | "apply_refused" | "drift">([
  ["not read", "not_read"],
  ["plan refused", "plan_refused"],
  ["apply refused", "apply_refused"],
  // the ECS readback (ecs-runtime.ts): the cluster runs something the stack does not hold.
  ["drift", "drift"],
]);
const SWEEP_STACKS = Object.keys(GATE_STACK_NAMES).filter((k): k is GateStack => Object.hasOwn(GATE_STACK_NAMES, k));
const SWEEP_ISSUE = /^([^:]*) on ([^:]*): (not read|plan refused|apply refused|drift): /;

/**
 * A sweep that refused, told to someone: the schedule discards the answer and the sweep answers ok with issues, so
 * each issue is one warn line naming the stack, the time-boxed parameters, the code and why, all from closed lists
 * (`other` for anything else). Never a value, never the issue's text.
 */
export function reportSweepRefused(answer: unknown, log: Pick<ReturnType<typeof obsLine>, "warn">): number {
  const a = answer as { ok?: unknown; op?: unknown; issues?: unknown };
  if (a?.ok !== true || a.op !== "sweep" || !Array.isArray(a.issues)) return 0;
  for (const i of a.issues as { code?: unknown; detail?: unknown }[]) {
    const m = typeof i?.detail === "string" ? SWEEP_ISSUE.exec(i.detail) : null;
    const why = (m === null ? undefined : SWEEP_WHY.get(m[3] ?? "")) ?? "other";
    log.warn("install_gate.sweep_refused", {
      fn: "head",
      op: "sweep",
      stack: m === null ? "other" : closedMember(SWEEP_STACKS, m[2]),
      params: m === null ? [] : (m[1] ?? "").split(",").map((p) => closedMember(TIME_BOXED_NAMES, p)),
      code: closedMember([...GATE_CODES, ...SWEEP_CLOSE_CODES], i?.code),
      why,
    });
  }
  return a.issues.length;
}

/**
 * A GATE_FOLD_DEGRADED that folded: the closed cause and the first 12 hex of the live, genesis and snapshot commitment
 * sha256s, never a commitment.
 */
export function reportFoldDegraded(r: FoldDegradedReport, log: Pick<ReturnType<typeof obsLine>, "warn">): void {
  const print = (v: string | null) => (v === null ? null : logId("commitment_print", v));
  log.warn("install_gate.fold_degraded", {
    fn: "head",
    degraded_cause: closedMember([...FOLD_DEGRADED_CAUSES, "not_folded"], r.cause),
    live_sha256: print(r.live),
    genesis_sha256: print(r.genesis),
    snapshot_sha256: print(r.snapshot),
  });
}

/** The function this invocation runs as, from the runtime's context; null for any other name. */
export function functionOf(context: unknown): GateFunction | null {
  const name =
    typeof context === "object" && context !== null ? (context as { functionName?: unknown }).functionName : undefined;
  return typeof name === "string" && Object.hasOwn(GATE_FUNCTIONS, name)
    ? GATE_FUNCTIONS[name as keyof typeof GATE_FUNCTIONS]
    : null;
}

type Env = Readonly<Record<string, string | undefined>>;

/** The authority bucket through awslite: a strongly consistent listing and one object, absent as null. */
function authorityReader(env: Env, bucket: string, transport?: Transport, absentIsEmpty = false): AuthorityReader {
  const s3 = s3Client({ region: lambdaRegion(env), credentials: lambdaCredentialSource(env), transport });
  return {
    async listKeys(prefix) {
      const keys: string[] = [];
      let token: string | undefined;
      for (let page = 0; page < 10; page++) {
        let p: Awaited<ReturnType<typeof s3.listObjects>>;
        try {
          p = await s3.listObjects(bucket, { prefix, continuationToken: token, maxKeys: 1000 });
        } catch (e) {
          // a first-generation bucket the hub has not created yet holds no record.
          if (absentIsEmpty && e instanceof AwsError && e.code === "NoSuchBucket") return [];
          throw e;
        }
        keys.push(...p.entries.map((e) => e.key));
        if (!p.truncated || p.nextContinuationToken === null) return keys;
        token = p.nextContinuationToken;
      }
      throw new Error("the signed records listing is longer than the install service reads");
    },
    async get(key) {
      try {
        return (await s3.getObject(bucket, key, { maxBytes: 1024 * 1024 })).body;
      } catch (e) {
        if (e instanceof AwsError && e.status === 404) return null;
        throw e;
      }
    },
  };
}

let head: ((event: unknown) => Promise<unknown>) | null = null;
/** The context of the invocation running now: a warm head's ports read its clock through this, never a stale one. */
let current: unknown = null;

const opOf = (event: unknown): GateOp | "none" => {
  const op = typeof event === "object" && event !== null ? (event as { op?: unknown }).op : undefined;
  return (GATE_OPS as readonly unknown[]).includes(op) ? (op as GateOp) : "none";
};

let hands: ((event: unknown) => Promise<HandsAnswer>) | null = null;

/** The hands as the Lambda runs them (kube/hands.ts handsFromEnv); a configuration they refuse writes nothing. */
async function handsAnswer(event: unknown, env: Env, hooks: HeadHooks | undefined, fail: Failed): Promise<HandsAnswer> {
  let stage: FoldStage = "operation";
  try {
    if (hands === null || hooks !== undefined) {
      stage = "config";
      const deps = handsFromEnv(env, {
        s3Transport: hooks?.transport,
        kubeTransport: hooks?.kubeTransport,
        ...(hooks?.builtInRoot === undefined ? {} : { builtInRoot: hooks.builtInRoot }),
        allowTestRoots: hooks?.allowTestRoots === true,
        ...(hooks?.now === undefined ? {} : { now: () => new Date((hooks.now as () => number)()) }),
        ...(hooks?.sleep === undefined ? {} : { sleep: hooks.sleep }),
      });
      stage = "construction";
      const made = createHands(deps);
      if (hooks === undefined) hands = made;
      stage = "operation";
      return await made(event);
    }
    return await hands(event);
  } catch (e) {
    return refused(null, "GATE_FOLD_DEGRADED", foldDetail("the executor", fail(stage, e)));
  }
}

/** The hands' answer's first code, for the one line and count: `ok`, or its first refusal's code. */
function handsCode(a: HandsAnswer): GateCode {
  if (a.ok) return "ok" as GateCode;
  const first = (a as { refusals?: readonly { code: string }[] }).refusals?.[0]?.code;
  return (first ?? "GATE_KUBE_REFUSED") as GateCode;
}

let retire: ((event: unknown) => Promise<RetireResponse | RetireUninstallAnswer>) | null = null;
let retireKube: ((event: unknown) => Promise<RetireResponse | RetireUninstallAnswer>) | null = null;

/** The retire functions as retire/wiring.ts builds them; a configuration they refuse deletes nothing. */
async function retireAnswer(
  fn: "retire" | "retire_kube",
  event: unknown,
  env: Env,
  hooks: HeadHooks | undefined,
  fail: Failed,
): Promise<RetireResponse | RetireUninstallAnswer> {
  let stage: FoldStage = "operation";
  try {
    const held = fn === "retire" ? retire : retireKube;
    if (held !== null && hooks === undefined) return await held(event);
    const seams = {
      transport: hooks?.transport,
      kubeTransport: hooks?.kubeTransport,
      now: hooks?.now,
      sleep: hooks?.sleep,
      ...(hooks?.builtInRoot === undefined ? {} : { builtInRoot: hooks.builtInRoot }),
      ...(hooks?.allowTestRoots === undefined ? {} : { allowTestRoots: hooks.allowTestRoots }),
    };
    stage = "config";
    const made =
      fn === "retire"
        ? (() => {
            const uninstall = retireUninstallFromEnv(env, () => current, seams);
            let legacy: ((event: unknown) => Promise<RetireResponse>) | undefined;
            return async (event: unknown) => {
              const answer = await uninstall(event);
              if (answer !== undefined) return answer;
              legacy ??= createRetire(retireFromEnv(env, () => current, seams));
              return legacy(event);
            };
          })()
        : createRetireKube(retireKubeFromEnv(env, () => current, seams));
    if (hooks === undefined) {
      if (fn === "retire") retire = made;
      else retireKube = made;
    }
    stage = "operation";
    return await made(event);
  } catch (e) {
    const detail = foldDetail("the uninstall", fail(stage, e));
    return { ok: false, step: null, code: "RETIRE_FOLD_DEGRADED", detail, done: [] };
  }
}

/** A catch-all's report: one error line and one GateFoldFailed count, and the closed facts for the refusal. */
type Failed = (stage: FoldStage, e: unknown) => ReturnType<typeof foldFailure>;

/** The Lambda entry of the gate functions: the event and runtime context, configuration from the environment. */
export function handler(event: unknown, context: unknown): Promise<unknown> {
  return invokeGate(event, context, process.env);
}

/** One invocation of the gate zip, as `handler` runs it; `env` and `hooks` are the suites' seams. */
export function invokeGate(event: unknown, context: unknown, env: Env, hooks?: HeadHooks): Promise<unknown> {
  const fn = functionOf(context);
  const account = accountOfContext(context);
  const install = env.INSTALL_ID;
  if (
    env.DEPLOY_ROLE_SUFFIX === "V2" &&
    (fn === "head" || fn === "retire") &&
    account &&
    install &&
    /^[a-z2-7]{8}$/.test(install) &&
    env.RELEASE_BUCKET === `wardensec-release-${account}-${install}`
  ) {
    const region = lambdaRegion(env);
    const credentials = lambdaCredentialSource(env);
    const s3 = s3Client({ region, credentials, expectedBucketOwner: account, transport: hooks?.transport });
    return withLambdaWindowInvocation(
      {
        scope: { partition: "aws", region, account, install },
        credentials,
        s3,
        context: { getRemainingTimeInMillis: () => lambdaRemainingTime(context) },
      },
      () => runGateInvocation(event, context, env, hooks),
    );
  }
  return runGateInvocation(event, context, env, hooks);
}

async function runGateInvocation(event: unknown, context: unknown, env: Env, hooks?: HeadHooks): Promise<unknown> {
  const log = obsLine({ component: "gate" });
  const scopedCount = emfLine({
    namespace: GATE_NAMESPACE,
    write: writeLine,
    ...(env.INSTALL_ID === undefined ? {} : { installId: env.INSTALL_ID }),
  });
  const aggregateCount = emfLine({ namespace: GATE_NAMESPACE, write: writeLine });
  const alarmMetrics = new Set<string>([
    DEPLOY_WINDOW_STALE,
    CLUSTER_RECORD_REFUSED,
    GATE_FOLD_FAILED,
    "KubeDrift",
    GATE_RECONCILE_DRIFT,
    GATE_BELL_REFUSED,
    GATE_SWEEP_REFUSED,
    GATE_BOOTSTRAP_CLOSE_FAILED,
    GATE_BASE_ADMIN_PENDING,
  ]);
  const count: ReturnType<typeof emfLine> = (metric, value) =>
    (alarmMetrics.has(metric) ? scopedCount : aggregateCount)(metric, value);
  const fn = functionOf(context);
  current = context;
  const op = opOf(event);
  const fail: Failed = (stage, e) => {
    const f = foldFailure(stage, e);
    logFoldFailure(log, fn ?? "head", op, f);
    count(GATE_FOLD_FAILED, 1);
    return f;
  };
  let answer: unknown;
  let code: ReturnType<typeof firstCode> | RetireCode | Extract<RetireUninstallAnswer, { ok: false }>["code"] | "ok";
  if (fn === "head") {
    let stage: FoldStage = "operation";
    try {
      if (head === null || hooks !== undefined) {
        stage = "config";
        const config = readGateConfig(env);
        const authority =
          config.authorityBucket === "" ? null : authorityReader(env, config.authorityBucket, hooks?.transport);
        // The ports need the account. Before the hub creates the authority bucket the head is pre-genesis by
        // definition: only its bootstrap plan and apply are reached then, and they fold nothing.
        stage = "ports";
        const ports =
          accountOfContext(context) === null
            ? null
            : headPorts(config, env, () => current, hooks, {
                clusterRecord: (o) => {
                  if (o === "refused") count(CLUSTER_RECORD_REFUSED, 1);
                },
                deployWindow: (r) => {
                  reportDeployWindow(r, (hooks?.now ?? Date.now)(), log, count);
                },
                fuseDrift: (n) => {
                  reportFuseDrift(n, log);
                },
                stackPolicy: (o) => {
                  reportStackPolicy(o, log);
                },
                foldDegraded: (r) => {
                  reportFoldDegraded(r, log);
                },
                bootstrapCloseFailed: (cause) => {
                  log.warn("install_gate.bootstrap_close_failed", { fn: "head", cause });
                  count(GATE_BOOTSTRAP_CLOSE_FAILED, 1);
                },
                bootstrapExpiryNoticeFailed: () => {
                  log.warn("install_gate.bootstrap_expiry_notice_failed", { fn: "head" });
                },
                bootstrapExpiryNoticeSkipped: () => {
                  log.warn("install_gate.bootstrap_expiry_notice_skipped", {
                    fn: "head",
                    cause: "confirmed_email_route_mismatch",
                  });
                },
              });
        // until AUTHORITY_BUCKET is set, the install's first authority bucket by name (genesis.ts).
        stage = "authority";
        const account = accountOfContext(context);
        const firstGeneration =
          config.authorityBucket === "" && account !== null
            ? authorityReader(env, firstAuthorityBucket(account, config.installId), hooks?.transport, true)
            : null;
        stage = "construction";
        const made = createGate({ config, authority, firstGeneration, ...(ports === null ? {} : ports) });
        // A warm function keeps its head; a suite's hooks build a fresh one each call.
        if (hooks === undefined) head = made;
        stage = "operation";
        answer = await made(event);
      } else answer = await head(event);
    } catch (e) {
      answer = refused(null, "GATE_FOLD_DEGRADED", foldDetail("the install service", fail(stage, e)));
    }
    code = firstCode(answer as GateResponse);
    reportReconcile(answer, log, count);
    reportParamNotRead(answer, log);
    reportBaseAdminPending(answer, log, count);
    if (op === "sweep") reportSweepRefused(answer, log);
    if (code !== "ok" && op === "reconcile") count(GATE_BELL_REFUSED, 1);
    if (code !== "ok" && op === "sweep") count(GATE_SWEEP_REFUSED, 1);
  } else if (fn === "kube") {
    answer = await handsAnswer(event, env, hooks, fail);
    code = handsCode(answer as HandsAnswer);
    if (code === "GATE_KUBE_DRIFT") count("KubeDrift", 1);
  } else if (fn === "retire" || fn === "retire_kube") {
    const r = await retireAnswer(fn, event, env, hooks, fail);
    answer = r;
    code = r.ok ? "ok" : r.code;
  } else {
    answer = refused(null, "GATE_REQUEST_INVALID", "this function is not one of the install service's");
    code = "GATE_REQUEST_INVALID";
  }
  const named = fn ?? "unknown";
  if (code === "ok") {
    log.info("install_gate.answered", { fn: named, op, code });
    count(GATE_ANSWERED, 1);
  } else {
    reportRefusal(log, named, op, code, answer);
    count(GATE_REFUSED, 1);
  }
  return answer;
}

const DRIFT_REASONS = [
  "COGNITO_SETTINGS_ADMIN_DRIFT",
  "COGNITO_SETTINGS_IDENTITY",
  "COGNITO_SETTINGS_OWNER",
  "COGNITO_SETTINGS_READBACK_DRIFT",
  "COGNITO_SETTINGS_SIGNED_DRIFT",
  "COGNITO_SETTINGS_UNCONFIRMED",
  "COGNITO_SETTINGS_UNREAD",
  "COGNITO_SETTINGS_UNSIGNED",
  "COGNITO_SETTINGS_UNSUPPORTED",
  "SBOM_KEY_IDENTITY",
  "SBOM_KEY_STATE_UNCONFIRMED",
  "SBOM_KEY_STATE_UNREAD",
  "SBOM_SETTING_UNREAD",
  "SBOM_SETTING_UNSIGNED",
  "SBOM_SOURCE_CHANGED",
] as const;

export function reportRefusal(
  log: Pick<ReturnType<typeof obsLine>, "warn">,
  fn: GateFunction | "unknown",
  op: GateOp | "none",
  code: ReturnType<typeof firstCode> | RetireCode | Extract<RetireUninstallAnswer, { ok: false }>["code"],
  answer: unknown,
) {
  if (fn === "head" && op === "reconcile" && code === "GATE_DRIFT") {
    const first = (answer as { refusals?: readonly { detail?: unknown }[] })?.refusals?.[0];
    const prefix = typeof first?.detail === "string" ? first.detail.split(":", 1)[0] : undefined;
    log.warn("install_gate.refused", { fn, op, code, reason: closedMember(DRIFT_REASONS, prefix) });
  } else log.warn("install_gate.refused", { fn, op, code });
}

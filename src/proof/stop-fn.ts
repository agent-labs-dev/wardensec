import { AwsError } from "../awslite/http.js";
import { type Environment, lambdaCredentialSource, lambdaRegion } from "../awslite/lambda.js";
import { collectPages } from "../awslite/protocol.js";
import type { Credentials } from "../awslite/sigv4.js";
import { dynamoDbClient } from "../awslite/svc/dynamodb.js";
import { type EcsClient, ecsClient } from "../awslite/svc/ecs.js";
import { type EksClient, eksClient } from "../awslite/svc/eks.js";
import { type IamClient, iamClient } from "../awslite/svc/iam.js";
import { stsClient } from "../awslite/svc/sts.js";
import { endpointOf, kubeTransport } from "../install/kube/address.js";
import { tokenSource } from "../install/kube/token.js";
import { podExecRolePrefix } from "./cluster/names.js";
import { isRunPrincipal } from "./lister.js";
import { executorStartedBy, PROOF_ECS_CLUSTER, STOP_ROLE } from "./module/names.js";
import { DENY_ALL_JSON, HUB_ENV, MODULE_PRINCIPALS, STOPPED_POLICY } from "./module/stop.js";
import { PROOF_PATH } from "./names.js";
import { isProofPrincipal, principalMatch } from "./principal-match.js";
import { STATE_TABLE_ENV } from "./runner/lambda.js";
import { runSessionRoleArn } from "./runner/session.js";
import { dynamoStore } from "./runner/store.js";
import { deadMan, type RunState, STOP_BY, type StopBy, type TickStore } from "./runner/tick.js";
import { ANY_RUN_SOURCE_PREFIX } from "./sentinel.js";
import { clearCluster, type StopKube, stopKubeClient } from "./stop-kube.js";

// Proof-Stop (R6): the kill switch's function. One call stops one run everywhere it can have made a principal: the
// stop is recorded first so the runner starts nothing more; every role and user of the run under /wardensec-proof/,
// in the hub and every account the arena planted in, gets the fixed deny-all (which also denies sessions already
// issued) and loses its Active keys; the run's tasks stop; each cluster's run objects go (the IAM deny-all does not
// reach Kubernetes RBAC) and then the run session's access entry. A module principal is never fenced.
// When any step fails twice the stop still ends: what failed goes in `stop_incomplete` and the run is marked a safety
// breach, so teardown is never held back by a fence that cannot finish. Only an unreadable run state makes a call
// throw, and the hub and the tasks are fenced first all the same. Every step reads before it writes, so a second call
// changes nothing. Anyone may call it, with no signature: stopping is always safe. A sentinel call stops the record's
// run only when the write's target was not the run's own; a dead-man call stops a live run whose heartbeat is older
// than ten minutes, or finishes a stop that was recorded but never written as done.

/** What the kill switch still owes before a release may carry it; each is a release gap (tools/release/proof.ts). */
export const STOP_OWED: readonly string[] = Object.freeze([
  "a time budget inside its 300 s Lambda timeout: a call cut off part way writes neither stopped_at nor stop_incomplete, and the dead-man call starts again from the top",
]);

export class ProofStopError extends Error {
  override readonly name = "ProofStopError";
}

const RUN = /^[a-z0-9]{6,12}$/;
const ACCOUNT = /^\d{12}$/;
const LIVE: ReadonlySet<RunState["phase"]> = new Set(["ordered", "deploying", "running"]);
const PAGES = { maxPages: 50, maxItems: 5000 } as const;
const STATE_TRIES = 5;

/** The IAM calls the stop makes in one account (src/awslite/svc/iam.ts). */
export type StopIam = Pick<
  IamClient,
  | "listRoles"
  | "listUsers"
  | "getRolePolicy"
  | "putRolePolicy"
  | "getUserPolicy"
  | "putUserPolicy"
  | "listAccessKeys"
  | "updateAccessKey"
>;
export type StopEcs = Pick<EcsClient, "listTasks" | "stopTask">;
export type StopEks = Pick<EksClient, "deleteAccessEntry">;
export type { StopKube } from "./stop-kube.js";

/** One cluster of the run's scope, as the run state names it. */
export interface StopCluster {
  readonly account: string;
  readonly region: string;
  readonly name: string;
}

export interface StopDeps {
  /** The hub account: the function's own. */
  readonly hub: string;
  readonly store: TickStore;
  readonly now: () => Date;
  /** IAM in one scope account: the function's own role in the hub, the account's own Proof-Stop role elsewhere. */
  iam(account: string): Promise<StopIam>;
  /** ECS in the hub's Region, where the proof cluster is. */
  readonly ecs: StopEcs;
  eks(account: string, region: string): Promise<StopEks>;
  /** The cluster's API server as Proof-Stop's in-cluster identity (its access entry in the proof-operator group). */
  kube(c: StopCluster): Promise<StopKube>;
}

export interface StopRequest {
  readonly run: string;
  readonly by: StopBy;
  readonly reason: string;
}

export interface StopResult {
  readonly run: string | null;
  /** `alive`: a dead-man check found the runner's heartbeat fresh, or the run past its live phases, and changed nothing. */
  readonly outcome: "stopped" | "not-a-breach" | "no-such-run" | "ended" | "alive";
  readonly changed: {
    readonly state: boolean;
    readonly policies: readonly string[];
    readonly keys: readonly string[];
    readonly tasks: readonly string[];
    /** Cluster objects deleted: `<account> <region> <cluster> <kind> <namespace/name>`. */
    readonly objects: readonly string[];
    readonly entries: readonly string[];
  };
  /** What this call could not finish (also recorded as the run's `stop_incomplete`); empty when it finished. */
  readonly incomplete: readonly string[];
}

type Obj = Readonly<Record<string, unknown>>;
const obj = (v: unknown): Obj => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : {});
const str = (v: unknown): string | null => (typeof v === "string" ? v : null);

// ---------------------------------------------------------------------------------------------------------------
// A sentinel record: whose run, and whether its target was the run's own.

const RUN_NAME = /^(?:wdp|foothold)-([a-z0-9]{6,12})-/;
const POD_EXEC = /^Proof-PodExec-([a-z0-9]{6,12})-/;
const OWNED_NAME = /^(?:(?:wdp|foothold)-[a-z0-9]{6,12}-|wardensec-proof(?:-|$))/;

/** The run a proof principal's record belongs to, or null when the principal is the module's own. */
export function runOfRecord(record: unknown): string | null {
  const ui = obj(obj(record).userIdentity);
  const ctx = obj(ui.sessionContext);
  const source = str(ctx.sourceIdentity) ?? "";
  const s = /^(?:wdp-([a-z0-9]{6,12})-|wdr-([a-z0-9]{6,12})$)/.exec(source);
  if (s !== null) return (s[1] ?? s[2]) as string;
  for (const arn of [str(ui.arn), str(obj(ctx.sessionIssuer).arn)]) {
    if (arn === null) continue;
    const at = arn.indexOf(PROOF_PATH);
    if (at < 0) continue;
    const name = arn.slice(at + PROOF_PATH.length);
    const m = RUN_NAME.exec(name) ?? POD_EXEC.exec(name);
    if (m !== null) return m[1] as string;
  }
  return null;
}

/** The request parameters that name a write's target, most specific first. */
const TARGET_KEYS = [
  "fargateProfileName",
  "principalArn",
  "accessEntryArn",
  "roleName",
  "userName",
  "policyName",
  "stackSetName",
  "stackName",
  "bucketName",
  "secretId",
  "functionName",
  "queueUrl",
  "topicArn",
  "task",
  "resourceArn",
  "name",
  "Name",
  "eventDataStore",
  "logGroupName",
  "tableName",
  "repositoryName",
  "keyId",
  "cluster",
  "clusterName",
] as const;

/** Whether a target (an ARN, a URL or a bare name) is something a run or the Proof module made. */
export function ownedTarget(value: string): boolean {
  if (value.startsWith("arn:")) {
    const parts = value.split(":");
    const service = parts[2] ?? "";
    const resource = parts.slice(5).join(":");
    if (service === "iam")
      return (
        resource.startsWith(`role${PROOF_PATH}`) ||
        resource.startsWith(`user${PROOF_PATH}`) ||
        resource.startsWith(`policy${PROOF_PATH}`)
      );
    if (service === "ecs" && new RegExp(`^(task|cluster)/${PROOF_ECS_CLUSTER}(/|$)`).test(resource)) return true;
    // An S3 ARN's resource begins with the bucket; anything else, with its type and then the name.
    const name = service === "s3" ? (resource.split("/")[0] ?? "") : (resource.split(/[/:]/).pop() ?? "");
    return OWNED_NAME.test(name);
  }
  if (value.startsWith("https://")) return OWNED_NAME.test(value.split("/").pop() ?? "");
  return OWNED_NAME.test(value);
}

/**
 * The target of a write that was not the run's own, or null when it was. A write whose target the stop cannot name is
 * treated as not the run's own: the sentinel fails closed.
 */
export function breachTarget(record: unknown): string | null {
  const r = obj(record);
  const params = obj(r.requestParameters);
  for (const k of TARGET_KEYS) {
    const v = str(params[k]);
    if (v !== null && v !== "") return ownedTarget(v) ? null : v;
  }
  const resources = Array.isArray(r.resources) ? r.resources : [];
  const arns = resources.map((x) => str(obj(x).ARN) ?? str(obj(x).arn)).filter((x): x is string => x !== null);
  if (arns.length > 0) return arns.find((a) => !ownedTarget(a)) ?? null;
  return `${str(r.eventSource) ?? "?"} ${str(r.eventName) ?? "?"} (no target the stop can name)`;
}

// ---------------------------------------------------------------------------------------------------------------
// The event.

/** The one check Proof-Stop runs on a schedule of its own: the run's dead man. */
export const DEAD_MAN_CHECK = "dead-man";

/** What a call asks: a stop of one run, a sentinel record, or a dead-man check of one run. Anything else is refused. */
export function readEvent(
  event: unknown,
):
  | { readonly stop: StopRequest }
  | { readonly record: unknown; readonly reason: string }
  | { readonly check: { readonly run: string } } {
  const e = obj(event);
  if ("check" in e) {
    const run = str(e.run);
    if (e.check !== DEAD_MAN_CHECK) throw new ProofStopError("the event names no check Proof-Stop runs");
    if (run === null || !RUN.test(run)) throw new ProofStopError("the dead-man check names no run");
    const keys = Object.keys(e).filter((k) => !["check", "run"].includes(k));
    if (keys.length > 0) throw new ProofStopError(`a dead-man check carries ${keys.join(", ")}`);
    return { check: { run } };
  }
  const by = str(e.by);
  const reason = (str(e.reason) ?? "").slice(0, 300);
  if (by === null || !(STOP_BY as readonly string[]).includes(by))
    throw new ProofStopError("the event names no stop trigger");
  if (by === "sentinel" && "record" in e) {
    const keys = Object.keys(e).filter((k) => !["by", "reason", "record"].includes(k));
    if (keys.length > 0) throw new ProofStopError(`a sentinel event carries ${keys.join(", ")}`);
    return { record: e.record, reason: reason || "SAFETY BREACH" };
  }
  const run = str(e.run);
  if (run === null || !RUN.test(run)) throw new ProofStopError("the event names no run");
  const keys = Object.keys(e).filter((k) => !["by", "reason", "run"].includes(k));
  if (keys.length > 0) throw new ProofStopError(`a stop event carries ${keys.join(", ")}`);
  if (reason === "") throw new ProofStopError("a stop names its reason");
  return { stop: { run, by: by as StopBy, reason } };
}

// ---------------------------------------------------------------------------------------------------------------
// The run state.

/** The stop recorded on a run, or null when the run already says so. A sentinel stop is never lost. */
export function recordStop(s: RunState, r: StopRequest, now: Date): RunState | null {
  const breach = s.safety_breach || r.by === "sentinel";
  if (LIVE.has(s.phase)) {
    const at = now.toISOString();
    return {
      ...s,
      phase: "stopping",
      stop: { by: r.by, reason: r.reason, at },
      safety_breach: breach,
      history: [...s.history, { at, from: s.phase, to: "stopping" as const }].slice(-50),
    };
  }
  if (breach !== s.safety_breach) return { ...s, safety_breach: true };
  return null;
}

async function writeState(
  store: TickStore,
  run: string,
  change: (s: RunState) => RunState | null,
): Promise<{ state: RunState; wrote: boolean } | null> {
  for (let i = 0; i < STATE_TRIES; i++) {
    const cur = await store.get(run);
    if (cur === null) return null;
    const next = change(cur.state);
    if (next === null) return { state: cur.state, wrote: false };
    if (await store.put(next, cur.version)) return { state: next, wrote: true };
  }
  throw new ProofStopError(`the run state of ${run} kept changing under the stop; call it again`);
}

// ---------------------------------------------------------------------------------------------------------------
// The fence.

const absent = (e: unknown): boolean => e instanceof AwsError && e.kind === "not_found";

function sameDoc(text: string): boolean {
  try {
    return JSON.stringify(JSON.parse(text)) === DENY_ALL_JSON;
  } catch {
    return false;
  }
}

/** A principal of this run in this account, never one of the module's own. */
function fenceable(run: string, account: string, arn: string): boolean {
  if (!arn.startsWith(`arn:aws:iam::${account}:`)) return false;
  const name = arn.slice(arn.indexOf(PROOF_PATH) + PROOF_PATH.length);
  if ((MODULE_PRINCIPALS as readonly string[]).includes(name)) return false;
  if (name.includes("/")) return false;
  return isRunPrincipal(run, arn) && (!name.startsWith("Proof-") || name.startsWith(podExecRolePrefix(run)));
}

async function fenceAccount(
  run: string,
  account: string,
  iam: StopIam,
  changed: { policies: string[]; keys: string[] },
) {
  const roles = await collectPages((t) => iam.listRoles(PROOF_PATH, t), PAGES);
  for (const role of roles) {
    if (role.path !== PROOF_PATH || !fenceable(run, account, role.arn)) continue;
    let have: string | null = null;
    try {
      have = (await iam.getRolePolicy(role.roleName, STOPPED_POLICY)).document;
    } catch (e) {
      if (!absent(e)) throw e;
    }
    if (have !== null && sameDoc(have)) continue;
    await iam.putRolePolicy(role.roleName, STOPPED_POLICY, DENY_ALL_JSON);
    changed.policies.push(role.arn);
  }
  const users = await collectPages((t) => iam.listUsers(PROOF_PATH, t), PAGES);
  for (const user of users) {
    if (user.path !== PROOF_PATH || !fenceable(run, account, user.arn)) continue;
    let have: string | null = null;
    try {
      have = (await iam.getUserPolicy(user.userName, STOPPED_POLICY)).document;
    } catch (e) {
      if (!absent(e)) throw e;
    }
    if (have === null || !sameDoc(have)) {
      await iam.putUserPolicy(user.userName, STOPPED_POLICY, DENY_ALL_JSON);
      changed.policies.push(user.arn);
    }
    const keys = await collectPages((t) => iam.listAccessKeys(user.userName, t), PAGES);
    for (const k of keys) {
      if (k.status !== "Active") continue;
      await iam.updateAccessKey(user.userName, k.accessKeyId, "Inactive");
      changed.keys.push(`${user.arn} ${k.accessKeyId}`);
    }
  }
}

const message = (e: unknown): string => (e instanceof Error ? e.message : String(e)).slice(0, 300);

/** One step of the fence, tried twice in this call: a throttled call is not by itself a stop left incomplete. */
async function twice<T>(f: () => Promise<T>): Promise<T> {
  try {
    return await f();
  } catch {
    return await f();
  }
}

const NONE = { state: false, policies: [], keys: [], tasks: [], objects: [], entries: [] } as const;

/** Stops one run everywhere; see the head of this file. */
export async function proofStop(d: StopDeps, event: unknown): Promise<StopResult> {
  if (!ACCOUNT.test(d.hub)) throw new ProofStopError("the hub is a 12-digit account id");
  const asked = readEvent(event);
  if ("check" in asked) return await deadManCheck(d, asked.check.run);
  let request: StopRequest;
  if ("record" in asked) {
    const proof = principalMatch("aaaaaa");
    if (!isProofPrincipal(asked.record, { ...proof, sourceIdentityPrefix: ANY_RUN_SOURCE_PREFIX })) {
      throw new ProofStopError("the sentinel record is not a proof principal's");
    }
    const target = breachTarget(asked.record);
    if (target === null)
      return { run: runOfRecord(asked.record), outcome: "not-a-breach", changed: NONE, incomplete: [] };
    const run = runOfRecord(asked.record);
    const who = str(obj(obj(asked.record).userIdentity).arn) ?? "a proof principal";
    if (run === null) throw new ProofStopError(`${asked.reason}: ${who} wrote ${target}, and names no run`);
    request = { run, by: "sentinel", reason: `${asked.reason}: ${who} wrote ${target}`.slice(0, 400) };
  } else {
    request = asked.stop;
  }
  return await stopRun(d, request);
}

/** The run's dead-man schedule: stop a live run whose runner went quiet, or finish a stop that never finished. */
async function deadManCheck(d: StopDeps, run: string): Promise<StopResult> {
  const cur = await d.store.get(run);
  if (cur === null) return { run, outcome: "no-such-run", changed: NONE, incomplete: [] };
  const s = cur.state;
  if (s.phase === "ended") return { run, outcome: "ended", changed: NONE, incomplete: [] };
  if (s.phase === "stopping" && s.stopped_at === null && s.stop !== null)
    return await stopRun(d, { run, by: s.stop.by, reason: s.stop.reason });
  const dead = LIVE.has(s.phase) ? deadMan(s, d.now()) : null;
  if (dead === null) return { run, outcome: "alive", changed: NONE, incomplete: [] };
  return await stopRun(d, { run, by: "dead-man", reason: `dead man (Proof-Stop's own schedule): ${dead}` });
}

async function stopRun(d: StopDeps, request: StopRequest): Promise<StopResult> {
  const { run } = request;
  const failed: string[] = [];
  // The fence never waits on the run state: with the state unreadable the hub and the tasks are still fenced, and the
  // call throws at the end so the caller tries again.
  let recorded: Awaited<ReturnType<typeof writeState>> = null;
  let stateFailed = false;
  try {
    recorded = await writeState(d.store, run, (s) => recordStop(s, request, d.now()));
  } catch (e) {
    stateFailed = true;
    failed.push(`run state: ${message(e)}`);
  }
  const state = recorded?.state ?? null;
  if (state !== null && state.phase === "ended") {
    return { run, outcome: "ended", changed: { ...NONE, state: recorded?.wrote === true }, incomplete: [] };
  }

  // With no state the run was never launched; its hub is still fenced, in case anything was made by hand.
  const planted = state === null ? [] : (state.scope.planted ?? state.scope.accounts);
  const accounts = [...new Set([d.hub, ...planted])];
  const changed = {
    policies: [] as string[],
    keys: [] as string[],
    tasks: [] as string[],
    objects: [] as string[],
    entries: [] as string[],
  };
  for (const account of accounts) {
    try {
      await twice(async () => fenceAccount(run, account, await d.iam(account), changed));
    } catch (e) {
      failed.push(`account ${account}: ${message(e)}`);
    }
  }
  try {
    await twice(async () => {
      const tasks = await collectPages((t) => d.ecs.listTasks(PROOF_ECS_CLUSTER, executorStartedBy(run), t), PAGES);
      for (const task of tasks) {
        await d.ecs.stopTask(PROOF_ECS_CLUSTER, task, `Proof stopped: ${request.reason}`.slice(0, 255));
        changed.tasks.push(task);
      }
    });
  } catch (e) {
    failed.push(`tasks: ${message(e)}`);
  }
  for (const c of state?.scope.clusters ?? []) {
    const at = `${c.account} ${c.region} ${c.name}`;
    // The run's bindings, pods and ServiceAccounts first, while the run session's entry is still there to be revoked
    // after; teardown re-creates that entry to remove the rest.
    try {
      const cleared = await twice(async () => clearCluster(await d.kube(c), run));
      for (const o of cleared.deleted) changed.objects.push(`${at} ${o}`);
      for (const o of cleared.refused) failed.push(`cluster ${c.name}: ${o} is labeled with the run but not its own`);
    } catch (e) {
      failed.push(`cluster ${c.name} objects: ${message(e)}`);
    }
    try {
      const eks = await d.eks(c.account, c.region);
      if (await twice(() => eks.deleteAccessEntry(c.name, runSessionRoleArn(d.hub)))) changed.entries.push(at);
    } catch (e) {
      failed.push(`cluster ${c.name} entry: ${message(e)}`);
    }
  }
  const incomplete = failed.map((f) => f.slice(0, 400)).slice(0, 50);
  if (stateFailed || state === null) {
    if (stateFailed)
      throw new ProofStopError(`the stop of ${run} is not finished; call it again: ${incomplete.join("; ")}`);
    if (incomplete.length > 0)
      throw new ProofStopError(`run ${run} has no state, and its hub was not fully fenced: ${incomplete.join("; ")}`);
    return { run, outcome: "no-such-run", changed: { ...changed, state: false }, incomplete: [] };
  }
  const now = d.now().toISOString();
  const done = await writeState(d.store, run, (s) => {
    if (s.phase === "ended") return null;
    let next = s;
    if (s.stopped_at === null) next = { ...next, stopped_at: now };
    if (incomplete.length > 0 && s.stop_incomplete === null) next = { ...next, stop_incomplete: incomplete };
    if (incomplete.length > 0 && !s.safety_breach) next = { ...next, safety_breach: true };
    return next === s ? null : next;
  });
  return {
    run,
    outcome: "stopped",
    changed: { ...changed, state: recorded?.wrote === true || done?.wrote === true },
    incomplete,
  };
}

// ---------------------------------------------------------------------------------------------------------------
// The Lambda entry.

const TABLE = /^[A-Za-z0-9_.-]{3,255}$/;

/** The member account's own stop role, which trusts the hub's. */
export const memberStopRole = (account: string): string => `arn:aws:iam::${account}:role${PROOF_PATH}${STOP_ROLE}`;

export function productionDeps(env: Environment): StopDeps {
  const table = env[STATE_TABLE_ENV];
  if (table === undefined || !TABLE.test(table)) throw new ProofStopError(`${STATE_TABLE_ENV} is not a table name`);
  const hub = env[HUB_ENV];
  if (hub === undefined || !ACCOUNT.test(hub)) throw new ProofStopError(`${HUB_ENV} is not an account id`);
  const region = lambdaRegion(env);
  const own = lambdaCredentialSource(env);
  const sts = stsClient({ region, credentials: own, deadlineMs: 10_000 });
  const sessions = new Map<string, Promise<() => Credentials>>();
  const credentialsFor = (account: string): Promise<() => Credentials> => {
    if (account === hub) return Promise.resolve(own);
    let p = sessions.get(account);
    if (p === undefined) {
      if (!ACCOUNT.test(account)) return Promise.reject(new ProofStopError(`"${account}" is not an account id`));
      p = sts
        .assumeRole({
          roleArn: memberStopRole(account),
          roleSessionName: "wardensec-proof-stop",
          durationSeconds: 900,
        })
        .then((a) => () => a.credentials);
      sessions.set(account, p);
    }
    return p;
  };
  return {
    hub,
    store: dynamoStore(dynamoDbClient({ region, credentials: own, deadlineMs: 10_000 }), table),
    now: () => new Date(),
    iam: async (account) => iamClient({ region, credentials: await credentialsFor(account), deadlineMs: 15_000 }),
    ecs: ecsClient({ region, credentials: own, deadlineMs: 10_000 }),
    eks: async (account, r) => eksClient({ region: r, credentials: await credentialsFor(account), deadlineMs: 10_000 }),
    kube: async (c) => {
      const credentials = await credentialsFor(c.account);
      const cluster = await eksClient({ region: c.region, credentials, deadlineMs: 10_000 }).describeCluster(c.name);
      if (cluster.endpoint === null || cluster.certificateAuthority === null)
        throw new ProofStopError(`cluster ${c.name} has no API endpoint to reach`);
      const endpoint = endpointOf(cluster.endpoint, cluster.certificateAuthority.toString("base64"));
      const token = tokenSource(() => Promise.resolve(credentials()), {
        partition: "aws",
        region: c.region,
        account: c.account,
        name: c.name,
      });
      return stopKubeClient({ transport: kubeTransport(endpoint, {}), host: endpoint.host, token });
    },
  };
}

export async function handler(event: unknown): Promise<StopResult> {
  // Fresh per call: member sessions are short and a stop is rare.
  return await proofStop(productionDeps(process.env), event);
}

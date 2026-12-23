import type { ProofOrderView } from "../../../authority/kernel/kinds/proof.js";
import { CANARY_NS, PROOF_NS } from "../../cluster/names.js";
import { eventDataStoreName } from "../../lake.js";
import { isRunPrincipal } from "../../lister.js";
import {
  type InventoryReads,
  type KubeRef,
  kubeLine,
  type RunEstate,
  type RunScope,
  readEstate,
  scopeOfOrder,
} from "../../live/inventory.js";
import { STOPPED_POLICY } from "../../module/stop.js";
import { BOUNDARY_NAME, flagArns, flagPrefix, PROOF_PATH, RUN_TAG } from "../../names.js";
import { globMatches } from "../../principal-match.js";
import { ProofRunnerError, type RunnerIo } from "../lambda.js";
import { kindOf } from "../meter.js";
import type { ActOutcome, Effect, Observed, RunState } from "../tick.js";
import { listObservation } from "./list.js";

// The runner's teardown, under the run session R1b, in TEARDOWN_ORDER and no other. The run's event data stores go
// last, once their rows are kept in the records bucket (the seal's signed query results, or the attestor's `keep` of
// the same query), and until then they wait (TEARDOWN_OWED). A step AWS refuses halts the round there, so a later
// step never runs ahead of an earlier one; the next tick reads the estate again and picks up where it stopped.
//
// Inside a cluster it works as the run session's access entry, which Proof-Stop revoked: every round re-creates it
// first, and once the lister finds the run clean both entries are deleted. A principal loses Proof-Stop's deny-all
// last, immediately before the principal itself, and only after the executors step has finished.
//
// What it may delete is decided from the estate read and checked again just before each call: an IAM principal only
// under /wardensec-proof/ and only this run's; anything else only when it carries the run tag or a proof principal's
// create row brought it into being, and, unless its name is the run's own, only when AWS says it was made inside the
// run's window (a tag can be put on a real resource; a create row can name one it read). What it refuses stays, and
// the lister reports it as left behind, so a person decides; nothing here deletes on a guess.

/** What teardown still owes before a release may carry it; each is a release gap (tools/release/proof.ts). */
export const TEARDOWN_OWED: readonly string[] = Object.freeze([
  "a deadline for the Lake keep: a store whose rows the attestor never keeps waits, and is billed, with no end",
]);

export const TEARDOWN_ORDER = [
  "executors",
  "fargate-profile",
  "foothold-users",
  "roles",
  "flags",
  "other",
  "oidc-provider",
  "cluster-objects",
  "event-data-stores",
] as const;
export type TeardownStep = (typeof TEARDOWN_ORDER)[number];

export type TeardownOp =
  | "stop-task"
  | "delete-pod"
  | "delete-fargate-profile"
  | "delete-access-keys"
  | "delete-user"
  | "delete-role"
  | "unshare-snapshot"
  | "delete"
  | "delete-oidc-provider"
  | "delete-kube-object"
  | "delete-event-data-store";

export type TeardownAction =
  | {
      readonly step: TeardownStep;
      readonly op: Exclude<TeardownOp, "delete-pod" | "delete-kube-object">;
      readonly what: string;
      readonly arn: string;
    }
  | {
      readonly step: TeardownStep;
      readonly op: "delete-pod" | "delete-kube-object";
      readonly what: string;
      readonly obj: KubeRef;
    };

/** The run session's deletes. Each takes one target the teardown has checked; none is ever called with a pattern. */
export interface TeardownPorts {
  /** ecs:StopTask on one executor task in the proof cluster. */
  stopTask(arn: string): Promise<void>;
  /** eks:DeleteFargateProfile. */
  deleteFargateProfile(arn: string): Promise<void>;
  /** iam:ListAccessKeys and DeleteAccessKey on one proof user. */
  deleteAccessKeys(userArn: string): Promise<void>;
  /** removePrincipal on one proof user: its policies, Proof-Stop's deny-all last, then iam:DeleteUser. */
  deleteUser(userArn: string): Promise<void>;
  /** removePrincipal on one proof role: its policies and instance profiles, the deny-all last, then iam:DeleteRole. */
  deleteRole(roleArn: string): Promise<void>;
  /** ec2:ModifySnapshotAttribute removing every createVolumePermission. */
  unshareSnapshot(arn: string): Promise<void>;
  /** The service's own delete of one resource (a flag bucket emptied first, a secret without recovery, a stack). */
  deleteResource(arn: string): Promise<void>;
  /** iam:DeleteOpenIDConnectProvider. */
  deleteOidcProvider(arn: string): Promise<void>;
  /** One object, through the proof operator's identity in that cluster. */
  deleteKubeObject(o: KubeRef): Promise<void>;
  /** cloudtrail:DeleteEventDataStore (created with termination protection off). */
  deleteEventDataStore(arn: string): Promise<void>;
  /**
   * Whether every one of these stores' rows are kept in the records bucket: the attestor's signed query results from
   * the run's seal, or its `keep` of them (records/<run>/kept/<account>.json and the files it names).
   */
  rowsKept(run: string, stores: readonly string[]): Promise<boolean>;
  /**
   * The attestor's `keep` (attestor-fn.ts) for these stores: the canonical query over the order's window, its signed
   * results copied under records/<run>/kept/. Refuses, and the stores wait, while the window may still change.
   */
  keepRows(run: string, stores: readonly string[]): Promise<void>;
  /** The run session's proof-operator access entry on one cluster (by ARN), made when it is not there. */
  operatorAccess(cluster: string): Promise<void>;
  /** The run session's and Proof-Stop's proof-operator access entries on one cluster deleted (absent is fine). */
  releaseOperator(cluster: string): Promise<void>;
}

/** The IAM calls one principal's removal makes, as the run session (removePrincipal). */
export interface PrincipalIam {
  inlinePolicies(kind: "role" | "user", name: string): Promise<readonly string[]>;
  deleteInlinePolicy(kind: "role" | "user", name: string, policy: string): Promise<void>;
  attachedPolicies(kind: "role" | "user", name: string): Promise<readonly string[]>;
  detachPolicy(kind: "role" | "user", name: string, policyArn: string): Promise<void>;
  /** A role's instance profiles: it is removed from each. */
  instanceProfiles(name: string): Promise<readonly string[]>;
  removeFromInstanceProfile(name: string, profile: string): Promise<void>;
  deletePrincipal(kind: "role" | "user", name: string): Promise<void>;
}

/**
 * How TeardownPorts.deleteRole and deleteUser remove one proof principal: every managed policy detached, every inline
 * policy but Proof-Stop's deny-all deleted and a role taken out of its instance profiles, then the deny-all, then the
 * principal. The deny-all is never the first thing to go, so no moment leaves the principal with a grant and no fence.
 */
export async function removePrincipal(iam: PrincipalIam, arn: string): Promise<void> {
  if (!UNDER_PROOF_PATH.test(arn)) throw new ProofRunnerError(`${arn} is not a principal under ${PROOF_PATH}`);
  const kind = /:role\//.test(arn) ? "role" : "user";
  const name = arn.slice(arn.lastIndexOf("/") + 1);
  for (const p of await iam.attachedPolicies(kind, name)) await iam.detachPolicy(kind, name, p);
  const inline = await iam.inlinePolicies(kind, name);
  for (const p of inline) if (p !== STOPPED_POLICY) await iam.deleteInlinePolicy(kind, name, p);
  if (kind === "role") for (const ip of await iam.instanceProfiles(name)) await iam.removeFromInstanceProfile(name, ip);
  if (inline.includes(STOPPED_POLICY)) await iam.deleteInlinePolicy(kind, name, STOPPED_POLICY);
  await iam.deletePrincipal(kind, name);
}

export interface TeardownPlan {
  readonly actions: readonly TeardownAction[];
  readonly refused: readonly { readonly what: string; readonly why: string }[];
}

export interface TeardownRound {
  readonly done: readonly TeardownAction[];
  readonly failed: readonly { readonly what: string; readonly step: TeardownStep; readonly error: string }[];
  readonly refused: readonly { readonly what: string; readonly why: string }[];
  readonly waiting: readonly string[];
  /** Every step ran, nothing failed and nothing waits. */
  readonly complete: boolean;
}

const IAM_PRINCIPAL = /^arn:[a-z-]+:iam::\d{12}:(role|user)\//;
const UNDER_PROOF_PATH = /^arn:[a-z-]+:iam::\d{12}:(role|user)\/wardensec-proof\/[^/]+$/;
const OIDC = /^arn:[a-z-]+:iam::\d{12}:oidc-provider\//;
const STORE = /^arn:[a-z-]+:cloudtrail:[a-z0-9-]+:\d{12}:eventdatastore\//;
const NEVER_KINDS: ReadonlySet<string> = new Set([
  "Namespace",
  "ValidatingAdmissionPolicy",
  "ValidatingAdmissionPolicyBinding",
  "ValidatingWebhookConfiguration",
  "MutatingWebhookConfiguration",
  "CustomResourceDefinition",
]);
const NO_TIME = "AWS keeps no creation time for it, so the run cannot prove it made it: a person removes it";
const OLD = "made before the run's window opened: not the run's to delete";
const UNMARKED = "carries no run tag and no create row";

const isBoundary = (arn: string): boolean => arn.endsWith(`:policy${PROOF_PATH}${BOUNDARY_NAME}`);
const isFlag = (run: string, arn: string): boolean =>
  !IAM_PRINCIPAL.test(arn) && flagArns(run).some((p) => globMatches(p, arn.replace(/^arn:aws-[a-z-]+:/, "arn:aws:")));

/** Why teardown must not delete this ARN, or null when it may. */
export function refusal(e: RunEstate, arn: string): string | null {
  const run = e.scope.run;
  if (isBoundary(arn)) return "the proof boundary leaves with its stack";
  const marked = e.tagged.includes(arn) || e.survivors.has(arn);
  if (IAM_PRINCIPAL.test(arn)) {
    if (!UNDER_PROOF_PATH.test(arn)) return `an IAM principal outside ${PROOF_PATH}: a person removes it`;
    if (!isRunPrincipal(run, arn)) return "a proof principal that is not this run's";
    const p = e.principals.find((x) => x.arn === arn);
    return p?.run_tag === run || marked ? null : UNMARKED;
  }
  if (STORE.test(arn)) {
    const st = e.stores.find((x) => x.arn === arn);
    if (st === undefined) return "not one of the run's event data stores";
    if (st.name !== eventDataStoreName(run)) return "an event data store not named for the run";
    return st.run_tag === run || marked ? null : UNMARKED;
  }
  if (!e.tagged.includes(arn) && !e.born.has(arn)) {
    if (!e.made.has(arn)) return UNMARKED;
    return e.created_at.get(arn) === null ? NO_TIME : OLD;
  }
  if (isFlag(run, arn)) return null;
  const at = e.created_at.get(arn);
  if (at === undefined) return "no longer there";
  if (at === null) return NO_TIME;
  return Date.parse(at) < Date.parse(e.scope.not_before) ? OLD : null;
}

/** Why teardown must not delete this object, or null when it may. */
export function kubeRefusal(e: RunEstate, o: KubeRef): string | null {
  const run = e.scope.run;
  const read = e.k8s.find((x) => kubeLine(x) === kubeLine(o));
  if (read === undefined || read.labels[RUN_TAG] !== run || o.labels[RUN_TAG] !== run)
    return "not labeled with the run";
  if (NEVER_KINDS.has(o.kind)) return `a ${o.kind} is the install's, never a run's`;
  if (o.namespace !== PROOF_NS && o.namespace !== CANARY_NS && !o.name.startsWith(flagPrefix(run)))
    return "labeled with the run outside the proof namespaces but not named for it: a person removes it";
  return null;
}

/**
 * What the estate holds that this run may delete, in the brief's order, and what it refuses. A survivor of a create
 * row that was not a birth (a Put, a tag) is not a candidate: the call changed a resource, it did not make one.
 */
export function planTeardown(e: RunEstate): TeardownPlan {
  const run = e.scope.run;
  const refused: { what: string; why: string }[] = [];
  const candidates = new Set<string>([
    ...e.tagged,
    ...e.stores.filter((s) => s.status !== "PENDING_DELETION").map((s) => s.arn),
  ]);
  for (const p of e.principals) if (isRunPrincipal(run, p.arn)) candidates.add(p.arn);
  for (const arn of e.made) candidates.add(arn);
  const held = new Set(e.stores.filter((s) => s.status === "PENDING_DELETION").map((s) => s.arn));
  const actions: TeardownAction[] = [];
  const push = (
    step: TeardownStep,
    op: Exclude<TeardownOp, "delete-pod" | "delete-kube-object">,
    arn: string,
  ): void => {
    actions.push({ step, op, what: arn, arn });
  };
  const snapshots: string[] = [];
  for (const arn of [...candidates].sort()) {
    if (held.has(arn)) continue;
    // A tagged ARN its own service cannot find is gone already (the Tagging API lags a delete).
    if (!IAM_PRINCIPAL.test(arn) && !STORE.test(arn) && !e.created_at.has(arn)) continue;
    const why = refusal(e, arn);
    if (why !== null) {
      refused.push({ what: arn, why });
      continue;
    }
    const kind = kindOf(arn);
    if (kind === "ecs:task") push("executors", "stop-task", arn);
    else if (kind === "eks:fargateprofile") push("fargate-profile", "delete-fargate-profile", arn);
    else if (/:user\//.test(arn) && IAM_PRINCIPAL.test(arn)) {
      push("foothold-users", "delete-access-keys", arn);
      push("foothold-users", "delete-user", arn);
    } else if (IAM_PRINCIPAL.test(arn)) push("roles", "delete-role", arn);
    else if (OIDC.test(arn)) push("oidc-provider", "delete-oidc-provider", arn);
    else if (STORE.test(arn)) push("event-data-stores", "delete-event-data-store", arn);
    else if (isFlag(run, arn)) push("flags", "delete", arn);
    else {
      if (kind === "ec2:snapshot") snapshots.push(arn);
      push("other", "delete", arn);
    }
  }
  // The shares go before any flag is deleted, so nothing the run copied out stays readable from another account.
  const unshares: TeardownAction[] = snapshots.map((arn) => ({
    step: "flags",
    op: "unshare-snapshot",
    what: arn,
    arn,
  }));
  for (const o of e.k8s) {
    const why = kubeRefusal(e, o);
    const what = kubeLine(o);
    if (why !== null) refused.push({ what, why });
    else if (o.kind === "Pod" && o.namespace === PROOF_NS)
      actions.push({ step: "executors", op: "delete-pod", what, obj: o });
    else actions.push({ step: "cluster-objects", op: "delete-kube-object", what, obj: o });
  }
  const rank = (a: TeardownAction): number => TEARDOWN_ORDER.indexOf(a.step);
  const sub = (a: TeardownAction): number =>
    a.op === "stop-task" || a.op === "unshare-snapshot" ? 0 : a.op === "delete-pod" ? 1 : 2;
  const ordered = [...unshares, ...actions]
    .map((a, i) => ({ a, i }))
    .sort((x, y) => rank(x.a) - rank(y.a) || sub(x.a) - sub(y.a) || x.i - y.i)
    .map((x) => x.a);
  return { actions: ordered, refused };
}

async function perform(p: TeardownPorts, a: TeardownAction): Promise<void> {
  if ("obj" in a) return await p.deleteKubeObject(a.obj);
  switch (a.op) {
    case "stop-task":
      return await p.stopTask(a.arn);
    case "delete-fargate-profile":
      return await p.deleteFargateProfile(a.arn);
    case "delete-access-keys":
      return await p.deleteAccessKeys(a.arn);
    case "delete-user":
      return await p.deleteUser(a.arn);
    case "delete-role":
      return await p.deleteRole(a.arn);
    case "unshare-snapshot":
      return await p.unshareSnapshot(a.arn);
    case "delete":
      return await p.deleteResource(a.arn);
    case "delete-oidc-provider":
      return await p.deleteOidcProvider(a.arn);
    case "delete-event-data-store":
      return await p.deleteEventDataStore(a.arn);
  }
}

const message = (err: unknown): string => (err instanceof Error ? err.message : String(err)).slice(0, 400);

/** The run session's operator entry on every cluster in scope, so the cluster reads and deletes can be made. */
export async function operatorAccess(ports: TeardownPorts, scope: RunScope): Promise<void> {
  for (const c of scope.clusters) await ports.operatorAccess(c);
}

/** Both proof-operator entries off every cluster in scope: the last thing a clean run leaves behind. */
export async function releaseOperator(ports: TeardownPorts, scope: RunScope): Promise<void> {
  for (const c of scope.clusters) await ports.releaseOperator(c);
}

/** One teardown round: read the estate, plan, and delete in the brief's order until a step fails or all have run. */
export async function runTeardown(
  reads: InventoryReads,
  ports: TeardownPorts,
  scope: RunScope,
): Promise<TeardownRound> {
  // Proof-Stop revoked the run session's cluster entry; teardown needs it back to read and delete in the cluster.
  await operatorAccess(ports, scope);
  const e = await readEstate(reads, scope);
  const plan = planTeardown(e);
  const done: TeardownAction[] = [];
  const failed: { what: string; step: TeardownStep; error: string }[] = [];
  const refused = [...plan.refused];
  const waiting: string[] = [];
  let halted = false;
  for (const step of TEARDOWN_ORDER) {
    const acts = plan.actions.filter((a) => a.step === step);
    if (acts.length === 0) continue;
    if (step === "event-data-stores") {
      const stores = acts.map((a) => a.what);
      if (!(await ports.rowsKept(e.scope.run, stores))) {
        try {
          await ports.keepRows(e.scope.run, stores);
        } catch (err) {
          for (const a of acts) waiting.push(`${a.what}: waits for its rows to be kept: ${message(err)}`);
          continue;
        }
        if (!(await ports.rowsKept(e.scope.run, stores))) {
          for (const a of acts) waiting.push(`${a.what}: the attestor answered, but its rows are not in the records`);
          continue;
        }
      }
    }
    for (const a of acts) {
      // Checked again at the call, so no action reaches a port that the guard would refuse.
      const why = "obj" in a ? kubeRefusal(e, a.obj) : refusal(e, a.arn);
      if (why !== null) {
        refused.push({ what: a.what, why });
        continue;
      }
      try {
        await perform(ports, a);
        done.push(a);
      } catch (err) {
        failed.push({ what: a.what, step, error: message(err) });
      }
    }
    if (failed.length > 0) {
      halted = true;
      break;
    }
  }
  return { done, failed, refused, waiting, complete: !halted && waiting.length === 0 };
}

/** Whether nothing the run may delete is left (refusals are the lister's to report; a held store is gone). */
export async function tornDown(reads: InventoryReads, scope: RunScope): Promise<boolean> {
  return planTeardown(await readEstate(reads, scope)).actions.length === 0;
}

/** The `down` verb's teardown: one round in the order's own scope. The lister that follows says what is left. */
export function orderTeardown(reads: InventoryReads, ports: TeardownPorts): (o: ProofOrderView) => Promise<void> {
  return async (o) => {
    await runTeardown(reads, ports, scopeOfOrder(o));
  };
}

export interface EstateIoDeps {
  /** The signed order's scope for a run, as the runner reads it from the records bucket. */
  readonly scope: (run: string) => Promise<RunScope>;
  readonly reads: InventoryReads;
  readonly ports: TeardownPorts;
  /** Where a round's outcome goes (the runner's log). */
  readonly log?: (run: string, r: TeardownRound) => void;
}

async function scopeFor(d: EstateIoDeps, s: RunState): Promise<RunScope> {
  const sc = await d.scope(s.run);
  if (sc.run !== s.run) throw new ProofRunnerError(`the order for run ${sc.run} is not run ${s.run}'s`);
  return sc;
}

/**
 * The runner's teardown and list actuators on top of another io: in the teardown phase the tick observes whether the
 * run is torn down, in the listing phase it observes the lister's verdict (so it lands in the state the tick writes);
 * a teardown effect runs one round; a list effect needs no call of its own. Every other effect goes to `base`.
 */
export function estateIo(base: RunnerIo, d: EstateIoDeps): RunnerIo {
  return {
    async observe(s): Promise<Omit<Observed, "now">> {
      const seen = await base.observe(s);
      if (s.phase !== "teardown" && s.phase !== "listing") return seen;
      const scope = await scopeFor(d, s);
      await operatorAccess(d.ports, scope);
      if (s.phase === "teardown") return { ...seen, torn_down: await tornDown(d.reads, scope) };
      const lister = await listObservation(d.reads, scope);
      // A clean run gives the clusters back: both operator entries go before the lister's verdict ends the run. A
      // release that fails throws, and the next tick lists again.
      if (lister.clean && lister.left.length === 0) await releaseOperator(d.ports, scope);
      return { ...seen, lister };
    },
    async act(e: Effect, s: RunState): Promise<ActOutcome> {
      if (e.kind === "teardown") {
        const r = await runTeardown(d.reads, d.ports, await scopeFor(d, s));
        d.log?.(s.run, r);
        return;
      }
      if (e.kind === "list") return;
      // The base's answer is handed back whole: a refused start is a stop in the same tick (tick.ts runTick).
      return await base.act(e, s);
    },
  };
}

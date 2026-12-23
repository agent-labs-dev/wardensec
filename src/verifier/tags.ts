import { sameNetwork, taskNetwork } from "./actions/table.js";
// Modes and session fields.
//
// Each call gets its own credential in exactly one mode: `observe` (reads), `prepare` (create and seal an isolation
// group), `dryrun` (EC2 `DryRun`, Kubernetes `dryRun=All`), `act`, `revert`, `confirm` (CloudTrail lookups). The
// session's name, source identity and tags are a pure function of the signed body, the item, the step, the mode and,
// for a revert, the verifier's own `intent` entry, which is the only source of the recorded groups (`wd-sg-*`) and
// access policies (`wd-eksp-*`) a revert restores: nothing the revert step itself names reaches a tag.
//
// A tag value is never trimmed or escaped into shape: a value outside the charset (no `*`, `?`, `$`, `,` or space, so
// a substituted tag can never become a wildcard) or over 256 characters is refused, and so is the call.

import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { DEFEND_ACTIONS, type DefendAction, STEP_OPS, type StepOp } from "./actions/table.js";
import { actHash } from "./challenge.js";
import { modesOf } from "./modes.js";
import type { SessionMode } from "./parse.js";

type Obj = { readonly [key: string]: Json };

export const MODE_LETTER: Readonly<Record<SessionMode, string>> = Object.freeze({
  observe: "o",
  prepare: "x",
  dryrun: "d",
  act: "a",
  revert: "r",
  confirm: "c",
});

/** The verifier always asks for 900 seconds; the act role's MaxSessionDuration is 3600. */
export const SESSION_SECONDS = 900;
export const MAX_GROUPS = 16;
export const MAX_EKS_POLICIES = 4;

/** Every session tag key, in the order a session carries them: the trust policy's `aws:TagKeys` list. */
export const TAG_KEYS: readonly string[] = Object.freeze([
  "wd-instance",
  "wd-mode",
  "wd-action",
  "wd-act",
  "wd-region",
  "wd-target",
  "wd-vpc",
  "wd-asg",
  "wd-cluster",
  ...Array.from({ length: MAX_GROUPS }, (_, i) => `wd-sg-${i + 1}`),
  ...Array.from({ length: MAX_EKS_POLICIES }, (_, i) => `wd-eksp-${i + 1}`),
]);

/** A session tag value: ASCII, never a wildcard, a variable or a list separator, 1..256 characters. */
export const TAG_VALUE = /^[A-Za-z0-9_.:/=+@-]{1,256}$/;

const SG_ID = /^sg-[0-9a-f]{8,17}$/;
export const EKS_POLICY = /^arn:aws(-[a-z]+)*:eks::aws:cluster-access-policy\/[A-Za-z0-9]{1,128}$/;
const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;

export interface TagContext {
  readonly instance: string;
  /** The region IAM calls are made in (`us-east-1` in the commercial partition). */
  readonly iam_region: string;
}

export interface StepInput {
  /** The signed act body, as the judge parsed it. */
  readonly body: Obj;
  /** The item of the body the step serves (0..2). */
  readonly item: number;
  /** The step: one of the item's bound forward steps, or for a revert the inverse step; null in observe and confirm. */
  readonly step: Obj | null;
  readonly mode: SessionMode;
  /** For a revert: the verifier's own `intent` entry for the forward step this inverts. */
  readonly intent?: Obj;
  /**
   * A signed plan's step is bound under the plan's hash, not a hash of `body`: the body is then the plan's step
   * restated as an item (`body.plan.items[n]`, transport.ts `planBody`), built only from a plan whose bytes were
   * hashed again at use and found to be this hash (plan/execute.ts `planIsHash`).
   */
  readonly plan_hash?: string;
  /** For per-interface `isolate_enis` after `prepare_isolation_group`: the sealed isolation security group id read live. */
  readonly isolation_group?: string;
  /** Policy ARNs read under this act's hold when the signed step disassociates all policies. */
  readonly disassociate?: Json;
}

export type Refusal = "not_bound" | "mode_op" | "intent" | "tag_value";

export interface Tag {
  readonly Key: string;
  readonly Value: string;
}

export interface SessionFields {
  readonly RoleSessionName: string;
  readonly SourceIdentity: string;
  readonly DurationSeconds: number;
  readonly Tags: readonly Tag[];
}

export type TagResult =
  | { readonly ok: true; readonly session: SessionFields }
  | { readonly ok: false; readonly reason: Refusal };

export type BindResult =
  | { readonly ok: true; readonly bound: Bound }
  | { readonly ok: false; readonly reason: Refusal };

/** A step resolved against its body: what both the tags and the session policy are built from. */
export interface Bound {
  readonly act_hash: string;
  readonly action: DefendAction;
  readonly target: Obj;
  readonly step: Obj | null;
  readonly op: StepOp | null;
  readonly mode: SessionMode;
  /** The prior state the verifier recorded in its intent entry (revert only). */
  readonly prior: Obj | null;
  readonly isolation_group?: string;
  readonly disassociate?: Json;
}

const isObj = (v: Json | undefined): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);

function forwardOps(a: DefendAction): readonly StepOp[] {
  return [...a.apply.steps, ...(a.alternate?.steps ?? [])];
}

/** The ops each mode may run, for one action. */
function opAllowed(a: DefendAction, mode: SessionMode, op: StepOp): boolean {
  // Never a mode the action does not have (modes.ts), whatever its ops.
  if (!modesOf(a).includes(mode)) return false;
  if (mode === "prepare") return op === "prepare_isolation_group";
  if (mode === "act") return op !== "prepare_isolation_group" && forwardOps(a).includes(op);
  if (mode === "dryrun") {
    // Only EC2, Auto Scaling and Kubernetes calls have a dry run.
    const dry = STEP_OPS[op].api.every((x) => /^(ec2|autoscaling|k8s):/.test(x));
    return dry && op !== "prepare_isolation_group" && forwardOps(a).includes(op);
  }
  if (mode === "revert") return [a.apply, a.alternate].some((p) => p?.inverse.includes(op) === true);
  return false;
}

/** Resolves a step against its signed body: the item, the action, the binding and, for a revert, the intent. */
export function bindStep(input: StepInput): BindResult {
  const { body, mode, step } = input;
  const plan = isObj(body.plan) ? body.plan : null;
  const items = plan !== null && Array.isArray(plan.items) ? (plan.items as readonly Json[]) : [];
  const item = Number.isSafeInteger(input.item) ? items[input.item] : undefined;
  if (!isObj(item) || !isObj(item.target) || !isObj(item.binding)) return { ok: false, reason: "not_bound" };
  const action = DEFEND_ACTIONS.find((a) => a.id === item.action) as DefendAction | undefined;
  if (action === undefined) return { ok: false, reason: "not_bound" };
  if (input.plan_hash !== undefined && !/^[0-9a-f]{64}$/.test(input.plan_hash))
    return { ok: false, reason: "not_bound" };
  const act_hash = input.plan_hash ?? actHash(canon(body));
  const base = { act_hash, action, target: item.target, mode };
  if (mode === "observe" || mode === "confirm") {
    if (step !== null) return { ok: false, reason: "mode_op" };
    return { ok: true, bound: { ...base, step: null, op: null, prior: null } };
  }
  if (step === null || typeof step.op !== "string" || !Object.hasOwn(STEP_OPS, step.op)) {
    return { ok: false, reason: "mode_op" };
  }
  const op = step.op as StepOp;
  if (!opAllowed(action, mode, op)) return { ok: false, reason: "mode_op" };
  if (mode !== "revert") {
    const forward = Array.isArray(item.binding.forward) ? (item.binding.forward as readonly Json[]) : [];
    if (!forward.some((f) => canon(f) === canon(step))) return { ok: false, reason: "not_bound" };
    return {
      ok: true,
      bound: {
        ...base,
        step,
        op,
        prior: null,
        ...(input.disassociate === undefined ? {} : { disassociate: input.disassociate }),
        ...(input.isolation_group === undefined ? {} : { isolation_group: input.isolation_group }),
      },
    };
  }
  const intent = input.intent;
  const call = intent !== undefined && isObj(intent.call) ? intent.call : null;
  const paired = [action.apply, action.alternate].some(
    (p) => p?.steps.includes(call?.op as StepOp) === true && p.inverse.includes(op),
  );
  if (
    intent?.kind !== "intent" ||
    intent.act_hash !== act_hash ||
    call === null ||
    call.item !== input.item ||
    call.resource_arn !== step.resource_arn ||
    !paired
  ) {
    return { ok: false, reason: "intent" };
  }
  const prior = isObj(call.recorded_prior) ? call.recorded_prior : {};
  return { ok: true, bound: { ...base, step, op, prior } };
}

/** The resource part of an IAM role or user ARN after `role/` or `user/` (path and name). */
function principalSuffix(arn: string): string {
  const m = /^arn:[a-z-]+:iam::[0-9]{12}:(?:role|user)\/(.+)$/.exec(arn);
  return m?.[1] ?? "";
}

function clusterName(arn: Json | undefined): string {
  return typeof arn === "string" ? (/:cluster\/([^/]+)$/.exec(arn)?.[1] ?? "") : "";
}

function regionOfArn(arn: Json | undefined): string {
  return typeof arn === "string" ? (arn.split(":")[3] ?? "") : "";
}

/** `wd-target`: what the role policy substitutes into the one resource it admits. */
function targetValue(b: Pick<Bound, "target" | "step" | "op">): string {
  const t = b.target;
  if (t.cloud === "k8s") return clusterName(t.cluster_arn);
  if (t.type === "eks.access_entry") return principalSuffix(String(t.principal_arn));
  if (t.type === "ec2.instance" && (b.op === null || !/network-interface\//.test(String(b.step?.resource_arn)))) {
    return String(t.instance_id);
  }
  const arn = String(b.step?.resource_arn ?? t.arn);
  if (t.type === "elbv2.listener") return arn.split(":listener/")[1] ?? "";
  if (t.type === "s3.bucket") return /^arn:[a-z-]+:s3:::(.+)$/.exec(arn)?.[1] ?? "";
  if (String(t.type).startsWith("iam.")) return principalSuffix(arn);
  return arn.slice(arn.lastIndexOf("/") + 1);
}

function recorded(prior: Obj | null, key: string, re: RegExp, max: number): string[] | null {
  const v = prior?.[key];
  if (!Array.isArray(v) || v.length < 1 || v.length > max) return null;
  return v.every((x) => typeof x === "string" && re.test(x)) ? (v as string[]) : null;
}

function finish(tags: [string, string][], name: string, identity: string): TagResult {
  for (const [, v] of tags) if (!TAG_VALUE.test(v)) return { ok: false, reason: "tag_value" };
  if (name.length > 64 || identity.length > 64) return { ok: false, reason: "tag_value" };
  return {
    ok: true,
    session: Object.freeze({
      RoleSessionName: name,
      SourceIdentity: identity,
      DurationSeconds: SESSION_SECONDS,
      Tags: Object.freeze(tags.map(([Key, Value]) => Object.freeze({ Key, Value }))),
    }),
  };
}

/** The session fields for one call on a signed act (every mode but observe-before-signing). */
export function tagsFor(ctx: TagContext, input: StepInput): TagResult {
  const r = bindStep(input);
  return r.ok ? boundTags(ctx, r.bound) : r;
}

export function boundTags(ctx: TagContext, b: Bound): TagResult {
  const act32 = b.act_hash.slice(0, 32);
  const { cloud: targetCloud } = b.target;
  const k8s = targetCloud === "k8s";
  const regionRaw = k8s ? regionOfArn(b.target.cluster_arn) : String(b.step?.region ?? b.target.region);
  const tags: [string, string][] = [
    ["wd-instance", ctx.instance],
    ["wd-mode", b.mode],
    ["wd-action", b.action.id],
    ["wd-act", act32],
    ["wd-region", regionRaw === "global" ? ctx.iam_region : regionRaw],
    ["wd-target", targetValue(b)],
  ];
  const arn = String(b.step?.resource_arn ?? "");
  if (b.op === "isolate_task_rules" || b.op === "restore_task_rules") {
    const n = taskNetwork(b.step?.params);
    if (!n || (b.mode === "revert" && !sameNetwork(n, b.prior))) return { ok: false, reason: "not_bound" };
    tags.push(["wd-sg-1", n.GroupId], ["wd-sg-2", n.IngressId], ["wd-sg-3", n.EgressId ?? n.IngressId]);
  }
  if (b.op === "prepare_isolation_group") tags.push(["wd-vpc", /:vpc\/(.+)$/.exec(arn)?.[1] ?? ""]);
  if (b.op === "enter_standby" || b.op === "exit_standby") {
    tags.push(["wd-asg", /:autoScalingGroupName\/(.+)$/.exec(arn)?.[1] ?? ""]);
  }
  if (k8s) tags.push(["wd-cluster", clusterName(b.target.cluster_arn)]);
  else if (b.target.type === "eks.access_entry" && b.op !== null) tags.push(["wd-cluster", String(b.target.cluster)]);
  if (b.mode === "revert" && b.op === "restore_eni_groups") {
    const groups = recorded(b.prior, "Groups", SG_ID, MAX_GROUPS);
    if (groups === null) return { ok: false, reason: "tag_value" };
    for (const [i, g] of groups.entries()) tags.push([`wd-sg-${i + 1}`, g]);
  }
  if (b.mode === "revert" && b.op === "associate_access_policies") {
    const policies = recorded(b.prior, "PolicyArns", EKS_POLICY, MAX_EKS_POLICIES);
    if (policies === null) return { ok: false, reason: "tag_value" };
    for (const [i, p] of policies.entries()) tags.push([`wd-eksp-${i + 1}`, p]);
  }
  const letter = MODE_LETTER[b.mode];
  const uid = typeof b.target.uid === "string" ? b.target.uid.replace(/-/g, "") : "";
  const name = k8s && b.mode !== "confirm" ? `wd-${letter}-${b.act_hash.slice(0, 12)}-${uid}` : `wd-${letter}-${act32}`;
  return finish(tags, name, `wd-defend-${act32}`);
}

/** The session fields for an observe-mode read made while planning, before any body exists: keyed by the plan id. */
export function observeTagsFor(
  ctx: TagContext,
  input: { readonly plan_id: string; readonly action: string; readonly target: Obj },
): TagResult {
  const action = DEFEND_ACTIONS.find((a) => a.id === input.action) as DefendAction | undefined;
  if (action === undefined || !ULID.test(input.plan_id)) return { ok: false, reason: "not_bound" };
  const t = input.target;
  const k8s = t.cloud === "k8s";
  const regionRaw = k8s ? regionOfArn(t.cluster_arn) : String(t.region);
  const tags: [string, string][] = [
    ["wd-instance", ctx.instance],
    ["wd-mode", "observe"],
    ["wd-action", action.id],
    ["wd-act", input.plan_id],
    ["wd-region", regionRaw === "global" ? ctx.iam_region : regionRaw],
    ["wd-target", targetValue({ target: t, step: null, op: null })],
  ];
  if (k8s) tags.push(["wd-cluster", clusterName(t.cluster_arn)]);
  else if (t.type === "eks.access_entry") tags.push(["wd-cluster", String(t.cluster)]);
  return finish(tags, `wd-o-${input.plan_id}`, `wd-defend-${input.plan_id}`);
}

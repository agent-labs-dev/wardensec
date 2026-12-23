// The Defend response plan's records: `ResponsePlan`, `Step`, `KeeperTask` and `Follow`, read strictly. One signature
// covers the whole plan (challenge.ts), so every field here is either a closed value, a pattern-checked id, or the
// fixed words of src/defend/plan-words.ts; nothing a model or an actor wrote can be carried as text. An unknown field
// anywhere is refused, so a `narrative` cannot ride along.
//
// Beyond shape, the reader holds the record to the rules a keeper relies on when reading the words:
// - the plan is `critical` exactly when its held tranche is not empty, and every critical step is held;
// - a `linked` step and an `unconfirmed` step are held, and only an unconfirmed step carries `evidence_unconfirmed`;
// - a contain step serves at least one actor, a secure step none, and every contain step comes before any secure step;
// - a session cutoff on a role with consumers is critical and held, and the plan carries the keeper task that restarts
//   those workloads;
// - `caps` equals what the steps and the follow clause count (planCaps), so the judge's cap check reads true numbers;
// - `undo.inverse_rule` equals the binding's, the steps are numbered 1..n in order, and the body is at most 160 KiB.
// `preview` is checked against planWords by planWordsMismatch (src/defend/plan-words.ts), which the judge runs.
//
// The first fault answers `schema` with a path built from field names, never from a value. This file imports only the
// authority kernel and the verifier's own files, so the verifier's import graph stays closed.

import { isBase64Url } from "../../authority/kernel/body.js";
import { canon, hasHiddenChar, parseCanonical } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { CAVEATS, DEFEND_ACTION_IDS, REFUSAL_CODES, taskNetwork } from "../actions/table.js";
import * as schema from "../parse.js";
import { type DefendTarget, type EventRef, failSchema as fail, type Parsed } from "../parse.js";

const { parseChecked: run, parseStored, readTarget, recordFields } = schema;

export const PLAN_CTX = "wardensec.defend.plan.v1";
export const PLAN_KIND = "defend.plan";
/** A plan body's canonical size cap; an act body stays at 24 KiB of plan. */
export const MAX_PLAN_BODY_BYTES = 160 * 1024;
/** `expires_at − created` at most, and the follow window's ceiling. */
export const MAX_PLAN_SPAN_S = 15 * 60;
export const MAX_FOLLOW_SPAN_S = 6 * 3600;
export const MAX_STEPS = 60;
export const MAX_KEEPER_TASKS = 20;
export const MAX_FOLLOW_TARGETS = 60;
export const MAX_PREVIEW_LINES = 1000;
export const MAX_PREVIEW_LINE_CHARS = 600;

/** The acts a plan step may name: the catalogue's nine and six more. The judge refuses an act whose row is not
 * built in this release (`not_allowed`); the words exist for all fifteen.
 */
const AMENDED_ACTION_IDS = [
  "aws.iam.role.fence",
  "aws.iam.user.fence",
  "aws.iam.role.perimeter",
  "aws.wafv2.ipset.block",
  "aws.ec2.snapshot.unshare",
  "aws.ec2.image.unshare",
] as const;
export type PlanActionId = (typeof DEFEND_ACTION_IDS)[number] | (typeof AMENDED_ACTION_IDS)[number];
export const PLAN_ACTION_IDS: readonly PlanActionId[] = Object.freeze([
  ...new Set<PlanActionId>([...DEFEND_ACTION_IDS, ...AMENDED_ACTION_IDS]),
]);

/** The acts a follow clause may take. */
export const FOLLOW_ACTS = Object.freeze([
  "aws.iam.user.quarantine",
  "aws.iam.role.quarantine",
  "aws.iam.access_key.deactivate",
  "aws.ec2.instance.isolate",
  "aws.iam.role.fence",
] as const);
export type FollowAct = (typeof FOLLOW_ACTS)[number];

/** A step's caveats: the catalogue's and the ones plans add. */
export const PLAN_CAVEATS = Object.freeze([
  ...CAVEATS,
  "evidence_unconfirmed",
  "last_admin_path",
  "ipset_unreferenced",
] as const);
export type PlanCaveat = (typeof PLAN_CAVEATS)[number];

/** Why a dry run says a step would fail: the act refusals and the plan's own. */
export const PLAN_REFUSALS = Object.freeze([
  ...REFUSAL_CODES,
  "preview_mismatch",
  "tranche_mismatch",
  "perimeter_stale",
] as const);
export type PlanRefusal = (typeof PLAN_REFUSALS)[number];

/** The steps Warden may not take, as closed codes with fixed words. */
export const KEEPER_TASK_CODES = Object.freeze([
  "perimeter_unread",
  "restart_workloads",
  "restart_pod_token",
  "delete_attacker_created",
  "rotate_exposed_secret",
  "fix_trust_policy",
  "remove_granted_permission",
  "disable_in_identity_source",
  "block_network_at_edge",
  "unshare_db_snapshot",
  "remove_ingress_rule",
  "isolate_pod_yourself",
  "protected_identity",
] as const);
export type KeeperTaskCode = (typeof KEEPER_TASK_CODES)[number];
/** The codes whose words name a target, so the target is required. */
export const KEEPER_TASK_TARGETED: ReadonlySet<KeeperTaskCode> = new Set<KeeperTaskCode>([
  "perimeter_unread",
  "restart_workloads",
  "restart_pod_token",
  "fix_trust_policy",
  "remove_granted_permission",
  "disable_in_identity_source",
  "isolate_pod_yourself",
  "protected_identity",
]);

/** What uses a role, from the inventory. */
export const CONSUMER_KINDS = Object.freeze([
  "instance_profile",
  "irsa",
  "pod_identity",
  "lambda",
  "ecs_task",
  "node_role",
] as const);
export type ConsumerKind = (typeof CONSUMER_KINDS)[number];

export const STAGES = Object.freeze(["contain", "secure"] as const);
export const TRANCHES = Object.freeze(["now", "held"] as const);
export const ENTRIES = Object.freeze(["lineage", "linked", "secure"] as const);
export const EVIDENCE_STATES = Object.freeze(["indexed", "confirmed", "unconfirmed"] as const);
export const DRY_RUN_METHODS = Object.freeze(["aws_dryrun", "k8s_dryrun", "live_reread"] as const);
export const DRY_RUN_OUTCOMES = Object.freeze(["would_succeed", "already", "would_fail"] as const);
const CLASSES = Object.freeze(["standard", "critical"] as const);

export type ActorId = `a/${string}`;
export type { EventRef };
export interface Binding {
  readonly target_identity: string;
  readonly forward: readonly Json[];
  readonly inverse_rule: string;
  readonly class_inputs_sha256: string;
}
/** What the words say beside a target, each bound by the signature: who created it, the existing principal its name
 *  resembles, and what uses the role. The builder computes them; planWords() only renders them. */
export interface StepFacts {
  readonly created?: { readonly at: string; readonly by: ActorId };
  readonly look_alike_of?: string;
  readonly consumers?: { readonly kinds: readonly ConsumerKind[]; readonly refresh_h: number };
  /** Distinct addresses outside the estate's egress that used the role in the last 30 days, and the latest. */
  readonly outside_use?: { readonly addresses: number; readonly last_at: string };
}
export interface Step {
  readonly n: number;
  readonly stage: (typeof STAGES)[number];
  readonly tranche: (typeof TRANCHES)[number];
  readonly entry: (typeof ENTRIES)[number];
  readonly evidence: (typeof EVIDENCE_STATES)[number];
  readonly actor_ids: readonly ActorId[];
  readonly act: PlanActionId;
  readonly target: DefendTarget;
  readonly facts: StepFacts;
  readonly binding: Binding;
  readonly time_box_s: number;
  readonly class: "standard" | "critical";
  readonly dry_run: {
    readonly method: (typeof DRY_RUN_METHODS)[number];
    readonly outcome: (typeof DRY_RUN_OUTCOMES)[number];
    readonly code?: PlanRefusal;
    readonly at: string;
  };
  readonly undo: { readonly inverse_rule: string; readonly preview: string };
  readonly caveats: readonly PlanCaveat[];
  readonly effective: "complete" | "partial";
  readonly because: { readonly statement_ids: readonly string[]; readonly events: readonly EventRef[] };
}
export interface KeeperTask {
  readonly code: KeeperTaskCode;
  readonly words: string;
  readonly target?: DefendTarget;
}
export interface Follow {
  readonly until: string;
  readonly max_targets: number;
  readonly sources: {
    readonly access_key_ids: readonly string[];
    readonly principal_arns: readonly string[];
    readonly issuer_role_arns: readonly string[];
  };
  readonly acts: readonly FollowAct[];
}
export const CAP_KEYS = Object.freeze([
  "steps",
  "principals_contained",
  "isolations",
  "addresses_blocked",
  "critical_steps",
  "accounts_touched",
  "unheld_steps",
  "follow_targets",
] as const);
export type PlanCaps = { readonly [K in (typeof CAP_KEYS)[number]]: number };
export interface ResponsePlan {
  readonly v: 1;
  readonly ctx: typeof PLAN_CTX;
  readonly kind: typeof PLAN_KIND;
  readonly plan_id: string;
  readonly case_id: string;
  readonly case_sha256: string;
  readonly instance_id: string;
  readonly hub_account_id: string;
  readonly created: string;
  readonly expires_at: string;
  readonly steps: readonly Step[];
  readonly follow: Follow | null;
  readonly keeper_tasks: readonly KeeperTask[];
  readonly caps: PlanCaps;
  readonly class: "standard" | "critical";
  readonly preview: readonly string[];
  readonly drill: boolean;
  readonly nonce: string;
  readonly verifier_build: string;
}
/** The body planWords() reads: the plan without its preview. */
export type PlanBody = Omit<ResponsePlan, "preview">;

type Obj = { readonly [key: string]: Json };
const { P, obj, str, oneOf, int, time, list, distinct } = recordFields;

/** One plain line: 1..max code points, nothing hidden, no edge spaces. */
function line(v: Json | undefined, path: string, max: number): string {
  if (typeof v !== "string" || hasHiddenChar(v) || /[\n\r\t]/.test(v)) fail(path);
  const n = [...v].length;
  if (n < 1 || n > max || v.trim() !== v) fail(path);
  return v;
}
function readFacts(v: Json | undefined, p: string, target: DefendTarget, planCreated: number): StepFacts {
  const f = obj(v, p, [], ["created", "look_alike_of", "consumers", "outside_use"]);
  if (f.created !== undefined) {
    const c = obj(f.created, `${p}.created`, ["at", "by"]);
    if (time(c.at, `${p}.created.at`) > planCreated) fail(`${p}.created.at`);
    str(c.by, `${p}.created.by`, P.actorId);
  }
  if (f.look_alike_of !== undefined) {
    const arn = str(f.look_alike_of, `${p}.look_alike_of`, P.arn);
    if (arn.length > 256 || arn === target.arn) fail(`${p}.look_alike_of`);
  }
  if (f.consumers !== undefined) {
    // Only a role has consumers in the inventory's sense.
    if (target.type !== "iam.role") fail(`${p}.consumers`);
    const c = obj(f.consumers, `${p}.consumers`, ["kinds", "refresh_h"]);
    const kinds = list(c.kinds, `${p}.consumers.kinds`, 1, CONSUMER_KINDS.length, (x, q) =>
      oneOf(x, q, CONSUMER_KINDS),
    );
    distinct(kinds, `${p}.consumers.kinds`);
    int(c.refresh_h, `${p}.consumers.refresh_h`, 1, 36);
  }
  if (f.outside_use !== undefined) {
    if (target.type !== "iam.role") fail(`${p}.outside_use`);
    const o = obj(f.outside_use, `${p}.outside_use`, ["addresses", "last_at"]);
    int(o.addresses, `${p}.outside_use.addresses`, 1, 10_000);
    if (time(o.last_at, `${p}.outside_use.last_at`) > planCreated) fail(`${p}.outside_use.last_at`);
  }
  return f as StepFacts;
}

const STEP_KEYS = [
  ...(["n", "stage", "tranche", "entry", "evidence", "actor_ids"] as const),
  ...(["act", "target", "facts", "binding", "time_box_s", "class"] as const),
  ...(["dry_run", "undo", "caveats", "effective", "because"] as const),
] satisfies (keyof Step)[];

function readStep(v: Json, p: string, planCreated: number): Step {
  const s = obj(v, p, STEP_KEYS);
  int(s.n, `${p}.n`, 1, MAX_STEPS);
  const stage = oneOf(s.stage, `${p}.stage`, STAGES);
  const tranche = oneOf(s.tranche, `${p}.tranche`, TRANCHES);
  const entry = oneOf(s.entry, `${p}.entry`, ENTRIES);
  const evidence = oneOf(s.evidence, `${p}.evidence`, EVIDENCE_STATES);
  const actors = list(s.actor_ids, `${p}.actor_ids`, 0, 40, (x, q) => str(x, q, P.actorId));
  distinct(actors, `${p}.actor_ids`);
  // A contain step serves an actor through its lineage or a link; a secure step closes a path and serves none.
  if ((stage === "secure") !== (entry === "secure")) fail(`${p}.entry`);
  if ((stage === "secure") !== (actors.length === 0)) fail(`${p}.actor_ids`);
  oneOf(s.act, `${p}.act`, PLAN_ACTION_IDS);
  const tgt = target(s.target, `${p}.target`);
  const facts = readFacts(s.facts, `${p}.facts`, tgt, planCreated);
  const binding = schema.readPlanBinding(s.binding, `${p}.binding`, "response").b as unknown as Binding;
  int(s.time_box_s, `${p}.time_box_s`, 60, 72 * 3600);
  const cls = oneOf(s.class, `${p}.class`, CLASSES);
  const d = obj(s.dry_run, `${p}.dry_run`, ["method", "outcome", "at"], ["code"]);
  oneOf(d.method, `${p}.dry_run.method`, DRY_RUN_METHODS);
  const outcome = oneOf(d.outcome, `${p}.dry_run.outcome`, DRY_RUN_OUTCOMES);
  // A failing dry run says why; nothing else does.
  if ((outcome === "would_fail") !== Object.hasOwn(d, "code")) fail(`${p}.dry_run.code`);
  if (d.code !== undefined) oneOf(d.code, `${p}.dry_run.code`, PLAN_REFUSALS);
  if (time(d.at, `${p}.dry_run.at`) > planCreated) fail(`${p}.dry_run.at`);
  const u = obj(s.undo, `${p}.undo`, ["inverse_rule", "preview"]);
  if (str(u.inverse_rule, `${p}.undo.inverse_rule`, P.code) !== binding.inverse_rule) fail(`${p}.undo.inverse_rule`);
  line(u.preview, `${p}.undo.preview`, 300);
  const caveats = list(s.caveats, `${p}.caveats`, 0, PLAN_CAVEATS.length, (x, q) => oneOf(x, q, PLAN_CAVEATS));
  distinct(caveats, `${p}.caveats`);
  oneOf(s.effective, `${p}.effective`, ["complete", "partial"]);
  schema.readBecause(s.because, `${p}.because`);
  // Held by rule: critical, linked and unconfirmed steps never run on one signature.
  if (s.act === "aws.ecs.task.isolate" || tgt.type === "ecs.task") {
    const step = binding.forward[0] as Obj | undefined;
    if (
      s.act !== "aws.ecs.task.isolate" ||
      tgt.type !== "ecs.task" ||
      cls !== "critical" ||
      s.effective !== "partial" ||
      tranche !== "held" ||
      Number(s.time_box_s) > 3600 ||
      binding.target_identity !== tgt.arn ||
      binding.inverse_rule !== "restore_recorded_task_rules" ||
      binding.forward.length !== 1 ||
      step?.op !== "isolate_task_rules" ||
      step.account !== tgt.account ||
      step.region !== tgt.region ||
      step.resource_arn !== tgt.arn ||
      !taskNetwork(step.params)
    )
      fail(p);
  }
  if (cls === "critical" && tranche !== "held") fail(`${p}.tranche`);
  if (entry === "linked" && tranche !== "held") fail(`${p}.tranche`);
  if (evidence === "unconfirmed" && tranche !== "held") fail(`${p}.tranche`);
  if ((evidence === "unconfirmed") !== caveats.includes("evidence_unconfirmed")) fail(`${p}.caveats`);
  // 5: a session cutoff on a role with consumers is an outage until release, so it is critical.
  if (s.act === "aws.iam.role.fence" && facts.consumers !== undefined && cls !== "critical") fail(`${p}.class`);
  // A perimeter on a role used from outside the estate cuts someone off, so it is critical; only a perimeter carries
  // the fact.
  if (facts.outside_use !== undefined && (s.act !== "aws.iam.role.perimeter" || cls !== "critical")) {
    fail(`${p}.facts.outside_use`);
  }
  return s as unknown as Step;
}

function readKeeperTask(v: Json, p: string): KeeperTask {
  const t = obj(v, p, ["code", "words"], ["target"]);
  const code = oneOf(t.code, `${p}.code`, KEEPER_TASK_CODES);
  line(t.words, `${p}.words`, 300);
  if (t.target !== undefined) target(t.target, `${p}.target`);
  else if (KEEPER_TASK_TARGETED.has(code)) fail(`${p}.target`);
  return t as unknown as KeeperTask;
}

function readFollow(v: Json | undefined, p: string, created: number): Follow | null {
  if (v === null) return null;
  const f = obj(v, p, ["until", "max_targets", "sources", "acts"]);
  const until = time(f.until, `${p}.until`);
  if (until <= created || until - created > MAX_FOLLOW_SPAN_S * 1000) fail(`${p}.until`);
  int(f.max_targets, `${p}.max_targets`, 1, MAX_FOLLOW_TARGETS);
  const s = obj(f.sources, `${p}.sources`, ["access_key_ids", "principal_arns", "issuer_role_arns"]);
  const keys = list(s.access_key_ids, `${p}.sources.access_key_ids`, 0, 60, (x, q) => str(x, q, P.sourceKeyId));
  const arns = list(s.principal_arns, `${p}.sources.principal_arns`, 0, 60, (x, q) => arnOf(x, q, P.arn));
  const roles = list(s.issuer_role_arns, `${p}.sources.issuer_role_arns`, 0, 60, (x, q) => arnOf(x, q, P.roleArn));
  distinct(keys, `${p}.sources.access_key_ids`);
  distinct(arns, `${p}.sources.principal_arns`);
  distinct(roles, `${p}.sources.issuer_role_arns`);
  if (keys.length + arns.length + roles.length === 0) fail(`${p}.sources`);
  const acts = list(f.acts, `${p}.acts`, 1, FOLLOW_ACTS.length, (x, q) => oneOf(x, q, FOLLOW_ACTS));
  distinct(acts, `${p}.acts`);
  return f as unknown as Follow;
}

/** parse.ts's target reader, with its fault carried over as this file's (same path). */
function target(v: Json | undefined, p: string): DefendTarget {
  let text: string;
  try {
    text = canon(v);
  } catch {
    fail(p);
  }
  const r = parseStored(text, readTarget, p);
  if (!r.ok) fail(r.path);
  return r.value as DefendTarget;
}

function arnOf(x: Json, p: string, re: RegExp): string {
  const a = str(x, p, re);
  if (a.length > 256) fail(p);
  return a;
}

const CONTAINS_PRINCIPAL: ReadonlySet<string> = new Set([
  "aws.iam.role.quarantine",
  "aws.iam.user.quarantine",
  "aws.iam.role.fence",
  "aws.iam.user.fence",
  "aws.iam.role.perimeter",
]);
const ISOLATES: ReadonlySet<string> = new Set(["aws.ec2.instance.isolate", "aws.ecs.task.isolate", "k8s.pod.isolate"]);

function accountOf(t: DefendTarget): string {
  if (t.cloud === "aws") return String(t.account);
  return String(t.cluster_arn).split(":")[4] ?? "";
}

/** The counts caps read, from the steps and the follow clause. Targets an actor created never count toward the unheld
 * cap; the perimeter counts as a principal contained.
 */
export function planCaps(steps: readonly Step[], follow: Follow | null): PlanCaps {
  return {
    steps: steps.length,
    principals_contained: steps.filter((s) => CONTAINS_PRINCIPAL.has(s.act)).length,
    isolations: steps.filter((s) => ISOLATES.has(s.act)).length,
    addresses_blocked: steps.filter((s) => s.act === "aws.wafv2.ipset.block").length,
    critical_steps: steps.filter((s) => s.class === "critical").length,
    accounts_touched: new Set(steps.map((s) => accountOf(s.target))).size,
    unheld_steps: steps.filter((s) => s.tranche === "now" && s.facts.created === undefined).length,
    follow_targets: follow?.max_targets ?? 0,
  };
}

const PLAN_KEYS = [
  ...(["v", "ctx", "kind", "plan_id", "case_id", "case_sha256", "instance_id", "hub_account_id"] as const),
  ...(["created", "expires_at", "steps", "follow", "keeper_tasks", "caps", "class"] as const),
  ...(["preview", "drill", "nonce", "verifier_build"] as const),
] satisfies (keyof ResponsePlan)[];

/** Reads a response plan body. Throws nothing: a fault is `{ok: false, reason: "schema", path}`. */
export function readResponsePlan(v: unknown, path = "plan"): Parsed<ResponsePlan> {
  return run(() => readPlan(v as Json | undefined, path));
}

function readPlan(v: Json | undefined, path: string): ResponsePlan {
  // `ctx` first, so an act, a cancel or an authority record is named for its ctx.
  if ((v as Obj | null)?.ctx !== PLAN_CTX) fail(`${path}.ctx`);
  if (v !== null && typeof v === "object" && "revoke_before" in v && v.revoke_before === "at_apply")
    fail(`${path}.revoke_before`, "This plan was signed for the old fencing mechanism. Sign a new response plan.");
  const o = obj(v, path, PLAN_KEYS);
  if (o.v !== 1) fail(`${path}.v`);
  if (o.kind !== PLAN_KIND) fail(`${path}.kind`);
  str(o.plan_id, `${path}.plan_id`, P.ulid);
  str(o.case_id, `${path}.case_id`, P.sha256);
  str(o.case_sha256, `${path}.case_sha256`, P.sha256);
  str(o.instance_id, `${path}.instance_id`, P.instance);
  str(o.hub_account_id, `${path}.hub_account_id`, P.account);
  const created = time(o.created, `${path}.created`);
  const expires = time(o.expires_at, `${path}.expires_at`);
  if (expires <= created || expires - created > MAX_PLAN_SPAN_S * 1000) fail(`${path}.expires_at`);
  const steps = list(o.steps, `${path}.steps`, 1, MAX_STEPS, (x, p) => readStep(x, p, created));
  steps.forEach((s, i) => {
    if (s.n !== i + 1) fail(`${path}.steps[${i}].n`);
    // Every contain step starts before any secure step (order).
    if (i > 0 && s.stage === "contain" && steps[i - 1]?.stage === "secure") fail(`${path}.steps[${i}].stage`);
  });
  const follow = readFollow(o.follow, `${path}.follow`, created);
  const tasks = list(o.keeper_tasks, `${path}.keeper_tasks`, 0, MAX_KEEPER_TASKS, readKeeperTask);
  // 5: a fence on a role with consumers comes with the task that restarts them.
  for (const s of steps) {
    if (s.act !== "aws.iam.role.fence" || s.facts.consumers === undefined) continue;
    const want = canon(s.target);
    if (!tasks.some((t) => t.code === "restart_workloads" && t.target !== undefined && canon(t.target) === want)) {
      fail(`${path}.keeper_tasks`);
    }
  }
  const caps = obj(o.caps, `${path}.caps`, CAP_KEYS);
  const want = planCaps(steps, follow);
  for (const k of CAP_KEYS) if (int(caps[k], `${path}.caps.${k}`, 0, 1000) !== want[k]) fail(`${path}.caps.${k}`);
  const cls = oneOf(o.class, `${path}.class`, CLASSES);
  if ((cls === "critical") !== steps.some((s) => s.tranche === "held")) fail(`${path}.class`);
  list(o.preview, `${path}.preview`, 1, MAX_PREVIEW_LINES, (x, p) => line(x, p, MAX_PREVIEW_LINE_CHARS));
  if (typeof o.drill !== "boolean") fail(`${path}.drill`);
  if (!isBase64Url(o.nonce) || o.nonce.length < 22 || o.nonce.length > 64) fail(`${path}.nonce`);
  str(o.verifier_build, `${path}.verifier_build`, P.sha256);
  if (Buffer.byteLength(canon(o), "utf8") > MAX_PLAN_BODY_BYTES) fail(path);
  return o as unknown as ResponsePlan;
}

/** A plan as stored: its own canonical form, at most 160 KiB. The canonical text is the exact bytes the keeper signs. */
export function parsePlan(stored: string, path = "plan"): Parsed<ResponsePlan> {
  return run(() => {
    if (typeof stored !== "string" || Buffer.byteLength(stored, "utf8") > MAX_PLAN_BODY_BYTES) fail(path);
    const parsed = parseCanonical(stored);
    if (!parsed.ok) fail(path);
    return readPlan(parsed.value, path);
  });
}

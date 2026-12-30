// A response plan's words (5.): what the keeper reads before one signature, rendered from the plan body by fixed
// templates per action, caveat, refusal and keeper task.

import { formatUtcSeconds, parseUtcSeconds } from "../authority/kernel/clock.js";
import { SEAL_WORDS } from "../authority/kernel/seal.js";
import type { Caveat } from "../verifier/actions/table.js";
import type { Signer } from "../verifier/echo.js";
import { PERIMETER_WITHHELD } from "../verifier/judge/actor-acts.js";
import type { CountedSig } from "../verifier/judge/quorum.js";
import type {
  DefendTarget,
  PlanChurnWhat,
  PlanClassRoseWhy,
  PlanProtectedWhy,
  PlanStepOutcome,
  PlanStepWhy,
  PlanStop,
} from "../verifier/parse.js";
import { AWS_TARGET_TYPES, K8S_KINDS } from "../verifier/parse.js";
import { planLabel, planSeal } from "../verifier/plan/challenge.js";
import type {
  FollowAct,
  KeeperTask,
  KeeperTaskCode,
  PlanActionId,
  PlanBody,
  PlanCaveat,
  PlanRefusal,
  ResponsePlan,
  Step,
} from "../verifier/plan/records.js";
import {
  ACTION_WORDS,
  type ActionWords,
  CAVEAT_WORDS,
  cutoffPolicyWords,
  framedPagerMail,
  IDENTITY_WORDS,
  isoSecondWords,
  REFUSAL_WORDS,
  SESSION_CUTOFF_WORDS,
} from "./words.js";

/**
 * The words of the acts adds that the catalogue does not hold yet; the catalogue's keep theirs (words.ts), so each row
 * moves its words there when it lands.
 */
export const PLAN_ACTION_WORDS: Readonly<Record<Exclude<PlanActionId, keyof typeof ACTION_WORDS>, ActionWords>> =
  Object.freeze({});

export function actionWords(act: PlanActionId): ActionWords {
  return (ACTION_WORDS as Readonly<Record<string, ActionWords>>)[act] ?? PLAN_ACTION_WORDS[act as never];
}

/** The caveats plans add. `last_admin_path` names its account, so it is rendered with the target (caveatWords). */
export const PLAN_CAVEAT_WORDS: Readonly<Record<Exclude<PlanCaveat, Caveat | "last_admin_path">, string>> =
  Object.freeze({
    evidence_unconfirmed:
      "The events this step cites are not yet in Warden's own event index, so it waits for a confirmation.",
    ipset_unreferenced: "No web firewall uses Warden's block set yet, so the block has no effect until one does.",
  });

export const PLAN_REFUSAL_WORDS: Readonly<Record<Exclude<PlanRefusal, keyof typeof REFUSAL_WORDS>, string>> =
  Object.freeze({
    preview_mismatch: "The plan's words differ from the words Warden computes for it.",
    tranche_mismatch: "The plan's now and held steps differ from the ones Warden computes.",
    perimeter_stale: "The perimeter policy lists an older set of your network addresses; update the member stack.",
  });

function refusalWords(code: PlanRefusal): string {
  return (REFUSAL_WORDS as Readonly<Record<string, string>>)[code] ?? PLAN_REFUSAL_WORDS[code as never];
}

function caveatWords(c: PlanCaveat, target: DefendTarget): string {
  if (c === "last_admin_path") return `This plan affects every verified administrator in account ${accountOf(target)}.`;
  return (CAVEAT_WORDS as Readonly<Record<string, string>>)[c] ?? PLAN_CAVEAT_WORDS[c as never];
}

/** The fixed words of each keeper task; `t` is the quarantined target, or the fallback when the task has none. */
export const PROTECTION_REASONS: Readonly<Record<string, string>> = Object.freeze({
  service: "the install names it as a Warden service role",
  operator: "the install names it as the operator",
  installer: "the installer trust names it",
  deploy: "the signed configuration names it for deployment",
  recovery: "the signed configuration reserves it for emergency access",
  witness: "the Watchdog binding names it as the approvers’ role",
  reserved: "AWS or Warden reserves this identity",
  customer: "your signed protected list includes it",
});

export const KEEPER_TASK_TEMPLATES: Readonly<Record<KeeperTaskCode, (t: string | null) => string>> = Object.freeze({
  perimeter_unread: (t) => `The role perimeter for ${t ?? "this role"} is unavailable because ${PERIMETER_WITHHELD}.`,
  restart_workloads: (t) => `Restart the workloads on ${t ?? "the fenced role"} so they pick up fresh credentials.`,
  restart_pod_token: (t) => `Restart the pod using ${t ?? "the fenced role"} to rotate its service-account token.`,
  delete_attacker_created: (t) =>
    `Delete ${t ?? "what the attacker created"} after forensics; Warden only contains it.`,
  rotate_exposed_secret: (t) => `Rotate ${t ?? "the secrets the attacker read"} outside AWS.`,
  fix_trust_policy: (t) => `Fix the trust policy of ${t ?? "the role"}; Defend never writes one.`,
  remove_granted_permission: (t) =>
    `Remove the permission the attacker granted to ${t ?? "the principal"}; Defend never writes one.`,
  disable_in_identity_source: (t) => `Disable ${t ?? "this user"} in your identity source.`,
  block_network_at_edge: () => "Block the attacker's network at your edge provider.",
  unshare_db_snapshot: (t) => `Remove the outside share of ${t ?? "the database snapshot the case names"}.`,
  remove_ingress_rule: (t) =>
    `Remove the security group rule that opened an admin port${t === null ? "" : ` to ${t}`}.`,
  isolate_pod_yourself: (t) =>
    `Isolate ${t ?? "the pod"} yourself; Warden could not confirm that a network policy would isolate it.`,
  protected_identity: (t) => `Defend will leave ${t ?? "this identity"} alone to preserve protected access.`,
});

export function keeperTaskWords(task: Pick<KeeperTask, "code" | "target">): string {
  return KEEPER_TASK_TEMPLATES[task.code](task.target === undefined ? null : targetWords(task.target));
}

export const NAME_MAX = 48;
export const DOMAIN_SHAPED = /[A-Za-z0-9-]\.[A-Za-z]{2,}/;

/**
 * An untrusted name as a keeper sees it: in ‹›, every code point visible, a domain-shaped name defanged, a long name
 * cut with its length shown.
 */
export function quarantineName(raw: string): string {
  const points = [...raw];
  const cut = points.length > NAME_MAX ? points.slice(0, NAME_MAX - 1) : points;
  let shown = cut
    .map((ch) => {
      const cp = ch.codePointAt(0) ?? 0;
      return cp >= 0x21 && cp <= 0x7e ? ch : `⟦U+${cp.toString(16).toUpperCase().padStart(4, "0")}⟧`;
    })
    .join("");
  if (DOMAIN_SHAPED.test(shown)) shown = shown.replaceAll(".", "[.]");
  return points.length > NAME_MAX ? `‹${shown}…›(${points.length} chars)` : `‹${shown}›`;
}

const lastSegment = (arnOrPath: string): string => arnOrPath.slice(arnOrPath.lastIndexOf("/") + 1);
const arnAccount = (arn: string): string => arn.split(":")[4] ?? "";

function accountOf(t: DefendTarget): string {
  return t.cloud === "aws" ? String(t.account) : arnAccount(String(t.cluster_arn));
}

type TargetKind = (typeof AWS_TARGET_TYPES)[number] | (typeof K8S_KINDS)[number];

function targetKind(t: DefendTarget): TargetKind {
  const kind = t.cloud === "aws" ? AWS_TARGET_TYPES.find((k) => k === t.type) : K8S_KINDS.find((k) => k === t.kind);
  if (kind === undefined) throw new Error("Unknown Defend target");
  return kind;
}

/** The signed description uses the full account. The console may substitute an alias, omit a shared account
 * (empty suffix), or show just the actor handle (null). Keep the resource id even when the name is long. */
export function describeTarget(t: DefendTarget, account: string | null): string {
  const kind = targetKind(t);
  const suffix = account ?? "";
  const location = account === null ? "" : `${account} (${String(t.region)})`;
  const regional = (handle: string, detail: string) => (account === null ? handle : handle + detail + location);
  switch (kind) {
    case "Pod":
    case "Node":
    case "CronJob": {
      const name = quarantineName(String(t.name));
      const where =
        account === null ? "" : ` on cluster ${quarantineName(lastSegment(String(t.cluster_arn)))}${account}`;
      if (kind === "Node") return `node ${name}${where}`;
      return `${kind === "Pod" ? "pod" : "cron job"} ${quarantineName(String(t.namespace))}/${name}${where}`;
    }
    case "iam.role":
      return `role ${quarantineName(lastSegment(String(t.arn)))}${suffix}`;
    case "iam.user":
      return `user ${quarantineName(lastSegment(String(t.arn)))}${suffix}`;
    case "iam.access_key": {
      const key = `key ending ${String(t.key_id ?? t.key_ref).slice(-4)}`;
      return account === null ? key : `access ${key} of user ${quarantineName(lastSegment(String(t.arn)))}${account}`;
    }
    case "ec2.instance":
      return `instance ${String(t.instance_id)}${location}`;
    case "s3.bucket":
      return `bucket ${quarantineName(String(t.bucket))}${suffix}`;
    case "eks.access_entry":
      return regional(
        `access entry of ${quarantineName(lastSegment(String(t.principal_arn)))}`,
        ` on cluster ${quarantineName(String(t.cluster))}`,
      );
    case "ecs.task":
      return regional(
        `ECS task ${lastSegment(String(t.arn))}`,
        ` on cluster ${quarantineName(String(t.arn).split("/")[1] ?? "")}`,
      );
    case "wafv2.ipset":
      return regional(`address ${String(t.address)}`, ` in WAF IP set ${String(t.ipset_id)}`);
    case "ec2.snapshot":
      return `EBS snapshot ${String(t.snapshot_id)}${location}`;
    case "ec2.image":
      return `AMI ${String(t.image_id)}${location}`;
    case "elbv2.listener":
      return regional(
        `listener ${lastSegment(String(t.arn))}`,
        ` on load balancer ${quarantineName(String(t.arn).split("/")[2] ?? "")}`,
      );
    default:
      throw new Error(`Unknown Defend target: ${kind satisfies never}`);
  }
}

export function targetWords(t: DefendTarget): string {
  return describeTarget(t, ` in ${accountOf(t)}`);
}

const ms = (iso: string): number => parseUtcSeconds(iso) ?? 0;
const clock = (iso: string): string => `${formatUtcSeconds(ms(iso)).slice(11, 16)} UTC`;
const plural = (n: number, one: string, many: string): string => `${n} ${n === 1 ? one : many}`;

function box(s: number): string {
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0 && m > 0) return `${h} h ${m} min`;
  return h > 0 ? `${h} h` : `${m} min`;
}

function stepLines(s: Step, planCreated: string): string[] {
  const w = actionWords(s.act);
  const why = s.stage === "secure" ? " (closes a path they used)" : "";
  const cls = s.class === "critical" ? ", critical" : "";
  const out = [`${s.n}. ${w.name}${why}: ${targetWords(s.target)}, for ${box(s.time_box_s)}${cls}. ${w.does}`];
  const sub = (text: string): number => out.push(`(${s.n}) ${text}`);
  const policy = cutoffPolicyWords(s.binding.forward);
  if (policy !== null) sub(policy);
  const f = s.facts;
  if (f.created !== undefined) {
    const mins = Math.floor((ms(planCreated) - ms(f.created.at)) / 60_000);
    sub(`Created ${mins < 1 ? "under a minute" : `${mins} min`} ago by ${f.created.by}.`);
  }
  if (f.look_alike_of !== undefined) {
    const like = `${quarantineName(lastSegment(f.look_alike_of))} in ${arnAccount(f.look_alike_of)}`;
    sub(`Its name looks like ${like}: compare the full name before you sign.`);
  }
  if (s.entry === "linked") sub("Linked by behaviour, not by lineage: confirm.");
  if (s.act === "aws.iam.role.fence" && f.consumers !== undefined) {
    sub(SESSION_CUTOFF_WORDS.workload);
  }
  if (s.act === "aws.iam.role.perimeter" && f.outside_use !== undefined) {
    const n = f.outside_use.addresses;
    sub(
      `This role was used from ${plural(n, "address", "addresses")} outside your network in the last 30 days, most recently at ${f.outside_use.last_at}; whoever calls from there, such as a CI runner or a partner, loses AWS access while the perimeter lasts.`,
    );
  }
  for (const c of s.caveats) sub(caveatWords(c, s.target));
  if (s.effective === "partial") sub("This step takes effect only in part.");
  if (s.dry_run.outcome === "already") sub("The dry run found it already in place.");
  if (s.dry_run.code !== undefined) sub(`The dry run says it would fail: ${refusalWords(s.dry_run.code)}`);
  sub(`Undo: ${w.undo}`);
  return out;
}

// Keep the signed heading byte-for-byte stable. Only its display uses the current term for an approver.
export const HELD_PREVIEW =
  "Held until a second keeper signs or you confirm by mail; you can cancel them before they run:";
export const HELD_HEADING = HELD_PREVIEW.replace("second keeper", "second approver");

/** The plan's words, line by line, from the body alone (its `preview`, if present, is not read). */
export function planWords(body: PlanBody): string[] {
  const now = body.steps.filter((s) => s.tranche === "now");
  const held = body.steps.filter((s) => s.tranche === "held");
  const out = [
    `Response plan for case ${body.case_id.slice(0, 12)}: ${plural(body.steps.length, "step", "steps")}, ${now.length} now and ${held.length} held.`,
  ];
  if (body.drill) out.push("Drill: nothing will be changed.");
  out.push(`Sign by ${clock(body.expires_at)} on ${body.expires_at.slice(0, 10)}.`);
  if (now.length > 0) out.push("Now, when you sign:", ...now.flatMap((s) => stepLines(s, body.created)));
  if (held.length > 0) {
    out.push(HELD_PREVIEW, ...held.flatMap((s) => stepLines(s, body.created)));
  }
  const f = body.follow;
  if (f !== null) {
    const acts = f.acts.map((a: FollowAct) => actionWords(a).name).join(", ");
    const src = f.sources;
    out.push(
      `Follow until ${clock(f.until)}: up to ${plural(f.max_targets, "new thing", "new things")} these sources create ${f.max_targets === 1 ? "is" : "are"} contained as they appear (${acts}), from ${plural(src.access_key_ids.length, "access key", "access keys")}, ${plural(src.principal_arns.length, "principal", "principals")} and ${plural(src.issuer_role_arns.length, "issuer role", "issuer roles")}.`,
    );
  }
  if (body.keeper_tasks.length > 0) {
    out.push("You do these yourself:", ...body.keeper_tasks.map((t) => `- ${keeperTaskWords(t)}`));
  }
  return out;
}

/**
 * The judge's words check: the preview, every step's undo preview and every keeper task's words must be the fixed words
 * for the body. Null when they are; `preview_mismatch` otherwise.
 */
export function planWordsMismatch(plan: ResponsePlan): "preview_mismatch" | null {
  const want = planWords(plan);
  if (want.length !== plan.preview.length || want.some((l, i) => l !== plan.preview[i])) return "preview_mismatch";
  if (plan.steps.some((s) => s.undo.preview !== actionWords(s.act).undo)) return "preview_mismatch";
  if (plan.keeper_tasks.some((t) => t.words !== keeperTaskWords(t))) return "preview_mismatch";
  return null;
}

// ---- (item 2): what the keeper reads for each step's apply-time outcome. Fixed words per
//
// closed outcome and reason; the only value carried in is AWS's error code, and only in its closed shape.

const OUTCOME_AWS_CODE = /^[A-Za-z][A-Za-z0-9.]{0,63}$/;

const TARGET_NOUN: Readonly<Record<TargetKind, string>> = {
  Pod: "pod",
  Node: "node",
  CronJob: "cron job",
  "iam.role": "role",
  "iam.user": "user",
  "iam.access_key": "key",
  "ec2.instance": "instance",
  "s3.bucket": "bucket",
  "eks.access_entry": "access entry",
  "ecs.task": "ECS task",
  "wafv2.ipset": "address",
  "ec2.snapshot": "EBS snapshot",
  "ec2.image": "AMI",
  "elbv2.listener": "listener",
};

export function targetNoun(t: DefendTarget | undefined): string {
  return t === undefined ? "target" : TARGET_NOUN[targetKind(t)];
}

/** Why a step's class rose after the attack began, as the keeper reads it after "because". */
export const CLASS_ROSE_WORDS: Readonly<Record<PlanClassRoseWhy, string>> = Object.freeze({
  raised_by_settings: "the signed settings now require critical approval for this action",
  crown_jewel_account: "its account became a crown-jewel account",
  not_a_subject: "the target is no longer one the finding names",
  keeper_statement: "an approver's statement now names it",
  live_cap: "Defend's live actions on it reached the cap",
  cluster_node: "the instance became a cluster node",
  node_may_be_reclaimed: "the instance joined an Auto Scaling group that may replace it",
  console_signin: "the user now signs in to the console",
  multi_key_24h: "the user now uses more than one access key",
  workload_consumer: "a workload now uses the role",
  used_outside_estate: "the role is now used from outside your network",
});

/** What changed, in the keeper's words, after "This changed after the attack began". */
export const CHURN_WHAT_WORDS: Readonly<Record<PlanChurnWhat, string>> = Object.freeze({
  raised_by_settings: "the signed settings changed the approval requirement",
  crown_jewel_account: "its account was made a crown-jewel account",
  not_a_subject: "the finding stopped naming it",
  keeper_statement: "a statement came to name it",
  live_cap: "Defend's live actions on it reached the cap",
  cluster_node: "the instance was made a cluster node",
  node_may_be_reclaimed: "the instance was attached to an Auto Scaling group",
  console_signin: "the user was given a console sign-in",
  multi_key_24h: "the user was given another access key",
  workload_consumer: "a workload was set to use the role",
  used_outside_estate: "the role was used from outside your network",
  deploy_assumer_unsigned: "a policy was added that lets it use the deploy role; no signature protects it",
  name_looks_ours: "it was made with a name or tag like Warden's",
  identity_recreated: "it was deleted and made again under the same name",
});

/** The sentence the keeper's page adds to a step that ran over attacker churn (item 2). */
export const CHURN_SENTENCE = "This changed after the attack began; it was done as you signed";

/** A churned step's words: the sentence, then what changed. */
export function churnWords(churn: readonly PlanChurnWhat[], confirmed: boolean): string {
  const lead = confirmed ? CHURN_SENTENCE : "This changed after the attack began";
  const what = churn.map((c) => CHURN_WHAT_WORDS[c]).filter((w) => w !== undefined);
  return what.length === 0 ? `${lead}.` : `${lead}: ${what.join("; ")}.`;
}

/** The signed set that now protects a target. */
export const PROTECTED_NOW_WORDS: Readonly<Record<PlanProtectedWhy, string>> = Object.freeze({
  protected_wardensec: "the identities reserved by Warden or AWS",
  protected_deploy: "the deploy role",
  protected_installer: "the installer role",
  protected_customer: "your signed protections",
  protected_breakglass: "your break-glass identities",
  protected_deploy_assumers: "the roles that can assume the deploy role",
  protected_instances: "Warden's own instances",
  protected_buckets: "Warden's own buckets",
  protected_k8s_uids: "Warden's own cluster objects",
});

const CAP_WORDS: Readonly<Record<string, string>> = Object.freeze({
  live_items: "Defend's cap on live actions across the environment",
  live_items_per_account: "Defend's cap on live actions in one account",
  live_acts_per_target: "Defend's cap on live actions on one target",
});

const STOP_WORDS: Readonly<Record<PlanStop, string>> = Object.freeze({
  undo_approved: "an approver signed an undo",
  paused: "Defend is paused",
  ledger_tampered: "the undo ledger was changed outside Defend",
  policy_tampered: "Defend's policy was changed outside a signature",
  isolation_group_tampered: "the isolation group was changed outside Defend",
  enclave_unhealthy: "the signing enclave failed its health check",
});

export interface StepOutcomeInput {
  readonly outcome: PlanStepOutcome;
  readonly why?: PlanStepWhy;
  readonly code?: string;
  readonly target?: DefendTarget;
}

export function unconfirmedCount(ends: readonly { outcome: PlanStepOutcome }[]): string[] {
  const count = ends.filter((e) => e.outcome === "not_confirmed").length;
  return count ? [`Steps not confirmed: ${count}.`] : [];
}

/** One step's outcome in the keeper's words (the outcome table). */
export function stepOutcomeWords(x: StepOutcomeInput): string {
  const noun = targetNoun(x.target);
  const why = x.why as string | undefined;
  switch (x.outcome) {
    case "applied":
      return "Done.";
    case "already":
      return "Already in place; nothing to undo.";
    case "target_gone":
      return `The ${noun} no longer exists, so this step did not take effect. If a replacement needs containment, sign a plan for that identity.`;
    case "target_changed":
      return `This is a new ${noun} with the same name; it was not in what you signed. A new plan can contain it.`;
    case "class_rose": {
      const because = CLASS_ROSE_WORDS[why as PlanClassRoseWhy] ?? "a fact about it changed after you signed";
      return `This now needs a second confirmation because ${because}.`;
    }
    case "protected_now": {
      const by = PROTECTED_NOW_WORDS[why as PlanProtectedWhy] ?? "a signed protected set";
      return `This ${noun} is now protected by ${by}, so nothing was done to it.`;
    }
    case "held_cap": {
      const cap = CAP_WORDS[why ?? ""] ?? "a Defend cap";
      return `This waits because ${cap} is reached; it is tried again until the plan expires. Raise the cap with a signed change in Settings, Defend.`;
    }
    case "failed": {
      if (x.code !== undefined && Object.hasOwn(IDENTITY_WORDS, x.code)) return IDENTITY_WORDS[x.code] as string;
      const code = x.code !== undefined && OUTCOME_AWS_CODE.test(x.code) ? ` (${x.code})` : "";
      return `AWS refused this after retries${code}; nothing of it is left in place. Run it from your own tooling, or sign a new plan.`;
    }
    case "not_confirmed":
      return "Warden could not confirm this step was in place.";
    case "not_started": {
      const stop = STOP_WORDS[why as PlanStop] ?? "Defend stopped this plan";
      return `Not started: ${stop}.`;
    }
    case "expired":
      return "Not started: the plan expired first.";
  }
}

/**
 * The held steps' lines, exactly as the plan's preview words them (planWords over the held steps alone), so a lying
 * console page that showed a different held tranche is caught by the mail.
 */
function planHeldLines(plan: PlanBody): readonly string[] {
  const held = plan.steps.filter((s) => s.tranche === "held");
  if (held.length === 0) return Object.freeze([]);
  const words = planWords({ ...plan, steps: held, follow: null, keeper_tasks: [] });
  const start = words.findIndex((l) => l.startsWith("Held until"));
  return Object.freeze(words.slice(start + 1));
}

/** The CONFIRM mail for a plan's held tranche: the four words, the held steps, the plan's seal. No word is logged. */
export function planConfirmMail(
  plan: PlanBody,
  plan_hash: string,
  words: readonly string[],
  signers: readonly Signer[],
  genesisHash?: string | null,
): { readonly subject: string; readonly text: string } {
  if (words.length !== 4 || words.some((w) => !SEAL_WORDS.includes(w))) throw new RangeError("not confirm words");
  const lines = [
    plan.drill ? "TEST RUN" : "CONFIRM",
    `${plan.drill ? "This is a test run. Nothing will change. " : ""}You signed response plan ${planLabel(plan_hash)}. Its held steps run only when you confirm. If that is the plan you meant, type: ${words.join(" ")}. If you did not sign a plan in the last few minutes, type nothing. Open your console yourself and press Cancel.`,
    ...planHeldLines(plan),
    `Check words: ${planSeal(plan_hash).words.join(" ")}`,
    `Valid until: ${isoSecondWords(plan.expires_at)}`,
  ];
  if (signers.length > 0) lines.push(`Signed by: ${signers.map((s) => `${s.keeper} (${s.key_class})`).join(", ")}`);
  return Object.freeze(
    framedPagerMail(
      { subject: `${plan.drill ? "TEST RUN: " : ""}Response plan signed`, text: lines.join("\n") },
      genesisHash,
      plan.hub_account_id,
    ),
  );
}

/** The HOLD mail for a plan's held tranche: the held steps in the preview's words, when they run, how to undo. */
export function planHoldMail(
  plan: PlanBody,
  plan_hash: string,
  hold_until: string,
  signers: readonly CountedSig[],
  genesisHash?: string | null,
): { readonly subject: string; readonly text: string } {
  const lines = [
    "HOLD",
    `Response plan ${planLabel(plan_hash)}: its held steps can take effect after ${isoSecondWords(hold_until)}. Once they apply, each step ends by itself at the end of its time box.`,
    ...planHeldLines(plan),
    `Check words: ${planSeal(plan_hash).words.join(" ")}`,
  ];
  if (signers.length > 0) {
    lines.push(`Signed by: ${signers.map((s) => `${s.keeper_id} (${s.key_class})`).join(", ")}`);
  }
  return Object.freeze(
    framedPagerMail({ subject: `Warden HOLD ${planLabel(plan_hash)}`, text: lines.join("\n") }, genesisHash),
  );
}

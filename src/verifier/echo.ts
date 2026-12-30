import { LISTENER_POLICY_ACTION } from "./actions/table.js";
// The verifier's own words: the plain-text message the verifier publishes to the pager topic, so a keeper learns what
// Defend did from Defend itself, with the console off the path.
//
// - **First word.** One of a closed table: ACTED, TEST RUN, SIGN, HELD, UNDONE, REVERTED, ALERT, and
//   CONFIRM and HOLD. A drill never says ACTED.
// - **Then**, per item: the action sentence and `act12.n` (no estate name in an event mail;
//   only CONFIRM and HOLD add the full target ARN or object path and the account or cluster); then the seal, the box end in UTC, the signers' keeper ids with their key class ("k_…, synced passkey"), and where to read the action in the console. SIGN carries the canonical body as base64url between fixed markers, for the terminal renderer.
// - **CONFIRM** puts the act first and the four words inside the sentence, so a reader who skims still sees the target;
//   the approver opens the console directly. Only CONFIRM carries words to type. A dry run's says
//   so in its subject and first line, so nobody confirms a dry run thinking it acts.
// - **HOLD** says when the act takes effect and what undoing it early takes once it applies.
// - **ENDING** names the act's target like HOLD, says when its box ends, and tells the approver where to renew it.
//
// The body is read here with the verifier's strict reader, so every string in a message has passed the ASCII patterns
// of parse.ts; free text (the finding title) never enters a message. Every line is fixed words joined to values by
// concatenation: no value is ever a template, and this module has no formatting function to misuse.

import { canon } from "../authority/kernel/canon.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { SEAL_WORDS, seal } from "../authority/kernel/seal.js";
import type { Json } from "../authority/kernel/strictjson.js";
import type { KeyClass } from "../authority/kernel/webauthn.js";
import { KEY_CLASS_SHORT } from "../authority/words/keyclass.js";
import { displayWords } from "../defend/display-words.js";
import { stepOutcomeWords, unconfirmedCount } from "../defend/plan-words.js";
import {
  ACT_ALERT_WORDS,
  ACT_END_WORDS,
  ACT_MAIL_WORDS,
  ACTION_WORDS,
  framedPagerMail,
  isoSecondWords,
  KEY_HOLD_WORDS,
  STANDING_NOTICE_WORDS,
  STEP_WORDS,
  undoFailureWords,
  undoTodayWords,
} from "../defend/words.js";
import type { DefendActionId, StepOp } from "./actions/table.js";
import { act12, actHash } from "./challenge.js";
import {
  PLAN_STATES,
  PLAN_STEP_OUTCOMES,
  PLAN_TRANCHES,
  type PlanState,
  type PlanStepOutcome,
  type PlanStepWhy,
  parseStored,
  readActBody,
} from "./parse.js";

/** The closed table of first words. */
export const MAIL_FIRST_WORDS = Object.freeze([
  "APPROVED",
  "ACTED",
  "TEST RUN",
  "SIGN",
  "HELD",
  "UNDONE",
  "REVERTED",
  "ALERT",
  "CONFIRM",
  "HOLD",
  "ENDING",
] as const);
export type MailFirstWord = (typeof MAIL_FIRST_WORDS)[number];

/** What a mail is about: the ledger entries that page, a bridge renewal, a confirmation, a hold, a pause. */
export const MAIL_KINDS = Object.freeze([
  "accepted",
  "verified_item",
  // An item of a signed act that ended before its first call.
  "never_started",
  "drill_passed",
  "pending_quorum",
  "reverted",
  "revert_failed",
  "undone_externally",
  "deviation",
  "bridge_renewal",
  "confirm",
  "hold",
  // A plan tranche at rest, a forward step put back and an act given up on, and a revert held because someone else
  // changed the target.
  "acted",
  "reasserted",
  "held_contested",
  "policy_tampered",
  "revert_held",
  // A hold lost and not put back, or an undo that is late (defend/words.ts ACT_ALERT_WORDS).
  "act_alert",
  // A keeper task a revert left, and a follow clause's firing.
  "keeper_task",
  "followed",
  // A box about to end (the ledger's `expiring`), so an approver can renew before access comes back; for a plan's
  // steps, one mail for the plan, linking to the plan page.
  "ending",
  "plan_ending",
  "standing_notice",
] as const);
export type ActMailKind = (typeof MAIL_KINDS)[number];

/** What can happen to a hold: worded by the plan's or firing's hash where no request body is kept. */
export type HeldKind = "reasserted" | "held_contested" | "policy_tampered" | "revert_held";
export const HELD_KINDS: readonly string[] = [
  "reasserted",
  "held_contested",
  "policy_tampered",
  "revert_held",
] satisfies HeldKind[];

const FIRST: Readonly<Record<Exclude<ActMailKind, "standing_notice">, MailFirstWord>> = Object.freeze({
  accepted: "APPROVED",
  verified_item: "ACTED",
  never_started: "ALERT",
  drill_passed: "TEST RUN",
  pending_quorum: "SIGN",
  reverted: "REVERTED",
  revert_failed: "ALERT",
  undone_externally: "UNDONE",
  deviation: "ALERT",
  bridge_renewal: "ALERT",
  confirm: "CONFIRM",
  hold: "HOLD",
  acted: "ACTED",
  reasserted: "UNDONE",
  held_contested: "ALERT",
  policy_tampered: "ALERT",
  revert_held: "ALERT",
  act_alert: "ALERT",
  keeper_task: "ALERT",
  followed: "ACTED",
  ending: "ENDING",
  plan_ending: "ENDING",
});

export type ActKind = keyof typeof LEAD;

const LEAD = Object.freeze({
  accepted: ACT_MAIL_WORDS.accepted,
  drill_passed: "A dry run passed. Nothing was changed.",
  pending_quorum: "An action waits for another signature before it can run.",
  reverted: "Warden undid the action.",
  revert_failed: ACT_END_WORDS.revert_failed,
  undone_externally: ACT_END_WORDS.undone_externally,
  deviation: "The target no longer matches what the action set.",
  reasserted: ACT_MAIL_WORDS.reasserted,
  held_contested: ACT_MAIL_WORDS.held_contested,
  policy_tampered: ACT_MAIL_WORDS.policy_tampered,
  revert_held: ACT_MAIL_WORDS.revert_held,
  ending: ACT_MAIL_WORDS.ending,
});
const DRILL_LEAD = LEAD.drill_passed;
const DRILL_NOTE = "This is a test run. Nothing will change.";
export const SIGN_BEGIN = "-----BEGIN WARDENSEC DEFEND ACT-----";
export const SIGN_END = "-----END WARDENSEC DEFEND ACT-----";

export interface Signer {
  readonly keeper: string;
  readonly key_class: KeyClass;
}

/** One step of a plan tranche that did not end contained, as the ledger's `plan_step_outcome` records it. */
export interface PlanStepEnd {
  readonly n: number;
  readonly outcome: PlanStepOutcome;
  readonly why?: PlanStepWhy;
  readonly code?: string;
}

export type MailInput =
  | {
      readonly kind: ActKind;
      /** The act body's canonical text, as the verifier holds it. */
      readonly body_c14n: string;
      readonly signers?: readonly Signer[];
      /** When the box ends, UTC seconds; required for a real act that took effect. */
      readonly box_end?: string;
    }
  | {
      readonly kind: "confirm";
      readonly body_c14n: string;
      readonly signers?: readonly Signer[];
      /** The four confirmation words, from the seal list. */
      readonly words: readonly string[];
      readonly valid_until: string;
    }
  | {
      readonly kind: "hold";
      readonly body_c14n: string;
      readonly signers?: readonly Signer[];
      readonly hold_until: string;
    }
  | {
      /** A plan's steps about to end (the ledger's `expiring` on the plan hash): the plan page renews them. */
      readonly kind: "plan_ending";
      readonly plan_hash: string;
      readonly plan_id: string;
      readonly box_end: string;
    }
  | {
      /** A plan tranche at rest (the ledger's `plan_done`): counts and step outcomes, never a target. */
      readonly kind: "acted";
      readonly plan_hash: string;
      readonly plan_id: string;
      readonly tranche: (typeof PLAN_TRANCHES)[number];
      readonly state: PlanState;
      readonly contained: number;
      readonly steps: number;
      readonly drill: boolean;
      /** The tranche's steps that did not end contained, in any order. */
      readonly ends: readonly PlanStepEnd[];
    }
  | {
      /** The keeper task a revert left (the ledger's `keeper_task`): the act and the op left, never a target. */
      readonly kind: "keeper_task";
      readonly act_hash: string;
      readonly op: StepOp;
    }
  | {
      /** A follow clause's firing (the ledger's `follow_fired`): counts only, never a target or an actor. */
      readonly kind: "followed";
      readonly plan_hash: string;
      readonly outcome: "contained" | "held" | "cap" | "contradicted";
      readonly pending: number;
      readonly unconfirmed: number;
      readonly items: number;
      readonly held: number;
      readonly tasks: number;
    }
  | {
      readonly kind: "standing_notice";
      readonly ref: string;
      readonly state: keyof typeof STANDING_NOTICE_WORDS;
      readonly key_held?: true;
    }
  | { readonly kind: "verified_item"; readonly act_hash: string }
  | { readonly kind: "never_started"; readonly act_hash: string }
  | { readonly kind: "bridge_renewal"; readonly act_hash: string }
  | { readonly kind: "act_alert"; readonly act_hash: string; readonly alert: keyof typeof ACT_ALERT_WORDS }
  | { readonly kind: "revert_failed"; readonly act_hash: string; readonly op: StepOp; readonly reason: string }
  | { readonly kind: "held_ref"; readonly ref: string; readonly plan: boolean; readonly held: HeldKind }
  | { readonly kind: "paused"; readonly until?: string };

export interface MailContext {
  readonly genesis_hash?: string | null;
}

export function mailContext(fold: FoldState | null): MailContext {
  return { genesis_hash: fold?.install?.genesis_hash ?? null };
}

export interface Mail {
  readonly subject: string;
  readonly text: string;
}

export class EchoError extends Error {
  constructor(readonly reason: string) {
    super(`mail refused: ${reason}`);
    this.name = "EchoError";
  }
}

const KEEPER = /^k_[0-9A-HJKMNP-TV-Z]{26}$/;
const ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
const SHA256 = /^[0-9a-f]{64}$/;
const AWS_CODE = /^[A-Za-z][A-Za-z0-9.]{0,63}$/;
const MAX_STEPS = 64;
const UTC = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const KEY_CLASSES: readonly string[] = Object.keys(KEY_CLASS_SHORT);

type Obj = { readonly [key: string]: Json };

function refuse(reason: string): never {
  throw new EchoError(reason);
}

function utc(v: unknown, what: string): string {
  if (typeof v !== "string" || !UTC.test(v)) refuse(what);
  return isoSecondWords(v);
}

function only(input: object, allowed: readonly string[]): void {
  for (const k of Object.keys(input)) if (!allowed.includes(k)) refuse(`field ${k}`);
}

function grouped(account: string): string {
  return account.replace(/([0-9]{4})(?=[0-9])/g, "$1 ");
}

function duration(seconds: number): string {
  const plural = (n: number, unit: string): string => `${n} ${unit}${n === 1 ? "" : "s"}`;
  if (seconds % 86400 === 0 && seconds >= 7 * 86400) return plural(seconds / 86400, "day");
  if (seconds % 3600 === 0) return plural(seconds / 3600, "hour");
  return plural(Math.ceil(seconds / 60), "minute");
}

function signedLine(signers: readonly Signer[]): string {
  return `Signed by: ${signers.map((s) => `${s.keeper} (${KEY_CLASS_SHORT[s.key_class]})`).join(", ")}`;
}

function readSigners(v: unknown): readonly Signer[] {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > 8) refuse("signers");
  for (const s of v as unknown[]) {
    const o = s as Partial<Signer> | null;
    if (typeof o !== "object" || o === null || Object.keys(o).length !== 2) refuse("signer");
    if (typeof o.keeper !== "string" || !KEEPER.test(o.keeper)) refuse("signer");
    if (typeof o.key_class !== "string" || !KEY_CLASSES.includes(o.key_class)) refuse("signer");
  }
  return v as readonly Signer[];
}

interface ItemLines {
  readonly lines: readonly string[];
  /** "contain role ‹target› in account ‹id› for ‹duration›", the CONFIRM sentence's part. */
  readonly phrase: string;
}

/**
 * An item's lines. `named` (CONFIRM and HOLD only, as define them) adds the target and its account or cluster; every
 * other kind carries the action's fixed words and the act reference only.
 */
function itemLines(item: Obj, ref: string, named: boolean): ItemLines {
  const signed = ACTION_WORDS[item.action as DefendActionId];
  if (signed === undefined) refuse("action");
  const words = { name: displayWords(signed.name), does: displayWords(signed.does) };
  if (!named) return { lines: [`${words.name}: ${words.does}`, `Action: ${ref}`], phrase: "" };
  const t = item.target as Obj;
  const box = duration(item.time_box_s as number);
  if (t.cloud === "k8s") {
    const path = `${String(t.kind).toLowerCase()}s/${t.namespace === undefined ? "" : `${String(t.namespace)}/`}${String(t.name)}`;
    return {
      lines: [`${words.name}: ${words.does}`, `Target: ${path}`, `Cluster: ${String(t.cluster_arn)}`, `Action: ${ref}`],
      phrase: `${words.name.toLowerCase()} ${path} in cluster ${String(t.cluster_arn)} for ${box}`,
    };
  }
  const account = grouped(String(t.account));
  return {
    lines: [`${words.name}: ${words.does}`, `Target: ${String(t.arn)}`, `Account: ${account}`, `Action: ${ref}`],
    phrase: `${words.name.toLowerCase()} ${String(t.arn)} in account ${account} for ${box}`,
  };
}

function bodyBlock(bodyC14n: string): string[] {
  const b64 = Buffer.from(bodyC14n, "utf8").toString("base64url");
  const out = [SIGN_BEGIN];
  for (let i = 0; i < b64.length; i += 76) out.push(b64.slice(i, i + 76));
  out.push(SIGN_END);
  return out;
}

/** What CONFIRM says was signed: an undo or a renewal names itself before the act's own items. */
const SIGNED_WHAT: Readonly<Record<string, string>> = Object.freeze({
  apply: "You signed",
  revert: "You signed an undo of",
  renew: "You signed a renewal of",
});

/** The message for one event. Throws EchoError on anything out of shape; the caller pages nothing it cannot word. */
export function pagerMail(input: MailInput, ctx: MailContext): Mail {
  return framedPagerMail(pagerDraft(input), ctx.genesis_hash);
}

const OPEN_DEFEND = "Open Defend in your console.";

/** The fixed page for an event that needs a person and that pagerMail refused to word. */
export function unwordedAlert(ctx: MailContext): Mail {
  const text = `ALERT\nDefend recorded an event that needs a person. Warden could not read its details.\n${OPEN_DEFEND}`;
  return framedPagerMail({ subject: "Warden ALERT Defend needs a person", text }, ctx.genesis_hash);
}

function pagerDraft(input: MailInput): Mail {
  if (input.kind === "paused") {
    only(input, ["kind", "until"]);
    const lines = ["ALERT", "Defend is paused."];
    if (input.until !== undefined) lines.push(`Until: ${utc(input.until, "until")}`);
    lines.push(OPEN_DEFEND);
    return { subject: "Warden ALERT paused", text: lines.join("\n") };
  }
  if (input.kind === "held_ref") {
    only(input, ["kind", "ref", "plan", "held"]);
    if (typeof input.ref !== "string" || !SHA256.test(input.ref)) refuse("ref");
    if (!HELD_KINDS.includes(input.held) || typeof input.plan !== "boolean") refuse("held");
    const ref = act12(input.ref);
    const lines = [FIRST[input.held], LEAD[input.held], `${input.plan ? "Plan" : "Action"}: ${ref}`, OPEN_DEFEND];
    return { subject: `Warden ${FIRST[input.held]} ${ref}`, text: lines.join("\n") };
  }
  if (!(MAIL_KINDS as readonly string[]).includes(input.kind)) refuse("kind");
  if (input.kind === "acted") return actedMail(input);
  if (input.kind === "keeper_task" || (input.kind === "revert_failed" && "act_hash" in input)) return taskMail(input);
  if (input.kind === "followed") return followedMail(input);
  if (input.kind === "plan_ending") return planEndingMail(input);
  if (input.kind === "standing_notice") {
    only(input, ["kind", "ref", "state", "key_held"]);
    if (input.key_held !== undefined && (input.key_held !== true || input.state !== "frozen")) refuse("key hold");
    if (typeof input.ref !== "string" || !SHA256.test(input.ref) || !Object.hasOwn(STANDING_NOTICE_WORDS, input.state))
      refuse("standing notice");
    const ref = input.ref.slice(0, 12);
    const first = input.state === "frozen" ? "ACTED" : input.state === "held" ? "HELD" : "ALERT";
    const lines: string[] = [first, STANDING_NOTICE_WORDS[input.state]];
    if (input.key_held) lines.push(KEY_HOLD_WORDS);
    lines.push(OPEN_DEFEND);
    return {
      subject: `Warden ${first} standing order${input.state === "held" ? "" : " action"} ${ref}`,
      text: lines.join("\n"),
    };
  }
  if (input.kind === "bridge_renewal" || input.kind === "verified_item" || input.kind === "never_started") {
    only(input, ["kind", "act_hash"]);
    if (typeof input.act_hash !== "string" || !SHA256.test(input.act_hash)) refuse("act_hash");
    const ref = act12(input.act_hash);
    const lines = [FIRST[input.kind], ACT_MAIL_WORDS[input.kind], OPEN_DEFEND];
    return { subject: `Warden ${FIRST[input.kind]} ${ref}`, text: lines.join("\n") };
  }
  if (input.kind === "act_alert") {
    only(input, ["kind", "act_hash", "alert"]);
    if (typeof input.act_hash !== "string" || !SHA256.test(input.act_hash)) refuse("act_hash");
    if (!Object.hasOwn(ACT_ALERT_WORDS, input.alert)) refuse("alert");
    const ref = act12(input.act_hash);
    const lines = ["ALERT", ACT_ALERT_WORDS[input.alert], `Action: ${ref}`, OPEN_DEFEND];
    return { subject: `Warden ALERT ${ref}`, text: lines.join("\n") };
  }
  const extra =
    input.kind === "confirm" ? ["words", "valid_until"] : input.kind === "hold" ? ["hold_until"] : ["box_end"];
  only(input, ["kind", "body_c14n", "signers", ...extra]);
  const signers = readSigners(input.signers);
  const parsed = typeof input.body_c14n === "string" ? parseStored(input.body_c14n, readActBody, "body") : null;
  if (parsed === null || !parsed.ok) refuse("body");
  const body = parsed.value;
  if (canon(body) !== input.body_c14n) refuse("body");
  const hash = actHash(input.body_c14n);
  const a12 = act12(hash);
  const sealWords = seal(hash)?.words.join(" ") ?? refuse("seal");
  const named = input.kind === "confirm" || input.kind === "hold" || input.kind === "ending";
  const items = ((body.plan as Obj).items as Obj[]).map((it, n) => itemLines(it, `${a12}.${n}`, named));
  // Only a new act can be a dry run. Undo and renewal requests describe live actions.
  const drill = body.drill === true && body.intent === "apply";
  const first: MailFirstWord = drill && input.kind === "accepted" ? "TEST RUN" : FIRST[input.kind];
  const lines: string[] = [first];

  if (input.kind === "confirm") {
    const words = input.words;
    if (!Array.isArray(words) || words.length !== 4) refuse("words");
    for (const w of words) if (typeof w !== "string" || !SEAL_WORDS.includes(w)) refuse("words");
    const until = utc(input.valid_until, "valid_until");
    if (drill) lines[0] = "TEST RUN";
    lines.push(
      `${drill ? `${DRILL_NOTE} ` : ""}${SIGNED_WHAT[String(body.intent)] ?? SIGNED_WHAT.apply}: ${items.map((i) => i.phrase).join("; ")}.`,
      `In your console, if you meant this action, type: ${words.join(" ")}.`,
      "If you did not sign it just now, open your console and press Cancel.",
    );
    if (!drill && body.intent !== "revert") {
      lines.push(
        "Before typing, check that an approver can sign an undo and an administrator can reach the account without these targets.",
      );
    }
    for (const i of items) lines.push(...i.lines);
    lines.push(`Check words: ${sealWords}`, `Valid until: ${until}`);
    if (signers.length > 0) lines.push(signedLine(signers));
    const what =
      body.intent === "revert" ? "Undo signed" : body.intent === "renew" ? "Renewal signed" : "Critical action signed";
    const targets = (body.plan as Obj).items as Obj[];
    const account = targets.length === 1 ? (targets[0]?.target as Obj | undefined)?.account : undefined;
    const where = typeof account === "string" ? account.slice(-4) : String(body.hub_account_id).slice(-4);
    return {
      subject: `${drill ? "TEST RUN: " : ""}${what} (account ending ${where})`,
      text: lines.join("\n"),
    };
  }

  if (input.kind === "hold") {
    const signedUndo = ((body.plan as Obj).items as Obj[]).some((item) => item.action === LISTENER_POLICY_ACTION);
    lines.push(
      body.intent === "apply"
        ? `An action is signed and held. It can take effect after ${utc(input.hold_until, "hold_until")}. Once it applies, it ends by itself at the end of its time box. ${undoTodayWords(a12, signedUndo)}`
        : `An ${body.intent === "renew" ? "renewal" : "undo"} is signed and held. It can take effect after ${utc(input.hold_until, "hold_until")}.`,
    );
  } else if (first === "TEST RUN") {
    lines.push(DRILL_LEAD);
  } else {
    lines.push(LEAD[input.kind]);
    if (drill) lines.push(DRILL_NOTE);
  }
  for (const i of items) lines.push(...i.lines);
  lines.push(`Check words: ${sealWords}`);
  if (input.kind !== "hold") {
    const realEffect = !drill && input.kind === "accepted";
    if (input.box_end !== undefined) {
      const end = utc(input.box_end, "box_end");
      if (!drill) lines.push(`Ends by itself: ${end}`);
    } else if (realEffect || input.kind === "ending") refuse("box_end");
  }
  if (input.kind === "ending" && drill) refuse("drill");
  if (signers.length > 0) lines.push(signedLine(signers));
  lines.push(`Install: ${String(body.instance_id)}`);
  lines.push(
    input.kind === "ending"
      ? `To renew, open action ${a12} in Defend in your console.`
      : input.kind === "pending_quorum"
        ? `Read request ${a12} in Defend in your console.`
        : OPEN_DEFEND,
  );
  if (input.kind === "pending_quorum") lines.push(...bodyBlock(input.body_c14n));
  return { subject: `Warden ${first} ${a12}`, text: lines.join("\n") };
}

function count(v: unknown, what: string, lo: number, hi: number): number {
  if (typeof v !== "number" || !Number.isInteger(v) || v < lo || v > hi) refuse(what);
  return v;
}

function oneOf<T extends string>(v: unknown, list: readonly T[], what: string): T {
  if (typeof v !== "string" || !(list as readonly string[]).includes(v)) refuse(what);
  return v as T;
}

/** ACTED (ALERT when nothing is in place, TEST RUN for a drill) for one plan tranche at rest: code words and counts. */
function actedMail(input: Extract<MailInput, { kind: "acted" }>): Mail {
  only(input, ["kind", "plan_hash", "plan_id", "tranche", "state", "contained", "steps", "drill", "ends"]);
  if (typeof input.plan_hash !== "string" || !SHA256.test(input.plan_hash)) refuse("plan_hash");
  if (typeof input.plan_id !== "string" || !ULID.test(input.plan_id)) refuse("plan_id");
  const tranche = oneOf(input.tranche, PLAN_TRANCHES, "tranche");
  const state = oneOf(input.state, PLAN_STATES, "state");
  const steps = count(input.steps, "steps", 1, MAX_STEPS);
  const contained = count(input.contained, "contained", 0, steps);
  if (typeof input.drill !== "boolean") refuse("drill");
  if (!Array.isArray(input.ends) || input.ends.length > steps) refuse("ends");
  const ends = [...(input.ends as readonly PlanStepEnd[])].map((e) => {
    if (typeof e !== "object" || e === null) refuse("end");
    only(e, ["n", "outcome", "why", "code"]);
    const n = count(e.n, "end", 1, MAX_STEPS);
    const outcome = oneOf(e.outcome, PLAN_STEP_OUTCOMES, "end");
    if (e.why !== undefined && typeof e.why !== "string") refuse("end");
    if (e.code !== undefined && (typeof e.code !== "string" || !AWS_CODE.test(e.code))) refuse("end");
    return { n, outcome, why: e.why, code: e.code };
  });
  const p12 = act12(input.plan_hash);
  const sealWords = seal(input.plan_hash)?.words.join(" ") ?? refuse("seal");
  const first: MailFirstWord = input.drill
    ? "TEST RUN"
    : state === "failed" || state === "expired_unexecuted"
      ? "ALERT"
      : "ACTED";
  const lines: string[] = [first, input.drill ? ACT_MAIL_WORDS.acted_drill : ACT_MAIL_WORDS.acted[state]];
  lines.push(`Confirmed in place: ${contained} of ${steps} steps.`, ...unconfirmedCount(ends), `Batch: ${tranche}`);
  for (const e of ends.sort((a, b) => a.n - b.n)) {
    const words = stepOutcomeWords({ outcome: e.outcome, why: e.why as PlanStepWhy | undefined, code: e.code });
    lines.push(`Step ${e.n}: ${words}`);
  }
  lines.push(`Check words: ${sealWords}`, `Plan: ${p12}`, OPEN_DEFEND);
  return { subject: `Warden ${first} ${p12}`, text: lines.join("\n") };
}

function taskMail(input: Extract<MailInput, { op: StepOp }>): Mail {
  only(input, input.kind === "keeper_task" ? ["kind", "act_hash", "op"] : ["kind", "act_hash", "op", "reason"]);
  if (typeof input.act_hash !== "string" || !SHA256.test(input.act_hash)) refuse("act_hash");
  const words = (STEP_WORDS as Readonly<Record<string, string>>)[input.op];
  if (typeof input.op !== "string" || !Object.hasOwn(STEP_WORDS, input.op) || words === undefined) refuse("op");
  const a12 = act12(input.act_hash);
  if (input.kind === "revert_failed")
    return {
      subject: `Warden ALERT ${a12}`,
      text: ["ALERT", undoFailureWords(words, input.reason), `Action: ${a12}`, OPEN_DEFEND].join("\n"),
    };
  const lines = ["ALERT", ACT_MAIL_WORDS.keeper_task, `Left to you: ${words}`, `Action: ${a12}`];
  lines.push(OPEN_DEFEND);
  return { subject: `Warden ALERT ${a12}`, text: lines.join("\n") };
}

const FOLLOWED_FIRST: Readonly<Record<Extract<MailInput, { kind: "followed" }>["outcome"], MailFirstWord>> = {
  contained: "ACTED",
  held: "HELD",
  cap: "ALERT",
  contradicted: "ALERT",
};

function followedMail(input: Extract<MailInput, { kind: "followed" }>): Mail {
  only(input, ["kind", "plan_hash", "outcome", "items", "held", "tasks", "pending", "unconfirmed"]);
  if (typeof input.plan_hash !== "string" || !SHA256.test(input.plan_hash)) refuse("plan_hash");
  const outcome = oneOf(input.outcome, ["contained", "held", "cap", "contradicted"] as const, "outcome");
  const items = count(input.items, "items", 0, 60);
  const held = count(input.held, "held", 0, 60);
  const tasks = count(input.tasks, "tasks", 0, 16);
  const pending = count(input.pending, "pending", 0, 60);
  const unconfirmed = count(input.unconfirmed, "unconfirmed", 0, 60);
  const first = outcome === "contained" && !items ? "ALERT" : FOLLOWED_FIRST[outcome];
  const p12 = act12(input.plan_hash);
  const lines: string[] = [first, ACT_MAIL_WORDS.followed[outcome]];
  if (outcome === "contradicted") lines.push(`Items marked for undo: ${items}.`);
  else
    lines.push(
      `Contained: ${items}. Held for an approver: ${held}. Approver tasks: ${tasks}. Pending: ${pending}. Not confirmed: ${unconfirmed}.`,
    );
  lines.push(`Plan: ${p12}`, OPEN_DEFEND);
  return { subject: `Warden ${first} ${p12}`, text: lines.join("\n") };
}

function planEndingMail(input: Extract<MailInput, { kind: "plan_ending" }>): Mail {
  only(input, ["kind", "plan_hash", "plan_id", "box_end"]);
  if (typeof input.plan_hash !== "string" || !SHA256.test(input.plan_hash)) refuse("plan_hash");
  if (typeof input.plan_id !== "string" || !/^[0-9A-HJKMNP-TV-Z]{26}$/.test(input.plan_id)) refuse("plan_id");
  const p12 = act12(input.plan_hash);
  const lines = [
    "ENDING",
    ACT_MAIL_WORDS.plan_ending,
    `Plan: ${p12}`,
    `Ends by itself: ${utc(input.box_end, "box_end")}`,
  ];
  lines.push(`To renew, open plan ${p12} in Defend in your console.`);
  return { subject: `Warden ENDING ${p12}`, text: lines.join("\n") };
}

/** Where the mail goes: SNS Publish to the pager topic, or a test's sink. */
export interface PagerTopic {
  publish(subject: string, message: string): Promise<void>;
}

/** Publishes one mail. A failed page never throws into the sweep; the caller records "failed" as a signal. */
export async function publishMail(topic: PagerTopic, mail: Mail): Promise<"ok" | "failed"> {
  try {
    await topic.publish(mail.subject, mail.text);
    return "ok";
  } catch {
    return "failed";
  }
}

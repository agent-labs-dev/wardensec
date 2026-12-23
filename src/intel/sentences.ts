import { EventFamily } from "../model/event.js";
import { RuleId } from "../model/finding.js";
import { AccountId, Handle, IsoDateTime, Tid } from "../model/primitives.js";
import { isVocab } from "../quarantine/vocab.js";
import type { ClaimType } from "./claims.js";
import { PATTERN_IDS, type PatternId } from "./patterns.js";

// Sentences: every sentence the brief, the case page and the e-mail print comes from this static table.

export type SlotKind =
  | "ref"
  | "account"
  | "time"
  | "count"
  | "minutes"
  | "event"
  | "via"
  | "dimension"
  | "family"
  | "a_family"
  | "rule"
  | "title"
  | "case_kind";
export type SentenceKind = "statement" | "headline" | "absence" | "activity" | "gap" | "severity";

export interface SentenceDef {
  readonly kind: SentenceKind;
  readonly text: string;
  readonly slots: Readonly<Record<string, SlotKind>>;
  // A planner's confirmed statement may render through it (the claim types a model may propose, 3.11).
  readonly proposable: boolean;
}

const P = { account: "account" } as const;

export const SENTENCES = {
  // One per claim type, proposable unless code-only.
  "claim.did": {
    kind: "statement",
    text: "{at} {actor} ({account}) made a successful {action} call.",
    slots: { at: "time", actor: "ref", ...P, action: "event" },
    proposable: true,
  },
  "claim.attempted": {
    kind: "statement",
    text: "{at} {actor} ({account}) attempted {action} and was refused.",
    slots: { at: "time", actor: "ref", ...P, action: "event" },
    proposable: true,
  },
  "claim.minted": {
    kind: "statement",
    text: "{parent} ({account}) created credential {child}.",
    slots: { parent: "ref", ...P, child: "ref" },
    proposable: true,
  },
  "claim.minted_by": {
    kind: "statement",
    text: "{at} {parent} ({account}) issued credential {child} with {action}.",
    slots: { at: "time", parent: "ref", ...P, child: "ref", action: "event" },
    proposable: false,
  },
  "claim.session_of": {
    kind: "statement",
    text: "The call {use} used the session started by {assume}.",
    slots: { use: "ref", assume: "ref" },
    proposable: true,
  },
  "claim.same_actor": {
    kind: "statement",
    text: "The calls {a} and {b} were made with the same AWS-issued {via} key.",
    slots: { a: "ref", b: "ref", via: "via" },
    proposable: true,
  },
  "claim.same_source": {
    kind: "statement",
    text: "The calls {a} and {b} came from the same address with the same client type.",
    slots: { a: "ref", b: "ref" },
    proposable: true,
  },
  "claim.precedes": {
    kind: "statement",
    text: "The call {a} came before {b}, within {minutes}.",
    slots: { a: "ref", b: "ref", minutes: "minutes" },
    proposable: true,
  },
  "claim.first_use": {
    kind: "statement",
    text: "{principal} ({account}) used a {dimension} it had not used in at least {days} fully-read days.",
    slots: { principal: "ref", ...P, dimension: "dimension", days: "count" },
    proposable: true,
  },
  "claim.from_outside": {
    kind: "statement",
    text: "The call {tid} came from an address outside the networks listed as your own, and not from an AWS service acting for you.",
    slots: { tid: "ref" },
    proposable: true,
  },
  "claim.not_deployer": {
    kind: "statement",
    text: "The call {tid} was not made by CloudFormation with a deployer role.",
    slots: { tid: "ref" },
    proposable: true,
  },
  "claim.escalates": {
    kind: "statement",
    text: "{principal} ({account}) holds more privilege than in the baseline; {via} wrote to it.",
    slots: { principal: "ref", ...P, via: "ref" },
    proposable: true,
  },
  "claim.followed_by_tamper": {
    kind: "statement",
    text: "Within {minutes} of {anchor}, a key of the same lineage made {family} call: {tid}.",
    slots: { minutes: "minutes", anchor: "ref", family: "a_family", tid: "ref" },
    proposable: true,
  },
  "claim.denied_then_allowed": {
    kind: "statement",
    text: "{principal} ({account}) was refused {family} call, then made one that succeeded.",
    slots: { principal: "ref", ...P, family: "a_family" },
    proposable: true,
  },
  "claim.revoked_then_used": {
    kind: "statement",
    text: "{principal} ({account}) made a successful call with access key {key} after that key was revoked.",
    slots: { principal: "ref", ...P, key: "ref" },
    proposable: true,
  },
  // Activity and absence: code only.
  "activity.seen": {
    kind: "activity",
    text: "The credential used in this incident ({subject}) made a successful call at {at}.",
    slots: { subject: "ref", at: "time" },
    proposable: false,
  },
  "absence.quiet_interval": {
    kind: "absence",
    text:
      "No management call by {subject} or any session it started was seen from {from} to {to}, in all {regions} " +
      "enabled regions. Calls after {to} are not yet visible. Object reads and other data calls are not visible to " +
      "this install.",
    slots: { subject: "ref", from: "time", to: "time", regions: "count" },
    proposable: false,
  },
  "absence.not_seen": {
    kind: "absence",
    text:
      "No {family} call by {actor} ({account}) was seen from {from} to {to}, in all {regions} enabled regions. " +
      "Calls after {to} are not yet visible. Data calls are not visible to this install.",
    slots: { family: "family", actor: "ref", ...P, from: "time", to: "time", regions: "count" },
    proposable: false,
  },
  "gap.could_not_check": {
    kind: "gap",
    text: "Could not check: {gaps} gaps. Details in the console.",
    slots: { gaps: "count" },
    proposable: false,
  },
  // Why a case has its severity: one per row of the table, and one for a case held at its worst finding.
  "severity.signal": {
    kind: "severity",
    text: "A trail, detector, alarm path or Decoy was touched by a principal not proven to be a deployment.",
    slots: {},
    proposable: false,
  },
  "severity.blind": {
    kind: "severity",
    text: "A log source that covered this case went dark while the case is open.",
    slots: {},
    proposable: false,
  },
  "severity.active_reach": {
    kind: "severity",
    text: "Confirmed active case, and its actors can reach a protected asset.",
    slots: {},
    proposable: false,
  },
  "severity.active": {
    kind: "severity",
    text: "Confirmed active case.",
    slots: {},
    proposable: false,
  },
  "severity.suspected_reach": {
    kind: "severity",
    text: "Suspected case, and its actors can reach a protected asset.",
    slots: {},
    proposable: false,
  },
  "severity.suspected": {
    kind: "severity",
    text: "Suspected case; no reach to a protected asset has been found.",
    slots: {},
    proposable: false,
  },
  "severity.uncorroborated": {
    kind: "severity",
    text: "The case still needs corroborating evidence.",
    slots: {},
    proposable: false,
  },
  "severity.finding": {
    kind: "severity",
    text: "As severe as its most severe finding, {rule}.",
    slots: { rule: "rule" },
    proposable: false,
  },
  // One headline per pattern, and one for a case no pattern names. the lineage claims.
  "claim.workload_child": {
    kind: "statement",
    // The workload is named by the call that created it, so it comes after the words, not where a name stands.
    text: "{creator} ({account}) created a workload and handed it an existing role: {workload}.",
    slots: { creator: "ref", ...P, workload: "ref" },
    proposable: true,
  },
  "claim.fanout": {
    kind: "statement",
    text: "{origin} ({account}) and what it created made at least {count} new identities, credentials or workloads within 24 hours.",
    slots: { origin: "ref", ...P, count: "count" },
    proposable: true,
  },
  "claim.replicates": {
    kind: "statement",
    text: "Something {root} ({account}) created went on to create more, a lineage depth of at least {depth}.",
    slots: { root: "ref", ...P, depth: "count" },
    proposable: true,
  },
  // the pace and lockstep claims.
  "claim.agent_pace": {
    kind: "statement",
    text: "{actor} ({account}) made at least {names} distinct read calls across at least {services} services, most of them 1 to 30 seconds apart, over at least {minutes} minutes.",
    slots: { actor: "ref", ...P, names: "count", services: "count", minutes: "count" },
    proposable: true,
  },
  "claim.machine_pace": {
    kind: "statement",
    text: "{actor} ({account}) made at least {calls} calls with a median gap under one second and a near-constant spacing.",
    slots: { actor: "ref", ...P, calls: "count" },
    proposable: true,
  },
  "claim.broad_enumeration": {
    kind: "statement",
    text: "{actor} ({account}) called at least {services} distinct services, or {names} distinct list, describe and get names, within 10 minutes.",
    slots: { actor: "ref", ...P, services: "count", names: "count" },
    proposable: true,
  },
  "claim.lockstep": {
    kind: "statement",
    text: "{a}, {b} and {c} made calls of the same name within {seconds} seconds of one another at least {times} times.",
    slots: { a: "ref", b: "ref", c: "ref", seconds: "count", times: "count" },
    proposable: true,
  },
  // the linked-only coordination claims.
  "claim.same_tooling": {
    kind: "statement",
    text: "The calls of {a} and {b} reached AWS the same way, as AWS recorded the connection and the credential, and began with the same sequence of calls.",
    slots: { a: "ref", b: "ref" },
    proposable: true,
  },
  "claim.overlapping_sessions": {
    kind: "statement",
    text: "{a} and {b} were active at overlapping times from the same network, outside this environment's own addresses.",
    slots: { a: "ref", b: "ref" },
    proposable: true,
  },
  "claim.same_origin_asn": {
    kind: "statement",
    text: "{a} and {b} called from addresses of the same network operator, outside AWS and this environment's own addresses.",
    slots: { a: "ref", b: "ref" },
    proposable: true,
  },
  "headline.revoked_key_reuse": {
    kind: "headline",
    text: "Revoked key used again: {subject} ({account})",
    slots: { subject: "ref", ...P },
    proposable: false,
  },
  "headline.credential_theft_chain": {
    kind: "headline",
    text: "Credential theft chain: {subject} ({account})",
    slots: { subject: "ref", ...P },
    proposable: false,
  },
  "headline.privilege_escalation": {
    kind: "headline",
    text: "Privilege escalation: {subject} ({account})",
    slots: { subject: "ref", ...P },
    proposable: false,
  },
  "headline.cover_tracks": {
    kind: "headline",
    text: "Logging or alerts cut after access: {subject} ({account})",
    slots: { subject: "ref", ...P },
    proposable: false,
  },
  "headline.probe_then_access": {
    kind: "headline",
    text: "Refused, then succeeded: {subject} ({account})",
    slots: { subject: "ref", ...P },
    proposable: false,
  },
  "headline.outside_first_use": {
    kind: "headline",
    text: "First use from outside: {subject} ({account})",
    slots: { subject: "ref", ...P },
    proposable: false,
  },
  // A case no pattern names, with a principal behind it but no seed title a headline can carry.
  "headline.unclassified": {
    kind: "headline",
    text: "Open case: {subject} ({account})",
    slots: { subject: "ref", ...P },
    proposable: false,
  },
  // The seed finding's title and the principal behind it: what changed, and who changed it. A title may already end in
  // "by a non-deployer", so the principal follows a colon, as in every pattern headline.
  "headline.finding": {
    kind: "headline",
    text: "{title}: {subject} ({account})",
    slots: { title: "title", subject: "ref", ...P },
    proposable: false,
  },
  // A seed finding with no principal of this run behind it (a posture finding): its title and the account. The thing it
  // is about is not named: a finding carried on the board holds the display handle of the run that made it, which the
  // run drawing the case may not hold, or may hold for something else.
  "headline.finding_only": {
    kind: "headline",
    text: "{title} ({account})",
    slots: { title: "title", ...P },
    proposable: false,
  },
  // Any other case with no principal of this run behind it: what kind of case it is, in its headline's own words.
  "headline.no_subject": {
    kind: "headline",
    text: "{case} ({account})",
    slots: { case: "case_kind", ...P },
    proposable: false,
  },
} as const satisfies Record<string, SentenceDef>;

export type SentenceId = keyof typeof SENTENCES;

const IDS = Object.keys(SENTENCES) as SentenceId[];
export const PROPOSABLE_SENTENCES: readonly SentenceId[] = Object.freeze(IDS.filter((id) => SENTENCES[id].proposable));
export const ABSENCE_SENTENCES: readonly SentenceId[] = Object.freeze(
  IDS.filter((id) => SENTENCES[id].kind === "absence"),
);

export function statementSentence(t: ClaimType): SentenceId {
  return `claim.${t}`;
}

export function headlineFor(p: PatternId | "unclassified"): SentenceId {
  return `headline.${p}`;
}

// A refused render. The message names the sentence and the slot, never a value.
export class SentenceError extends Error {
  constructor(id: string, slot: string) {
    super(`SENTENCE_SLOT: ${id}.${slot}`);
    this.name = "SentenceError";
  }
}

const WORDS: Readonly<Record<"via" | "dimension", Readonly<Record<string, string>>>> = {
  via: { credential: "access", session: "session" },
  dimension: {
    network: "network",
    service: "service",
    region: "region",
    hour_of_week: "hour of the week",
    ua_class: "client type",
    tier: "privilege tier",
  },
};

const COUNT_MAX = 1_000_000;
// A finding title as the finding model allows it: one line, no markup or mention.
const TITLE = /^[^<>@`\r\n{}]{1,120}$/;

/** A finding title a headline can carry; a case whose seed title does not fit keeps the bare-subject headline. */
export function titleFits(v: string): boolean {
  return TITLE.test(v) && v.trim() === v;
}

// A case kind's words: the words its own headline puts before the subject ("Privilege escalation", "Open case").
function caseKindWords(v: string): SentencePart | undefined {
  if (v !== "unclassified" && !(PATTERN_IDS as readonly string[]).includes(v)) return undefined;
  // Every such headline reads "<words>: {subject} ({account})"; the sentence table's test holds that shape.
  return { text: SENTENCES[headlineFor(v as PatternId | "unclassified")].text.split(": {subject}")[0] as string };
}

// A span in minutes as words: whole hours and days read as such, so a day is never "1440 minutes".
function minutesWords(n: number): string {
  const unit = (k: number, one: string): string => `${k} ${one}${k === 1 ? "" : "s"}`;
  if (n > 0 && n % 1440 === 0) return unit(n / 1440, "day");
  if (n > 0 && n % 60 === 0) return unit(n / 60, "hour");
  return unit(n, "minute");
}

// One piece of a rendered sentence: fixed text, or a handle or event id the surface fences into a display name.
export type SentencePart = { readonly text: string } | { readonly ref: string };

function fill(kind: SlotKind, v: string | number): SentencePart | undefined {
  if (kind === "count" || kind === "minutes") {
    if (typeof v !== "number" || !Number.isInteger(v) || v < 0 || v > COUNT_MAX) return undefined;
    return { text: kind === "count" ? String(v) : minutesWords(v) };
  }
  if (typeof v !== "string") return undefined;
  const text = (ok: boolean, t: string = v): SentencePart | undefined => (ok ? { text: t } : undefined);
  switch (kind) {
    case "ref":
      return Handle.safeParse(v).success || Tid.safeParse(v).success ? { ref: v } : undefined;
    case "account":
      return text(AccountId.safeParse(v).success);
    case "time":
      return IsoDateTime.safeParse(v).success ? { text: new Date(v).toISOString().slice(11, 16) } : undefined;
    case "event":
      return text(isVocab("event_name", v));
    case "family":
      return text(EventFamily.safeParse(v).success, v.replace(/_/g, " "));
    case "a_family": {
      const w = v.replace(/_/g, " ");
      return text(EventFamily.safeParse(v).success, `${/^[aeiou]/.test(w) ? "an" : "a"} ${w}`);
    }
    case "rule":
      return text(RuleId.safeParse(v).success);
    case "title":
      return text(titleFits(v));
    case "case_kind":
      return caseKindWords(v);
    case "via":
    case "dimension": {
      const words: Readonly<Record<string, string>> = WORDS[kind];
      return Object.hasOwn(words, v) ? { text: words[v] as string } : undefined;
    }
  }
}

/**
 * Renders one sentence into parts: fixed text, and refs (handles, event ids) that only the surface turns into names,
 * through fenceForText or fenceForHtml with the account beside a principal. L1 never renders a name.
 */
export function renderSentence(
  id: SentenceId,
  slots: Readonly<Record<string, string | number>>,
): readonly SentencePart[] {
  const def: SentenceDef = SENTENCES[id];
  for (const k of Object.keys(slots)) if (!Object.hasOwn(def.slots, k)) throw new SentenceError(id, k);
  const filled = new Map<string, SentencePart>();
  for (const [k, kind] of Object.entries(def.slots)) {
    const v = Object.hasOwn(slots, k) ? slots[k] : undefined;
    const part = v === undefined ? undefined : fill(kind, v);
    if (part === undefined) throw new SentenceError(id, k);
    filled.set(k, part);
  }
  const out: SentencePart[] = [];
  const push = (p: SentencePart): void => {
    const last = out[out.length - 1];
    if ("text" in p && last !== undefined && "text" in last) out[out.length - 1] = { text: last.text + p.text };
    else if (!("text" in p) || p.text !== "") out.push(p);
  };
  let at = 0;
  for (const m of def.text.matchAll(/\{([a-z_]+)\}/g)) {
    push({ text: def.text.slice(at, m.index) });
    push(filled.get(m[1] as string) as SentencePart);
    at = (m.index ?? 0) + m[0].length;
  }
  push({ text: def.text.slice(at) });
  return out;
}

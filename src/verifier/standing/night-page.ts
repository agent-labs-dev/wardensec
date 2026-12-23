// Decision-only words for night watch's notification preview. The verifier's delivered mail uses ledger outcomes.
//
// Keep estate names out of the preview. Only bounded counts, fixed words, a local time and an order reference appear.

import type { HistoryEvidence } from "../../defend/creation-history-contract.js";
import { STANDING_TARGET_WORDS } from "../../defend/words.js";
import type { Target } from "./derive.js";
import type { ManagedDecision } from "./managed.js";
import type { NightDecision } from "./night-watch.js";

export const NIGHT_WATCH_CODE = "NIGHT_WATCH_FIRED";

const KIND_WORDS: Readonly<Record<Target["kind"], readonly [string, string]>> = {
  access_key: ["key", "keys"],
  user: ["user", "users"],
  role: ["role", "roles"],
  login_profile: ["console password", "console passwords"],
};
const KIND_ORDER: readonly Target["kind"][] = ["access_key", "user", "role", "login_profile"];

const SIGNAL_WORDS: Readonly<Record<string, string>> = {
  no_creation_before_24h: "a caller Warden has not seen do it before the past 24 hours",
  first_creation_30d: "a caller Warden has not seen make keys or identities in the last 30 days",
  new_network: "a principal calling from a network it never used",
  human_without_mfa: "a person signed in without MFA",
  first_night_activity_30d: "a principal that was never active at night in the last 30 days",
};
const NOT_UNUSUAL_WORDS: Readonly<Record<string, string>> = {
  automation: "the principal that made them is on the order's automation list",
  has_history: "the principal that made them has made such things before",
  history_unknown: "the history of the principal that made them could not be read",
};

const NUMBER_MAX = 999;
const n = (v: number): string => String(Math.min(Math.max(0, Math.trunc(v)), NUMBER_MAX));

function counted(targets: readonly { readonly target: Target }[]): string {
  const parts: string[] = [];
  for (const kind of KIND_ORDER) {
    const c = targets.filter((t) => t.target.kind === kind).length;
    if (c > 0) parts.push(`${n(c)} ${c === 1 ? KIND_WORDS[kind][0] : KIND_WORDS[kind][1]}`);
  }
  if (parts.length <= 1) return parts[0] ?? "nothing";
  return `${parts.slice(0, -1).join(", ")} and ${parts.at(-1)}`;
}

/** The order's code reference: `o-` and the first eight hex digits of its hash. */
export function orderRef(orderHash: string): string {
  return `o-${/^[0-9a-f]{8}/.exec(orderHash)?.[0] ?? "unknown"}`;
}

/** An act's code reference in mail: `a-` and the first eight hex digits of its id. */
export function actRef(act12: string): string {
  return `a-${/^[0-9a-f]{8}/.exec(act12)?.[0] ?? "unknown"}`;
}

/** HH:MM of an instant in a time zone; UTC when the zone cannot be read here. */
export function minuteIn(iso: string, timeZone: string): string {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return "an unknown time";
  const fmt = (tz: string) =>
    new Intl.DateTimeFormat("en-GB", { timeZone: tz, hour: "2-digit", minute: "2-digit", hourCycle: "h23" }).format(ms);
  try {
    return fmt(timeZone);
  } catch {
    return `${fmt("UTC")} UTC`;
  }
}

export interface NightPageInput {
  readonly decision: NightDecision | ManagedDecision;
  /** The order's hash, as the decision's targets carry it. */
  readonly order_hash: string;
  /** The order window's time zone; UTC for an `always` window and a managed order. */
  readonly time_zone: string;
  /** A managed order's template id (release data, never attacker-written); absent or null for night watch. */
  readonly template?: string | null;
  readonly history?: HistoryEvidence;
}

/** One page's words: its key (one firing, one page), its subject and sentences, and its counts. */
export interface NightPageWords {
  readonly key: string;
  readonly order_ref: string;
  readonly code: typeof NIGHT_WATCH_CODE;
  readonly frozen: number;
  readonly held: number;
  readonly subject: string;
  readonly sentences: readonly string[];
}

/** The words of the page for one firing, or null when the decision is no firing (ignored, or a rehearsal). */
export function nightPageWords(i: NightPageInput): NightPageWords | null {
  const d = i.decision;
  if (d.outcome === "ignore" || d.outcome === "rehearse") return null;
  const offspringFired = d.fire.filter((t) => t.role === "offspring");
  const originFired = d.fire.some((t) => t.role === "origin");
  const offspringHeld = d.held.filter((t) => t.role === "offspring");
  const originHeld = d.held.some((t) => t.role === "origin");
  const all = [...d.fire, ...d.held];
  const first = all.map((t) => t.event).sort((a, b) => (a.event_time < b.event_time ? -1 : 1))[0];
  if (first === undefined) return null;
  const made = minuteIn(first.event_time, i.time_zone);
  const c = d.creator;
  const by =
    c?.unusual === true ? (SIGNAL_WORDS[c.signals[0] ?? ""] ?? "a principal that looks unusual") : "a principal";
  const ref = orderRef(i.order_hash);
  const lower = i.template === undefined || i.template === null ? "night watch" : `standing order ${i.template}`;
  const name = `${lower.charAt(0).toUpperCase()}${lower.slice(1)}`;
  const sentences: string[] = [];
  const history = i.history;
  if (history !== undefined) {
    const g = history.generation;
    sentences.push(
      g === null ? "Generation health: no readable reference." : `Generation: ${g.number}, SHA-256 ${g.sha256}.`,
    );
  }
  if (offspringFired.length > 0) {
    sentences.push(
      `${name} requested containment of ${counted(offspringFired)} after activity by ${by} starting at ${made}.`,
    );
    if (offspringHeld.length > 0) sentences.push(`It held ${counted(offspringHeld)} more for an approver.`);
  } else if (offspringHeld.length > 0 || !originFired) {
    const what = counted(offspringHeld.length > 0 ? offspringHeld : d.held);
    sentences.push(`${name} held ${what} for an approver after activity by ${by} starting at ${made}.`);
    if (history?.reason === "seen") sentences.push("Warden saw this caller do it before the past 24 hours.");
    else if (c?.unusual === false)
      sentences.push(`It did not act because ${NOT_UNUSUAL_WORDS[c.why] ?? "of its rules"}.`);
  } else sentences.push(`${name} requested containment after activity by ${by} starting at ${made}.`);
  if (d.held.some((t) => t.hold === "protected")) sentences.push(STANDING_TARGET_WORDS);
  if (originFired) sentences.push("The order also requested containment of the caller.");
  else if (originHeld) sentences.push("The caller was held for an approver.");
  sentences.push(`Review the order in Defend. Order ${ref}, ${NIGHT_WATCH_CODE}.`);
  const subject =
    d.fire.length > 0
      ? `Warden ${lower} requested containment of ${counted(offspringFired.length > 0 ? offspringFired : d.fire)}`
      : `Warden ${lower} held ${counted(offspringHeld.length > 0 ? offspringHeld : d.held)} for you`;
  return Object.freeze({
    key: `${i.order_hash}:${first.sha256}`,
    order_ref: ref,
    code: NIGHT_WATCH_CODE,
    frozen: 0,
    held: d.held.length,
    subject,
    sentences: Object.freeze(sentences),
  });
}

// The daily letter (the assurance line).
//
// Fixed words and numbers only. Every input is a count, a closed word or seal words the caller computed; nothing an
// estate can name reaches a line. A part the sender did not read prints "not read", never a pass (proof or silence).
// Every line is at most 80 characters (mail.ts wrapWords): a long line is wrapped, not cut.
//
// The letter carries no link: the console is opened by the reader, and the gate refuses URLs.
//
// This file reaches no package.

import { dateWords } from "../../console/words/when.js";
import { type MailDraft, wrapWords } from "./mail.js";

export const KEY_CLASS_LETTER_WORDS = {
  synced: "synced passkey",
  device_bound: "device-bound passkey",
  attested_hardware: "verified hardware key",
} as const;

/** The assurance panel's one line, from the posture rows. */
export interface LetterAssurance {
  readonly keepers: number;
  /** The weakest class among the live keepers' keys. */
  readonly key_class: keyof typeof KEY_CLASS_LETTER_WORDS;
  /** Null when no run has read whether the organisation guard binds the account: the line says so. */
  readonly organisation_guard: boolean | null;
  /** The day the posture was signed, YYYY-MM-DD. */
  readonly signed_on: string;
}

export interface LetterInput {
  readonly runs: { readonly full_complete: number; readonly log_complete: number; readonly failed: number } | null;
  readonly findings: {
    readonly new: number;
    readonly changed: number;
    readonly resolved: number;
    readonly open_critical: number;
    readonly open_high: number;
  } | null;
  readonly unread_scopes: number | null;
  /** The newest head of each chain: its count and six seal words. */
  readonly chain: {
    readonly full: { readonly count: number; readonly seal: string } | null;
    readonly log: { readonly count: number; readonly seal: string } | null;
  };
  /** Records that landed in the day, by kind words, and how many keepers signed them. */
  readonly authority: { readonly landed: number; readonly kinds: readonly string[]; readonly keepers: number } | null;
  /** The license lines (src/notify/license.ts), already fixed words; [] when the license is valid. */
  readonly license: readonly string[];
  /** The schedule's pause lines (src/run/schedule.ts pauseLines) over the letter's day; absent or [] for none. */
  readonly pause?: readonly string[];
  readonly delivery: {
    readonly email_sent: number;
    readonly webhook_accepted: number;
    readonly webhook_sent: number;
  } | null;
  readonly assurance: LetterAssurance | null;
}

// Nine digits at most per number: twelve in a row is what every gate reads as an account number.
const NUMBER_MAX = 999_999_999;
const n = (v: number): string => String(Math.min(Math.max(0, Math.trunc(v)), NUMBER_MAX));
const plural = (v: number, one: string, many: string): string => `${n(v)} ${v === 1 ? one : many}`;

export function letterSubject(i: LetterInput): string {
  const f = i.findings;
  return f === null
    ? "Daily report: findings not read"
    : `Daily report: ${plural(f.new, "new finding", "new findings")}, ${n(f.open_critical)} critical open`;
}

/** The organization policy line; null when no run read whether it binds the account (the letter says "Not read"). */
export function organisationLine(a: LetterAssurance): string | null {
  if (a.organisation_guard === null) return null;
  return a.organisation_guard ? "Organization policy: on." : "Organization policy: none.";
}

/** The approvers line: "Approvers: 1, synced passkey, as signed on 27 Nov 2026." The organization policy is apart. */
export function assuranceLine(a: LetterAssurance | null): string {
  if (a === null) return "Approvers: not read.";
  return `Approvers: ${n(a.keepers)}, ${KEY_CLASS_LETTER_WORDS[a.key_class]}, as signed on ${dateWords(Date.parse(a.signed_on))}.`;
}

export function letterDraft(i: LetterInput): MailDraft {
  const out: string[] = wrapWords("Daily report for the last 24 hours. Review it on the Runs page of your console.");
  const add = (text: string) => out.push(...wrapWords(text));
  // What was not read is said once, on one line at the end, never as a line per part.
  const unread: string[] = [];
  const r = i.runs;
  if (r === null) unread.push("runs");
  else {
    const complete = [
      ...(r.full_complete > 0 ? [plural(r.full_complete, "Full scan", "Full scans")] : []),
      ...(r.log_complete > 0 ? [plural(r.log_complete, "Change check", "Change checks")] : []),
    ];
    add(
      `Runs: ${complete.length === 0 ? "none" : complete.join(" and ")} complete${r.failed > 0 ? `, ${n(r.failed)} failed` : ""}.`,
    );
  }
  const f = i.findings;
  if (f === null) unread.push("findings");
  else {
    add(
      `Findings: ${n(f.new)} new, ${n(f.changed)} changed, ${n(f.resolved)} fixed. Open: ${n(f.open_critical)} critical, ${n(f.open_high)} high.`,
    );
    add("Counts cover the report day. Open Runs for the scans and Findings for resource details.");
  }
  if (i.unread_scopes === null) unread.push("coverage");
  else if (i.unread_scopes > 0)
    add(
      `Not read in yesterday's scans: ${plural(i.unread_scopes, "scope", "scopes")}. The Coverage page lists ${i.unread_scopes === 1 ? "it" : "them"}.`,
    );
  const heads = [
    ...(i.chain.full === null ? [] : [`full #${n(i.chain.full.count)} ${i.chain.full.seal}`]),
    ...(i.chain.log === null ? [] : [`log #${n(i.chain.log.count)} ${i.chain.log.seal}`]),
  ];
  if (heads.length === 0) unread.push("run chain");
  else add(`Chain: ${heads.join("; ")}.`);
  const a = i.authority;
  if (a === null) unread.push("ledger");
  else if (a.landed > 0)
    add(
      `Signed records: ${n(a.landed)} new (${a.kinds.join(", ")}), by ${plural(a.keepers, "approver", "approvers")}.`,
    );
  for (const l of i.license) add(l);
  for (const l of i.pause ?? []) add(l);
  const d = i.delivery;
  if (d !== null)
    add(
      `Yesterday AWS accepted ${plural(d.email_sent, "mail", "mails")}; ${n(d.webhook_accepted)} of ${n(d.webhook_sent)} webhooks were accepted.`,
    );
  if (i.assurance === null) unread.push("approvers");
  else {
    add(assuranceLine(i.assurance));
    const guard = organisationLine(i.assurance);
    if (guard === null) unread.push("organization policy");
    else add(guard);
  }
  if (unread.length > 0) add(`Not read: ${unread.join(", ")}.`);
  return { subject: letterSubject(i), lines: out };
}

/**
 * Whether this cycle sends the letter: the first one at or after 07:00 local time. `offsetMinutes` is the install's
 * offset from UTC; `previousMs` the previous cycle's start (null when there was none).
 */
export function letterDue(nowMs: number, previousMs: number | null, offsetMinutes: number): boolean {
  const DAY = 86_400_000;
  const local = nowMs + offsetMinutes * 60_000;
  const seven = Math.floor(local / DAY) * DAY + 7 * 3_600_000;
  if (local < seven) return false;
  return previousMs === null || previousMs + offsetMinutes * 60_000 < seven;
}

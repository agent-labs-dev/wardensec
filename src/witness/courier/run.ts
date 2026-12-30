// What one run sends ("Gate" and "Sending").
//
// Per run: one webhook message per report target, and run mail only when the run has something new and severe or did
// not complete:
//   - a finding first raised (NEW, BASELINE or REOPENED) at HIGH or CRITICAL;
//   - a self code first raised at HIGH or above;
//   - state other than COMPLETE. A run that is incomplete only for reads the run before it also missed is quiet, once
//     that has been mailed: again on a new gap or a worse state, once a day while it lasts, and once when it ends.
// Alarm mail and authority notices are their own mails. Every mail passes the gate the caller hands in
// (src/notify/deliver.ts gateMail); a refused mail is replaced by a fixed withheld mail, never by silence.
//
// The scanner's push step is the sender. It publishes mail to the account's notice topic (wardensec-notice), whose
// subscribers are the install's NoticeEmail and any keeper address subscribed to it.
//
// Every delivery leaves one statement whose `channel_kind` and `outcome` are closed words.
//
// No mail line carries a run id: a ULID can hold twelve digits in a row, which every gate reads as an account number
// and would withhold. A run is named by its profile and its finish time, and every number is capped at nine digits.
//
// This file reaches no package.

import { runStateWord } from "../../console/words/status.js";
import { dateTimeWords } from "../../console/words/when.js";
import { SCAN_KIND_WORDS } from "../../model/scanner-words.js";
import { type FramedMail, MAIL_LINE_MAX_CHARS, type MailDraft, mailText, wrapWords } from "./mail.js";
import { type DeliverWebhookDeps, deliverWebhook, newDeliveryId, type WebhookTarget } from "./webhook.js";

export const DELIVERY_CHANNEL_KINDS = ["email", "webhook"] as const;
export type DeliveryChannelKind = (typeof DELIVERY_CHANNEL_KINDS)[number];
export const DELIVERY_OUTCOMES = ["delivered", "failed", "refused", "skipped"] as const;
export type DeliveryOutcomeWord = (typeof DELIVERY_OUTCOMES)[number];
export const MESSAGE_KINDS = ["run", "letter", "alarm", "notice", "confirm"] as const;
export type MessageKind = (typeof MESSAGE_KINDS)[number];
// Why a delivery did not land, in closed words: the gate withheld it (and the withheld mail was sent in its place), the
// URL or address rule refused the target, the name did not resolve, the network or the status failed, a redirect was
// offered, the topic refused the publish, or the sender has no topic. A signed channel whose address the push step
// does not hold (no proved secret.stage reached its Secret) received nothing, and says so.
export const DELIVERY_REASONS = [
  "withheld",
  "url",
  "address",
  "resolve",
  "network",
  "status",
  "redirect",
  "publish",
  "no_topic",
  "confirmation_pending",
  "unstaged",
] as const;
// Attempts distinguish a refused tunnel from a receiver status. History keeps the existing refused/status pair.
export const DELIVERY_ATTEMPT_REASONS = [...DELIVERY_REASONS, "proxy_refused"] as const;
export type DeliveryReason = (typeof DELIVERY_ATTEMPT_REASONS)[number];

/** One delivery's record. Closed words and numbers only: no address, no URL, no body. */
export interface DeliveryStatement {
  readonly v: 1;
  readonly delivery_id: string;
  readonly channel_kind: DeliveryChannelKind;
  readonly outcome: DeliveryOutcomeWord;
  readonly message: MessageKind;
  readonly attempts: number;
  /** The gate refused the body and the fixed withheld message went in its place. */
  readonly withheld: boolean;
  readonly reason?: DeliveryReason;
  readonly target_id?: string;
}

// ---------------------------------------------------------------------------------------------------------------
// The triggers

export type Band = "info" | "low" | "medium" | "high" | "critical";
const SEVERE: ReadonlySet<string> = new Set(["high", "critical"]);
const FIRST_RAISED: ReadonlySet<string> = new Set(["NEW", "BASELINE", "REOPENED"]);

/** A finding as the trigger reads it: its state, its assigned band and, for a self finding, its code. */
export interface TriggerFinding {
  readonly state: string;
  readonly severity: string;
  readonly self_code: string | null;
  // An open finding this run graded above what the last one did: told like one first raised at that band.
  readonly rose?: true;
}

/** Whether a finding is news to its reader: first raised, or back, or graded higher than before. */
export const isRaised = (f: TriggerFinding): boolean => FIRST_RAISED.has(f.state) || f.rose === true;

export const RUN_MAIL_REASONS = ["incomplete", "severe", "self"] as const;
export type RunMailReason = (typeof RUN_MAIL_REASONS)[number];

/** Why this run sends mail; none means it sends none (the webhook still goes). */
export function runMailReasons(state: string, findings: readonly TriggerFinding[]): RunMailReason[] {
  const out: RunMailReason[] = [];
  if (state !== "COMPLETE") out.push("incomplete");
  const raised = findings.filter((f) => isRaised(f) && SEVERE.has(f.severity));
  if (raised.some((f) => f.self_code === null)) out.push("severe");
  if (raised.some((f) => f.self_code !== null)) out.push("self");
  return out;
}

/** What the mail trigger remembers of the profile's previous run, from its sealed record. */
export interface PriorRun {
  readonly state: string;
  readonly finished: string;
  /** Every read it missed, one key each; null when its record of them was not read. */
  readonly gaps: ReadonlySet<string> | null;
}

/** The previous mails to the notice topic, from the delivery book. */
export interface MailMemory {
  readonly history: readonly { readonly at: string; readonly message: string; readonly outcome: string }[];
  /** A run mail that could not go yet and will be sent again. */
  readonly waiting: boolean;
}

const TOLD_FOR_MS = 24 * 3_600_000;
// The day a run belongs to, counted from 07:00 UTC.
const mailDay = (ms: number): number => Math.floor((ms - 7 * 3_600_000) / TOLD_FOR_MS);
// Counts every run mail of the last day, as the history does not tell a recovery from the rest. An outage that changes a
// few times and lasts overnight stays under it, so its end is still said. The history holds the last eight mails.
const RECOVERY_MAIL_MAX = 6;

// A refused run mail was replaced by the fixed withheld mail, which says to read the run on the console.
const runMailsSince = (m: MailMemory, sinceMs: number): number =>
  m.history.filter(
    (h) => h.message === "run" && (h.outcome === "delivered" || h.outcome === "refused") && Date.parse(h.at) >= sinceMs,
  ).length;

/**
 * Whether an incomplete run says nothing new: the same state as the run before it, no missed read that run did not also
 * miss, and a run mail in the last day or one waiting to go. The first run after each 07:00 UTC says it again, and so
 * does every run whose cause is not a missed read, or whose predecessor's reads are not known.
 */
export function repeatsKnownGap(
  now: { readonly state: string; readonly finished: string; readonly gaps: ReadonlySet<string> },
  prior: PriorRun | null,
  mails: MailMemory,
): boolean {
  if (now.state === "COMPLETE" || prior === null || prior.gaps === null || prior.state !== now.state) return false;
  if (now.gaps.size === 0) return false;
  for (const gap of now.gaps) if (!prior.gaps.has(gap)) return false;
  const at = Date.parse(now.finished);
  if (mailDay(at) > mailDay(Date.parse(prior.finished))) return false;
  return mails.waiting || runMailsSince(mails, at - TOLD_FOR_MS) > 0;
}

/**
 * Whether a complete run should say that the profile is whole again: the run before it was incomplete and that was
 * mailed. A profile that keeps failing and recovering stops saying so once a day has held `RECOVERY_MAIL_MAX` run mails.
 */
export function recoversKnownGap(
  now: { readonly state: string; readonly finished: string },
  prior: PriorRun | null,
  mails: MailMemory,
): boolean {
  if (now.state !== "COMPLETE" || prior === null || prior.state === "COMPLETE") return false;
  const told = runMailsSince(mails, Date.parse(now.finished) - TOLD_FOR_MS);
  return (told > 0 || mails.waiting) && told < RECOVERY_MAIL_MAX;
}

// ---------------------------------------------------------------------------------------------------------------
// The builders

const NUMBER_MAX = 999_999_999;
const num = (v: number): string => String(Math.min(Math.max(0, Math.trunc(v)), NUMBER_MAX));
const plural = (v: number, one: string, many: string): string => `${num(v)} ${v === 1 ? one : many}`;
const ASCII = (s: string): string =>
  s
    .replace(/[^\x20-\x7e]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
const SUBJECT_MAX = 99;
const subjectOf = (s: string): string => {
  const a = ASCII(s);
  return a.length <= SUBJECT_MAX ? a : `${a.slice(0, SUBJECT_MAX - 3).trimEnd()}...`;
};
export interface RunCounts {
  readonly new: number;
  readonly changed: number;
  readonly resolved: number;
  readonly reopened: number;
  readonly open_critical: number;
  readonly open_high: number;
}

/** An alarm as the mail names it: a self code, its band and its fixed title. */
export interface MailAlarm {
  readonly code: string;
  readonly band: string;
  readonly title: string;
}

const CODE = /^[A-Z][A-Z0-9_]{1,63}$/;
const BAND = /^(?:info|low|medium|high|critical)$/;
const TITLE = /^[\x20\x21\x23-\x5b\x5d-\x7e]{1,160}$/;

const ALARM_WORDS: Readonly<Partial<Record<string, string>>> = Object.freeze({
  EVENT_READ_FLOODED: "Too many events of one kind to read them all",
  DEADMAN_UNSUBSCRIBED: "No confirmed recipient for the silence alarm",
  RUN_STOPPED: "A run stopped early",
});

/** Each alarm ends with the code. Keep its sentence within the mail gate's line limit. */
export function alarmLines(alarms: readonly MailAlarm[]): string[] {
  return alarms
    .filter((a) => CODE.test(a.code) && BAND.test(a.band) && TITLE.test(a.title))
    .flatMap((a) => {
      const title = (ALARM_WORDS[a.code] ?? a.title).replace(/[.!?]+$/, "");
      const detail = `${title}. (${a.band}, ${a.code})`;
      return detail.length <= MAIL_LINE_MAX_CHARS
        ? [detail]
        : [...wrapWords(`${title}.`), `Code: ${a.band}, ${a.code}`];
    });
}

export interface RunMailInput {
  readonly profile: "full" | "log";
  readonly state: string;
  readonly finished: string;
  readonly counts: RunCounts;
  readonly reasons: readonly RunMailReason[];
  /** Self codes first raised at HIGH or above in this run. */
  readonly alarms: readonly MailAlarm[];
  /** The license lines (src/notify/license.ts). */
  readonly license: readonly string[];
  /** The schedule's pause lines (src/run/schedule.ts pauseLines); absent or [] for none. */
  readonly pause?: readonly string[];
  /** Gap sentence when the hourly change-check read failed; prevents presenting full-scan counts as current. */
  readonly hourlyFailure?: string;
}

export function runMailDraft(i: RunMailInput): MailDraft {
  const c = i.counts;
  const state = runStateWord(i.state) ?? "state unknown";
  const run = i.profile === "log" ? SCAN_KIND_WORDS.change : SCAN_KIND_WORDS.full;
  const action = i.reasons.includes("incomplete")
    ? "In Runs, open this scan for the findings and the reads that did not finish."
    : "In Runs, open this scan to match these counts. Open Findings for resource names and evidence.";
  const open =
    i.hourlyFailure === undefined
      ? `Open: ${num(c.open_critical)} critical, ${num(c.open_high)} high.`
      : `Last full scan open: ${num(c.open_critical)} critical, ${num(c.open_high)} high (not current).`;
  const lines = [
    `${run} ${state}, ${dateTimeWords(Date.parse(i.finished))}.`,
    action,
    `Findings counted by this scan: ${num(c.new)} new, ${num(c.changed)} changed, ${num(c.resolved)} fixed${c.reopened > 0 ? `, ${num(c.reopened)} reopened` : ""}. ${open}`,
    ...(i.hourlyFailure === undefined ? [] : wrapWords(i.hourlyFailure)),
    ...alarmLines(i.alarms),
    ...i.license.flatMap((l) => wrapWords(l)),
    ...(i.pause ?? []).flatMap((l) => wrapWords(l)),
  ];
  const openSubject =
    i.hourlyFailure === undefined
      ? `${num(c.open_critical)} critical open`
      : `${num(c.open_critical)} critical at last full scan`;
  return {
    subject: subjectOf(`${run} ${state}: ${plural(c.new, "new finding", "new findings")}, ${openSubject}`),
    lines: lines.flatMap((line) => wrapWords(line)),
  };
}

/** The one mail that ends a run of incomplete checks. */
export function recoveryMailDraft(profile: "full" | "log", finished: string): MailDraft {
  const run = profile === "log" ? SCAN_KIND_WORDS.change : SCAN_KIND_WORDS.full;
  return {
    subject: subjectOf(`${run} complete again`),
    lines: [
      `${run} complete, ${dateTimeWords(Date.parse(finished))}.`,
      "The one before it did not complete. This one did.",
      "In Runs, open this scan for its findings.",
    ].flatMap((line) => wrapWords(line)),
  };
}

const ALARM_EVENT_WORDS = Object.freeze({ opened: "opened", repeated: "still open", cleared: "cleared" });

/** An alarm mail: one or more self codes, raised outside a run's own report. Plain words first, the code after. */
export function alarmMailDraft(alarms: readonly MailAlarm[], event: "opened" | "repeated" | "cleared"): MailDraft {
  const shown = alarms.filter((a) => CODE.test(a.code) && BAND.test(a.band) && TITLE.test(a.title));
  const first = shown[0];
  const head = first === undefined ? "Warden alarm" : (ALARM_WORDS[first.code] ?? first.title).replace(/[.!?]+$/, "");
  const more = shown.length > 1 ? `, and ${num(shown.length - 1)} more` : "";
  const what = `${shown.length > 1 ? "Alarms" : "Alarm"} ${ALARM_EVENT_WORDS[event]}`;
  return {
    subject: subjectOf(`${what}: ${head}${more}`),
    lines: [
      `${what}. Read ${shown.length > 1 ? "them" : "it"} on the Health page of your console.`,
      ...alarmLines(shown),
    ],
  };
}

/** A landed authority record as a notice names it: closed words from the fold. */
export interface NoticeRecord {
  readonly seq: number;
  readonly kind: string;
  readonly cls: string;
  readonly keepers: number;
  readonly solo: boolean;
  readonly status: string;
}

const WORDISH = /^[a-z][a-z0-9_.-]{0,47}$/;

/** The authority notice: every record the fold applied since the previous run (the launch release's sender). */
export function noticeDraft(records: readonly NoticeRecord[]): MailDraft {
  const ok = records.filter((r) => WORDISH.test(r.kind) && WORDISH.test(r.cls) && WORDISH.test(r.status));
  const what = plural(ok.length, "new signed record", "new signed records");
  const lines = [
    `${what}. Read ${ok.length === 1 ? "it" : "them"} on the Ledger page of your console.`,
    ...(ok.some((r) => r.status === "locked") ? ["Cancel any unexpected locked record there."] : []),
    ...ok.map((r) => `Record #${num(r.seq)}, signed by ${plural(r.keepers, "approver", "approvers")}: ${r.status}.`),
  ];
  return { subject: subjectOf(what), lines: lines.flatMap((l) => wrapWords(l)) };
}

/** The fixed mail sent in place of a withheld one. It names the kind, the finish time and the first bare code. */
export function withheldDraft(kind: MessageKind, finished: string | null, code: string): MailDraft {
  const what = kind === "run" ? "run report" : `${kind} mail`;
  const which =
    kind === "run" && finished !== null
      ? `the report of the run that finished ${dateTimeWords(Date.parse(finished))}`
      : `a ${what}`;
  return {
    subject: subjectOf(`A ${what} was held back`),
    lines: wrapWords(`Warden held back ${which}: it failed a mail safety check (${code}). Read it on your console.`),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Sending

/** The gate's verdict on a framed mail (src/notify/deliver.ts gateMail). */
export type MailGateVerdict =
  | { readonly ok: true; readonly mail: FramedMail }
  | { readonly ok: false; readonly codes: readonly string[] };

export interface MailSendDeps {
  /** Frames a draft (mail.ts frameMail with the install seal). */
  readonly frame: (d: MailDraft) => FramedMail;
  readonly gate: (m: FramedMail, kind: MessageKind) => MailGateVerdict;
  /** Publishes to the notice topic; null when the sender has none. */
  readonly publish: ((subject: string, message: string) => Promise<void>) | null;
  readonly hold?: (subject: string, message: string) => Promise<boolean>;
  readonly newId?: () => string;
}

const BARE_CODE = /^(?:G[0-9]{1,2}:)?[A-Z][A-Z0-9_]{1,47}$/;
const bareCode = (codes: readonly string[]): string => {
  const first = (codes[0] ?? "").split(" ", 1)[0] ?? "";
  return BARE_CODE.test(first) ? first : "UNKNOWN";
};

/** Gate, then publish. A refused mail is replaced by the withheld mail, which is gated the same way. */
export async function sendMail(
  draft: MailDraft,
  kind: MessageKind,
  finished: string | null,
  deps: MailSendDeps,
): Promise<DeliveryStatement> {
  const delivery_id = (deps.newId ?? newDeliveryId)();
  const base = { v: 1 as const, delivery_id, channel_kind: "email" as const, message: kind };
  if (deps.publish === null) return { ...base, outcome: "skipped", attempts: 0, withheld: false, reason: "no_topic" };
  let verdict = deps.gate(deps.frame(draft), kind);
  let withheld = false;
  if (!verdict.ok) {
    withheld = true;
    verdict = deps.gate(deps.frame(withheldDraft(kind, finished, bareCode(verdict.codes))), kind);
    // The withheld mail is fixed words; a gate that refuses it too has nothing left to send.
    if (!verdict.ok) return { ...base, outcome: "refused", attempts: 0, withheld: true, reason: "withheld" };
  }
  const { subject } = verdict.mail;
  const message = mailText(verdict.mail);
  try {
    if (await deps.hold?.(subject, message))
      return { ...base, outcome: "skipped", attempts: 0, withheld, reason: "confirmation_pending" };
  } catch {
    // The caller could not save this mail. A regular retry would store its body in the retained delivery book.
    return { ...base, outcome: "failed", attempts: 0, withheld, reason: "confirmation_pending" };
  }
  try {
    await deps.publish(subject, message);
  } catch {
    return { ...base, outcome: "failed", attempts: 1, withheld, reason: "publish" };
  }
  return withheld
    ? { ...base, outcome: "refused", attempts: 1, withheld: true, reason: "withheld" }
    : { ...base, outcome: "delivered", attempts: 1, withheld: false };
}

/** One webhook message to every report target. A withheld body is a refusal whose withheld text was sent. */
export async function sendWebhooks(
  targets: readonly WebhookTarget[],
  body: unknown,
  kind: MessageKind,
  deps: DeliverWebhookDeps & { readonly newId?: () => string },
): Promise<DeliveryStatement[]> {
  const out: DeliveryStatement[] = [];
  for (const target of targets) {
    const delivery_id = (deps.newId ?? newDeliveryId)();
    const d = await deliverWebhook({ target, body, delivery_id }, deps);
    const base = {
      v: 1 as const,
      delivery_id,
      channel_kind: "webhook" as const,
      message: kind,
      target_id: target.target_id,
    };
    if (d.status !== "delivered")
      out.push({ ...base, outcome: d.status, attempts: d.attempts, withheld: d.withheld, reason: d.reason });
    else if (d.withheld)
      out.push({ ...base, outcome: "refused", attempts: d.attempts, withheld: true, reason: "withheld" });
    else out.push({ ...base, outcome: "delivered", attempts: d.attempts, withheld: false });
  }
  return out;
}

/** The round's tally, for the run's log line: counts per channel kind and outcome. */
export function deliveryTally(
  statements: readonly DeliveryStatement[],
): Record<DeliveryChannelKind, Record<DeliveryOutcomeWord, number>> {
  const zero = (): Record<DeliveryOutcomeWord, number> => ({ delivered: 0, failed: 0, refused: 0, skipped: 0 });
  const out = { email: zero(), webhook: zero() };
  for (const s of statements) out[s.channel_kind][s.outcome] += 1;
  return out;
}

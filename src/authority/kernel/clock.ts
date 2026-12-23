// Time, read in the safe direction.
//
// The kernel never reads a clock. Trusted time (src/time/trusted.ts) hands every fold a `Now {early, late}`: `early`
// is at or before true time and `late` at or after it. One forged source, a node clock or a `Date` header, can move
// only one of them. So every time comparison the kernel makes is tagged with the question it answers, and the
// question, not the caller, picks the reading:
//
// - power begins late: a lock matures, a `not_before` passes, a license starts, on `early`;
// - quiet and power end early: a quieting record, a standing order, a pending record, an invite or a Defend act box
//   ends on `late`;
// - restraint lasts: a freeze lapses, a countermand window closes, on `early`;
// - a clock forged forward cannot expire the license: expiry is on `early`;
// - whether a record is inside its window is not a clock question at all. S3 sets `LastModified`; see checkWindow in
//   body.ts.
//
// A forger can therefore only delay power and shorten quiet, which is the loud direction. When the two readings would
// answer one question differently, the fold raises CLOCK_SKEW_DECISIVE naming that question; askClock collects them.
//
// This file also reads and writes the one time format the body header allows: RFC 3339 in UTC, whole seconds,
// `YYYY-MM-DDTHH:MM:SSZ`. It does its own calendar arithmetic, so no platform date parser decides what a signed time
// means.
//
// This file imports nothing: the kernel's purity rules allow sibling files and node:crypto only.

// Two readings of now, in epoch milliseconds, whole seconds, `early <= late`. The same shape src/time/trusted.ts
// exports; the kernel keeps its own copy of the type so it imports nothing outside itself. clock.test.ts holds the
// two types equal.
export interface Now {
  readonly early: number;
  readonly late: number;
}

export type Reading = "early" | "late" | "last_modified";

// THE INSTANT A JUDGEMENT IS MADE AT, WHEN IT IS NOT A WHOLE `Now`. A license is valid or expired at one instant, and
// that instant must be one a forged node clock cannot move forward: a record's S3 LastModified, which AWS set, or the
// early reading of a Now. A plain number says neither, so `verifyLicense(text, keys, Date.now())` would type-check.
// This brand makes the caller say where the instant came from, through one of the two constructors below, and
// src/authority/kernel/purity.test.ts refuses an exported kernel function that takes the instant it judges at as a
// plain number. It is a type only: at run time it is the same number.
declare const AWS_INSTANT: unique symbol;
export type AwsInstant = number & { readonly [AWS_INSTANT]: true };

// A record's S3 LastModified, epoch milliseconds, as the reader took it from the response.
export function fromLastModified(ms: number): AwsInstant {
  if (!Number.isSafeInteger(ms) || ms < 0) throw new RangeError("a LastModified is a whole number of milliseconds");
  return ms as AwsInstant;
}

// The early reading of a Now: the instant every "power begins late" and "cannot be expired forward" question reads.
export function earlyOf(now: Now): AwsInstant {
  if (!isNow(now)) throw new RangeError("not a well-formed Now");
  return now.early as AwsInstant;
}

interface QuestionRow<R extends Reading> {
  readonly reading: R;
  readonly why: string;
}

function row<R extends Reading>(reading: R, why: string): QuestionRow<R> {
  return Object.freeze({ reading, why });
}

const BEGINS = "power begins late";
const ENDS = "quiet and power end early";
const LASTS = "restraint lasts";

// The question table. Each comparison in the kernel names one of these. The order is the order decisive questions
// are reported in.
export const CLOCK_QUESTIONS = Object.freeze({
  lock_matured: row("early", BEGINS),
  not_before_passed: row("early", BEGINS),
  license_started: row("early", BEGINS),
  quiet_ended: row("late", ENDS),
  order_ended: row("late", ENDS),
  pending_ended: row("late", ENDS),
  invite_ended: row("late", ENDS),
  defend_box_ended: row("late", ENDS),
  freeze_lapsed: row("early", LASTS),
  countermand_window_closed: row("early", LASTS),
  license_expired: row("early", "a clock forged forward cannot expire it"),
  record_in_window: row("last_modified", "set by AWS, not by any clock in the folder"),
});

export type ClockQuestion = keyof typeof CLOCK_QUESTIONS;

// The questions a `Now` can answer: every one but the window, which only S3 `LastModified` answers.
export type NowQuestion = {
  [Q in ClockQuestion]: (typeof CLOCK_QUESTIONS)[Q]["reading"] extends "last_modified" ? never : Q;
}[ClockQuestion];

const QUESTION_ORDER: readonly ClockQuestion[] = Object.freeze(Object.keys(CLOCK_QUESTIONS) as ClockQuestion[]);

export function readingFor(question: ClockQuestion): Reading {
  return CLOCK_QUESTIONS[question].reading;
}

// The latest time the header format can hold: 9999-12-31T23:59:59Z.
export const MAX_UTC_MS = 253_402_300_799_000;

function isUtcMs(n: unknown): n is number {
  return typeof n === "number" && Number.isSafeInteger(n) && n >= 0 && n <= MAX_UTC_MS && n % 1000 === 0;
}

// True for a well-formed `Now`: two whole-second times from 1970 to 9999 with `early <= late`.
export function isNow(v: unknown): v is Now {
  if (typeof v !== "object" || v === null) return false;
  const { early, late } = v as { early?: unknown; late?: unknown };
  return isUtcMs(early) && isUtcMs(late) && early <= late;
}

function nowQuestion(question: unknown): NowQuestion {
  if (typeof question !== "string" || !Object.hasOwn(CLOCK_QUESTIONS, question)) {
    throw new RangeError("not a clock question");
  }
  const q = question as ClockQuestion;
  if (CLOCK_QUESTIONS[q].reading === "last_modified") {
    throw new RangeError("this question is answered by S3 LastModified, not by Now");
  }
  return q as NowQuestion;
}

export interface Answer {
  // The answer, from the reading the question names.
  readonly passed: boolean;
  // The other reading would have answered differently.
  readonly decisive: boolean;
}

// "Has the time `atMs` passed?", answered for one tagged question. The boundary counts as passed: a lock whose
// `effective_at + 300 s` equals `now.early` has matured. A malformed `now`, question or time is a caller's mistake
// and throws; the kernel never guesses a time.
export function hasPassed(now: Now, question: NowQuestion, atMs: number): Answer {
  const q = nowQuestion(question);
  if (!isNow(now)) throw new RangeError("not a well-formed Now");
  if (!Number.isSafeInteger(atMs)) throw new RangeError("a time must be a whole number of milliseconds");
  const byEarly = now.early >= atMs;
  const byLate = now.late >= atMs;
  return { passed: CLOCK_QUESTIONS[q].reading === "early" ? byEarly : byLate, decisive: byEarly !== byLate };
}

export interface ClockAsk {
  passed(question: NowQuestion, atMs: number): boolean;
  // Every question that has been decisive so far, once each, in table order.
  decisive(): readonly NowQuestion[];
}

// One fold's view of time: answers questions against one `now` and remembers which were decisive, so the fold can
// raise CLOCK_SKEW_DECISIVE naming them.
export function askClock(now: Now): ClockAsk {
  if (!isNow(now)) throw new RangeError("not a well-formed Now");
  const fixed: Now = Object.freeze({ early: now.early, late: now.late });
  const seen = new Set<ClockQuestion>();
  return Object.freeze({
    passed(question: NowQuestion, atMs: number): boolean {
      const a = hasPassed(fixed, question, atMs);
      if (a.decisive) seen.add(question);
      return a.passed;
    },
    decisive(): readonly NowQuestion[] {
      return QUESTION_ORDER.filter((q): q is NowQuestion => seen.has(q));
    },
  });
}

// ---------------------------------------------------------------------------------------------------------------
// RFC 3339 UTC, whole seconds. Days are counted with the civil-calendar algorithm (proleptic Gregorian), so the
// result does not depend on any platform parser.

const UTC_SECONDS = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z$/;
const DAY_MS = 86_400_000;

function isLeap(y: number): boolean {
  return (y % 4 === 0 && y % 100 !== 0) || y % 400 === 0;
}

function daysInMonth(y: number, m: number): number {
  if (m === 2) return isLeap(y) ? 29 : 28;
  return m === 4 || m === 6 || m === 9 || m === 11 ? 30 : 31;
}

// Days from 1970-01-01 to the date, for years 0 and later.
function daysFromCivil(year: number, m: number, d: number): number {
  const y = m <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * (m > 2 ? m - 3 : m + 9) + 2) / 5) + d - 1;
  const doe = yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy;
  return era * 146_097 + doe - 719_468;
}

function civilFromDays(days: number): { y: number; m: number; d: number } {
  const z = days + 719_468;
  const era = Math.floor(z / 146_097);
  const doe = z - era * 146_097;
  const yoe = Math.floor((doe - Math.floor(doe / 1460) + Math.floor(doe / 36_524) - Math.floor(doe / 146_096)) / 365);
  const doy = doe - (365 * yoe + Math.floor(yoe / 4) - Math.floor(yoe / 100));
  const mp = Math.floor((5 * doy + 2) / 153);
  const d = doy - Math.floor((153 * mp + 2) / 5) + 1;
  const m = mp < 10 ? mp + 3 : mp - 9;
  return { y: yoe + era * 400 + (m <= 2 ? 1 : 0), m, d };
}

// A UTC calendar time as epoch milliseconds, or null when a field is out of range: a month outside 1 to 12, a day the
// month does not have, an hour past 23, a minute or second past 59 (so no leap second). Years 0 to 9999. This is the
// kernel's one calendar: the license, the certificate and the header parsers all read through it, so no platform
// date code, which other code in the process could replace, decides what a signed time means.
export function civilUtcMs(
  year: number,
  month: number,
  day: number,
  hour: number,
  minute: number,
  second: number,
): number | null {
  for (const n of [year, month, day, hour, minute, second]) if (!Number.isSafeInteger(n) || n < 0) return null;
  if (year > 9999 || month < 1 || month > 12 || day < 1 || day > daysInMonth(year, month)) return null;
  if (hour > 23 || minute > 59 || second > 59) return null;
  return daysFromCivil(year, month, day) * DAY_MS + ((hour * 60 + minute) * 60 + second) * 1000;
}

// `YYYY-MM-DDTHH:MM:SSZ` as epoch milliseconds, or null for anything else: another offset, a fraction, lower case, a
// day the month does not have, a leap second, a time before 1970.
export function parseUtcSeconds(text: string): number | null {
  if (typeof text !== "string") return null;
  const m = UTC_SECONDS.exec(text);
  if (m === null) return null;
  const part = (i: number): number => Number(m[i]);
  const [year, month, day, hour, minute, second] = [part(1), part(2), part(3), part(4), part(5), part(6)];
  if (year < 1970) return null;
  return civilUtcMs(year, month, day, hour, minute, second);
}

function pad(n: number, width: number): string {
  return String(n).padStart(width, "0");
}

// The header form of a whole-second time from 1970 to 9999. Anything else throws.
export function formatUtcSeconds(ms: number): string {
  if (!isUtcMs(ms)) throw new RangeError("a header time is a whole second from 1970 to 9999");
  const days = Math.floor(ms / DAY_MS);
  const secs = (ms - days * DAY_MS) / 1000;
  const { y, m, d } = civilFromDays(days);
  const hh = Math.floor(secs / 3600);
  const mm = Math.floor((secs % 3600) / 60);
  const ss = secs % 60;
  return `${pad(y, 4)}-${pad(m, 2)}-${pad(d, 2)}T${pad(hh, 2)}:${pad(mm, 2)}:${pad(ss, 2)}Z`;
}

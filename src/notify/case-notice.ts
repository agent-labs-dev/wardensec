// Immediate case notices for Under attack and Blinded states.

import { z } from "zod";
import type { CaseResponseFacts } from "../console/model/case-response.js";
import { responseSummary } from "../console/words/response-summary.js";
import { dateTimeWords } from "../console/words/when.js";
import type { Actor } from "../intel/actor.js";
import type { CaseNotice, CaseRecord } from "../run/steps/common.js";
import { type MailDraft, wrapWords } from "../witness/courier/mail.js";
import { CASE_WORDS, OPEN_CASES } from "./words.js";

export const CASE_NOTICE_MAX = 10;
const NUMBER_MAX = 999_999_999;
const SUBJECT_MAX = 99;

const num = (v: number): string => String(Math.min(Math.max(0, Math.trunc(v)), NUMBER_MAX));
const plural = (n: number, one: string, many: string): string => `${num(n)} ${n === 1 ? one : many}`;
const ascii = (s: string): string =>
  s
    .replace(/[^\x20-\x7e]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
const subjectOf = (s: string): string => {
  const a = ascii(s);
  return a.length <= SUBJECT_MAX ? a : `${a.slice(0, SUBJECT_MAX - 3).trimEnd()}...`;
};
const SEV_RANK: Readonly<Record<string, number>> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

/** A case's code reference: `k-` and the first eight hex digits of its id. Never an estate name. */
export function caseRef(caseId: string): string {
  const hex = /^[0-9a-f]{8}/.exec(caseId)?.[0];
  return `k-${hex ?? "unknown"}`;
}

/** The case's own address on the console, by its short reference (a mail never carries the full id); null otherwise. */
export function casePath(caseId: string): string | null {
  return /^[0-9a-f]{64}$/.test(caseId) ? `/c/${caseRef(caseId)}` : null;
}

/** What one notice says: closed words and counts, read from the case record. */
export interface CaseNoticeFacts {
  readonly kind: CaseNotice["kind"];
  readonly ref: string;
  /** The case's console page; every notice mail names it, so a reader goes straight to this case. */
  readonly path: string | null;
  readonly severity: string;
  readonly since: string;
  readonly witnessed: boolean;
  readonly keys: number;
  readonly minted: number;
  readonly principals: number;
  readonly sessions: number;
  readonly workloads: number;
  /** Actors joined by behaviour only: never in the response. */
  readonly linked: number;
  /** Jewels the case can reach; null when not checked yet. */
  readonly jewels: number | null;
  readonly response: CaseResponseFacts;
  readonly dark_sources: number;
}

const count = (actors: readonly Actor[], kind: Actor["kind"]): number =>
  actors.filter((a) => a.entry === "lineage" && a.kind === kind).length;

export function caseNoticeFacts(r: CaseRecord, n: CaseNotice, response: CaseResponseFacts): CaseNoticeFacts {
  const actors = r.case.actors;
  const radius = r.case.blast_radius as { readonly jewels?: readonly unknown[] } | null;
  return {
    kind: n.kind,
    ref: caseRef(n.case_id),
    path: casePath(n.case_id),
    severity: /^[a-z]{1,12}$/.test(n.severity) ? n.severity : "unknown",
    since: n.kind === "blinded" ? n.since : (r.active_since ?? r.case.opened_at),
    witnessed: r.active_since != null,
    keys: count(actors, "access_key"),
    minted: actors.filter((a) => a.entry === "lineage" && a.kind === "access_key" && a.role_in_case === "child").length,
    principals: count(actors, "principal"),
    sessions: count(actors, "session"),
    workloads: count(actors, "workload"),
    linked: actors.filter(
      (a) => a.entry === "linked" && a.kind !== "source_ip" && a.kind !== "asn" && a.kind !== "user_agent",
    ).length,
    jewels: radius === null || !Array.isArray(radius.jewels) ? null : radius.jewels.length,
    response,
    dark_sources: n.dark.length,
  };
}

/** What the attacker holds, zero counts left out: "1 key, 1 principal". */
function heldWords(f: CaseNoticeFacts): string {
  const keys =
    f.minted > 0
      ? `${plural(f.keys, "key", "keys")} (${num(f.minted)} minted by the attacker)`
      : plural(f.keys, "key", "keys");
  const parts = [
    ...(f.keys > 0 ? [keys] : []),
    ...(f.principals > 0 ? [plural(f.principals, "principal", "principals")] : []),
    ...(f.sessions > 0 ? [plural(f.sessions, "session", "sessions")] : []),
    ...(f.workloads > 0 ? [plural(f.workloads, "workload", "workloads")] : []),
  ];
  return parts.length === 0 ? "nothing named yet" : parts.join(", ");
}

const darkWords = (f: CaseNoticeFacts): string => plural(f.dark_sources, "log source", "log sources");

/** The notice's lines below the subject: when it began, where to read it, then the facts. */
function bodyOf(f: CaseNoticeFacts): string[] {
  const since = dateTimeWords(Date.parse(f.since));
  const out: string[] =
    f.kind === "blinded"
      ? [CASE_WORDS.blindedSince(since, darkWords(f)), CASE_WORDS.blindedCase(f.ref), CASE_WORDS.blindedConsequence]
      : [
          `${f.witnessed ? "Under attack since" : "First observed"} ${since}, severity ${f.severity}.`,
          CASE_WORDS.openCase(f.ref),
        ];
  if (f.path !== null) out.push(CASE_WORDS.casePage(f.path));
  out.push(CASE_WORDS.holds(heldWords(f)));
  if (f.linked > 0) {
    out.push(CASE_WORDS.linked(num(f.linked), f.linked === 1));
  }
  out.push(
    f.jewels === null
      ? CASE_WORDS.reachUnknown
      : CASE_WORDS.reach(plural(f.jewels, "protected resource", "protected resources")),
  );
  out.push(responseSummary(f.response));
  return out;
}

function subjectFor(f: CaseNoticeFacts): string {
  return subjectOf(
    f.kind === "blinded" ? CASE_WORDS.blindedSubject(f.ref, darkWords(f)) : CASE_WORDS.attackSubject(f.ref),
  );
}

/** The notice as mail: a subject and lines of at most 80 characters. The subject is not repeated in the body. */
export function caseNoticeDraft(f: CaseNoticeFacts): MailDraft {
  return { subject: subjectFor(f), lines: bodyOf(f).flatMap((l) => wrapWords(l)) };
}

/** The same words as one text, for a chat webhook: the subject line, then the body. */
export function caseNoticeText(f: CaseNoticeFacts): string {
  return [subjectFor(f), ...bodyOf(f)].join("\n");
}

/** A notice's identity: the case, the state and the instant the state began. Sent once per identity. */
export function caseNoticeKey(n: Pick<CaseNotice, "case_id" | "kind" | "since">): string {
  return `${n.case_id}|${n.kind}|${n.since}`;
}

export interface DueCaseNotices {
  /** The notices mailed one by one this run, worst first, at most CASE_NOTICE_MAX. */
  readonly due: CaseNotice[];
  /** Notices not yet sent past the cap: counted in the overflow mail, and still due next run. */
  readonly held: number;
}

/**
 * Whether an Under attack page for the case was delivered and the case has not been closed since: an open attack
 * episode. The sent ledger holds each delivered page as `case|under_attack|since`, and each close of a paged case as
 * `case|closed|since` beside the page it ends (closedPages). A page with no close beside it is still open.
 */
export function attackEpisodeOpen(sent: ReadonlySet<string>, caseId: string): boolean {
  const page = `${caseId}|under_attack|`;
  for (const k of sent) {
    if (k.startsWith(page) && !sent.has(`${caseId}|closed|${k.slice(page.length)}`)) return true;
  }
  return false;
}

/**
 * The notices this run sends: every one whose identity (case, state, since) is not in `sent`, the identities an earlier
 * run delivered. Keyed on what was sent, never on the window: a case first built a run after its state began is still
 * mailed. Under attack is paged once per attack episode: a case paged under attack is not paged again while it has
 * stayed open since that page, whatever start a later check dates its attack from; once a run has closed it, a new
 * attack on it pages again, once.
 */
export function dueCaseNotices(notices: readonly CaseNotice[], sent: ReadonlySet<string> | null): DueCaseNotices {
  // The case and state of every delivered notice: a state that continues from an earlier run was told once already.
  const told = new Set([...(sent ?? [])].map((k) => k.slice(0, k.lastIndexOf("|"))));
  const toldBefore = (n: CaseNotice, s: ReadonlySet<string>) =>
    n.kind === "under_attack"
      ? attackEpisodeOpen(s, n.case_id)
      : n.continues === true && told.has(`${n.case_id}|${n.kind}`);
  const all = notices
    .filter((n) => sent === null || !(sent.has(caseNoticeKey(n)) || toldBefore(n, sent)))
    .sort(
      (a, b) =>
        Number(a.kind !== "blinded") - Number(b.kind !== "blinded") ||
        (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) ||
        (a.case_id < b.case_id ? -1 : a.case_id > b.case_id ? 1 : 0),
    );
  return { due: all.slice(0, CASE_NOTICE_MAX), held: Math.max(0, all.length - CASE_NOTICE_MAX) };
}

// The sent ledger: the notice identities already delivered, kept in the state bucket (stateKeys.caseNotices) and
// rewritten after each run's mail.
export const CASE_NOTICE_KEEP = 5_000;
export const CASE_NOTICE_KEEP_DAYS = 30;
const LedgerEntry = z.strictObject({ key: z.string().min(1).max(200), since: z.iso.datetime() });
export const CaseNoticeLedger = z.strictObject({ v: z.literal(1), sent: z.array(LedgerEntry).max(CASE_NOTICE_KEEP) });
export type CaseNoticeLedger = z.infer<typeof CaseNoticeLedger>;

/** The sent set a ledger holds; an absent ledger is an empty one, a malformed one is unread (null). */
export function sentSetOf(raw: unknown): ReadonlySet<string> | null {
  if (raw === null || raw === undefined) return new Set();
  const p = CaseNoticeLedger.safeParse(raw);
  return p.success ? new Set(p.data.sent.map((e) => e.key)) : null;
}

/**
 * The open attack pages of the cases this run closed, each to be marked closed in the ledger beside its page (key
 * `case|closed|since`, the page's own since), so a later attack on the case is a new episode and pages again.
 */
export function closedPages(
  sent: ReadonlySet<string> | null,
  closed: Iterable<string>,
): { readonly case_id: string; readonly since: string }[] {
  if (sent === null) return [];
  const out: { case_id: string; since: string }[] = [];
  for (const id of new Set(closed)) {
    const page = `${id}|under_attack|`;
    for (const k of sent) {
      if (!k.startsWith(page)) continue;
      const since = k.slice(page.length);
      if (!sent.has(`${id}|closed|${since}`)) out.push({ case_id: id, since });
    }
  }
  return out;
}

/**
 * The next ledger: the earlier entries, the notices just delivered and the closes of paged cases (closedPages), pruned
 * by age and count. A close is kept as long as the page it ends.
 */
export function nextCaseNoticeLedger(
  prior: unknown,
  delivered: readonly CaseNotice[],
  now: string,
  closed: readonly { readonly case_id: string; readonly since: string }[] = [],
): CaseNoticeLedger {
  const p = CaseNoticeLedger.safeParse(prior);
  const byKey = new Map<string, string>();
  for (const e of p.success ? p.data.sent : []) byKey.set(e.key, e.since);
  for (const n of delivered) byKey.set(caseNoticeKey(n), n.since);
  for (const c of closed) byKey.set(`${c.case_id}|closed|${c.since}`, c.since);
  const floor = Date.parse(now) - CASE_NOTICE_KEEP_DAYS * 86_400_000;
  const sent = [...byKey]
    .map(([key, since]) => ({ key, since }))
    .filter((e) => Date.parse(e.since) >= floor)
    .sort((a, b) => Date.parse(b.since) - Date.parse(a.since) || (a.key < b.key ? -1 : a.key > b.key ? 1 : 0))
    .slice(0, CASE_NOTICE_KEEP);
  return { v: 1, sent };
}

/** The one mail that counts the notices past the cap; null when none were held back. */
export function caseNoticeOverflowDraft(held: number): MailDraft | null {
  if (held <= 0) return null;
  const cases = plural(held, "more case", "more cases");
  return {
    subject: subjectOf(CASE_WORDS.overflowSubject(cases)),
    lines: [...wrapWords(CASE_WORDS.overflow(cases)), ...wrapWords(OPEN_CASES)],
  };
}

// ---- ("Never silent"): a signed plan's one terminal notice, sent at once. Its words are the
//
// verifier's record (src/verifier/plan/terminal.ts), which the console's plan page shows line for line; here they are
// only wrapped for mail, never changed.

/** What the mail needs from the verifier's terminal record. */
export interface PlanTerminalFacts {
  readonly subject: string;
  readonly lines: readonly string[];
}

/** The terminal notice as mail: the record's subject and its lines, wrapped at 80 characters. */
export function planTerminalDraft(n: PlanTerminalFacts): MailDraft {
  return { subject: subjectOf(n.subject), lines: n.lines.flatMap((l) => wrapWords(ascii(l))) };
}

/** The same words as one text, for a chat webhook: the subject line, then the lines. */
export function planTerminalText(n: PlanTerminalFacts): string {
  return [subjectOf(n.subject), ...n.lines.map(ascii)].join("\n");
}

// How much the case alert record may hold, and what leaves it when room runs short.

import { CASE_INDEX_MAX } from "../model/case-index.js";
import { isRaised, neededNotes, noteIdsOf, refusalsOf, settledAt } from "./case-outbox-refusal.js";
import {
  CASE_NOTICE_TRY_MAX,
  CASE_OUTBOX_MAX_BYTES,
  type CaseNoticeIntent,
  type CaseNoticeOutbox,
  fixedAlertAcceptedAt,
  OUTBOX_MAX,
  type OutboxEntry,
} from "./case-outbox-shapes.js";

export type Ref = Pick<CaseNoticeIntent, "profile" | "run_id">;
type Checked = CaseNoticeOutbox["checked"][number];
export const refKey = (r: Ref) => `${r.profile}/${r.run_id}`;
export const compareRef = (a: Ref, b: Ref) => a.run_id.localeCompare(b.run_id) || a.profile.localeCompare(b.profile);
export const rowRef = (r: OutboxEntry): Ref => ({ profile: r.source_profile, run_id: r.source_run_id });
export const isPending = (r: OutboxEntry) => r.state === "pending" || r.state === "attempting";
export const noticeOf = (r: OutboxEntry) => r.notice_id ?? r.id;
export const emailedCase = (r: OutboxEntry) => `${refKey(rowRef(r))}/${r.case_id}`;

// Whether the provider took the alert, or the fixed one sent in place of held-back details.
const wasAccepted = (r: OutboxEntry) => r.state === "provider_accepted" || fixedAlertAcceptedAt(r) !== undefined;

/** Whether an email reached the provider, or an earlier release's did, so its episode may end with nothing more sent. */
export const wasTold = (r: OutboxEntry) => wasAccepted(r) || r.withheld_reason === "legacy";

/**
 * Whether an end of the row's kind ended the row's episode. An episode that began after an end keeps it as its boundary,
 * and overlapping runs can date the two alike. A long run can judge an attack after a shorter one, started later, saw it
 * end: that end is before the alert's time and after the attack began.
 */
export const isOver = (r: OutboxEntry, end: string | undefined): boolean =>
  end !== undefined && end > (r.boundary ?? "") && (end >= r.detected_at || end > r.since);

/**
 * The rows that must stay however old they are or little room is left: those still to send, those that prove the legacy
 * marker of a notice still to send is this outbox's own, and those of an alert whose channels had no room yet. Such an
 * alert is owed until its email was accepted, and its rows stop a repeat on the channels that already had it.
 */
export function neededRows(o: CaseNoticeOutbox): (r: OutboxEntry) => boolean {
  const finished = finishedRows(o);
  const needed = new Set(
    o.rows.filter((r) => isPending(r) || (r.target === undefined && !wasTold(r) && !finished(r))).map(noticeOf),
  );
  return (r) => needed.has(noticeOf(r));
}

// A run read in full adds none of its rows again. Until then, only the row itself stops a repeat.
function finishedRows(o: CaseNoticeOutbox): (r: OutboxEntry) => boolean {
  const unfinished = new Map(o.checked.filter((r) => !r.processed).map((r) => [refKey(r), r.applied ?? []]));
  return (r) => unfinished.get(refKey(rowRef(r)))?.includes(r.case_id) !== false;
}

/**
 * Whether a row's episode ended, by an end of its kind, and a repeat is stopped without the row. A closing time after the
 * run does that by itself. An earlier one does not: the whole run must first be read. That the run's own list has the
 * case is not enough, for without the row boundScopes may drop it from there.
 */
export function endedRows(o: CaseNoticeOutbox): (r: OutboxEntry, end: string | undefined) => boolean {
  const unread = new Set(o.checked.filter((r) => !r.processed).map(refKey));
  return (r, end) => isOver(r, end) && ((end ?? "") > r.committed_at || !unread.has(refKey(rowRef(r))));
}

/** The alerts that a health signal still counts as failed or held back (case-notice-signals.ts). */
export function raisedRows(o: CaseNoticeOutbox, nowMs: number): (r: OutboxEntry) => boolean {
  const refusal = refusalsOf(o);
  return (r) => !isPending(r) && isRaised({ ...r, refused_at: refusal(r)?.at }, nowMs);
}

/** The last places in the list of runs: only a run that no unlisted run can come before takes one. */
export const RUNS_RESERVED = 128;

/** Only emails are added past these marks, so channel alerts never take the room a full case index of emails needs. */
export const OUTBOX_MARK = OUTBOX_MAX - CASE_INDEX_MAX;
export const OUTBOX_MARK_BYTES = 3 * 1024 * 1024;
// Past this, alerts that still wait on a channel leave too, once their email was accepted.
const SHED_BYTES = CASE_OUTBOX_MAX_BYTES - 512 * 1024;

// What a waiting row still gains: its times and reasons, or the entry that dates its refusal, and one for each try.
const SETTLE_BYTES = 200;
const TRY_BYTES = 70;
// The most a new row counts for.
const NEW_ROW_BYTES = 1_600;
// The cases of runs still to be read in full: their share of the record, one case id, and the most one run lists.
const SCOPES_MAX_BYTES = OUTBOX_MARK_BYTES / 2;
const CASE_ID_BYTES = 67;
const SCOPE_BYTES = 2 * CASE_INDEX_MAX * CASE_ID_BYTES;

const sizeOf = (v: unknown) => new TextEncoder().encode(JSON.stringify(v)).length;

/** A row's size. A waiting row counts at the size its tries can bring it to, so no later try outgrows the record. */
export function rowBytes(r: OutboxEntry): number {
  const size = sizeOf(r) + 1;
  return isPending(r) ? size + SETTLE_BYTES + TRY_BYTES * (CASE_NOTICE_TRY_MAX - (r.tries?.length ?? 0)) : size;
}

export function outboxBytes(o: CaseNoticeOutbox): number {
  return o.rows.reduce((sum, r) => sum + rowBytes(r), sizeOf({ ...o, rows: [] }));
}

const scopeBytes = (r: Checked) => CASE_ID_BYTES * ((r.affected?.length ?? 0) + (r.applied?.length ?? 0));
const scopesOf = (o: CaseNoticeOutbox) => o.checked.reduce((sum, r) => sum + scopeBytes(r), 0);
// Emails keep the space past SHED_BYTES, so the scopes also give way to a record that is nearly full.
const scopeBudget = (o: CaseNoticeOutbox) => Math.min(SCOPES_MAX_BYTES, SHED_BYTES - (outboxBytes(o) - scopesOf(o)));

/**
 * Keeps the case lists of unread runs inside their budget; the same object when nothing changes. The oldest runs keep
 * theirs, for they hold the most alerts behind them. A run that loses its list has an empty one: it holds no other run's
 * alert, and its next read tries to record the list again. Without a list to say so, only a run's rows prove what it
 * added, so those cases stay in `applied`, and count before any list does. A run read in full needs neither list.
 */
export function boundScopes(o: CaseNoticeOutbox): CaseNoticeOutbox {
  const done = o.checked.some((r) => r.processed && scopeBytes(r) > 0);
  const budget = scopeBudget(o);
  if (!done && scopesOf(o) <= budget) return o;
  const added = new Set(o.rows.map(emailedCase));
  const provedBy = (r: Checked) => r.applied?.filter((id) => added.has(`${refKey(r)}/${id}`));
  const unread = o.checked.filter((r) => !r.processed && scopeBytes(r) > 0).sort(compareRef);
  const least = new Map(unread.map((r) => [refKey(r), CASE_ID_BYTES * (provedBy(r)?.length ?? 0)]));
  let used = [...least.values()].reduce((sum, bytes) => sum + bytes, 0);
  const cut = new Set<string>();
  for (const r of unread) {
    const more = scopeBytes(r) - (least.get(refKey(r)) ?? 0);
    if (used + more > budget) cut.add(refKey(r));
    else used += more;
  }
  const checked = o.checked.map((r): Checked => {
    if (r.processed) {
      const { affected: _, applied: _applied, ...rest } = r;
      return rest;
    }
    if (!cut.has(refKey(r))) return r;
    const applied = provedBy(r);
    return { ...r, affected: [], ...(applied === undefined ? {} : { applied }) };
  });
  return { ...o, checked };
}

/** Whether the record is out of room: a list or its size at a limit, or something that waits because nothing fits. */
export function outboxAtLimit(o: CaseNoticeOutbox, nowMs: number): boolean {
  if ([o.rows, o.closed, o.blind_ended ?? []].some((list) => list.length >= OUTBOX_MAX)) return true;
  // `catalogued` is false once a run or an alert found no room. A listing still in progress leaves it out. Runs read in
  // full leave a full list when others need the room.
  if (o.catalogued === false && o.checked.length >= OUTBOX_MAX - RUNS_RESERVED) return true;
  if (outboxBytes(o) >= SHED_BYTES) return true;
  const unread = o.checked.filter((r) => !r.processed);
  if (unread.some((r) => r.affected?.length === 0) && scopesOf(o) + SCOPE_BYTES > scopeBudget(o)) return true;
  if (unread.length >= OUTBOX_MAX) return true;
  // Without a refusal, a run with alerts still to add waits on an earlier run, on the rest of the listing, or on channels
  // that could not be read.
  return o.catalogued === false && unread.some((r) => r.applied !== undefined) && nearMarks(o, nowMs);
}

/** Whether alerts to channels that the last read of their run could not add still have no room. */
export function awaitsRoom(o: CaseNoticeOutbox, nowMs: number): boolean {
  const emailed = new Set(o.rows.filter((r) => r.target === undefined).map(emailedCase));
  const waits = (r: Checked) =>
    !r.processed &&
    r.applied !== undefined &&
    r.affected?.some((id) => emailed.has(`${refKey(r)}/${id}`) && !r.applied?.includes(id)) === true;
  return o.checked.some(waits) && nearMarks(o, nowMs);
}

// Settled history leaves when room is needed, so only what would stay counts. Rows sent since a refusal shrank a little.
function nearMarks(o: CaseNoticeOutbox, nowMs: number): boolean {
  const slack = 64 * 1024;
  const left = compactOutbox(o, new Set(), 0, nowMs, 1 + Math.ceil(slack / NEW_ROW_BYTES)) ?? o;
  return left.rows.length >= OUTBOX_MARK || outboxBytes(left) >= OUTBOX_MARK_BYTES - slack;
}

/**
 * Drops outbox history that cannot suppress or repeat an alert; null when there is none. A closing time stays while a
 * row or either legacy ledger names its case, for without it their page reads as an attack still open. Past `floor` the
 * rest go; near a limit the oldest go first, whatever their age. An alert raised as failed or held back stays for as
 * long as it is raised. `room` is how many new rows must fit below the marks; without it, the call also makes the room
 * that emails need: from alerts still waiting on a channel, and then from raised ones, but never the last of those for a
 * destination.
 */
export function compactOutbox(
  o: CaseNoticeOutbox,
  legacy: ReadonlySet<string>,
  floor: number,
  nowMs: number,
  room = 0,
): CaseNoticeOutbox | null {
  const closedAt = new Map(o.closed.map((c) => [c.case_id, c.at]));
  const blindAt = new Map(o.blind_ended?.map((c) => [c.case_id, c.at]));
  const maxRows = OUTBOX_MARK - room;
  const maxBytes = OUTBOX_MARK_BYTES - room * NEW_ROW_BYTES;
  let rows = o.rows;
  let bytes = outboxBytes(boundScopes(o));
  if (rows.length > maxRows || bytes > maxBytes) {
    const waiting = new Set(rows.filter(isPending).map(noticeOf));
    const emails = new Map(rows.filter((r) => r.target === undefined).map((r) => [r.id, r]));
    const finished = finishedRows(o);
    const ended = endedRows(o);
    const needed = neededRows(o);
    const raised = raisedRows(o, nowMs);
    const done = (r: OutboxEntry): boolean => {
      if (isPending(r)) return false;
      const end = (r.kind === "under_attack" ? closedAt : blindAt).get(r.case_id);
      if (!needed(r) && ended(r, end)) return true;
      // In an open episode the email's row stops a repeat, and its tries prove whose marker it is.
      const email = r.target === undefined ? undefined : emails.get(noticeOf(r));
      if (email === undefined || !finished(r)) return false;
      return email.attempt_at !== undefined || (email.tries?.length ?? 0) > 0 || !waiting.has(noticeOf(r));
    };
    const sheds = (r: OutboxEntry) => {
      const email = emails.get(noticeOf(r));
      return (
        r.target !== undefined && r.state === "pending" && email !== undefined && wasAccepted(email) && finished(r)
      );
    };
    // The newest raised alert of each signal: with it on record, the signal stands whatever else leaves.
    const refusal = refusalsOf(o);
    const newest = new Map<string, { id: string; at: string }>();
    for (const r of rows.filter(raised)) {
      const signal = `${r.target?.channel_id ?? "email"}/${r.state}`;
      const at = settledAt({ ...r, refused_at: refusal(r)?.at });
      if ((newest.get(signal)?.at ?? "") <= at) newest.set(signal, { id: r.id, at });
    }
    const last = new Set([...newest.values()].map((r) => r.id));
    const drop = new Set<string>();
    const dropOldest = (which: (r: OutboxEntry) => boolean, toRows: number, toBytes: number) => {
      for (const r of o.rows.filter(which).sort((a, b) => a.committed_at.localeCompare(b.committed_at))) {
        if (o.rows.length - drop.size <= toRows && bytes <= toBytes) return;
        drop.add(r.id);
        bytes -= rowBytes(r);
      }
    };
    dropOldest((r) => done(r) && !raised(r), maxRows, maxBytes);
    if (room === 0) {
      dropOldest(sheds, OUTBOX_MARK, SHED_BYTES);
      dropOldest((r) => done(r) && raised(r) && !last.has(r.id), OUTBOX_MARK, SHED_BYTES);
    }
    rows = rows.filter((r) => !drop.has(r.id));
  }
  const named = new Set([
    ...rows.map((r) => r.case_id),
    ...[...legacy].map((key) => key.split("|", 1)[0] ?? ""),
    ...neededNotes({ ...o, rows }, nowMs),
  ]);
  const left = new Set(rows.map((r) => r.id));
  const gone = new Set(o.rows.filter((r) => !left.has(r.id)).flatMap((r) => noteIdsOf(r.id)));
  // A run still to be read may name a case that ended after it: its closing time is dropped only for want of room.
  const gaps = o.checked.filter((r) => !r.processed && r.started_only !== true);
  const unscoped = gaps.some((r) => !r.affected?.length);
  const awaited = new Set(gaps.flatMap((r) => r.affected ?? []));
  const isAwaited = (id: string) => unscoped || awaited.has(id);
  const prune = <T extends { case_id: string; at: string }>(list: readonly T[]): T[] => {
    const kept = list.filter(
      (c) => !gone.has(c.case_id) && (named.has(c.case_id) || Date.parse(c.at) >= floor || isAwaited(c.case_id)),
    );
    if (kept.length <= OUTBOX_MARK) return kept;
    const drop = new Set(
      kept
        .filter((c) => !named.has(c.case_id))
        .sort((a, b) => Number(isAwaited(a.case_id)) - Number(isAwaited(b.case_id)) || a.at.localeCompare(b.at))
        .slice(0, kept.length - OUTBOX_MARK)
        .map((c) => c.case_id),
    );
    return kept.filter((c) => !drop.has(c.case_id));
  };
  const closed = prune(o.closed);
  const blind_ended = o.blind_ended === undefined ? undefined : prune(o.blind_ended);
  if (
    rows.length === o.rows.length &&
    closed.length === o.closed.length &&
    blind_ended?.length === o.blind_ended?.length
  )
    return null;
  return { ...o, rows, closed, ...(blind_ended === undefined ? {} : { blind_ended }) };
}

// When the safety check refused every text of an alert. No request was made, so the refusal is not a try.

import { sha256Hex } from "../model/primitives.js";
import {
  type CaseNoticeOutbox,
  CURSOR_END,
  fixedAlertAcceptedAt,
  OUTBOX_MAX,
  type OutboxEntry,
} from "./case-outbox-shapes.js";

// The first public release refuses a row with a field it does not know. It shows every entry of `tries` as a try, and
// takes one for proof that the notice's legacy marker is its own. So the time stays off the row: it is an entry of
// `blind_ended` under a hash that names the row. That release keeps such an entry, and no case has its id.
const hashOf = (...parts: string[]) => sha256Hex(["warden-case-notice-v1", ...parts].join("\0"));
const noteId = (note: "refused" | "refused, marker ours", row: string) => hashOf(note, row);
// One entry for all the refusals of an earlier release, which kept no time: they came no later than its last write.
const EARLIER_ID = hashOf("refused by an earlier release");
const LISTED_NOTHING = `${"0".repeat(10)}${CURSOR_END}`;

/** A failed or refused alert is raised for this long. */
const CASE_ALERT_RAISED_MS = 86_400_000;

export interface Refusal {
  readonly at: string;
  /** An earlier release refused it and kept no time: it was then or before. */
  readonly latest?: true;
}

type Row = Pick<OutboxEntry, "id" | "state" | "withheld_reason" | "tries" | "committed_at">;

const isRefused = (r: Row) =>
  r.state === "withheld" && r.withheld_reason === "delivery_gate" && fixedAlertAcceptedAt(r) === undefined;

/** Reads each row's refusal. Undefined for a row that was not refused, or whose time is not on record. */
export function refusalsOf(o: Pick<CaseNoticeOutbox, "blind_ended">): (r: Row) => Refusal | undefined {
  const at = new Map(o.blind_ended?.map((e) => [e.case_id, e.at]));
  const earlier = at.get(EARLIER_ID);
  return (r) => {
    if (at.size === 0 || !isRefused(r)) return undefined;
    const marked = at.get(noteId("refused, marker ours", r.id));
    if (marked !== undefined) return { at: marked };
    const own = at.get(noteId("refused", r.id));
    if (own !== undefined) return { at: own };
    if (earlier === undefined || earlier < (r.tries?.at(-1)?.at ?? r.committed_at)) return undefined;
    return { at: earlier, latest: true };
  };
}

/** Reads whether a row's note says that the notice's legacy marker was this outbox's own, whatever refused the row. */
export function markedRows(o: Pick<CaseNoticeOutbox, "blind_ended">): (r: Pick<Row, "id">) => boolean {
  const ids = new Set(o.blind_ended?.map((e) => e.case_id));
  return (r) => ids.size > 0 && ids.has(noteId("refused, marker ours", r.id));
}

const withEntry = (o: CaseNoticeOutbox, case_id: string, at: string): CaseNoticeOutbox => {
  const others = (o.blind_ended ?? []).filter((e) => e.case_id !== case_id);
  // A full list raises `case_alert.record.full` by itself.
  return others.length >= OUTBOX_MAX ? o : { ...o, blind_ended: [...others, { case_id, at }] };
};

/** Records when the check or the address refused a row, and whether the notice's legacy marker is ours. */
export const noteRefusal = (o: CaseNoticeOutbox, row: string, at: string, marked: boolean): CaseNoticeOutbox =>
  withEntry(o, noteId(marked ? "refused, marker ours" : "refused", row), at);

/**
 * Dates the refusals in a record that an earlier release wrote last: each came by `written`. The same object when there
 * are none. Every sweep of an earlier release leaves cursors that this one does not use, so those tell its record.
 */
export function noteEarlierRefusals(o: CaseNoticeOutbox, written: string): CaseNoticeOutbox {
  if (Object.values(o.cursors).some((c) => c?.endsWith(CURSOR_END))) return o;
  const refusal = refusalsOf({ blind_ended: o.blind_ended?.filter((e) => e.case_id !== EARLIER_ID) });
  if (!o.rows.some((r) => isRefused(r) && refusal(r) === undefined)) return o;
  const dated = withEntry(o, EARLIER_ID, written);
  return dated === o ? o : { ...dated, cursors: { full: LISTED_NOTHING, log: LISTED_NOTHING } };
}

/** Every id that an entry of `blind_ended` can have for this row alone. */
export const noteIdsOf = (row: string): string[] => [noteId("refused", row), noteId("refused, marker ours", row)];

/** The refusals on record that something still reads: a raised one, and one that proves whose marker it is. */
export function neededNotes(o: CaseNoticeOutbox, nowMs: number): Set<string> {
  const refusal = refusalsOf(o);
  const marked = markedRows(o);
  const ids = new Set<string>();
  for (const r of o.rows) {
    const found = refusal(r);
    if (marked(r)) ids.add(noteId("refused, marker ours", r.id));
    else if (found !== undefined && isRaised({ ...r, refused_at: found.at }, nowMs))
      ids.add(found.latest ? EARLIER_ID : noteId("refused", r.id));
  }
  return ids;
}

type Settled = Omit<Row, "id"> & { readonly refused_at?: string | undefined };

/** When an alert failed or was held back, or its last known time before that. */
export const settledAt = (r: Settled): string => r.refused_at ?? r.tries?.at(-1)?.at ?? r.committed_at;

/** Whether an alert failed or was held back within the last day: it is raised for that long. */
export function isRaised(r: Settled, nowMs: number): boolean {
  if (r.state !== "failed" && !(r.state === "withheld" && r.withheld_reason === "delivery_gate")) return false;
  return nowMs - Date.parse(settledAt(r)) < CASE_ALERT_RAISED_MS;
}

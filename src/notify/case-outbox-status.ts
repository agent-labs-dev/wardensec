import { type StateScope, scopeInstance, stateKeys } from "../model/manifest.js";
import { sentSetOf } from "./case-notice.js";
import { noteEarlierRefusals, refusalsOf } from "./case-outbox-refusal.js";
import { outboxAtLimit } from "./case-outbox-room.js";
import {
  CASE_NOTICE_ACK_GRACE_MS,
  CASE_OUTBOX_MAX_BYTES,
  CaseNoticeOutbox,
  fixedAlertAcceptedAt,
  type OutboxEntry,
} from "./case-outbox-shapes.js";

/** One notice as the console shows it: on its case, and in Settings › Alerts. */
export type CaseNoticeView = Pick<
  OutboxEntry,
  | "id"
  | "case_id"
  | "kind"
  | "state"
  | "since"
  | "detected_at"
  | "committed_at"
  | "attempt_at"
  | "acknowledged_at"
  | "target"
  | "notice_id"
  | "proof_unread"
  | "bridge_held"
  | "withheld_reason"
  | "tries"
  | "retry_after"
> & {
  /** When the check refused every text of the alert, so that no request was made. */
  readonly refused_at?: string;
  /** An earlier release refused it and kept no time: `refused_at` is the latest it can have been. */
  readonly refused_latest?: true;
};

/** A stored object as read: its bytes, and when it was written (epoch ms) where the reader knows. */
export type StoredRead = Uint8Array | { readonly bytes: Uint8Array; readonly lastModified?: number };

export interface CaseNoticeStatus {
  readonly pending: number;
  /** Pending notices whose earlier tries failed: each waits for its next try. */
  readonly retrying: number;
  readonly waitingForCommit: number;
  /** Notices whose every try failed: none reached the provider as far as Warden knows. */
  readonly failed: number;
  readonly accepted: number;
  /** Notices whose details were held back and whose fixed alert the provider took. */
  readonly fixedAccepted: number;
  /** Every other notice that stopped: no acceptance is on record. */
  readonly withheld: number;
  readonly unreadProof: number;
  readonly compatibilityHeld: number;
  readonly writerHeld: boolean;
  readonly partial: boolean;
  /** The record is at a limit, or an alert still waits for room in it. */
  readonly atCapacity: boolean;
  readonly recent: readonly CaseNoticeView[];
  /** Every notice the outbox holds, newest first: a case page shows its own. */
  readonly notices: readonly CaseNoticeView[];
}

export async function readCaseNoticeStatus(
  scope: StateScope,
  read: (key: string, maxBytes: number) => Promise<StoredRead | null>,
  nowMs = Date.now(),
): Promise<CaseNoticeStatus | "unread"> {
  const decoder = new TextDecoder();
  const readStored = async (key: string) => {
    const got = await read(key, CASE_OUTBOX_MAX_BYTES);
    if (got === null) return null;
    const { bytes, lastModified } = got instanceof Uint8Array ? { bytes: got, lastModified: undefined } : got;
    return { value: JSON.parse(decoder.decode(bytes)) as unknown, written: lastModified ?? nowMs };
  };
  const readJson = async (key: string) => (await readStored(key))?.value ?? null;
  try {
    const instance_id = scopeInstance(scope);
    const [stored, full, log] = await Promise.all([
      readStored(stateKeys.caseNoticeOutbox(scope)),
      readJson(stateKeys.caseNotices({ instance_id, profile: "full" })),
      readJson(stateKeys.caseNotices({ instance_id, profile: "log" })),
    ]);
    if (sentSetOf(full) === null || sentSetOf(log) === null) return "unread";
    const outbox =
      stored === null
        ? null
        : noteEarlierRefusals(CaseNoticeOutbox.parse(stored.value), new Date(stored.written).toISOString());
    const refusal = refusalsOf(outbox ?? {});
    // A try past its grace with no outcome written is one the next run tries again: it is still pending.
    const stale = (row: OutboxEntry) =>
      row.state === "attempting" &&
      row.attempt_at !== undefined &&
      nowMs - Date.parse(row.attempt_at) >= CASE_NOTICE_ACK_GRACE_MS;
    const rows = (outbox?.rows ?? []).map((row) =>
      stale(row)
        ? {
            ...row,
            state: "pending" as const,
            tries: [...(row.tries ?? []), { at: row.attempt_at ?? "", outcome: "no_reply" as const }],
          }
        : row,
    );
    const pending = rows.filter((r) => r.state === "pending" || r.state === "attempting");
    const notices = [...rows]
      .sort((a, b) => b.committed_at.localeCompare(a.committed_at))
      .map((r): CaseNoticeView => {
        const refused = refusal(r);
        return {
          id: r.id,
          case_id: r.case_id,
          kind: r.kind,
          state: r.state,
          since: r.since,
          detected_at: r.detected_at,
          committed_at: r.committed_at,
          ...(r.attempt_at === undefined ? {} : { attempt_at: r.attempt_at }),
          ...(r.acknowledged_at === undefined ? {} : { acknowledged_at: r.acknowledged_at }),
          ...(r.target === undefined ? {} : { target: r.target }),
          ...(r.notice_id === undefined ? {} : { notice_id: r.notice_id }),
          ...(r.proof_unread === undefined ? {} : { proof_unread: r.proof_unread }),
          ...(r.bridge_held === undefined ? {} : { bridge_held: r.bridge_held }),
          ...(r.withheld_reason === undefined ? {} : { withheld_reason: r.withheld_reason }),
          ...(r.tries === undefined ? {} : { tries: r.tries }),
          ...(refused === undefined ? {} : { refused_at: refused.at }),
          ...(refused?.latest === undefined ? {} : { refused_latest: refused.latest }),
          ...(r.retry_after === undefined ? {} : { retry_after: r.retry_after }),
        };
      });
    return {
      pending: pending.length,
      retrying: pending.filter((r) => (r.tries?.length ?? 0) > 0).length,
      waitingForCommit: outbox?.checked.filter((r) => !r.processed).length ?? 0,
      failed: rows.filter((r) => r.state === "failed").length,
      accepted: rows.filter((r) => r.state === "provider_accepted").length,
      fixedAccepted: rows.filter((r) => fixedAlertAcceptedAt(r) !== undefined).length,
      withheld: rows.filter((r) => r.state === "withheld" && fixedAlertAcceptedAt(r) === undefined).length,
      unreadProof: rows.filter((r) => r.proof_unread).length,
      compatibilityHeld: rows.filter((r) => r.bridge_held).length,
      writerHeld: outbox?.ownership === "held",
      partial: outbox?.discovery === "partial",
      atCapacity: outbox !== null && outboxAtLimit(outbox, nowMs),
      recent: notices.slice(0, 5),
      notices,
    };
  } catch {
    return "unread";
  }
}

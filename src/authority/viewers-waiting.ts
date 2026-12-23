import type { FoldState } from "./kernel/fold.js";

// Viewers on their way in: each `people.set` that makes a viewer and is neither applied nor over. `pending` is short of
// approvals; `locked` is approved and reads from `apply_at`. A waiting viewer reads nothing until the record applies.

export interface ViewerWaiting {
  readonly email_hmac: string;
  readonly display: string;
  readonly body_sha256: string;
  readonly status: "pending" | "locked";
  readonly apply_at: number | null;
  /** The end of the lock: a cancel written from then on is ignored. Null while short of approvals. */
  readonly effective_at: number | null;
  readonly counted: number;
  readonly need: number;
}

export function viewersWaiting(state: Pick<FoldState, "decisions">): ViewerWaiting[] {
  return (state.decisions ?? []).flatMap((d) => {
    if (d.reader === undefined || (d.status !== "pending" && d.status !== "locked")) return [];
    const { email_hmac, display } = d.reader;
    const apply_at = d.apply_at ?? null;
    const effective_at = d.status === "locked" ? (d.effective_at ?? null) : null;
    const rest = {
      body_sha256: d.body_sha256,
      status: d.status,
      apply_at,
      effective_at,
      counted: d.counted.length,
      need: d.need,
    };
    return [Object.freeze({ email_hmac, display, ...rest })];
  });
}

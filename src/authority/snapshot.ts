import { type EvidenceGap, foldEvidence, unreadEvidence } from "./evidence.js";
import type { Now } from "./kernel/clock.js";
import type { FoldInput, FoldState } from "./kernel/fold.js";
import type { ReadReport } from "./read.js";
import { wholeSecondNow } from "./time.js";
import type { RunningRelease } from "./trust-facts.js";

// A fold's input and time, everything a later fold needs to reproduce it, and the ledger as it stood at a moment.

/** What one read gave the fold, and when it folded: everything a later fold needs to reproduce it. */
export interface LedgerSnapshot {
  readonly input: FoldInput;
  readonly now: Now;
  readonly aws_answers: number;
  /** Set when the ledger was rewound to this earlier instant: checkpoints signed after it are not judged. */
  readonly as_of?: number;
  /** The release the reader ran and the release files it read, for an export whose records are judged by them. */
  readonly release?: { readonly running: RunningRelease; readonly objects: ReadonlyMap<string, Uint8Array> };
}

export type LedgerRefusalCall =
  | { readonly service: "s3"; readonly action: "s3:ListBucketVersions" | "s3:GetObjectVersion" }
  | { readonly service: "iam"; readonly action: "iam:ListRoleTags" }
  | { readonly service: "logs"; readonly action: "logs:DescribeLogStreams" | "logs:GetLogEvents" }
  | { readonly service: "kms"; readonly action: "kms:Decrypt" };

export interface UnfetchedObject {
  readonly part: "hub" | "mailbox";
  readonly key: string;
  readonly version_id: string;
  readonly code?: string;
}

/** What one command folded, and from where. */
export interface Folded extends LedgerSnapshot {
  readonly state: FoldState;
  readonly from: "aws" | "export";
  readonly skewed: boolean;
  readonly report: ReadReport | null;
  readonly refusal?: unknown;
  readonly refusedCalls?: readonly LedgerRefusalCall[];
  readonly hubUnfetchedCode?: string;
  readonly mailboxUnfetchedCode?: string;
  readonly unfetched?: readonly UnfetchedObject[];
  /** The release bucket calls AWS denied this session, when a signed record is judged by files it holds. */
  readonly releaseDenied?: { readonly bucket: string | null; readonly actions: readonly string[] };
}

/** The ledger as it stood at `atMs`: only what existed then (LastModified at or before it), folded then. */
export function snapshotAt(s: LedgerSnapshot, atMs: number): LedgerSnapshot {
  const keep = <T extends { readonly lm: number }>(list: readonly T[] | null): T[] | null =>
    list === null ? null : list.filter((o) => o.lm <= atMs);
  return {
    input: { ...s.input, hub: keep(s.input.hub), mailbox: keep(s.input.mailbox) },
    now: wholeSecondNow(atMs),
    aws_answers: s.aws_answers,
    as_of: atMs,
  };
}

/** Folds a snapshot. With `gaps` its records are unread, here and in any later fold of the result. */
export function foldSnapshot(snap: LedgerSnapshot, gaps: readonly EvidenceGap[] = []): Folded {
  return {
    ...snap,
    input: unreadEvidence(snap.input, gaps),
    state: foldEvidence(snap.input, snap.now, gaps, undefined, snap.as_of),
    from: "export",
    skewed: snap.now.late - snap.now.early > 120_000,
    report: null,
  };
}

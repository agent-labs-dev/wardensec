import type { VerifiedDelegation } from "./delegation.js";
import { type RejectCheck, type Rejected, reject } from "./format.js";
import { headNamesManifest, type VerifiedHead, type VerifiedManifest } from "./verify.js";

// The head chain an install keeps. `seq` strictly increases and runs at most `last + elapsed minutes / 15 + 16` ahead;
// a head that follows the last accepted one directly must chain to it by `prev_sha256`.

export const SEQ_SLACK = 16;
export const SEQ_MINUTES = 15;

/** One point the chain stands on: an accepted head, a snapshot's anchor head, a reset head or the release baseline. */
export type Anchor = {
  seq: number;
  sha256: string;
  /** When it was issued (ms), never later than its acceptance: the seq bound follows the feed's pace from there. */
  at: number;
  /** The feed keys whose signatures put it there; empty for the release baseline. */
  signers: readonly string[];
  /** Where it came from. */
  from: "head" | "snapshot" | "reset" | "baseline";
};

export type ChainState = {
  last: Anchor;
  snapshotSerial: number;
  /** The delegation serial whose reset this state has already applied, so one reset applies once. */
  resetSerial: number;
  /**
   * The newest `issued` of a head accepted: a later head may not be issued before it. Kept across re-anchoring, so
   * backdating cannot walk a head's issued back under a lapsed delegation's `not_after`.
   */
  lastIssued: string | null;
};

export type Advance =
  | { ok: true; state: ChainState; outcome: "accepted" | "unchanged" | "reanchored" }
  | (Rejected & { state: ChainState });

/** The chain an install starts with: its release baseline's anchor head and snapshot serial. */
export function baselineChain(baseline: { anchor_seq: number; anchor_sha256: string; serial: number }, at: number) {
  const last: Anchor = { seq: baseline.anchor_seq, sha256: baseline.anchor_sha256, at, signers: [], from: "baseline" };
  return { last, snapshotSerial: baseline.serial, resetSerial: 0, lastIssued: null } satisfies ChainState;
}

function seqBound(last: Anchor, now: number): number {
  const minutes = Math.max(0, Math.floor((now - last.at) / 60_000));
  return last.seq + Math.floor(minutes / SEQ_MINUTES) + SEQ_SLACK;
}

/** Advances the chain by one verified head. */
export function advance(state: ChainState, v: VerifiedHead, opts: { now: Date; manifest?: VerifiedManifest }): Advance {
  const { head } = v;
  const now = opts.now.getTime();
  const refuse = (check: Parameters<typeof reject>[1]) => ({ ...reject("head", check), state });
  if (head.snapshot.serial < state.snapshotSerial) return refuse("snapshot_serial");
  const last = state.last;
  if (head.seq === last.seq) {
    // The same head again is a no-op; another head for this seq is a split view, and the earlier one stays.
    return v.sha256 === last.sha256 ? { ok: true, state, outcome: "unchanged" } : refuse("split_view");
  }
  if (head.seq < last.seq) return refuse("seq_not_increasing");
  if (state.lastIssued !== null && Date.parse(head.issued) < Date.parse(state.lastIssued)) {
    return refuse("issued_regressed");
  }
  if (head.seq > seqBound(last, now)) return refuse("seq_jump");
  const accepted = (from: ChainState): Advance => ({
    ok: true,
    state: {
      ...from,
      last: {
        seq: head.seq,
        sha256: v.sha256,
        at: Math.min(now, Date.parse(head.issued)),
        signers: v.signers,
        from: "head",
      },
      snapshotSerial: Math.max(from.snapshotSerial, head.snapshot.serial),
      lastIssued: head.issued,
    },
    outcome: from === state ? "accepted" : "reanchored",
  });
  const chains = head.seq !== last.seq + 1 || head.prev_sha256 === last.sha256;
  if (chains) return accepted(state);
  // A fork: heal on a newer snapshot the head names, whose manifest verifies, re-anchored on its anchor head.
  const m = opts.manifest;
  if (m === undefined || !headNamesManifest(head, m) || m.manifest.serial <= state.snapshotSerial) {
    return refuse("chain_broken");
  }
  const anchor: Anchor = {
    seq: m.manifest.anchor_seq,
    sha256: m.manifest.anchor_sha256,
    at: now,
    signers: m.signers,
    from: "snapshot",
  };
  if (head.seq < anchor.seq || (head.seq === anchor.seq && v.sha256 !== anchor.sha256)) return refuse("chain_broken");
  if (head.seq === anchor.seq + 1 && head.prev_sha256 !== anchor.sha256) return refuse("chain_broken");
  return accepted({ ...state, last: anchor, snapshotSerial: m.manifest.serial });
}

/**
 * Whether `d` carries a reset this chain has not applied and does not already stand on or past: a reset to a lower seq,
 * or to the very head the chain holds, moves nothing. A reset to the chain's own seq with another digest heals a split.
 */
export function resetAhead(state: ChainState, d: VerifiedDelegation): boolean {
  const r = d.reset;
  if (r === null || d.serial <= state.resetSerial) return false;
  return r.seq > state.last.seq || (r.seq === state.last.seq && r.head_sha256 !== state.last.sha256);
}

/**
 * A newly kept delegation's effect on the chain: a key that left it, or that the root distrusts, takes chain state it
 * signed with it, and the install re-anchors on its release baseline; then a `reset` it carries (once per delegation
 * serial) re-anchors on the head it names. The reset applies only with that head verified (`resetHead`: both feed keys
 * under this delegation) and issued no earlier than the newest head the chain accepted. It is anchored at that head's
 * own issue time, so the seq bound follows the feed's pace since then however late the install reads it. A reset the
 * chain already stands on or past is spent without moving the chain; one whose head is missing waits, unspent.
 */
export function onDelegation(
  state: ChainState,
  d: VerifiedDelegation,
  baseline: ChainState,
  opts: { now: Date; removed: ReadonlySet<string>; resetHead?: VerifiedHead },
): { state: ChainState; outcome: "unchanged" | "reset" | "rebaselined"; refused?: RejectCheck } {
  let s = state;
  let outcome: "unchanged" | "reset" | "rebaselined" = "unchanged";
  if (s.last.signers.some((kid) => opts.removed.has(kid))) {
    s = { ...baseline, resetSerial: s.resetSerial, lastIssued: s.lastIssued };
    outcome = "rebaselined";
  }
  const r = d.reset;
  if (r === null || d.serial <= s.resetSerial) return { state: s, outcome };
  if (!resetAhead(s, d)) return { state: { ...s, resetSerial: d.serial }, outcome };
  const named = opts.resetHead;
  if (named === undefined) return { state: s, outcome };
  if (named.head.seq !== r.seq || named.sha256 !== r.head_sha256) return { state: s, outcome, refused: "digest" };
  const issued = Date.parse(named.head.issued);
  if (s.lastIssued !== null && issued < Date.parse(s.lastIssued)) {
    return { state: { ...s, resetSerial: d.serial }, outcome, refused: "issued_regressed" };
  }
  return { state: resetChain(named, d.serial, opts.now), outcome: "reset" };
}

/** Start at a verified, delegation-named head, including when there is no release baseline. */
export function resetChain(named: VerifiedHead, serial: number, now: Date): ChainState {
  const last: Anchor = {
    seq: named.head.seq,
    sha256: named.sha256,
    at: Math.min(now.getTime(), Date.parse(named.head.issued)),
    signers: named.signers,
    from: "reset",
  };
  return { last, snapshotSerial: named.head.snapshot.serial, resetSerial: serial, lastIssued: named.head.issued };
}

/** A root distrust of feed keys: chain state any of them signed goes, re-anchored on the release baseline. */
export function onDistrust(state: ChainState, distrusted: ReadonlySet<string>, baseline: ChainState): ChainState {
  return state.last.signers.some((kid) => distrusted.has(kid))
    ? { ...baseline, resetSerial: state.resetSerial, lastIssued: state.lastIssued }
    : state;
}

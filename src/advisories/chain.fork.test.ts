import { describe, expect, it } from "vitest";
import type { FeedTestKey } from "../release/__fixtures__/roots.js";
import type { Json } from "../release/canon.js";
import { delegationBody, feedSigned, feedTrust, head, manifestBody, sha, sshSigned } from "./__fixtures__/feed.js";
import { advance, baselineChain, type ChainState, onDelegation, onDistrust, resetAhead } from "./chain.js";
import { DELEGATION_NAMESPACE, leftDelegation, type VerifiedDelegation, verifyDelegation } from "./delegation.js";
import type { Head } from "./format.js";
import { type VerifiedHead, type VerifiedManifest, verifyHead, verifyManifest } from "./verify.js";

const t = feedTrust();
const T0 = Date.parse("2026-10-22T12:00:00Z");
const at = (min: number) => new Date(T0 + min * 60_000);
const iso = (min: number) => at(min).toISOString().replace(".000Z", "Z");

function delegation(active: string[], o: Record<string, Json> = {}): VerifiedDelegation {
  const r = verifyDelegation(
    sshSigned(delegationBody(active, o), t.release.slice(0, 2), DELEGATION_NAMESPACE),
    t.state,
    null,
  );
  if (!r.ok) throw new Error(r.check);
  return r.delegation;
}
const d1 = delegation([t.feed.a.kid, t.feed.b.kid]);

/** A head as the builder signs it, verified as the install does. */
function signedHead(o: Partial<Head>, keys: FeedTestKey[] = [t.feed.a, t.feed.b], d = d1, min = 0): VerifiedHead {
  const r = verifyHead(feedSigned(head({ issued: iso(min), deltas: [], ...o }), keys), {
    root: t.state,
    delegation: d,
    now: at(min),
  });
  if (!r.ok) throw new Error(r.check);
  return r.verified;
}
function snapshot(serial: number, anchor: VerifiedHead, keys = [t.feed.a, t.feed.b], d = d1): VerifiedManifest {
  const body = manifestBody({ serial, anchor_seq: anchor.head.seq, anchor_sha256: anchor.sha256, issued: iso(0) });
  const r = verifyManifest(feedSigned(body, keys), { root: t.state, delegation: d, now: at(0) });
  if (!r.ok) throw new Error(r.check);
  return r.verified;
}
const baseline = baselineChain({ anchor_seq: 99, anchor_sha256: sha("baseline 99"), serial: 3 }, T0);
const step = (s: ChainState, v: VerifiedHead, min = 0, manifest?: VerifiedManifest) =>
  advance(s, v, { now: at(min), ...(manifest ? { manifest } : {}) });
function must(r: ReturnType<typeof advance>): ChainState {
  if (!r.ok) throw new Error(r.check);
  return r.state;
}
const outcome = (r: ReturnType<typeof advance>) => (r.ok ? r.outcome : r.check);

describe("the head chain", () => {
  it("chains each head to the last by prev_sha256 and strictly increasing seq", () => {
    const h100 = signedHead({ seq: 100, prev_sha256: sha("baseline 99") });
    const s1 = must(step(baseline, h100));
    expect(s1.last).toMatchObject({ seq: 100, sha256: h100.sha256, from: "head" });
    expect(outcome(step(s1, h100))).toBe("unchanged");
    const h101 = signedHead({ seq: 101, prev_sha256: h100.sha256 });
    expect(outcome(step(s1, h101))).toBe("accepted");
    expect(outcome(step(s1, signedHead({ seq: 101, prev_sha256: sha("elsewhere") })))).toBe("chain_broken");
    expect(outcome(step(must(step(s1, h101)), h100))).toBe("seq_not_increasing");
  });

  it("bounds seq at last + elapsed minutes / 15 + 16", () => {
    const s = must(step(baseline, signedHead({ seq: 100, prev_sha256: sha("baseline 99") })));
    const jump = (seq: number, min: number) =>
      outcome(step(s, signedHead({ seq, prev_sha256: sha("x") }, undefined, d1, min), min));
    expect(jump(116, 0)).toBe("accepted");
    expect(jump(117, 0)).toBe("seq_jump");
    expect(jump(117, 15)).toBe("accepted");
    expect(jump(120, 60)).toBe("accepted");
    expect(jump(121, 60)).toBe("seq_jump");
  });

  it("counts the bound from a head's own issue time, so one accepted late does not refuse the heads after it", () => {
    const late = signedHead({ seq: 100, prev_sha256: sha("baseline 99"), issued: iso(0) }, undefined, d1, 360);
    const s = must(step(baseline, late, 360));
    expect(s.last.at).toBe(at(0).getTime());
    // Six hours of the feed's pace since that head: 100 + 375 / 15 + 16.
    const next = (seq: number) => outcome(step(s, signedHead({ seq, prev_sha256: sha("x") }, undefined, d1, 375), 375));
    expect(next(125)).toBe("accepted");
    expect(next(141)).toBe("accepted");
    expect(next(142)).toBe("seq_jump");
    // A head dated a little ahead of the install's clock is anchored at now, never in the future.
    const ahead = signedHead({ seq: 100, prev_sha256: sha("baseline 99"), issued: iso(3) }, undefined, d1, 3);
    expect(must(step(baseline, ahead, 0)).last.at).toBe(at(0).getTime());
  });

  it("refuses a snapshot serial that goes backwards", () => {
    const s = { ...baseline, snapshotSerial: 5 };
    expect(outcome(step(s, signedHead({ seq: 100, prev_sha256: sha("baseline 99") })))).toBe("snapshot_serial");
  });
});

describe("forks", () => {
  // Two heads for seq 100: `s3` is the one the install accepted (the name is a label), and `r2` differs from it.
  const s3 = signedHead({
    seq: 100,
    prev_sha256: sha("baseline 99"),
    catchup: { sha256: sha("A"), bytes: 1, through_seq: 99 },
  });
  const r2 = signedHead({
    seq: 100,
    prev_sha256: sha("baseline 99"),
    catchup: { sha256: sha("B"), bytes: 1, through_seq: 99 },
  });
  const onS3 = must(step(baseline, s3));

  it("calls two heads for one seq a split view and keeps the earlier one", () => {
    const r = step(onS3, r2);
    expect(outcome(r)).toBe("split_view");
    expect(r.state).toBe(onS3);
  });

  it("heals a fork between two heads of one seq at the next snapshot", () => {
    // The vendor's line continues from `r2`; the install, on `s3`, cannot chain to it.
    const r101 = signedHead({ seq: 101, prev_sha256: r2.sha256 });
    expect(outcome(step(onS3, r101))).toBe("chain_broken");
    // A snapshot anchored on the R2 copy heals it, when the head names that snapshot and it is newer than the last.
    const snap = snapshot(4, r2);
    const named = { serial: 4, manifest_sha256: snap.sha256 };
    const r101s = signedHead({ seq: 101, prev_sha256: r2.sha256, snapshot: named });
    const healed = step(onS3, r101s, 0, snap);
    expect(outcome(healed)).toBe("reanchored");
    expect(healed.ok && healed.state.last).toMatchObject({ seq: 101, sha256: r101s.sha256 });
    expect(healed.ok && healed.state.snapshotSerial).toBe(4);
    // A head naming another manifest, or an old snapshot, does not heal.
    const wrong = signedHead({ seq: 101, prev_sha256: r2.sha256, snapshot: { serial: 4, manifest_sha256: sha("x") } });
    expect(outcome(step(onS3, wrong, 0, snap))).toBe("chain_broken");
    const old = snapshot(3, r2);
    const r101old = signedHead({
      seq: 101,
      prev_sha256: r2.sha256,
      snapshot: { serial: 3, manifest_sha256: old.sha256 },
    });
    expect(outcome(step(onS3, r101old, 0, old))).toBe("chain_broken");
    // A snapshot whose anchor is not the head's predecessor does not heal either.
    const elsewhere = snapshot(4, s3);
    const r101e = signedHead({
      seq: 101,
      prev_sha256: r2.sha256,
      snapshot: { serial: 4, manifest_sha256: elsewhere.sha256 },
    });
    expect(outcome(step(onS3, r101e, 0, elsewhere))).toBe("chain_broken");
  });

  it("accepts a head across a gap under the seq bound: one head per fetch, not every head between", () => {
    const r103 = signedHead({ seq: 103, prev_sha256: sha("vendor 102") });
    expect(outcome(step(onS3, r103))).toBe("accepted");
  });

  it("heals on a delegation reset, once", () => {
    const r101 = signedHead({ seq: 101, prev_sha256: r2.sha256 });
    const d2 = delegation([t.feed.a.kid, t.feed.b.kid], { serial: 2, reset: { seq: 100, head_sha256: r2.sha256 } });
    const reset = onDelegation(onS3, d2, baseline, { now: at(0), removed: leftDelegation(d1, d2), resetHead: r2 });
    expect(reset.outcome).toBe("reset");
    expect(reset.state.last).toMatchObject({ seq: 100, sha256: r2.sha256, from: "reset" });
    const after = must(step(reset.state, r101));
    expect(after.last.seq).toBe(101);
    // The same delegation read again does not reset a second time.
    expect(onDelegation(after, d2, baseline, { now: at(1), removed: new Set() }).outcome).toBe("unchanged");
  });

  it("anchors a reset on the named head's signed issue time, so the seq bound follows the feed's pace since then", () => {
    const named = signedHead({ seq: 200, issued: iso(-720), prev_sha256: sha("vendor 199") });
    const d2 = delegation([t.feed.a.kid, t.feed.b.kid], { serial: 2, reset: { seq: 200, head_sha256: named.sha256 } });
    // The chain's newest accepted head was issued a day ago, before the reset head.
    const held = { ...onS3, lastIssued: iso(-1440) };
    const r = onDelegation(held, d2, baseline, { now: at(0), removed: new Set(), resetHead: named });
    expect(r.outcome).toBe("reset");
    expect(r.state.last).toMatchObject({ seq: 200, at: at(-720).getTime(), from: "reset" });
    expect([...r.state.last.signers].sort()).toEqual([t.feed.a.kid, t.feed.b.kid].sort());
    expect(r.state.lastIssued).toBe(iso(-720));
    // Twelve hours of the feed's pace past the reset head: 200 + 720 / 15 + 16.
    const later = (seq: number) => signedHead({ seq, prev_sha256: sha("x") }, undefined, d2);
    expect(outcome(step(r.state, later(264)))).toBe("accepted");
    expect(outcome(step(r.state, later(265)))).toBe("seq_jump");
    // A reset head the install's clock sees a little ahead of now is anchored at now, never in the future.
    const ahead = signedHead({ seq: 200, issued: iso(3), prev_sha256: sha("vendor 199") }, undefined, d2, 3);
    const d3 = delegation([t.feed.a.kid, t.feed.b.kid], { serial: 3, reset: { seq: 200, head_sha256: ahead.sha256 } });
    expect(onDelegation(held, d3, baseline, { now: at(0), removed: new Set(), resetHead: ahead }).state.last.at).toBe(
      at(0).getTime(),
    );
  });

  it("spends a reset the chain already stands on or past, and never moves the chain back to it", () => {
    let s = onS3;
    let prev = s3;
    for (let seq = 101; seq <= 105; seq++) {
      prev = signedHead({ seq, prev_sha256: prev.sha256 });
      s = must(step(s, prev));
    }
    const d2 = delegation([t.feed.a.kid, t.feed.b.kid], { serial: 2, reset: { seq: 100, head_sha256: s3.sha256 } });
    const behind = onDelegation(s, d2, baseline, { now: at(0), removed: new Set(), resetHead: s3 });
    expect(behind.outcome).toBe("unchanged");
    expect(behind.state.last).toEqual(s.last);
    expect(behind.state.resetSerial).toBe(2);
    // The very head the chain holds, named again: spent the same way.
    const same = delegation([t.feed.a.kid, t.feed.b.kid], { serial: 2, reset: { seq: 105, head_sha256: prev.sha256 } });
    const on = onDelegation(s, same, baseline, { now: at(0), removed: new Set() });
    expect(on.state.last).toEqual(s.last);
    expect(on.state.resetSerial).toBe(2);
  });

  it("applies a reset ahead of the chain only with the very head it names, issued no earlier than the chain's newest", () => {
    const named = signedHead({ seq: 200, issued: iso(-60), prev_sha256: sha("vendor 199") });
    const other = signedHead({ seq: 201, issued: iso(-45), prev_sha256: named.sha256 });
    const d2 = delegation([t.feed.a.kid, t.feed.b.kid], { serial: 2, reset: { seq: 200, head_sha256: named.sha256 } });
    // No head: the reset waits, unspent.
    const none = onDelegation(onS3, d2, baseline, { now: at(0), removed: new Set() });
    expect(none).toMatchObject({ outcome: "unchanged", state: onS3 });
    // A head of another seq or digest is not the one named.
    const wrong = onDelegation(onS3, d2, baseline, { now: at(0), removed: new Set(), resetHead: other });
    expect(wrong).toMatchObject({ outcome: "unchanged", state: onS3, refused: "digest" });
    const d2other = delegation([t.feed.a.kid, t.feed.b.kid], {
      serial: 2,
      reset: { seq: 200, head_sha256: other.sha256 },
    });
    expect(onDelegation(onS3, d2other, baseline, { now: at(0), removed: new Set(), resetHead: other })).toMatchObject({
      outcome: "unchanged",
      state: onS3,
      refused: "digest",
    });
    // A head issued before the newest the chain accepted is no step forward: the reset is spent and the chain stays.
    const newer = { ...onS3, lastIssued: iso(-30) };
    const old = onDelegation(newer, d2, baseline, { now: at(0), removed: new Set(), resetHead: named });
    expect(old).toMatchObject({ outcome: "unchanged", refused: "issued_regressed" });
    expect(old.state).toEqual({ ...newer, resetSerial: 2 });
  });

  it("never takes a reset again under the serial it was taken at, with the chain back below the reset head", () => {
    const named = signedHead({ seq: 200, issued: iso(-60), prev_sha256: sha("vendor 199") });
    const d2 = delegation([t.feed.a.kid, t.feed.b.kid], { serial: 2, reset: { seq: 200, head_sha256: named.sha256 } });
    const below = { ...baseline, resetSerial: 2 };
    expect(resetAhead(below, d2)).toBe(false);
    expect(onDelegation(below, d2, baseline, { now: at(0), removed: new Set(), resetHead: named })).toEqual({
      state: below,
      outcome: "unchanged",
    });
    // A later serial already taken: the older reset neither applies nor lowers the serial kept.
    const later = { ...baseline, resetSerial: 3 };
    expect(onDelegation(later, d2, baseline, { now: at(0), removed: new Set(), resetHead: named })).toEqual({
      state: later,
      outcome: "unchanged",
    });
  });

  it("uses the verified reset snapshot even if the old snapshot serial was further ahead", () => {
    const named = signedHead({ seq: 110 });
    const d = delegation([t.feed.a.kid, t.feed.b.kid], { serial: 2, reset: { seq: 110, head_sha256: named.sha256 } });
    const r = onDelegation({ ...baseline, snapshotSerial: 100 }, d, baseline, {
      now: at(0),
      removed: new Set(),
      resetHead: named,
    });
    expect(r.outcome).toBe("reset");
    expect(r.state.snapshotSerial).toBe(named.head.snapshot.serial);
    expect(outcome(step(r.state, named))).toBe("unchanged");
  });

  it("re-anchors on the release baseline when a key that signed the chain leaves the delegation or is distrusted", () => {
    // Keys a and b stolen: the thief's fork runs ahead of the vendor's line.
    let s = onS3;
    let prev = s3;
    for (let seq = 101; seq <= 105; seq++) {
      prev = signedHead({ seq, prev_sha256: prev.sha256 });
      s = must(step(s, prev));
    }
    expect(s.last.seq).toBe(105);
    // The vendor signs a delegation without a; every head the thief signs with a is now refused.
    const d2 = delegation([t.feed.b.kid, t.feed.c.kid], { serial: 2 });
    const moved = onDelegation(s, d2, baseline, { now: at(0), removed: leftDelegation(d1, d2) });
    expect(moved.outcome).toBe("rebaselined");
    expect(moved.state.last).toMatchObject({ seq: 99, from: "baseline" });
    const thief = verifyHead(feedSigned(head({ seq: 106, issued: iso(0), deltas: [] }), [t.feed.a, t.feed.b]), {
      root: t.state,
      delegation: d2,
      now: at(0),
    });
    expect(thief.ok ? "ok" : thief.check).toBe("signatures_short");
    // The vendor's line, signed by b and c, is accepted from the baseline even though its seq is lower than the fork's.
    const honest = signedHead({ seq: 103, prev_sha256: sha("vendor 102") }, [t.feed.b, t.feed.c], d2);
    expect(outcome(step(moved.state, honest))).toBe("accepted");
    // A root distrust does the same.
    expect(onDistrust(s, new Set([t.feed.a.kid]), baseline).last.from).toBe("baseline");
    expect(onDistrust(s, new Set([t.feed.c.kid]), baseline)).toBe(s);
  });
});

describe("issued never runs backwards along the chain", () => {
  it("refuses a head issued before the last accepted head, and records the newest issued", () => {
    const start = baselineChain({ anchor_seq: 99, anchor_sha256: sha("anchor 99"), serial: 3 }, T0);
    const h1 = signedHead({ seq: 100, prev_sha256: sha("anchor 99") }, undefined, d1, 30);
    const a = advance(start, h1, { now: at(30) });
    if (!a.ok) throw new Error(a.check);
    expect(a.state.lastIssued).toBe(iso(30));
    const back = signedHead({ seq: 101, prev_sha256: h1.sha256, issued: iso(10) }, undefined, d1, 30);
    const r = advance(a.state, back, { now: at(31) });
    expect(r.ok ? "ok" : r.check).toBe("issued_regressed");
    const fwd = signedHead({ seq: 101, prev_sha256: h1.sha256 }, undefined, d1, 31);
    expect(advance(a.state, fwd, { now: at(31) }).ok).toBe(true);
  });
});

import { describe, expect, it } from "vitest";
import { DAY, HOUR, iso, keeperId, Ledger, MIN, newKey, WITNESS_ACCOUNT } from "../testing/authority-ledger.js";
import { evidenceOf, foldEvidence } from "./evidence.js";
import { foldSnapshot, snapshotAt } from "./snapshot.js";

// A Witness checkpoint against the ledger it describes: a live fold judges every one, whatever its signed time; a
// ledger rewound to an earlier instant is judged only by the checkpoints signed by then.

function bound(): Ledger {
  const L = new Ledger("111122223333", "wardensec");
  const k1 = keeperId(1);
  const a = newKey(k1);
  L.genesis([a]);
  L.wait(MIN);
  L.put(
    "witness.bind",
    k1,
    {
      account_id: WITNESS_ACCOUNT,
      region: "eu-west-1",
      checkpoint_spki: L.witnessSpki(),
      notice_policy_sha256: "d".repeat(64),
      ...L.witnessKeys(),
    },
    { key: a },
  );
  L.wait(3 * DAY + 10 * MIN);
  return L;
}

const unseen = (L: Ledger) => ({ head_seq: (L.head?.seq ?? 0) + 1, head_hash: "e".repeat(64) });
const live = (L: Ledger) => foldEvidence(L.input(), L.now());
const rewound = (L: Ledger) => foldSnapshot(snapshotAt({ input: L.input(), now: L.now(), aws_answers: 0 }, L.t)).state;
const rewoundTo = (L: Ledger, ms: number) =>
  foldSnapshot(snapshotAt({ input: L.input(), now: L.now(), aws_answers: 0 }, ms)).state;
const kinds = (s: ReturnType<typeof live>) => evidenceOf(s).map((g) => g.kind);

describe("a Witness checkpoint and the instant folded", () => {
  it("binds the Witness, so a checkpoint naming the head it sees concludes", () => {
    const L = bound();
    L.signCheckpoint();
    const s = live(L);
    expect(s.witness).not.toBeNull();
    expect(s.degraded).toBeNull();
    expect(kinds(s)).toEqual([]);
  });

  it("concludes a ledger rewound to an earlier instant beside a checkpoint signed after it", () => {
    const L = bound();
    L.signCheckpoint({ ...unseen(L), at: iso(L.t + HOUR) });
    const s = rewound(L);
    expect(s.degraded).toBeNull();
    expect(kinds(s)).toEqual([]);
  });

  it("still judges a rewound ledger by a checkpoint signed by then", () => {
    const L = bound();
    L.signCheckpoint({ ...unseen(L), at: iso(L.t - MIN) });
    expect(kinds(rewound(L))).toEqual(["checkpoint"]);
  });

  it("flags a live fold whose checkpoint names a head it cannot see", () => {
    const L = bound();
    L.signCheckpoint(unseen(L));
    expect(kinds(live(L))).toEqual(["checkpoint"]);
  });

  it("judges a checkpoint signed ahead of a live fold's clock, never dropping it as later", () => {
    const L = bound();
    L.signCheckpoint({ ...unseen(L), at: iso(L.t + 10 * MIN) });
    expect(kinds(live(L))).toEqual(["checkpoint"]);
    L.signCheckpoint({ at: iso(L.t + 10 * MIN) });
    expect(kinds(live(L))).toEqual([]);
  });

  it("folds a ledger rewound to part of a second as at the second it falls in", () => {
    const L = bound();
    expect(rewoundTo(L, L.t + 437)).toEqual(rewoundTo(L, L.t));
  });
});

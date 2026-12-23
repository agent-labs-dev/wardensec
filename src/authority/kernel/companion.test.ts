import { expect, it } from "vitest";
import { DAY, hex, keeperId, Ledger, MIN, newKey, SETUP_CODE } from "../../testing/authority-ledger.js";
import { commitmentPrints } from "../commitment-prints.js";
import fixture from "./__fixtures__/companion.json" with { type: "json" };
import { canon } from "./canon.js";
import { fold } from "./fold.js";
import { companionCommitment, readCompanion, setupCommitment } from "./genesis.js";
import { pairedSignature, recordKey } from "./record.js";
import { recoveryCommitment } from "./regenesis.js";

// Only the public transcript and signatures survive the two temporary signers.
type Envelope = {
  body_c14n: string;
  sig: Record<string, string>;
  cosig: Record<string, string>;
  enrol_ml_dsa_87_v1?: string;
};
function replay(last = 6, edit?: (env: Envelope) => void) {
  const l = new Ledger();
  l.genesisCommitment = fixture.commitment;
  for (const [seq, row] of fixture.chain.slice(0, last + 1).entries()) {
    let raw = row.raw;
    if (edit && seq === last) {
      const env = JSON.parse(raw) as Envelope;
      edit(env);
      raw = JSON.stringify(env);
    }
    const bytes = Buffer.from(raw);
    l.hub.push({
      key: recordKey(seq),
      version_id: `v-${hex(bytes).slice(0, 12)}`,
      lm: row.lm,
      bytes,
      size: bytes.length,
      etag: `"${hex(bytes).slice(0, 32)}"`,
      delete_marker: false,
      storage_class: "STANDARD",
    });
    l.t = row.lm;
  }
  return l;
}
const run = (l: Ledger) => fold(l.input(), l.now());
const a = keeperId(1),
  b = keeperId(2);
const keys = run(replay(0)).genesis?.companion?.keys ?? {};

it("counts both paired votes and both stand-down signers on the stored ledger", () => {
  const l = replay();
  const state = run(l);
  expect(state.head?.seq).toBe(6);
  expect(state.refused).toEqual([]);
  expect(state.decisions.find((d) => d.seq === 4)).toMatchObject({ need: 2, counted: [a, b], status: "applied" });
  expect(state.standdowns).toMatchObject([{ cosigned: true, countermandable: false }]);
  expect(commitmentPrints(l.input())).toMatchObject({ genesis: hex(fixture.commitment).slice(0, 12) });
});
it.each([0, 1, 2, 3, 4, 5, 6])("requires a companion at position %i", (seq) => {
  const state = run(
    replay(seq, (e) => {
      if (e.sig) delete e.sig.ml_dsa_87_v1;
      else delete e.enrol_ml_dsa_87_v1;
    }),
  );
  if (!seq) expect(state.degraded).toBe("genesis_mismatch");
  else expect(state.refused).toMatchObject([{ reason: "bad_signature" }]);
  if (seq === 5) expect(state.decisions.find((d) => d.seq === 4)).toMatchObject({ status: "pending", counted: [a] });
});
it("rejects a missing cosigner companion and a forged approval", () => {
  expect(
    run(
      replay(6, (e) => {
        delete e.cosig.ml_dsa_87_v1;
      }),
    ).refused,
  ).toMatchObject([{ reason: "bad_cosig" }]);
  expect(
    run(
      replay(5, (e) => {
        e.sig.ml_dsa_87_v1 = "A".repeat(6170);
      }),
    ).refused,
  ).toMatchObject([{ reason: "bad_signature" }]);
});
it("binds the role, exact body, exact assertion, keeper and admitted key", () => {
  const e = JSON.parse(fixture.chain[1]?.raw ?? "") as Envelope;
  const { sig, body_c14n: body } = e;
  expect(pairedSignature(keys, a, "sig", body, sig)).toBe(true);
  expect(pairedSignature(keys, a, "cosig", body, sig)).toBe(false);
  expect(pairedSignature(keys, a, "sig", body + " ", sig)).toBe(false);
  expect(pairedSignature(keys, a, "sig", body, { ...sig, credential_id: "other" })).toBe(false);
  expect(pairedSignature(keys, b, "sig", body, sig)).toBe(false);
  expect(pairedSignature({ ...keys, [a]: keys[b] ?? "" }, a, "sig", body, sig)).toBe(false);
  expect(pairedSignature(undefined, a, "sig", body, sig)).toBe(false);
});
it("refuses unpinned, duplicate or non-ML-DSA keys, unknown options and invalid epochs", () => {
  const pin = keys[a] ?? "";
  const policy = { from_epoch: 1, keys };
  expect(readCompanion(policy)).toEqual(policy);
  const other = Buffer.from(pin, "base64url");
  other[16] = 18;
  // A DER reader can consume a shorter, valid classical key and ignore trailing bytes.
  const classical = Buffer.alloc(other.length);
  Buffer.from(newKey(a).spki, "base64url").copy(classical);
  for (const value of [
    { ...policy, extra: true },
    { ...policy, from_epoch: 0 },
    { ...policy, from_epoch: 1.5 },
    { ...policy, keys: {} },
    { ...policy, keys: { [a]: pin, [b]: pin } },
    { ...policy, keys: { [a]: other.toString("base64url") } },
    { ...policy, keys: { [a]: classical.toString("base64url") } },
    { ...policy, keys: { bad: pin } },
  ])
    expect(readCompanion(value)).toBeNull();
  const stripped = run(
    replay(0, (e) => {
      e.body_c14n = canon({ ...JSON.parse(e.body_c14n), signing: { notice_hold: false } });
      delete e.enrol_ml_dsa_87_v1;
    }),
  );
  expect(stripped.degraded).toBe("genesis_mismatch");
});
it("pins the first required epoch outside the ledger and enforces it at recovery", () => {
  const l = new Ledger(),
    key = newKey(a);
  const policy = { from_epoch: 2, keys };
  const base = setupCommitment(SETUP_CODE) as string;
  l.genesisCommitment = companionCommitment(base, policy);
  l.recovery = recoveryCommitment(SETUP_CODE);
  l.genesis([key], undefined, {
    signing: { notice_hold: false, ml_dsa_87_v1: policy },
    recovery: { lock_days: 7, commitment: l.recovery },
  });
  l.put("defend.pause", a, { reason: "Hold." }, { key, link: "anchor" });
  expect(run(l).head?.seq).toBe(1);
  const second = newKey(b);
  const recovery = l.regenesis(SETUP_CODE, [second]);
  l.wait(8 * DAY + MIN);
  expect(run(l).epoch).toBe(2);
  l.epoch = 2;
  l.epochRoot = recovery.hash;
  l.put("defend.pause", b, { reason: "Hold." }, { key: second, link: "anchor" });
  expect(run(l).refused.at(-1)?.reason).toBe("bad_signature");
  l.genesisCommitment = companionCommitment(base, { ...policy, from_epoch: 3 });
  expect(run(l).degraded).toBe("genesis_mismatch");
});
it("a drained pause must carry the same companion as the mailbox", () => {
  const l = replay(6, (e) => {
    delete e.cosig.ml_dsa_87_v1;
  });
  const row = fixture.chain[6];
  if (!row) throw new Error("Missing pause");
  const { seq: _, ...drop } = JSON.parse(row.raw);
  const bytes = Buffer.from(JSON.stringify(drop));
  l.mailbox.push({
    key: `drop/${hex(bytes).slice(0, 16)}.json`,
    version_id: "v-drop",
    lm: row.lm - 1000,
    bytes,
    size: bytes.length,
    etag: `"${hex(bytes).slice(0, 32)}"`,
    storage_class: "STANDARD",
  });
  const state = run(l);
  expect(state.standdowns).toMatchObject([{ cosigned: true }]);
  expect(state.refused).toMatchObject([{ reason: "replay" }]);
  expect(state.head?.seq).toBe(5);
});

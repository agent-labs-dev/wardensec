import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  b64u,
  DAY,
  iso,
  keeperId,
  Ledger,
  MIN,
  newKey,
  type Placed,
  WITNESS_ACCOUNT,
} from "../../testing/authority-ledger.js";
import { canon } from "./canon.js";
import { type FoldState, fold } from "./fold.js";
import type { Json } from "./strictjson.js";
import { CHECKPOINT_CTX, readWitnessBind, verifyCheckpoint, type WitnessBinding } from "./witness.js";

// The Witness as the kernel sees it: `witness.bind` (root, 72 hours) puts the checkpoint key in the ledger; checkpoints
// verify with that key only; a checkpoint naming another install or a different record at an accepted position is
// WITNESS_DISAGREES; none fresh within 30 minutes is WITNESS_SILENT; with `signing.notice_hold`, a record that does not
// float matures only once a checkpoint names it (W-A3).

const K1 = keeperId(1);
const run = (L: Ledger, now = L.now()): FoldState => fold(L.input(), now);
const codes = (s: FoldState) => s.alarms.map((a) => a.code);
const decisionOf = (s: FoldState, p: Placed) => s.decisions.find((d) => d.body_sha256 === p.body_sha256);

function bindFields(L: Ledger, over: Record<string, Json> = {}): Record<string, Json> {
  return {
    account_id: WITNESS_ACCOUNT,
    region: "eu-west-1",
    checkpoint_spki: L.witnessSpki(),
    notice_policy_sha256: "d".repeat(64),
    // witness.bind carries the resilience extension.
    ...L.witnessKeys(),
    ...over,
  };
}

function bound(genesisOver: Record<string, Json> = {}) {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a], undefined, genesisOver);
  const bind = L.put("witness.bind", K1, bindFields(L), { key: a });
  return { L, a, bind };
}

describe("witness.bind", () => {
  // witness.bind reads its four fields and the resilience extension's four.
  it("reads exactly its eight fields and a P-256 checkpoint key", () => {
    const L = new Ledger();
    expect(readWitnessBind(bindFields(L))).not.toBeNull();
    // The hub account itself is accepted: placement is posture, not a refusal.
    expect(
      readWitnessBind(bindFields(L, { account_id: "111122223333", ...L.witnessKeys("111122223333") })),
    ).not.toBeNull();
    expect(readWitnessBind(bindFields(L, { region: "Mars" }))).toBeNull();
    expect(readWitnessBind(bindFields(L, { checkpoint_spki: b64u("not a key") }))).toBeNull();
    expect(readWitnessBind({ ...bindFields(L), extra: 1 })).toBeNull();
  });

  it("is root with the 24-hour solo lock, and binds once it takes effect", () => {
    const { L, bind } = bound();
    let s = run(L);
    expect(decisionOf(s, bind)).toMatchObject({ cls: "root", lock_s: 86_400, status: "locked" });
    expect(s.witness).toBeNull();
    expect(codes(s)).not.toContain("WITNESS_SILENT");
    L.wait(3 * DAY + 10 * MIN);
    s = run(L);
    expect(s.witness?.account_id).toBe(WITNESS_ACCOUNT);
    expect(codes(s)).toContain("WITNESS_SILENT");
  });
});

describe("checkpoints", () => {
  const binding = (L: Ledger): WitnessBinding => readWitnessBind(bindFields(L)) as WitnessBinding;

  it("verify with the bound key and nothing else", () => {
    const { L } = bound();
    const cp = L.signCheckpoint();
    expect(verifyCheckpoint(cp, binding(L)).ok).toBe(true);
    const other = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const wrong = { ...binding(L), checkpoint_spki: b64u(other.publicKey.export({ type: "spki", format: "der" })) };
    expect(verifyCheckpoint(cp, wrong)).toEqual({ ok: false, reason: "bad_signature" });
    const edited = { ...cp, body: cp.body.replace('"head_seq":', '"head_seq":1') };
    expect(verifyCheckpoint(edited, binding(L)).ok).toBe(false);
    expect(verifyCheckpoint({ ...cp, signature: b64u("x") }, binding(L))).toEqual({
      ok: false,
      reason: "bad_signature",
    });
  });

  it("refuse a body that is not canonical, has another ctx, or an extra field", () => {
    const { L } = bound();
    const parsed = JSON.parse(L.signCheckpoint().body) as Record<string, Json>;
    for (const body of [
      JSON.stringify(parsed, null, 1),
      canon({ ...parsed, ctx: "wardensec.authority.v2" }),
      canon({ ...parsed, extra: true }),
    ]) {
      expect(verifyCheckpoint({ body, signature: "AA" }, binding(L))).toEqual({ ok: false, reason: "bad_checkpoint" });
    }
    expect(parsed.ctx).toBe(CHECKPOINT_CTX);
  });

  it("a fresh checkpoint quiets WITNESS_SILENT; one older than 30 minutes does not", () => {
    const { L } = bound();
    L.wait(3 * DAY + 10 * MIN);
    L.signCheckpoint();
    expect(codes(run(L))).not.toContain("WITNESS_SILENT");
    expect(codes(run(L, L.now(31 * MIN)))).toContain("WITNESS_SILENT");
  });

  it("names a checkpoint for another genesis, or another record at an accepted position, as a disagreement", () => {
    const { L } = bound();
    L.wait(3 * DAY + 10 * MIN);
    L.signCheckpoint({ genesis_hash: "e".repeat(64) });
    expect(codes(run(L))).toContain("WITNESS_DISAGREES");
    L.signCheckpoint({ head_seq: 1, head_hash: "e".repeat(64) });
    expect(codes(run(L))).toContain("WITNESS_DISAGREES");
    L.signCheckpoint();
    expect(codes(run(L))).not.toContain("WITNESS_DISAGREES");
  });
});

describe("signing.notice_hold", () => {
  it("counts a solo withdrawal after the nominal end while the Witness has no notice", () => {
    const { L, a } = bound();
    L.wait(3 * DAY);
    const target = L.put(
      "keeper.invite",
      K1,
      {
        person: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" },
        expires: iso(L.t + 6 * DAY),
      },
      { key: a },
    );
    L.wait(2 * DAY);
    expect(decisionOf(run(L), target)?.notice_held).toBe(true);
    L.put("withdraw", K1, Ledger.ref(target), { key: a, mailbox: true });
    expect(decisionOf(run(L), target)?.status).toBe("withdrawn");
  });

  it("holds a matured record until a checkpoint names it, and never holds a floating one", () => {
    const { L, a } = bound({ signing: { notice_hold: true } });
    L.wait(3 * DAY + 10 * MIN);
    const expires = iso(L.t + 6 * DAY);
    const inv = L.put(
      "keeper.invite",
      K1,
      { person: { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" }, expires },
      { key: a },
    );
    const spare = L.put(
      "credential.freeze",
      K1,
      { credential_id: a.credential_id, reason: "lost" },
      {
        key: a,
        link: "anchor",
      },
    );
    L.wait(DAY + 10 * MIN);
    L.signCheckpoint();
    let s = run(L);
    expect(decisionOf(s, inv)).toMatchObject({ status: "locked", notice_held: true });
    expect(decisionOf(s, spare)?.status).toBe("applied");
    L.signCheckpoint({ notices: [{ record_hash: inv.hash, sent_at: iso(inv.lm + MIN) }] });
    s = run(L);
    expect(decisionOf(s, inv)?.status).toBe("applied");
  });
});

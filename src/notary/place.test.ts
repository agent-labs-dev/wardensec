import { describe, expect, it } from "vitest";
import { MAX_SEQ } from "../authority/kernel/body.js";
import { parseEnvelope, recordKey } from "../authority/kernel/record.js";
import type { HubVersion } from "../authority/kernel/walk.js";
import { Ledger, newKey } from "../testing/authority-ledger.js";
import { occupiedPositions, place, storedBytes } from "./place.js";

// Placement (step 4): an exact link must name the head or the keeper re-signs; a floating record goes to the next free
// key; the notary writes at the lowest free key above the head, so a stray at the highest key never overflows twelve
// digits.

const H = (seq: number) => ({ seq, hash: String(seq % 10).repeat(64) });
const prev = (seq: number) => ({ prev: H(seq) });
const anchor = (seq: number) => ({ anchor: H(seq) });

function version(key: string, over: Partial<HubVersion> = {}): HubVersion {
  return {
    key,
    version_id: `v-${key}`,
    lm: 0,
    delete_marker: false,
    size: 2,
    etag: '"e"',
    storage_class: "STANDARD",
    bytes: null,
    ...over,
  };
}

describe("place", () => {
  it("puts an exact-link record naming the head at the next position", () => {
    expect(place(H(4), new Set([0, 1, 2, 3, 4]), prev(4))).toEqual({ ok: true, seq: 5 });
  });

  it("tells the keeper to re-sign when the exact link is not the head (409)", () => {
    expect(place(H(5), new Set([0, 1, 2, 3, 4, 5]), prev(4))).toEqual({ ok: false, reason: "re_sign" });
    // Same position, another record.
    expect(place(H(4), new Set([0, 1, 2, 3, 4]), { prev: { seq: 4, hash: "f".repeat(64) } })).toEqual({
      ok: false,
      reason: "re_sign",
    });
    // Nothing accepted yet: no record can name a head.
    expect(place(null, new Set(), prev(0))).toEqual({ ok: false, reason: "re_sign" });
  });

  it("places a floating record at the next free key without a new touch, whatever its anchor", () => {
    expect(place(H(9), new Set([...Array(10).keys()]), anchor(3))).toEqual({ ok: true, seq: 10 });
    expect(place(H(9), new Set([...Array(10).keys()]), anchor(9))).toEqual({ ok: true, seq: 10 });
  });

  it("skips keys something else holds: a refused record, a stray, a delete marker", () => {
    // Head at 3; 4 and 5 are taken by objects that are not accepted records.
    expect(place(H(3), new Set([0, 1, 2, 3, 4, 5, 7]), prev(3))).toEqual({ ok: true, seq: 6 });
    expect(place(H(3), new Set([0, 1, 2, 3, 4, 5, 7]), anchor(1))).toEqual({ ok: true, seq: 6 });
  });

  it("writes at the lowest free key above the head: a stray at the highest key does not overflow", () => {
    const taken = new Set([0, 1, 2, MAX_SEQ]);
    expect(place(H(2), taken, prev(2))).toEqual({ ok: true, seq: 3 });
    expect(place(H(2), taken, anchor(0))).toEqual({ ok: true, seq: 3 });
  });

  it("refuses when no position is left below twelve digits", () => {
    expect(place(H(MAX_SEQ), new Set([MAX_SEQ]), anchor(0))).toEqual({ ok: false, reason: "ledger_full" });
    expect(place(H(MAX_SEQ - 1), new Set([MAX_SEQ - 1, MAX_SEQ]), prev(MAX_SEQ - 1))).toEqual({
      ok: false,
      reason: "ledger_full",
    });
  });

  it("puts genesis at the lowest free key from position 0 (the fold refuses it anywhere else)", () => {
    expect(place(null, new Set(), null)).toEqual({ ok: true, seq: 0 });
    expect(place(null, new Set([0]), null)).toEqual({ ok: true, seq: 1 });
  });
});

describe("occupiedPositions", () => {
  it("counts every conforming key with a version or a delete marker, and nothing else", () => {
    const taken = occupiedPositions([
      version(recordKey(0)),
      version(recordKey(1), { delete_marker: true }),
      version(recordKey(1)),
      version(recordKey(3)),
      version("r/1.json"),
      version("r/000000000002.json.bak"),
      version("notes.txt"),
    ]);
    expect([...taken].sort((a, b) => a - b)).toEqual([0, 1, 3]);
  });
});

describe("storedBytes", () => {
  it("is the signed envelope with its position, in a fixed field order, and parses as a record at that key", () => {
    const L = new Ledger();
    const a = newKey("k_01HZX3J8K9M2N4P6Q8R0S1T2V1");
    L.genesis([a]);
    const p = L.put(
      "withdraw",
      a.keeper,
      { ref: { seq: 0, body_sha256: "0".repeat(64) }, ref_body_c14n: "{}" },
      {
        key: a,
        cosig: newKey("k_01HZX3J8K9M2N4P6Q8R0S1T2V2"),
        link: "anchor",
      },
    );
    const parsed = parseEnvelope(p.raw, { source: "hub", key: recordKey(1) });
    if (!parsed.ok) throw new Error("the ledger's record does not parse");
    const bytes = storedBytes(parsed.record, 1);
    // The ledger stores exactly what the notary would.
    expect(bytes.equals(p.raw)).toBe(true);
    expect(Object.keys(JSON.parse(bytes.toString("utf8")) as object)).toEqual([
      "v",
      "seq",
      "body_c14n",
      "sig",
      "cosig",
    ]);
    // Moved to another position, it parses there and nowhere else.
    const at7 = storedBytes(parsed.record, 7);
    expect(parseEnvelope(at7, { source: "hub", key: recordKey(7) }).ok).toBe(true);
    expect(parseEnvelope(at7, { source: "hub", key: recordKey(1) })).toEqual({ ok: false, stray: "seq_mismatch" });
    // A genesis record's ceremonies are carried too.
    const g = parseEnvelope(L.hub[0]?.bytes as Uint8Array, { source: "hub", key: recordKey(0) });
    if (!g.ok) throw new Error("genesis does not parse");
    const plain = storedBytes(g.record, 0);
    expect(plain.equals(Buffer.from(L.hub[0]?.bytes as Uint8Array))).toBe(true);
    const companion = Buffer.alloc(4627, 1).toString("base64url");
    const paired = storedBytes({ ...g.record, enrol_ml_dsa_87_v1: companion }, 0);
    expect(paired.length).toBeGreaterThan(plain.length + companion.length);
    expect(parseEnvelope(paired, { source: "hub", key: recordKey(0) })).toMatchObject({
      ok: true,
      record: { ...g.record, enrol_ml_dsa_87_v1: companion },
    });
  });
});

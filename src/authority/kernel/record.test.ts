import { describe, expect, it } from "vitest";
import { property } from "../../testing/rng.js";
import { AUTHORITY_CTX, AUTHORITY_KINDS, type AuthorityKind, KIND_CLASSES, type KindClass } from "./body.js";
import { canon } from "./canon.js";
import {
  type AuthorityRecord,
  checkEnvelope,
  ENVELOPE_RULES,
  MAX_CEREMONIES,
  MAX_GENESIS_RECORD_BYTES,
  MAX_RECORD_BYTES,
  MAX_SEQ,
  parseEnvelope,
  RECORD_VERSION,
  recordKey,
  type StrayReason,
  seqOfKey,
  sizeCapFor,
} from "./record.js";

// The stored record: one object per position, `r/<seq>.json` with `seq` zero-padded to 12 digits, written once by the
// notary, at most 64 KiB (genesis and regenesis at most 256 KiB). Its envelope holds the exact signed body text and the
// keeper signatures and ceremonies. Bytes that are not a v2 envelope at a conforming key are a stray: never part of the
// chain, never stopping the walk.

const enc = new TextEncoder();
const H = (c: string) => c.repeat(64);

function bodyOf(kind: AuthorityKind, extra: Record<string, unknown> = {}): string {
  return canon({
    ctx: AUTHORITY_CTX,
    kind,
    instance_id: "prod-1",
    hub_account_id: "111122223333",
    generation: 1,
    epoch: 1,
    epoch_root: kind === "genesis" ? null : H("a"),
    link: kind === "genesis" ? null : { prev: { seq: 6, hash: H("b") } },
    created: "2026-10-03T12:00:00Z",
    sign_by: "2026-10-03T12:15:00Z",
    actor: "k_01HZX3J8K9M2N4P6Q8R0S1T2V3",
    nonce: "AAAAAAAAAAAAAAAAAAAAAA",
    note: "x",
    ...extra,
  });
}

const SIG = { credential_id: "Y3JlZA", authenticator_data: "YXV0aA", client_data_json: "e30", signature: "c2ln" };
const CEREMONY = { credential_id: "Y3JlZA", client_data_json: "e30", attestation_object: "YXR0" };

function envelope(fields: Record<string, unknown>): Uint8Array {
  return enc.encode(JSON.stringify({ v: 2, seq: 7, body_c14n: bodyOf("suppress"), sig: SIG, ...fields }));
}

const AT7 = { source: "hub", key: "r/000000000007.json" } as const;
const MAILBOX = { source: "mailbox" } as const;

function stray(raw: Uint8Array, where: Parameters<typeof parseEnvelope>[1] = AT7): StrayReason | "ok" {
  const r = parseEnvelope(raw, where);
  return r.ok ? "ok" : r.stray;
}

describe("keys", () => {
  it("writes and reads the twelve-digit key", () => {
    expect(recordKey(0)).toBe("r/000000000000.json");
    expect(recordKey(42)).toBe("r/000000000042.json");
    expect(recordKey(MAX_SEQ)).toBe("r/999999999999.json");
    expect(seqOfKey("r/000000000042.json")).toBe(42);
    expect(seqOfKey("r/999999999999.json")).toBe(MAX_SEQ);
    expect(MAX_SEQ).toBe(999_999_999_999);
  });

  it("refuses every key that does not match ^r/\\d{12}\\.json$", () => {
    for (const key of [
      "r/42.json",
      "r/0000000000042.json",
      "/r/000000000042.json",
      "r/000000000042.JSON",
      "r/000000000042.json\n",
      "r/000000000042.json.bak",
      "R/000000000042.json",
      "x/r/000000000042.json",
      "r/00000000004٢.json",
      "r/-00000000042.json",
      "",
    ]) {
      expect(seqOfKey(key), JSON.stringify(key)).toBeNull();
    }
  });

  it("refuses to write a key outside the range", () => {
    for (const seq of [-1, MAX_SEQ + 1, 1.5, Number.NaN]) expect(() => recordKey(seq), String(seq)).toThrow(RangeError);
  });
});

describe("parseEnvelope", () => {
  it("reads a hub record whose seq equals its key", () => {
    const r = parseEnvelope(envelope({}), AT7);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const want: AuthorityRecord = { v: RECORD_VERSION, seq: 7, body_c14n: bodyOf("suppress"), sig: SIG };
    expect(r.record).toEqual(want);
    expect(Object.isFrozen(r.record)).toBe(true);
    expect(Object.isFrozen(r.record.sig)).toBe(true);
  });

  it("reads every optional part", () => {
    const raw = envelope({ cosig: { ...SIG, credential_id: "b3RoZXI" }, ceremonies: [CEREMONY, CEREMONY] });
    const r = parseEnvelope(raw, AT7);
    expect(r.ok && r.record.ceremonies?.length).toBe(2);
    expect(r.ok && r.record.cosig?.credential_id).toBe("b3RoZXI");
  });

  it("reads a mailbox record, which has no seq", () => {
    const raw = enc.encode(JSON.stringify({ v: 2, body_c14n: bodyOf("veto"), sig: SIG }));
    const r = parseEnvelope(raw, MAILBOX);
    expect(r.ok && r.record.seq).toBeUndefined();
    expect(stray(raw, AT7)).toBe("seq_mismatch");
    expect(stray(envelope({}), MAILBOX)).toBe("seq_mismatch");
  });

  it("holds the seq to the key", () => {
    expect(stray(envelope({ seq: 8 }))).toBe("seq_mismatch");
    expect(stray(envelope({ seq: "7" }))).toBe("seq_mismatch");
    expect(stray(envelope({ seq: 7.5 }))).toBe("seq_mismatch");
    expect(stray(envelope({ seq: undefined }))).toBe("seq_mismatch");
    expect(stray(envelope({}), { source: "hub", key: "r/7.json" })).toBe("bad_key");
    expect(stray(envelope({}), { source: "hub", key: "r/000000000007.json " })).toBe("bad_key");
  });

  it("is a stray unless it is version 2", () => {
    expect(stray(envelope({ v: 1 }))).toBe("wrong_version");
    expect(stray(envelope({ v: 3 }))).toBe("wrong_version");
    expect(stray(envelope({ v: "2" }))).toBe("wrong_version");
    expect(stray(envelope({ v: undefined }))).toBe("wrong_version");
  });

  it("is a stray for bytes that are not strict JSON", () => {
    expect(stray(enc.encode("not json"))).toBe("not_json");
    expect(stray(enc.encode(`${JSON.stringify({ v: 2 })}x`))).toBe("not_json");
    const text = new TextDecoder().decode(envelope({}));
    expect(stray(enc.encode(`﻿${text}`))).toBe("not_json");
    expect(stray(enc.encode(text.replace('{"v":2,', '{"v":2,"v":2,')))).toBe("not_json");
    expect(stray(new Uint8Array(0))).toBe("not_json");
  });

  it("is a stray for bytes that are not UTF-8", () => {
    const raw = envelope({});
    for (const bad of [[0xff], [0xc0, 0xaf], [0xed, 0xa0, 0x80], [0x80]]) {
      const mixed = new Uint8Array([...raw.slice(0, 20), ...bad, ...raw.slice(20)]);
      expect(stray(mixed)).toBe("not_utf8");
    }
  });

  it("is a stray for any envelope out of shape", () => {
    const cases: Record<string, unknown>[] = [
      { extra: 1 },
      { body_c14n: 5 },
      { body_c14n: "" },
      { sig: null },
      { sig: "c2ln" },
      { sig: { ...SIG, extra: "eA" } },
      { sig: { ...SIG, signature: undefined } },
      { sig: { ...SIG, signature: "c2ln=" } },
      { sig: { ...SIG, signature: "c2l+" } },
      { sig: { ...SIG, signature: "" } },
      { sig: { ...SIG, credential_id: "Y3JlZB" } },
      { cosig: 1 },
      { ceremonies: [] },
      { ceremonies: Array.from({ length: MAX_CEREMONIES + 1 }, () => CEREMONY) },
      { ceremonies: [{ ...CEREMONY, attestation_object: 7 }] },
      { ceremonies: [{ ...CEREMONY, extra: "eA" }] },
      { ceremonies: [{ ...CEREMONY, client_data_json: undefined }] },
      { ceremonies: CEREMONY },
    ];
    for (const over of cases) expect(stray(envelope(over)), JSON.stringify(over)).toBe("not_envelope");
    expect(stray(enc.encode("[]"))).toBe("not_envelope");
    expect(stray(enc.encode("null"))).toBe("not_envelope");
    expect(stray(enc.encode('"r"'))).toBe("not_envelope");
    expect(stray(enc.encode('{"__proto__":{"v":2},"seq":7}'))).toBe("wrong_version");
  });

  it("leaves the body unread: a body that is not canonical is the fold's refusal, not a stray", () => {
    expect(stray(envelope({ body_c14n: "{ }" }))).toBe("ok");
  });

  it("caps genesis, regenesis, acceptance and confirmation at 256 KiB and all other records at 64 KiB", () => {
    expect(MAX_RECORD_BYTES).toBe(64 * 1024);
    expect(MAX_GENESIS_RECORD_BYTES).toBe(256 * 1024);
    for (const kind of AUTHORITY_KINDS) {
      expect(sizeCapFor(kind), kind).toBe(
        ["genesis", "regenesis", "keeper.accept", "keeper.confirm"].includes(kind)
          ? MAX_GENESIS_RECORD_BYTES
          : MAX_RECORD_BYTES,
      );
    }
    const padded = (kind: AuthorityKind, bytes: number) => {
      const base: Record<string, unknown> = { v: 2, seq: 7, body_c14n: "", sig: SIG };
      if (kind === "genesis") {
        delete base.sig;
        base.ceremonies = [CEREMONY, CEREMONY];
      }
      const shell = enc.encode(JSON.stringify({ ...base, body_c14n: bodyOf(kind, { pad: "" }) })).length;
      base.body_c14n = bodyOf(kind, { pad: "p".repeat(bytes - shell) });
      const raw = enc.encode(JSON.stringify(base));
      expect(raw.length).toBe(bytes);
      return raw;
    };
    expect(stray(padded("suppress", MAX_RECORD_BYTES))).toBe("ok");
    expect(stray(padded("suppress", MAX_RECORD_BYTES + 1))).toBe("too_large");
    expect(stray(padded("genesis", MAX_RECORD_BYTES + 1))).toBe("ok");
    expect(stray(padded("genesis", MAX_GENESIS_RECORD_BYTES))).toBe("ok");
    expect(stray(padded("genesis", MAX_GENESIS_RECORD_BYTES + 1))).toBe("too_large");
    for (const kind of ["keeper.accept", "keeper.confirm"] as const) {
      expect(stray(padded(kind, MAX_GENESIS_RECORD_BYTES))).toBe("ok");
      expect(stray(padded(kind, MAX_GENESIS_RECORD_BYTES + 1))).toBe("too_large");
    }
    // A large body whose kind cannot be read is not given the larger cap.
    const unreadable = padded("genesis", MAX_RECORD_BYTES + 100);
    const text = new TextDecoder().decode(unreadable).replace('\\"kind\\":\\"genesis\\"', '\\"kind\\" :\\"genesis\\"');
    expect(stray(enc.encode(text))).toBe("too_large");
  });

  it("checks the size before reading anything", () => {
    const huge = new Uint8Array(MAX_GENESIS_RECORD_BYTES + 1).fill(0xff);
    expect(stray(huge)).toBe("too_large");
  });

  it("never throws, and a stray names only a reason word, whatever the bytes", () => {
    const base = envelope({ ceremonies: [CEREMONY] });
    const reasons: readonly string[] = [
      "too_large",
      "not_utf8",
      "not_json",
      "not_envelope",
      "wrong_version",
      "bad_key",
      "seq_mismatch",
    ];
    property({ seed: 33, runs: 3000 }, (rand) => {
      const raw = new Uint8Array(base);
      const n = rand.int(1, 3);
      for (let i = 0; i < n; i += 1) raw[rand.int(0, raw.length - 1)] = rand.int(0, 255);
      const r = parseEnvelope(raw, rand.chance(0.5) ? AT7 : MAILBOX);
      if (!r.ok) {
        expect(reasons).toContain(r.stray);
        expect(Object.keys(r).sort()).toEqual(["ok", "stray"]);
      }
    });
  });
});

describe("checkEnvelope: what each kind's envelope must carry", () => {
  const rec = (parts: Partial<AuthorityRecord>): AuthorityRecord => ({ v: 2, seq: 7, body_c14n: "{}", ...parts });

  it("genesis, regenesis and keeper.accept carry no sig and one ceremony per new credential", () => {
    for (const kind of ["genesis", "regenesis", "keeper.accept"] as const) {
      expect(ENVELOPE_RULES[kind].sig, kind).toBe("absent");
      expect(ENVELOPE_RULES[kind].ceremonies, kind).toBe("required");
      expect(checkEnvelope(rec({ ceremonies: [CEREMONY] }), kind, "special"), kind).toBeNull();
      expect(checkEnvelope(rec({ ceremonies: [CEREMONY], sig: SIG }), kind, "special"), kind).toBe("envelope_mismatch");
      expect(checkEnvelope(rec({}), kind, "special"), kind).toBe("envelope_mismatch");
    }
  });

  it("credential.add carries a sig and its ceremony", () => {
    expect(checkEnvelope(rec({ sig: SIG, ceremonies: [CEREMONY] }), "credential.add", "root")).toBeNull();
    expect(checkEnvelope(rec({ sig: SIG }), "credential.add", "root")).toBe("envelope_mismatch");
    expect(checkEnvelope(rec({ ceremonies: [CEREMONY] }), "credential.add", "root")).toBe("envelope_mismatch");
  });

  it("every other kind carries a sig and no ceremony", () => {
    const special: readonly AuthorityKind[] = ["genesis", "regenesis", "keeper.accept", "credential.add"];
    for (const kind of AUTHORITY_KINDS) {
      if (special.includes(kind)) continue;
      expect(ENVELOPE_RULES[kind], kind).toEqual({ sig: "required", ceremonies: "absent" });
      for (const cls of KIND_CLASSES[kind]) {
        expect(checkEnvelope(rec({ sig: SIG }), kind, cls), kind).toBeNull();
        expect(checkEnvelope(rec({}), kind, cls), kind).toBe("envelope_mismatch");
        expect(checkEnvelope(rec({ sig: SIG, ceremonies: [CEREMONY] }), kind, cls), kind).toBe("envelope_mismatch");
      }
    }
  });

  it("a cosig is only for a stand-down, and from a different credential", () => {
    const cosig = { ...SIG, credential_id: "b3RoZXI" };
    expect(checkEnvelope(rec({ sig: SIG, cosig }), "defend.pause", "standdown")).toBeNull();
    expect(checkEnvelope(rec({ sig: SIG, cosig }), "credential.freeze", "standdown")).toBeNull();
    expect(checkEnvelope(rec({ sig: SIG, cosig }), "credential.freeze", "restraint")).toBe("envelope_mismatch");
    expect(checkEnvelope(rec({ sig: SIG, cosig }), "suppress", "quiet.narrow")).toBe("envelope_mismatch");
    expect(checkEnvelope(rec({ sig: SIG, cosig: SIG }), "defend.pause", "standdown")).toBe("envelope_mismatch");
    expect(checkEnvelope(rec({ cosig }), "defend.pause", "standdown")).toBe("envelope_mismatch");
  });

  it("refuses a class the kind cannot take", () => {
    expect(checkEnvelope(rec({ sig: SIG }), "suppress", "restraint" as KindClass)).toBe("envelope_mismatch");
    expect(checkEnvelope(rec({ ceremonies: [CEREMONY] }), "genesis", "root")).toBe("envelope_mismatch");
  });
});

import { expect, it } from "vitest";
import register from "../pq/data/coverage.json" with { type: "json" };
import { DAY, hex, keeperId, Ledger, newKey, SETUP_CODE } from "../testing/authority-ledger.js";
import { fold } from "./kernel/fold.js";
import { GENESIS_DOMAIN, OWNER_DOMAIN, ownerCommitment, ownerFingerprint, setupCommitment } from "./kernel/genesis.js";
import { RECOVERY_DOMAIN, recoveryCommitment } from "./kernel/regenesis.js";
import { SEAL_WORDS } from "./kernel/seal.js";
import { codeFromWords, codeWords, drawSetupV2, SETUP_CODE_BYTES, SETUP_V2_BYTES } from "./setup-words.js";

it("keeps the v1 spelling and commitment and reads all 256 bits of v2", () => {
  expect(codeWords(SETUP_CODE)).toHaveLength(13);
  expect(codeFromWords(codeWords(SETUP_CODE).join(" "))).toEqual({
    ok: true,
    code: SETUP_CODE,
    commitment: hex(GENESIS_DOMAIN + SETUP_CODE),
  });
  expect(SETUP_CODE_BYTES).toBe(32);
  expect(SETUP_V2_BYTES).toBe(SETUP_CODE_BYTES);
  expect(register.setupCommitmentV2).toEqual({
    entropyBits: SETUP_V2_BYTES * 8,
    derivation: "SHA-256",
    codePrefix: "v2_",
    defaultGeneration: true,
    memoryHard: false,
  });
  expect(() => drawSetupV2(() => new Uint8Array(31))).toThrow();
  const codes = new Set<string>();
  for (let i = 0; i < 256; i++) {
    const d = drawSetupV2((n) => {
      const raw = new Uint8Array(n);
      raw[i >> 3] = 1 << (i % 8);
      return raw;
    });
    codes.add(d.code);
    expect(d.words).toHaveLength(27);
    expect(codeFromWords(d.words.join(" "))).toEqual({
      ok: true,
      code: d.code,
      commitment: hex(GENESIS_DOMAIN + d.code),
    });
  }
  expect(codes.size).toBe(256);
});
it("rejects aliases in both base32 and word padding, and a wrong checksum", () => {
  const d = drawSetupV2((n) => new Uint8Array(n));
  expect(d.code).toBe("v2_" + "A".repeat(52));
  for (const v of [d.code.slice(3), d.code.slice(0, -1) + "B", d.code + "=", d.code.replace("v2", "v3")])
    expect(setupCommitment(v)).toBeNull();
  const w = [...d.words];
  w[25] = SEAL_WORDS[1] as string;
  expect(codeFromWords(w.join(" ")).ok).toBe(false);
  w[25] = d.words[25] as string;
  w[26] = SEAL_WORDS[0] as string;
  expect(codeFromWords(w.join(" ")).ok).toBe(false);
});
it("folds v2 owner-bound genesis and recovery under separate domains", () => {
  const { code } = drawSetupV2((n) => new Uint8Array(n).fill(255));
  const fp = ownerFingerprint(code, "first@example.test");
  const l = new Ledger();
  l.genesisCommitment = ownerCommitment(code, fp);
  expect(l.genesisCommitment).toBe(hex(OWNER_DOMAIN + code + "\0" + fp));
  l.recovery = recoveryCommitment(code);
  expect(l.recovery).toBe(hex(RECOVERY_DOMAIN + code));
  l.genesis([newKey(keeperId(1))], undefined, {
    setup: { code, owner_fp: fp },
    recovery: { lock_days: 7, commitment: l.recovery },
  });
  l.regenesis(code, [newKey(keeperId(2))]);
  l.wait(8 * DAY);
  expect(fold(l.input(), l.now()).epoch).toBe(2);
});

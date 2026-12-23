import { describe, expect, it } from "vitest";
import { finding, manifest, PREV_RUN_ID, RUN_ID, SHA_A, SHA_B } from "../model/__fixtures__/samples.js";
import { findingIdFor, fingerprintFor } from "../model/finding.js";
import { chainHash, GENESIS_CHAIN_HASH } from "../model/manifest.js";
import { type ChainLink, canonicalJson, coverageHash, linkChain, reportHash, verifyChain } from "./chain.js";

const RUN_C = "01J9Q7ZZZZZZZZZZZZZZZZZZZZ";

function secondFinding() {
  const fp = fingerprintFor("V-013a", 1, ["e/2222222222"]);
  return { ...finding(), rule_id: "V-013a" as const, fingerprint: fp, finding_id: findingIdFor(fp) };
}

describe("reportHash", () => {
  it("is the sha256 of the RFC 8785 form and ignores rule evaluation order", () => {
    const a = finding();
    const b = secondFinding();
    expect(reportHash([a, b])).toBe(reportHash([b, a]));
    expect(reportHash([a, b])).toMatch(/^[0-9a-f]{64}$/);
    expect(reportHash([a])).not.toBe(reportHash([a, b]));
  });

  it("moves when any finding content moves", () => {
    const a = finding();
    expect(reportHash([a])).not.toBe(reportHash([{ ...a, age_days: 1 }]));
  });

  it("canonicalises keys and refuses undefined", () => {
    expect(canonicalJson({ b: 1, a: [2, { d: 1, c: 2 }] })).toBe('{"a":[2,{"c":2,"d":1}],"b":1}');
    expect(() => canonicalJson(undefined)).toThrow(TypeError);
    const coverage = manifest().coverage;
    expect(coverageHash(coverage)).toMatch(/^[0-9a-f]{64}$/);
    expect(coverageHash({ ...coverage, accounts: [...coverage.accounts].reverse() })).not.toBe(coverageHash(coverage));
  });
});

describe("linkChain / verifyChain", () => {
  it("chains from genesis on a first run and from the previous head otherwise", () => {
    const first = linkChain(null, SHA_A, PREV_RUN_ID);
    expect(first.prev_chain_hash).toBe(GENESIS_CHAIN_HASH);
    expect(first.chain_hash).toBe(chainHash(GENESIS_CHAIN_HASH, SHA_A, PREV_RUN_ID));
    const second = linkChain(first.chain_hash, SHA_B, RUN_ID);
    const third = linkChain(second.chain_hash, SHA_A, RUN_C);
    expect(verifyChain([first, second, third], { expect_genesis: true })).toEqual({ ok: true, length: 3 });
    expect(verifyChain([second, third])).toEqual({ ok: true, length: 2 });
    expect(verifyChain([])).toEqual({ ok: true, length: 0 });
  });

  it("names the first broken link and why", () => {
    const first = linkChain(null, SHA_A, PREV_RUN_ID);
    const second = linkChain(first.chain_hash, SHA_B, RUN_ID);
    const third = linkChain(second.chain_hash, SHA_A, RUN_C);
    const tampered: ChainLink = { ...second, report_hash: SHA_A };
    expect(verifyChain([first, tampered, third])).toEqual({ ok: false, run_id: RUN_ID, reason: "self_hash" });
    const rechained = linkChain(SHA_A, SHA_B, RUN_ID);
    expect(verifyChain([first, rechained])).toEqual({ ok: false, run_id: RUN_ID, reason: "prev_link" });
    expect(verifyChain([second, third], { expect_genesis: true })).toEqual({
      ok: false,
      run_id: RUN_ID,
      reason: "genesis",
    });
    expect(verifyChain([second, linkChain(second.chain_hash, SHA_A, PREV_RUN_ID)])).toEqual({
      ok: false,
      run_id: PREV_RUN_ID,
      reason: "order",
    });
  });
});

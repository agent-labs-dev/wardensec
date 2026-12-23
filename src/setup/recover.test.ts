import { describe, expect, it } from "vitest";
import { ADD_SPARE_PASSKEY, ALL_KEEPER_KEYS_LOST } from "../authority/genesis-words.js";
import { fold } from "../authority/kernel/fold.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { SETUP_USAGE, setupDispatch } from "./dispatch.js";
import { carryOf, newGenerationCommitment, newGenerationDecision, nextGeneration, recoverLines } from "./recover.js";

// The launch release offers one recovery path, the account owner's new generation, which carries the signed
// policy by its head hash. The 7-day regenesis and the Witness recovery commitment are later.

describe("the next generation", () => {
  it("is one on, two digits, and stops at 99", () => {
    expect(nextGeneration("01")).toBe("02");
    expect(nextGeneration("09")).toBe("10");
    expect(nextGeneration("98")).toBe("99");
    expect(nextGeneration("99")).toBeNull();
    for (const bad of ["00", "1", "100", "x1", ""]) expect(nextGeneration(bad)).toBeNull();
  });

  it("starts only from a generation that was founded, so a second run cannot move on again", () => {
    expect(newGenerationDecision({ carried: "01", typed: undefined, positionZero: "present" })).toMatchObject({
      kind: "next",
      value: "02",
    });
    expect(newGenerationDecision({ carried: "02", typed: undefined, positionZero: "absent" })).toMatchObject({
      kind: "refuse",
      why: expect.stringMatching(/no first signature yet[\s\S]*A06b/),
    });
    for (const positionZero of [null, { unread: "refused" }] as const) {
      expect(newGenerationDecision({ carried: "01", typed: undefined, positionZero }).kind).toBe("refuse");
    }
    expect(newGenerationDecision({ carried: "unread", typed: undefined, positionZero: "present" }).kind).toBe("refuse");
    expect(newGenerationDecision({ carried: null, typed: undefined, positionZero: "present" }).kind).toBe("refuse");
    expect(newGenerationDecision({ carried: "99", typed: undefined, positionZero: "present" }).kind).toBe("refuse");
    expect(newGenerationDecision({ carried: "01", typed: "02", positionZero: "present" }).kind).toBe("next");
    expect(newGenerationDecision({ carried: "01", typed: "05", positionZero: "present" }).kind).toBe("refuse");
  });

  it("is founded with new setup words, typed, never the spent ones", () => {
    const LIVE = "a".repeat(64);
    expect(newGenerationCommitment({ carried: LIVE, typed: "b".repeat(64) }).kind).toBe("typed");
    expect(newGenerationCommitment({ carried: null, typed: "b".repeat(64) }).kind).toBe("typed");
    expect(newGenerationCommitment({ carried: LIVE, typed: LIVE })).toMatchObject({ kind: "refuse", why: /spent/ });
    expect(newGenerationCommitment({ carried: LIVE, typed: undefined })).toMatchObject({
      kind: "refuse",
      why: /setup code/,
    });
    expect(newGenerationCommitment({ carried: LIVE, typed: "B".repeat(64) }).kind).toBe("refuse");
    expect(newGenerationCommitment({ carried: "unread", typed: "b".repeat(64) }).kind).toBe("refuse");
  });
});

describe("what the new first signature carries", () => {
  it("names the old generation and its head when the old ledger verified", () => {
    const L = new Ledger();
    L.genesis([newKey(keeperId(1), true)]);
    const state = fold(L.input(), L.now());
    const c = carryOf(state);
    expect(c).toEqual({ ok: true, carry: { generation: 1, head_sha256: state.head?.hash } });
    expect(state.head?.hash).toMatch(/^[0-9a-f]{64}$/);
  });

  it("carries nothing from a ledger that did not verify, or that was never founded, and says so", () => {
    const empty = new Ledger();
    expect(carryOf(fold(empty.input(), empty.now()))).toMatchObject({ ok: false, why: /never founded/ });
    const L = new Ledger();
    L.genesis([newKey(keeperId(1))]);
    const degraded = fold(L.input({ commitments: { genesis: "f".repeat(64), recovery: null } }), L.now());
    expect(carryOf(degraded)).toMatchObject({ ok: false, why: /did not verify[\s\S]*defaults/ });
  });
});

describe("setup recover", () => {
  const run = async (argv: string[]) => {
    const out: string[] = [];
    const err: string[] = [];
    const code = await setupDispatch(argv, {
      env: {},
      stdout: (t) => void out.push(t),
      stderr: (t) => void err.push(t),
      exists: () => false,
      isTTY: false,
      loader: () => Promise.reject(new Error("no AWS for setup recover")),
    });
    return { code, out: out.join(""), err: err.join("") };
  };

  it.each([
    ["setup", "recover", "--new-generation"],
    ["setup", "recover"],
  ])("refuses recovery without reading AWS or offering a new ledger generation (%s)", async (...args) => {
    const r = await run(args);
    expect(r.code).not.toBe(0);
    expect(r.out).toBe("");
    expect(r.err).toContain(ALL_KEEPER_KEYS_LOST);
    expect(r.err).toContain(ADD_SPARE_PASSKEY);
    expect(r.err).not.toContain("setup do --step A18");
    expect(recoverLines()).toEqual([ALL_KEEPER_KEYS_LOST, expect.stringContaining("ten years"), ADD_SPARE_PASSKEY]);
    expect(r.err).toContain("warden footprint --after-uninstall");
    expect(SETUP_USAGE).toMatch(/remove\s+Warden and reinstall it/);
  });
});

import { describe, expect, it } from "vitest";
import {
  applyQuiet,
  basisId,
  type ComputedEffect,
  ceilingRange,
  checkEffect,
  EFFECT_REFUSALS,
  type Effect,
  MAX_QUIETS,
  passCeiling,
  passExtendTargetOk,
  quietClassFor,
  readEffect,
} from "./effect.js";
import { evaluateChange, POLICY_DEFAULTS, POLICY_KEY_TABLE, quietBasisOf } from "./policykeys.js";
import type { Json } from "./strictjson.js";

const H1 = "a".repeat(64);
const H2 = "b".repeat(64);
const BASIS = { run_id: "run-2026-10-09T06:00:00Z", report_hash: "c".repeat(64) };

function effect(extra: Record<string, unknown> = {}): Record<string, unknown> {
  return { class: "quiet", before_sha256: H1, after_sha256: H2, basis: BASIS, ...extra };
}

function read(raw: unknown): Effect {
  const r = readEffect(raw);
  if (!r.ok) throw new Error("effect did not read");
  return r.effect;
}

describe("readEffect", () => {
  it("reads a full effect", () => {
    const e = read(effect({ quiets: ["f-1", "f-2"], quiets_total: 3, ceiling: 4 }));
    expect(e.ceiling).toBe(4);
  });

  it.each([
    ["an unknown field", effect({ model_says: "safe" })],
    ["an unknown class", effect({ class: "critical_suppress" })],
    ["a short hash", effect({ before_sha256: "abc" })],
    ["an upper-case hash", effect({ after_sha256: H2.toUpperCase() })],
    ["a basis with more", effect({ basis: { ...BASIS, note: "x" } })],
    ["a basis run id of free text", effect({ basis: { ...BASIS, run_id: "see <b>this</b>" } })],
    [
      "too many quiets",
      effect({ quiets: Array.from({ length: MAX_QUIETS + 1 }, (_, i) => `f-${i}`), quiets_total: 200 }),
    ],
    ["a quiet listed twice", effect({ quiets: ["f-1", "f-1"], quiets_total: 2 })],
    ["more quiets than the total", effect({ quiets: ["f-1", "f-2"], quiets_total: 1 })],
    ["quiets without a total", effect({ quiets: ["f-1"] })],
    ["a total without a basis", { class: "quiet", before_sha256: H1, after_sha256: H2, quiets_total: 1 }],
    ["a fractional total", effect({ quiets_total: 1.5 })],
    ["a ceiling without a total", effect({ ceiling: 1 })],
    ["a ceiling of zero", effect({ quiets_total: 0, ceiling: 0 })],
    ["not an object", ["quiet"]],
  ])("refuses %s", (_name, raw) => {
    expect(readEffect(raw)).toEqual({ ok: false, reason: "bad_effect" });
  });
});

describe("checkEffect", () => {
  const computed = (over: Partial<ComputedEffect> = {}): ComputedEffect => ({
    kind: "policy.change",
    class: "quiet",
    before_sha256: H1,
    after_sha256: H2,
    ...over,
  });

  it("refuses a class the kernel did not compute, and hashes that do not match", () => {
    expect(checkEffect(read(effect({ class: "loud" })), computed())).toBe("wrong_class");
    expect(checkEffect(read(effect({ after_sha256: H1 })), computed())).toBe("wrong_effect");
    expect(checkEffect(read(effect({ before_sha256: H2 })), computed())).toBe("wrong_effect");
  });

  it("requires the basis on a quieting class", () => {
    const noBasis = read({ class: "quiet", before_sha256: H1, after_sha256: H2 });
    expect(checkEffect(noBasis, computed())).toBe("basis_required");
    const loud = read({ class: "loud", before_sha256: H1, after_sha256: H2 });
    expect(checkEffect(loud, computed({ class: "loud" }))).toBeNull();
  });

  it("holds an allowlist or asset row's ceiling between quiets_total and twice it plus two", () => {
    const c = computed({ ceilinged: true });
    for (const [ceiling, want] of [
      [2, "bad_ceiling"],
      [3, null],
      [8, null],
      [9, "bad_ceiling"],
    ] as const) {
      expect(checkEffect(read(effect({ quiets_total: 3, ceiling })), c)).toBe(want);
    }
    expect(checkEffect(read(effect({ quiets_total: 0, ceiling: 2 })), c)).toBeNull();
    expect(checkEffect(read(effect()), c)).toBe("ceiling_required");
  });

  it("carries no ceiling on a row without one, or on a loud allowlist change", () => {
    expect(checkEffect(read(effect({ quiets_total: 1, ceiling: 1 })), computed())).toBe("ceiling_refused");
    const loud = read({
      class: "loud",
      before_sha256: H1,
      after_sha256: H2,
      basis: BASIS,
      quiets_total: 0,
      ceiling: 1,
    });
    expect(checkEffect(loud, computed({ class: "loud", ceilinged: true }))).toBe("ceiling_refused");
  });

  it("sets suppress to 1, accept_class to exactly quiets_total, pass.extend to 1", () => {
    const sup = computed({ kind: "suppress", class: "quiet.narrow" });
    expect(checkEffect(read(effect({ class: "quiet.narrow", quiets_total: 1, ceiling: 1 })), sup)).toBeNull();
    expect(checkEffect(read(effect({ class: "quiet.narrow", quiets_total: 1, ceiling: 2 })), sup)).toBe("bad_ceiling");
    const acc = computed({ kind: "accept_class" });
    expect(checkEffect(read(effect({ quiets_total: 5, ceiling: 5 })), acc)).toBeNull();
    expect(checkEffect(read(effect({ quiets_total: 5, ceiling: 6 })), acc)).toBe("bad_ceiling");
    expect(checkEffect(read(effect({ quiets_total: 5 })), acc)).toBe("ceiling_required");
    const ext = computed({ kind: "pass.extend", class: "quiet.narrow" });
    expect(
      checkEffect(read(effect({ class: "quiet.narrow", quiets: ["f-9"], quiets_total: 1, ceiling: 1 })), ext),
    ).toBeNull();
    expect(checkEffect(read(effect({ class: "quiet.narrow", quiets_total: 2, ceiling: 1 })), ext)).toBe("bad_ceiling");
  });

  it("agrees with the policy table's own hashes and class", () => {
    const before = POLICY_DEFAULTS["allowlists.intentionally_public_buckets"] as Json;
    const v = evaluateChange(
      { key: "allowlists.intentionally_public_buckets", op: "add", value: "www.example.org" },
      before,
    );
    expect(v.ok).toBe(true);
    if (!v.ok) return;
    const signed = read(
      effect({ before_sha256: v.before_sha256, after_sha256: v.after_sha256, quiets_total: 1, ceiling: 4 }),
    );
    const c: ComputedEffect = {
      kind: "policy.change",
      class: v.class,
      before_sha256: v.before_sha256,
      after_sha256: v.after_sha256,
      ceilinged: POLICY_KEY_TABLE["allowlists.intentionally_public_buckets"]?.ceiling === true,
    };
    expect(checkEffect(signed, c)).toBeNull();
    expect(ceilingRange("policy.change", "quiet", 1, true)).toEqual([1, 4]);
  });

  it("refuses only in fixed words", () => {
    expect(new Set(EFFECT_REFUSALS).size).toBe(EFFECT_REFUSALS.length);
  });
});

describe("pass.extend", () => {
  it("is quiet.narrow below CRITICAL and quiet at CRITICAL", () => {
    for (const s of ["info", "low", "medium", "high"]) expect(quietClassFor(s)).toBe("quiet.narrow");
    expect(quietClassFor("critical")).toBe("quiet");
    expect(quietClassFor("CRITICAL")).toBeNull();
    expect(quietClassFor(undefined)).toBeNull();
  });

  it("points only at an accept_class or a quieting record on a ceilinged row", () => {
    expect(passExtendTargetOk({ kind: "accept_class", class: "quiet" })).toBe(true);
    expect(passExtendTargetOk({ kind: "policy.change", class: "quiet", ceilinged: true })).toBe(true);
    expect(passExtendTargetOk({ kind: "policy.change", class: "quiet" })).toBe(false);
    expect(passExtendTargetOk({ kind: "policy.change", class: "loud", ceilinged: true })).toBe(false);
    expect(passExtendTargetOk({ kind: "suppress", class: "quiet.narrow" })).toBe(false);
  });

  it("raises its pass's ceiling by one from its own position", () => {
    expect(passCeiling(3, 10, [12, 20], 11)).toBe(3);
    expect(passCeiling(3, 10, [12, 20], 12)).toBe(4);
    expect(passCeiling(3, 10, [12, 20], 25)).toBe(5);
    // An extension positioned before the pass does not count.
    expect(passCeiling(3, 10, [9], 25)).toBe(3);
  });
});

describe("the ceiling a quiet decision carries into the fold", () => {
  it("keeps the ceiling, the basis run and the basis findings of a ceilinged effect", () => {
    const e = read(effect({ quiets: ["f-1", "f-2"], quiets_total: 3, ceiling: 5 }));
    expect(quietBasisOf(e)).toEqual({
      ceiling: 5,
      run_id: BASIS.run_id,
      report_hash: BASIS.report_hash,
      quiets: ["f-1", "f-2"],
      quiets_total: 3,
    });
  });

  it("carries nothing for an effect without a ceiling", () => {
    expect(quietBasisOf(read(effect()))).toBeNull();
    expect(quietBasisOf(read({ class: "loud", before_sha256: H1, after_sha256: H2 }))).toBeNull();
  });
});

describe("applyQuiet", () => {
  const d = (seq: number, ceiling: number, quiets: string[] = []) => ({ seq, ceiling, quiets });

  it("reports which decision quieted which finding, and lists what its basis did not", () => {
    const [a, b] = applyQuiet(
      [d(4, 3, ["aaaaaaaaa1", "aaaaaaaaa2"]), d(7, 2, [])],
      new Map([
        [4, ["f/aaaaaaaaa2", "f/aaaaaaaaa1", "f/aaaaaaaaa3"]],
        [7, ["f/bbbbbbbbb1"]],
      ]),
    );
    expect(a).toEqual({
      seq: 4,
      ceiling: 3,
      quieted: ["f/aaaaaaaaa1", "f/aaaaaaaaa2", "f/aaaaaaaaa3"],
      held: false,
      newly: ["f/aaaaaaaaa3"],
    });
    expect(b).toMatchObject({ seq: 7, held: false, quieted: ["f/bbbbbbbbb1"], newly: ["f/bbbbbbbbb1"] });
  });

  it("holds a decision that would quiet more than its ceiling, and lists nothing as newly quieted for it", () => {
    const [a] = applyQuiet([d(4, 1, ["aaaaaaaaa1"])], new Map([[4, ["f/aaaaaaaaa1", "f/aaaaaaaaa2"]]]));
    expect(a).toMatchObject({ held: true, newly: [], quieted: ["f/aaaaaaaaa1", "f/aaaaaaaaa2"] });
    // Exactly at the ceiling is not over it.
    const [b] = applyQuiet([d(4, 2, ["aaaaaaaaa1"])], new Map([[4, ["f/aaaaaaaaa1", "f/aaaaaaaaa2"]]]));
    expect(b?.held).toBe(false);
  });

  it("counts a quiet no single decision accounts for against every decision's ceiling", () => {
    const out = applyQuiet([d(4, 1), d(7, 2)], new Map([[4, ["f/aaaaaaaaa1"]]]), ["f/ccccccccc1"]);
    expect(out.map((x) => [x.seq, x.quieted.length, x.held])).toEqual([
      [4, 2, true],
      [7, 1, false],
    ]);
    expect(out[1]?.newly).toEqual(["f/ccccccccc1"]);
  });

  it("keys each decision on its own identity, so decisions sharing a position are judged apart", () => {
    // Every change a genesis carried sits at position 0; its identity, not its position, says which is which.
    const out = applyQuiet(
      [
        { ...d(0, 2), id: "k#0" },
        { ...d(0, 2), id: "k#1" },
      ],
      new Map([
        ["k#0", ["f/aaaaaaaaa1"]],
        ["k#1", ["f/bbbbbbbbb1", "f/bbbbbbbbb2", "f/bbbbbbbbb3"]],
      ]),
    );
    expect(out.map((x) => [x.id, x.quieted.length, x.held])).toEqual([
      ["k#0", 1, false],
      ["k#1", 3, true],
    ]);
    // Two decisions under one identity would merge their quiets: refused rather than judged.
    expect(() => applyQuiet([d(0, 2), d(0, 2)], new Map())).toThrow(RangeError);
  });

  it("never quiets more than a ceiling allows without holding it (property)", () => {
    for (let seed = 1; seed < 300; seed++) {
      const ceiling = 1 + (seed % 5);
      const n = (seed * 7) % 9;
      const ids = Array.from({ length: n }, (_, i) => `f/x${String(seed).padStart(4, "0")}${i}`);
      const [j] = applyQuiet([d(seed, ceiling)], new Map([[seed, [...ids, ...ids]]]));
      expect(j?.quieted.length).toBe(n);
      expect(j?.held).toBe(n > ceiling);
      if (!j?.held) expect(j?.newly).toEqual([...ids].sort());
    }
  });

  it("matches a basis id with or without the finding prefix", () => {
    expect(basisId("f/abcdefghij")).toBe("abcdefghij");
    expect(basisId("abcdefghij")).toBe("abcdefghij");
  });
});

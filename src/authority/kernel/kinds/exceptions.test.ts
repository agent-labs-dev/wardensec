import { describe, expect, it } from "vitest";
import { SUPPRESSION_REASONS } from "../../../model/suppression.js";
import { DAY, iso, keeperId, Ledger, MIN, newKey, type Placed, S } from "../../../testing/authority-ledger.js";
import { exceptionFloor } from "../classes.js";
import { FOLD_REFUSALS, type FoldState, fold } from "../fold.js";
import type { Json } from "../strictjson.js";
import {
  boundComponentHolds,
  EXCEPTION_REASON_CODES,
  EXCEPTION_REFUSALS,
  exceptionHashes,
  readSuppress,
} from "./exceptions.js";

// V-047 is not never-quiet; the kernel's floor row caps its exceptions at 30 days at any severity, refuses a class
// acceptance, and holds MALICIOUS_PACKAGE to 24 hours unless the exception is a private_package bound to the
// component's hash, which may run the kernel's own 90 days and ends with the hash.

const K1 = keeperId(1);
const H = (c: string) => c.repeat(64);
const BASIS = { run_id: "run-2026-10-20", report_hash: H("e") };
const HOUR = 3600 * S;

function run(L: Ledger, offset = 0): FoldState {
  const s = fold(L.input(), L.now(offset));
  for (const r of s.refused) expect(FOLD_REFUSALS).toContain(r.reason);
  return s;
}
const reasonOf = (s: FoldState, p: Placed) => s.refused.find((r) => r.body_sha256 === p.body_sha256)?.reason;

function setup() {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  return { L, a, created: () => Math.floor((L.t + MIN - 10 * S) / S) * S };
}
type T = ReturnType<typeof setup>;

function tg(extra: Record<string, Json> = {}, sev = "high"): Record<string, Json> {
  return {
    rule_id: "V-047",
    fingerprint: H("1"),
    ahash: H("2"),
    max_severity: sev,
    finding_id: "7Hx2abcdEF",
    ...extra,
  };
}

function suppress(
  t: T,
  target: Record<string, Json>,
  spanS: number,
  o: { reason_code?: string; refused?: boolean } = {},
): Placed {
  const cls = target.max_severity === "critical" ? "quiet" : "quiet.narrow";
  const h = exceptionHashes(target as never);
  return t.L.put(
    "suppress",
    K1,
    {
      target,
      reason: "Reviewed by the keepers",
      ...(o.reason_code === undefined ? {} : { reason_code: o.reason_code }),
      expires: iso(t.created() + spanS),
      effect: { class: cls, ...h, basis: BASIS, quiets: ["7Hx2abcdEF"], quiets_total: 1, ceiling: 1 },
    },
    { key: t.a, refused: o.refused === true },
  );
}

describe("the V-047 floor row", () => {
  it("is read from floors.json: 30 days, no class, 24 hours for a malicious package", () => {
    expect(exceptionFloor("V-047")).toEqual({
      suppress_max_s: 30 * 86400,
      accept_class_max_s: 0,
      check_max_s: { MALICIOUS_PACKAGE: 86400 },
    });
    expect(exceptionFloor("V-014")).toBeNull();
  });

  it("refuses a 31-day suppress at any severity and takes a 30-day one", () => {
    const t = setup();
    const ok = suppress(t, tg({ check: "EXPLOITED_EXPOSED" }), 30 * DAY);
    const long = suppress(t, tg({ check: "EXPLOITED_EXPOSED" }, "critical"), 31 * DAY, { refused: true });
    const longHigh = suppress(t, tg({ check: "EXPLOITED_POWERFUL" }), 31 * DAY, { refused: true });
    const s = run(t.L);
    expect(reasonOf(s, ok)).toBeUndefined();
    expect(reasonOf(s, long)).toBe("expires_too_long");
    expect(reasonOf(s, longHigh)).toBe("expires_too_long");
  });

  it("allows a critical V-047 suppress for 30 days where the kernel alone would allow 90", () => {
    const t = setup();
    const p = suppress(t, tg({ check: "EXPLOITATION_HERE" }, "critical"), 30 * DAY);
    const s = run(t.L);
    expect(reasonOf(s, p)).toBeUndefined();
    expect(s.decisions.find((d) => d.body_sha256 === p.body_sha256)?.cls).toBe("quiet");
  });

  it("refuses a 25-hour MALICIOUS_PACKAGE suppress and takes 24 hours", () => {
    const t = setup();
    const ok = suppress(t, tg({ check: "MALICIOUS_PACKAGE" }, "critical"), 24 * HOUR, {
      reason_code: "false_positive",
    });
    const long = suppress(t, tg({ check: "MALICIOUS_PACKAGE" }, "critical"), 25 * HOUR, { refused: true });
    const s = run(t.L);
    expect(reasonOf(s, ok)).toBeUndefined();
    expect(reasonOf(s, long)).toBe("expires_too_long");
  });

  it("needs the check the target names, so a missing label cannot buy the longer cap", () => {
    const t = setup();
    const p = suppress(t, tg(), 24 * HOUR, { refused: true });
    expect(reasonOf(run(t.L), p)).toBe("check_required");
  });

  it("refuses a class acceptance of V-047", () => {
    const t = setup();
    const cls = { rule_id: "V-047", facts: { check: "EXPLOITED_EXPOSED" }, max_severity: "high" };
    const h = exceptionHashes(cls as never);
    const p = t.L.put(
      "accept_class",
      K1,
      {
        class: cls,
        reason: "All of them",
        expires: iso(t.created() + 7 * DAY),
        effect: { class: "quiet", ...h, basis: BASIS, quiets: ["a1"], quiets_total: 1, ceiling: 1 },
      },
      { key: t.a, refused: true },
    );
    expect(reasonOf(run(t.L), p)).toBe("class_refused");
  });

  it("does not touch another rule: 30 days narrow and 90 at critical stay the kernel's", () => {
    const t = setup();
    const crit = suppress(t, tg({}, "critical") && { ...tg({}, "critical"), rule_id: "V-014" }, 90 * DAY);
    expect(reasonOf(run(t.L), crit)).toBeUndefined();
  });
});

describe("private_package", () => {
  const sha = H("c");

  it("is bound to the component hash and may run the kernel's 90 days at critical", () => {
    const t = setup();
    const p = suppress(t, tg({ check: "MALICIOUS_PACKAGE", component_sha256: sha }, "critical"), 90 * DAY, {
      reason_code: "private_package",
    });
    const s = run(t.L);
    expect(reasonOf(s, p)).toBeUndefined();
    t.L.wait(13 * 3600 * S);
    const live = run(t.L).exceptions[0];
    expect(live?.reason_code).toBe("private_package");
    expect(live?.target?.component_sha256).toBe(sha);
  });

  it("is refused without the hash, and over the kernel's own 90 days", () => {
    const t = setup();
    const unbound = suppress(t, tg({ check: "MALICIOUS_PACKAGE" }, "critical"), 20 * DAY, {
      reason_code: "private_package",
      refused: true,
    });
    const over = suppress(t, tg({ check: "MALICIOUS_PACKAGE", component_sha256: sha }, "critical"), 91 * DAY, {
      reason_code: "private_package",
      refused: true,
    });
    const s = run(t.L);
    expect(reasonOf(s, unbound)).toBe("private_package_unbound");
    expect(reasonOf(s, over)).toBe("expires_too_long");
  });

  it("does not lift the row's 30 days on a check that has no short cap", () => {
    const t = setup();
    const p = suppress(t, tg({ check: "EXPLOITED_EXPOSED", component_sha256: sha }, "critical"), 60 * DAY, {
      reason_code: "private_package",
      refused: true,
    });
    expect(reasonOf(run(t.L), p)).toBe("expires_too_long");
  });

  it("is voided when the hash changes", () => {
    const t = setup();
    suppress(t, tg({ check: "MALICIOUS_PACKAGE", component_sha256: sha }, "critical"), 90 * DAY, {
      reason_code: "private_package",
    });
    t.L.wait(13 * 3600 * S);
    const x = run(t.L).exceptions[0];
    expect(x).toBeDefined();
    expect(boundComponentHolds(x ?? {}, sha)).toBe(true);
    expect(boundComponentHolds(x ?? {}, H("d"))).toBe(false);
    expect(boundComponentHolds(x ?? {}, null)).toBe(false);
    // Any other reason is not bound to a component.
    expect(boundComponentHolds({ reason_code: "not_affected" }, H("d"))).toBe(true);
  });
});

describe("reason codes", () => {
  it("are the model's SuppressionReason set, exactly", () => {
    expect([...EXCEPTION_REASON_CODES].sort()).toEqual([...SUPPRESSION_REASONS].sort());
  });

  it("takes each of the seven on a suppress, and refuses an unknown word", () => {
    const t = setup();
    const placed = EXCEPTION_REASON_CODES.map((rc, i) => {
      const target = { ...tg({ check: "EXPLOITED_EXPOSED" }), rule_id: "V-046", fingerprint: H(String(i + 3)) };
      const withHash = rc === "private_package" ? { ...target, component_sha256: H("c") } : target;
      return suppress(t, withHash, 10 * DAY, { reason_code: rc });
    });
    const bad = suppress(t, { ...tg({ check: "X" }), rule_id: "V-046" }, 10 * DAY, {
      reason_code: "whim",
      refused: true,
    });
    const s = run(t.L);
    for (const p of placed) expect(reasonOf(s, p)).toBeUndefined();
    expect(reasonOf(s, bad)).toBe("bad_body");
  });

  it("marks a false_positive on the live exception, for the shadow ledger", () => {
    const t = setup();
    suppress(t, tg({ check: "EXPLOITED_EXPOSED" }), 10 * DAY, { reason_code: "false_positive" });
    t.L.wait(13 * 3600 * S);
    expect(run(t.L).exceptions[0]?.reason_code).toBe("false_positive");
  });

  it("reads a body with no reason_code as before", () => {
    const body = {
      target: tg(),
      reason: "x",
      expires: iso(Date.UTC(2026, 10, 1)),
      effect: {},
    } as never;
    expect(readSuppress(body, Date.UTC(2026, 9, 1))?.reason_code).toBeUndefined();
  });

  it("lists the new refusals", () => {
    for (const r of ["class_refused", "check_required", "private_package_unbound"]) {
      expect(EXCEPTION_REFUSALS).toContain(r);
    }
  });
});

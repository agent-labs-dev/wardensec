import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { property, type Rand } from "../../testing/rng.js";
import { canon } from "./canon.js";
import {
  EMPTY_PACK,
  MAX_PACK_RULES,
  PACK_SEVERITIES,
  type PackFacts,
  type PackRef,
  type PackSeverity,
  packDelta,
  packDeltaClass,
  readPack,
} from "./packdelta.js";

// The class of adopting a vendor rule pack is a pure function over the two pack bodies the folder supplies by hash.
// Additions only, or a severity raised, is loud; any retirement, any rule changed in anything but its severity, a
// severity lowered, or a move to an older serial is quiet.

interface Rule {
  id: string;
  severity: PackSeverity;
  match: { over: "asset"; kind: string; where: { field: string; op: "eq"; value: string } };
}

const rule = (n: number, severity: PackSeverity = "medium", value = "x"): Rule => ({
  id: `P-${String(n).padStart(3, "0")}`,
  severity,
  match: { over: "asset", kind: "s3.bucket", where: { field: "public", op: "eq", value } },
});

function packBytes(serial: number, rules: readonly unknown[], over: Record<string, unknown> = {}): Uint8Array {
  return new TextEncoder().encode(
    canon({
      v: 1,
      ctx: "wardensec.rulepack.v1",
      serial,
      issued: "2026-10-01T00:00:00Z",
      min_release: "1.0.0",
      fields_sha256: "f".repeat(64),
      rules,
      changes: [],
      ...over,
    }),
  );
}

const shaOf = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const refOf = (serial: number, b: Uint8Array): PackRef => ({ serial, sha256: shaOf(b) });

function facts(serial: number, rules: readonly Rule[]): PackFacts {
  const b = packBytes(serial, rules);
  const f = readPack(refOf(serial, b), b);
  if (f === null) throw new Error("fixture pack did not read");
  return f;
}

const classOf = (a: PackFacts, b: PackFacts) => packDeltaClass(packDelta(a, b));

describe("readPack: the folder supplies a pack by the hash of its bytes", () => {
  it("reads a pack whose bytes hash to the value and whose serial matches", () => {
    const b = packBytes(3, [rule(1), rule(2, "critical")]);
    const f = readPack(refOf(3, b), b);
    expect(f?.serial).toBe(3);
    expect([...(f?.rules.keys() ?? [])]).toEqual(["P-001", "P-002"]);
    expect(f?.rules.get("P-002")?.severity).toBe("critical");
  });

  it("refuses bytes that do not hash to the name, a serial other than the value's, or no bytes at all", () => {
    const b = packBytes(3, [rule(1)]);
    const other = packBytes(3, [rule(2)]);
    expect(readPack(refOf(3, b), other)).toBeNull();
    expect(readPack({ serial: 4, sha256: shaOf(b) }, b)).toBeNull();
    expect(readPack(refOf(3, b), null)).toBeNull();
  });

  it("refuses a pack that names a vendor rule, a self code, rules.status, repeats an id or is too long", () => {
    for (const bad of [
      [{ ...rule(1), id: "V-002" }],
      [{ ...rule(1), id: "AGENT_BUDGET_REACHED" }],
      [{ ...rule(1), id: "rules.status" }],
      [{ ...rule(1), id: "CR-001" }],
      [rule(1), rule(1)],
      [{ ...rule(1), severity: "urgent" }],
      Array.from({ length: MAX_PACK_RULES + 1 }, (_, i) => rule(i)),
    ]) {
      const b = packBytes(1, bad);
      expect(readPack(refOf(1, b), b)).toBeNull();
    }
    for (const over of [{ v: 2 }, { ctx: "wardensec.release.v1" }, { rules: {} }]) {
      const b = packBytes(1, [rule(1)], over);
      expect(readPack(refOf(1, b), b)).toBeNull();
    }
    const notJson = new TextEncoder().encode("{not json");
    expect(readPack(refOf(1, notJson), notJson)).toBeNull();
  });
});

describe("packDelta classes every change both ways", () => {
  const base = facts(2, [rule(1, "medium"), rule(2, "high")]);

  it("additions only, or a severity raised, are loud; the reverse of each is quiet", () => {
    const added = facts(3, [rule(1, "medium"), rule(2, "high"), rule(3, "low")]);
    expect(classOf(base, added)).toBe("loud");
    expect(packDelta(base, added).added).toEqual(["P-003"]);
    // The reverse retires P-003 and moves to an older serial.
    expect(classOf(added, base)).toBe("quiet");
    expect(packDelta(added, base)).toMatchObject({ retired: ["P-003"], older: true });

    const raised = facts(3, [rule(1, "critical"), rule(2, "high")]);
    expect(classOf(base, raised)).toBe("loud");
    expect(packDelta(base, raised).raised).toEqual(["P-001"]);
    const lowered = facts(4, [rule(1, "medium"), rule(2, "high")]);
    expect(classOf(raised, lowered)).toBe("quiet");
    expect(packDelta(raised, lowered).lowered).toEqual(["P-001"]);
  });

  it("a changed predicate is quiet either way; so is any retirement and any older serial", () => {
    const changed = facts(3, [rule(1, "medium", "y"), rule(2, "high")]);
    expect(classOf(base, changed)).toBe("quiet");
    expect(packDelta(base, changed).changed).toEqual(["P-001"]);
    expect(classOf(facts(4, [rule(1, "medium"), rule(2, "high")]), changed)).toBe("quiet");
    expect(classOf(base, facts(3, [rule(1, "medium")]))).toBe("quiet");
    // The same rules under an older serial still move backwards.
    expect(classOf(base, facts(1, [rule(1, "medium"), rule(2, "high")]))).toBe("quiet");
    // From no pack, any pack only adds; back to none retires everything.
    expect(classOf(EMPTY_PACK, base)).toBe("loud");
    expect(classOf(base, EMPTY_PACK)).toBe("quiet");
  });

  it("an addition alongside a retirement is quiet: anything that may stop posting wins", () => {
    expect(classOf(base, facts(3, [rule(1, "medium"), rule(3, "high")]))).toBe("quiet");
  });
});

describe("packDelta, property", () => {
  const ruleSet = (rand: Rand): Rule[] => {
    const out: Rule[] = [];
    for (let n = 0; n < 12; n += 1) {
      if (rand.chance(0.5)) out.push(rule(n, rand.pick(PACK_SEVERITIES), rand.pick(["a", "b"])));
    }
    return out;
  };

  it("is pure, loud exactly when nothing is retired, changed, lowered or older, and never loud both ways", () => {
    property({ seed: 5051, runs: 500 }, (rand) => {
      const ra = ruleSet(rand);
      const a = facts(rand.int(1, 5), ra);
      const b = facts(rand.int(1, 5), ruleSet(rand));
      const d = packDelta(a, b);
      // Pure: the same two packs give the same delta.
      expect(packDelta(a, b)).toEqual(d);
      // Independent oracle over the rule lists.
      const ids = (f: PackFacts) => [...f.rules.keys()];
      const retired = ids(a).filter((id) => !b.rules.has(id));
      const lowered = ids(b).filter((id) => {
        const x = a.rules.get(id);
        const y = b.rules.get(id);
        return (
          x !== undefined &&
          y !== undefined &&
          PACK_SEVERITIES.indexOf(y.severity) < PACK_SEVERITIES.indexOf(x.severity)
        );
      });
      const changed = ids(b).filter((id) => {
        const x = a.rules.get(id);
        return x !== undefined && x.rest !== b.rules.get(id)?.rest;
      });
      const loud = retired.length === 0 && lowered.length === 0 && changed.length === 0 && b.serial >= a.serial;
      expect(packDeltaClass(d)).toBe(loud ? "loud" : "quiet");
      // A change and its reverse are never both loud unless nothing moved at all.
      if (packDeltaClass(d) === "loud" && packDeltaClass(packDelta(b, a)) === "loud") {
        expect(d.added).toEqual([]);
        expect(d.raised).toEqual([]);
        expect(a.serial).toBe(b.serial);
      }
      // Adding rules to a pack (newer serial, nothing else touched) is always loud.
      const extra = ruleSet(rand).map((r) => ({ ...r, id: `P-${100 + Number(r.id.slice(2))}` }));
      expect(classOf(a, facts(a.serial + 1, [...ra, ...extra]))).toBe("loud");
    });
  });
});

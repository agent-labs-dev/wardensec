import { describe, expect, it } from "vitest";
import type { EvidenceKind, EvidenceRecord } from "../../model/evidence.js";
import { HOSTILE_TEXT } from "../../quarantine/hostile-corpus.js";
import { keyed as keyedRaw, NOW, role, rule } from "./__fixtures__/estate.js";
import { compilePredicate, evalP } from "./eval.js";
import { FIELD_TABLE, type FieldDef, suffixLast } from "./fields.js";
import { recordView } from "./read.js";
import { isWdcRefusal, scopeOf, validateRule } from "./validate.js";

// the hostile corpus in every attacker-text field cannot change a result except through hash equality. A record carries
// the name only as the normaliser keeps it (a keyed hash, and a STR# handle the interpreter never reads); a rule
// carries the keeper's literal, keyed at compile time. Whatever the text, eq holds exactly when the two strings are
// equal, and nothing in it is read as structure, a pattern or an instruction.

const memo = new Map<string, string>();
const keyed = (s: string): string => {
  let h = memo.get(s);
  if (h === undefined) {
    h = keyedRaw(s);
    memo.set(s, h);
  }
  return h;
};

const attacker: { kind: EvidenceKind; f: FieldDef }[] = Object.entries(FIELD_TABLE.kinds).flatMap(([kind, fs]) =>
  (fs ?? []).filter((f) => f.attacker_text).map((f) => ({ kind: kind as EvidenceKind, f })),
);

// A record of the field's kind holding `text` in that field, stored as the normaliser stores a name: the keyed hash at
// the field's keyed path, the text itself only behind an untrusted handle.
function holding(kind: EvidenceKind, f: FieldDef, text: string): EvidenceRecord {
  const base = role(1);
  const material: Record<string, unknown> = {};
  let cur: Record<string, unknown> = material;
  const segs = suffixLast(f.read.path, "_h").split(".");
  segs.forEach((seg, i) => {
    const list = seg.endsWith("[]");
    const key = list ? seg.slice(0, -2) : seg;
    const last = i === segs.length - 1;
    if (last) cur[key] = list ? [keyed(text)] : keyed(text);
    else {
      const next: Record<string, unknown> = {};
      cur[key] = list ? [next] : next;
      cur = next;
    }
  });
  // A field the normaliser keeps among the volatile values (a GuardDuty finding's Id) is held there, as it is read.
  const cls = f.read.from === "volatile" ? "volatile" : "material";
  return { ...base, kind, [cls]: material as never, untrusted: { [`${cls}.${f.read.path}`]: "STR#0001" } };
}

// Every printable corpus entry a keeper could type, every eighth one as the rule's literal (each text is still tried
// against each literal), and two plain words.
const PRINTABLE = HOSTILE_TEXT.filter((t) => /^[\x20-\x7e]{1,128}$/.test(t));
const LITERALS = [...PRINTABLE.filter((_, i) => i % 8 === 0), "build-agent", "default"];

describe("the hostile corpus in every attacker-text field", () => {
  it("has a corpus and fields to hold it", () => {
    expect(HOSTILE_TEXT.length).toBeGreaterThan(10);
    expect(attacker.length).toBeGreaterThan(5);
    expect(LITERALS.length).toBeGreaterThan(5);
  });

  it("changes a result only through hash equality", () => {
    for (const { kind, f } of attacker) {
      const scope = scopeOf(FIELD_TABLE, kind);
      if (scope === undefined) throw new Error(kind);
      const views = [...HOSTILE_TEXT, "build-agent"].map((text) => ({
        text,
        view: recordView(holding(kind, f, text), NOW),
      }));
      for (const lit of LITERALS) {
        const eq = compilePredicate({ eq: [f.name, lit] }, scope, { keyed });
        const ne = compilePredicate({ ne: [f.name, lit] }, scope, { keyed });
        const inn = compilePredicate({ in: [f.name, [lit, "build-agent"]] }, scope, { keyed });
        for (const { text, view } of views) {
          const c = { visits: 0 };
          expect(evalP(eq, view, c), `${kind} ${f.name}`).toBe(text === lit);
          expect(evalP(ne, view, c)).toBe(text !== lit);
          expect(evalP(inn, view, c)).toBe(text === lit || text === "build-agent");
        }
      }
    }
  });

  it("refuses or accepts every hostile literal as data, never by throwing, and never echoes it in a refusal", () => {
    const { kind, f } = attacker[0] as { kind: EvidenceKind; f: FieldDef };
    for (const text of HOSTILE_TEXT) {
      const r = validateRule(rule({ over: "asset", kind, where: { eq: [f.name, text] } }), {
        table: FIELD_TABLE,
        fields_sha256: rule({ over: "asset", kind, where: { exists: "id" } }).fields_sha256,
      });
      if (isWdcRefusal(r)) {
        expect(["WDC_SCHEMA", "WDC_LIMIT"]).toContain(r.code);
        if (text.length > 3) expect(JSON.stringify(r)).not.toContain(text);
      }
    }
  });

  it("reads nothing from the untrusted side table: the same keyed value with different handles gives the same answer", () => {
    const { kind, f } = attacker[0] as { kind: EvidenceKind; f: FieldDef };
    const scope = scopeOf(FIELD_TABLE, kind);
    if (scope === undefined) throw new Error(kind);
    const p = compilePredicate({ eq: [f.name, "build-agent"] }, scope, { keyed });
    const a = holding(kind, f, "build-agent");
    const b = { ...a, untrusted: { [`material.${f.read.path}`]: "STR#9999" } };
    expect(evalP(p, recordView(a, NOW), { visits: 0 })).toBe(true);
    expect(evalP(p, recordView(b, NOW), { visits: 0 })).toBe(true);
  });
});

import { describe, expect, it } from "vitest";
import { property, type Rand } from "../../testing/rng.js";
import { type Json, MAX_DEPTH, parseStrict, type StrictJsonFault } from "./strictjson.js";

// Strict JSON: the kernel's only parser. It reads RFC 8259 and refuses four things JSON.parse lets through or cannot
// see: a duplicate key, a byte order mark, trailing data and nesting deeper than 16. It also refuses a lone surrogate
// and a number too large to hold, so every value it returns can be written back. It is never more lenient than
// JSON.parse: whatever it takes, JSON.parse takes and reads the same way.

function fault(text: string): StrictJsonFault | "none" {
  const r = parseStrict(text);
  return r.ok ? "none" : r.fault;
}

function value(text: string): Json {
  const r = parseStrict(text);
  if (!r.ok) throw new Error(`refused (${r.fault} at ${r.at}): ${JSON.stringify(text)}`);
  return r.value;
}

function nested(levels: number, open = "[", close = "]"): string {
  return open.repeat(levels) + close.repeat(levels);
}

// ---------------------------------------------------------------------------------------------------------------
// Generated JSON text in every form the grammar allows: whitespace between tokens, floats and exponents, every
// escape, upper- and lower-case hex, and keys that differ only in how they are escaped.

const WS = [" ", "\t", "\n", "\r"];

function ws(rand: Rand): string {
  if (!rand.chance(0.3)) return "";
  return Array.from({ length: rand.int(1, 3) }, () => rand.pick(WS)).join("");
}

function hex4(code: number, upper: boolean): string {
  const h = code.toString(16).padStart(4, "0");
  return upper ? h.toUpperCase() : h;
}

// A string literal and the string it means.
function stringLiteral(rand: Rand, maxLen: number): { text: string; means: string } {
  let text = '"';
  let means = "";
  const len = rand.int(0, maxLen);
  for (let i = 0; i < len; i += 1) {
    switch (rand.int(0, 7)) {
      case 0: {
        const [lit, ch] = rand.pick([
          ['\\"', '"'],
          ["\\\\", "\\"],
          ["\\/", "/"],
          ["\\b", "\b"],
          ["\\f", "\f"],
          ["\\n", "\n"],
          ["\\r", "\r"],
          ["\\t", "\t"],
        ]);
        text += lit;
        means += ch;
        break;
      }
      case 1: {
        // A \u escape of any non-surrogate BMP code unit.
        const c = rand.int(0, 0xffff - 0x800);
        const code = c >= 0xd800 ? c + 0x800 : c;
        text += `\\u${hex4(code, rand.chance(0.5))}`;
        means += String.fromCharCode(code);
        break;
      }
      case 2: {
        // A pair, escaped or raw.
        const cp = rand.int(0x10000, 0x10ffff);
        const s = String.fromCodePoint(cp);
        if (rand.chance(0.5)) {
          const up = rand.chance(0.5);
          text += `\\u${hex4(s.charCodeAt(0), up)}\\u${hex4(s.charCodeAt(1), up)}`;
        } else {
          text += s;
        }
        means += s;
        break;
      }
      case 3: {
        const c = String.fromCharCode(rand.int(0x7f, 0xd7ff));
        text += c;
        means += c;
        break;
      }
      default: {
        let c = String.fromCharCode(rand.int(0x20, 0x7e));
        if (c === '"' || c === "\\") c = "a";
        text += c;
        means += c;
      }
    }
  }
  return { text: `${text}"`, means };
}

// Exponents stay at or below 280 so every literal fits a double; a literal that does not is a refusal of its own.
function numberLiteral(rand: Rand): string {
  let s = rand.chance(0.3) ? "-" : "";
  s += rand.chance(0.2) ? "0" : String(rand.int(1, 9)) + String(rand.int(0, 10 ** rand.int(0, 12)));
  if (rand.chance(0.3)) s += `.${String(rand.int(0, 999999)).padStart(rand.int(1, 6), "0")}`;
  if (rand.chance(0.2)) s += `${rand.pick(["e", "E"])}${rand.pick(["", "+", "-"])}${rand.int(0, 280)}`;
  return s;
}

function jsonText(rand: Rand, depth: number): string {
  switch (rand.int(0, depth <= 0 ? 3 : 5)) {
    case 0:
      return rand.pick(["true", "false", "null"]);
    case 1:
      return numberLiteral(rand);
    case 2:
    case 3:
      return stringLiteral(rand, 10).text;
    case 4: {
      const items = Array.from({ length: rand.int(0, 4) }, () => ws(rand) + jsonText(rand, depth - 1) + ws(rand));
      return `[${items.length === 0 ? ws(rand) : items.join(",")}]`;
    }
    default: {
      const seen = new Set<string>();
      const members: string[] = [];
      for (let i = rand.int(0, 5); i > 0; i -= 1) {
        const key = stringLiteral(rand, 5);
        if (seen.has(key.means)) continue;
        seen.add(key.means);
        members.push(`${ws(rand)}${key.text}${ws(rand)}:${ws(rand)}${jsonText(rand, depth - 1)}${ws(rand)}`);
      }
      return `{${members.length === 0 ? ws(rand) : members.join(",")}}`;
    }
  }
}

function sameAsJsonParse(text: string): void {
  const ours = value(text);
  const theirs: unknown = JSON.parse(text);
  expect(ours).toEqual(theirs);
  // toEqual does not tell 0 from -0; the sign of a zero must survive.
  if (typeof theirs === "number") expect(Object.is(ours, theirs)).toBe(true);
}

// ---------------------------------------------------------------------------------------------------------------

describe("strict JSON reads valid JSON exactly as JSON.parse does", () => {
  it("agrees with JSON.parse on 10,000 generated texts", () => {
    property({ seed: 0x0a1_11, runs: 10_000 }, (rand) => {
      sameAsJsonParse(ws(rand) + jsonText(rand, rand.int(0, 6)) + ws(rand));
    });
  });

  it("reads every scalar at the top", () => {
    for (const t of ["0", "-0", "1", "-1", "1.5", "1e3", "1E-3", "-0.0e+0", "true", "false", "null", '""', '"a"']) {
      sameAsJsonParse(t);
    }
    expect(Object.is(value("-0"), -0)).toBe(true);
  });

  it("allows the four JSON whitespace characters around every token", () => {
    expect(value(' \t\n\r{ "a" :\n[ 1 ,\t2 ] } \r\n')).toEqual({ a: [1, 2] });
  });

  it("keeps a __proto__ key as an own key and never touches a prototype", () => {
    const v = value('{"__proto__":{"polluted":true},"constructor":1}') as Record<string, unknown>;
    expect(Object.getPrototypeOf(v)).toBe(null);
    expect(Object.keys(v)).toEqual(["__proto__", "constructor"]);
    expect(Object.getOwnPropertyDescriptor(v, "__proto__")?.value).toEqual({ polluted: true });
    expect(({} as Record<string, unknown>).polluted).toBeUndefined();
  });

  it("returns frozen objects and arrays", () => {
    const v = value('{"a":[{"b":1}]}') as { a: { b: number }[] };
    expect(Object.isFrozen(v)).toBe(true);
    expect(Object.isFrozen(v.a)).toBe(true);
    expect(Object.isFrozen(v.a[0])).toBe(true);
  });
});

describe("strict JSON refuses what the kernel must not read", () => {
  it("refuses a byte order mark", () => {
    expect(fault("\ufeff{}")).toBe("bom");
    expect(fault('\ufeff"a"')).toBe("bom");
    // Anywhere else it is not whitespace either.
    expect(fault(" \ufeff{}")).toBe("syntax");
    expect(fault("{}\ufeff")).toBe("trailing_data");
  });

  it("refuses a duplicate key, however it is spelled and however deep", () => {
    expect(fault('{"a":1,"a":1}')).toBe("duplicate_key");
    expect(fault('{"a":1,"b":2,"a":3}')).toBe("duplicate_key");
    expect(fault('{"a":1,"\\u0061":2}')).toBe("duplicate_key");
    expect(fault('{"\\u00e9":1,"\u00e9":2}')).toBe("duplicate_key");
    expect(fault('{"\\ud83d\\ude00":1,"\ud83d\ude00":2}')).toBe("duplicate_key");
    expect(fault('{"__proto__":1,"__proto__":2}')).toBe("duplicate_key");
    expect(fault('[{"x":{"y":[{"k":1,"k":2}]}}]')).toBe("duplicate_key");
    // The same key in two sibling objects is not a duplicate.
    expect(fault('[{"a":1},{"a":1}]')).toBe("none");
  });

  it("refuses a generated object once one of its keys is repeated", () => {
    property({ seed: 0x0a1_12, runs: 2_000 }, (rand) => {
      const key = stringLiteral(rand, 5);
      const other = stringLiteral(rand, 5);
      if (other.means === key.means) return;
      const members = [`${key.text}:1`, `${other.text}:${jsonText(rand, 2)}`, `${key.text}:${jsonText(rand, 2)}`];
      const ordered = rand.chance(0.5) ? members : [members[1], members[0], members[2]];
      expect(fault(`{${ordered.join(",")}}`)).toBe("duplicate_key");
    });
  });

  it("refuses trailing data", () => {
    for (const t of ["{} x", "{}{}", "[][]", "1 2", "[]]", '"a""b"', "null,", "true false", "{}\u0000", "0 -"]) {
      expect(fault(t), JSON.stringify(t)).toBe("trailing_data");
    }
  });

  it(`takes ${MAX_DEPTH} nested containers and refuses ${MAX_DEPTH + 1}`, () => {
    expect(MAX_DEPTH).toBe(16);
    expect(fault(nested(MAX_DEPTH))).toBe("none");
    expect(fault(nested(MAX_DEPTH + 1))).toBe("too_deep");
    let mixed = "1";
    for (let i = 0; i < MAX_DEPTH; i += 1) mixed = i % 2 === 0 ? `[${mixed}]` : `{"k":${mixed}}`;
    expect(fault(mixed)).toBe("none");
    expect(fault(`[${mixed}]`)).toBe("too_deep");
    expect(fault(`{"k":${mixed}}`)).toBe("too_deep");
  });

  it("refuses a hundred thousand open brackets without running out of stack", () => {
    expect(fault("[".repeat(100_000))).toBe("too_deep");
    expect(fault('{"a":'.repeat(100_000))).toBe("too_deep");
  });

  it("refuses a lone surrogate, escaped or raw", () => {
    for (const t of [
      '"\\ud800"',
      '"\\uDBFF"',
      '"\\udc00"',
      '"\\ud800\\u0041"',
      '"\\ud800a"',
      '"\\udc00\\ud800"',
      '"\\ud83d"',
      '{"\\ud800":1}',
      '"\ud800"',
      '"a\udfff"',
    ]) {
      expect(fault(t), t).toBe("lone_surrogate");
    }
    expect(fault('"\\ud83d\\ude00"')).toBe("none");
  });

  it("refuses a number too large to hold", () => {
    expect(fault("1e400")).toBe("number_range");
    expect(fault("-1e400")).toBe("number_range");
    expect(fault(`1${"0".repeat(400)}`)).toBe("number_range");
    // Too small to hold is zero, which is a number; precision loss is the canonical check's business.
    expect(fault("1e-400")).toBe("none");
  });

  it("refuses everything outside the grammar", () => {
    const cases = [
      "",
      " ",
      "{",
      "}",
      "[1,]",
      "[,1]",
      "{,}",
      '{"a":1,}',
      '{"a" 1}',
      "{a:1}",
      "{1:1}",
      "'a'",
      "01",
      "-",
      "-01",
      "1.",
      ".5",
      "+1",
      "1e",
      "1e+",
      "0x10",
      "NaN",
      "Infinity",
      "-Infinity",
      "tru",
      "nul",
      "True",
      "undefined",
      '"abc',
      '"\\x41"',
      '"\\u12"',
      '"\\u12g4"',
      '"\\U0041"',
      '"\\',
      '"\u0000"',
      '"a\nb"',
      '"\u001f"',
      "\u00a0{}",
      "\u2028{}",
      "\u000b{}",
      "\u000c{}",
      "[1\u00a0]",
    ];
    for (const t of cases) expect(fault(t), JSON.stringify(t)).toBe("syntax");
  });

  it("is never more lenient than JSON.parse on mutated text", () => {
    const junk = ["", ",", ":", "[", "]", "{", "}", '"', "\\", "0", "-", ".", "e", " ", "\u0000", "\ufeff", "\ud800"];
    property({ seed: 0x0a1_13, runs: 10_000 }, (rand) => {
      const base = jsonText(rand, rand.int(0, 4));
      const at = rand.int(0, base.length);
      const cut = rand.chance(0.5) ? rand.int(0, 2) : 0;
      const text = base.slice(0, at) + rand.pick(junk) + base.slice(at + cut);
      const r = parseStrict(text);
      let theirs: unknown;
      try {
        theirs = JSON.parse(text);
      } catch {
        expect(r.ok, `JSON.parse refused but strict JSON took ${JSON.stringify(text)}`).toBe(false);
        return;
      }
      if (r.ok) expect(r.value).toEqual(theirs);
    });
  });
});

describe("strict JSON faults carry no input text", () => {
  it("reports a fault name and an offset only", () => {
    const r = parseStrict('{"secret-key":1,"secret-key":"secret-value"}');
    expect(r).toEqual({ ok: false, fault: "duplicate_key", at: expect.any(Number) });
    expect(JSON.stringify(r)).not.toContain("secret");
  });

  it("points the offset at the offending place", () => {
    const text = '{"a":1,"a":2}';
    const r = parseStrict(text);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.at).toBe(text.indexOf('"a"', 2));
    const trailing = parseStrict("[1] x");
    if (!trailing.ok) expect(trailing.at).toBe(4);
  });
});

import canonicalize from "canonicalize";
import { describe, expect, it } from "vitest";
import { property, type Rand } from "../../testing/rng.js";
import { CanonError, type CanonFault, canon, hasHiddenChar, parseCanonical, tryCanon } from "./canon.js";
import { MAX_DEPTH, parseStrict } from "./strictjson.js";

// The canonical subset: objects, arrays, strings, true, false, null and integers with |n| <= 2^53 - 1. No floats, no
// -0, no exponents, no lone surrogates. canon writes RFC 8785 for that subset, and the kernel accepts a stored body
// only when parsing it strictly and writing it again gives the same text.

const MAX = Number.MAX_SAFE_INTEGER;

// ---------------------------------------------------------------------------------------------------------------
// Generated bodies. Strings draw from every class RFC 8785 treats differently: short escapes, \u00xx escapes, the
// quote and backslash, characters JSON leaves alone (slash, DEL, U+2028), Latin-1, the rest of the BMP, and pairs.

function codeUnitString(rand: Rand, maxLen: number): string {
  const len = rand.int(0, maxLen);
  let out = "";
  for (let i = 0; i < len; i += 1) {
    switch (rand.int(0, 9)) {
      case 0:
        out += String.fromCharCode(rand.int(0x00, 0x1f));
        break;
      case 1:
        out += rand.pick(['"', "\\", "/", "\u007f", " ", " ", "﻿", "￿", "­"]);
        break;
      case 2:
        out += String.fromCharCode(rand.int(0x80, 0xff));
        break;
      case 3: {
        // Any BMP character outside the surrogate block.
        const c = rand.int(0x100, 0xffff - 0x800);
        out += String.fromCharCode(c >= 0xd800 ? c + 0x800 : c);
        break;
      }
      case 4:
        out += String.fromCodePoint(rand.int(0x10000, 0x10ffff));
        break;
      default:
        out += String.fromCharCode(rand.int(0x20, 0x7e));
    }
  }
  return out;
}

function integer(rand: Rand): number {
  switch (rand.int(0, 4)) {
    case 0:
      return rand.int(-10, 10);
    case 1:
      return rand.pick([MAX, -MAX, MAX - 1, -MAX + 1, 2 ** 31, -(2 ** 31), 2 ** 32, -(2 ** 32), 1e15]);
    case 2:
      return rand.int(-1_000_000, 1_000_000);
    default:
      return rand.int(-MAX, MAX);
  }
}

// An object built with defineProperty, so a "__proto__" key is an own property like any other.
function objectOf(entries: [string, unknown][]): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of entries) {
    Object.defineProperty(out, k, { value: v, enumerable: true, writable: true, configurable: true });
  }
  return out;
}

function body(rand: Rand, depth: number): unknown {
  const roll = rand.int(0, depth <= 0 ? 4 : 7);
  switch (roll) {
    case 0:
      return null;
    case 1:
      return rand.chance(0.5);
    case 2:
      return integer(rand);
    case 3:
    case 4:
      return codeUnitString(rand, 12);
    case 5: {
      const n = rand.int(0, 5);
      return Array.from({ length: n }, () => body(rand, depth - 1));
    }
    default: {
      const n = rand.int(0, 6);
      const entries: [string, unknown][] = [];
      const seen = new Set<string>();
      for (let i = 0; i < n; i += 1) {
        const key = rand.chance(0.03) ? "__proto__" : codeUnitString(rand, 6);
        if (seen.has(key)) continue;
        seen.add(key);
        entries.push([key, body(rand, depth - 1)]);
      }
      return objectOf(entries);
    }
  }
}

function faultOf(value: unknown): CanonFault | "none" {
  try {
    canon(value);
    return "none";
  } catch (e) {
    expect(e).toBeInstanceOf(CanonError);
    return (e as CanonError).fault;
  }
}

function nest(levels: number): unknown {
  let v: unknown = 1;
  for (let i = 0; i < levels; i += 1) v = i % 2 === 0 ? [v] : { k: v };
  return v;
}

// ---------------------------------------------------------------------------------------------------------------

describe("canon: the 20,000-body differential against the canonicalize package", () => {
  it("writes the same text as the package for every generated body, and the text reads back to the body", () => {
    property({ seed: 0x0a1_01, runs: 20_000 }, (rand) => {
      const value = body(rand, rand.int(0, 6));
      const ours = canon(value);
      expect(ours).toBe(canonicalize(value));
      const back = parseCanonical(ours);
      if (!back.ok) throw new Error(`canonical text refused: ${back.fault}`);
      expect(back.value).toEqual(value);
      expect(canon(back.value)).toBe(ours);
    });
  });
});

describe("canon: the integer-only subset", () => {
  it("refuses every float, NaN and infinity", () => {
    for (const v of [0.5, -2.5, 0.1, 1e-7, 1.0000001, 2 ** 51 + 0.5, Number.NaN, Infinity, -Infinity, Number.EPSILON]) {
      expect(faultOf(v), String(v)).toBe("not_integer");
      expect(faultOf([1, { a: v }]), String(v)).toBe("not_integer");
    }
  });

  it("refuses generated non-integers anywhere in a body", () => {
    property({ seed: 0x0a1_02, runs: 2_000 }, (rand) => {
      const f = (rand.float() - 0.5) * 10 ** rand.int(-5, 12);
      if (Number.isInteger(f)) return;
      expect(faultOf(objectOf([[codeUnitString(rand, 4), [null, f]]]))).toBe("not_integer");
    });
  });

  it("refuses -0 at the top, in an array and in an object", () => {
    expect(faultOf(-0)).toBe("negative_zero");
    expect(faultOf([0, -0])).toBe("negative_zero");
    expect(faultOf({ a: { b: -0 } })).toBe("negative_zero");
    expect(canon(0)).toBe("0");
  });

  it("takes integers up to 2^53 - 1 either side and refuses one beyond", () => {
    expect(canon([MAX, -MAX, 0, -1, 1])).toBe("[9007199254740991,-9007199254740991,0,-1,1]");
    for (const v of [MAX + 1, -MAX - 1, 2 ** 60, 1e21, -1e21, Number.MAX_VALUE, -Number.MAX_VALUE]) {
      expect(faultOf(v), String(v)).toBe("unsafe_integer");
    }
  });

  it("never writes an exponent, a decimal point or a plus sign", () => {
    property({ seed: 0x0a1_03, runs: 5_000 }, (rand) => {
      const text = canon(integer(rand));
      expect(text).toMatch(/^-?(0|[1-9][0-9]*)$/);
    });
  });
});

describe("canon: strings and lone surrogates", () => {
  const lone = [
    "\ud800",
    "\udbff",
    "\udc00",
    "\udfff",
    "a\ud800",
    "\udc00a",
    "\ud800\ud800",
    "\udc00\ud800",
    "x\ud83d",
  ];

  it("refuses a lone surrogate in a value and in a key", () => {
    for (const s of lone) {
      expect(faultOf(s)).toBe("lone_surrogate");
      expect(faultOf([s])).toBe("lone_surrogate");
      expect(faultOf(objectOf([[s, 1]]))).toBe("lone_surrogate");
    }
  });

  it("refuses a generated string with one surrogate half dropped in", () => {
    property({ seed: 0x0a1_04, runs: 3_000 }, (rand) => {
      const s = codeUnitString(rand, 8);
      const at = rand.int(0, s.length);
      // Splitting a pair or adding a half: either way the result holds a lone half.
      const half = String.fromCharCode(rand.chance(0.5) ? rand.int(0xd800, 0xdbff) : rand.int(0xdc00, 0xdfff));
      const before = s.slice(0, at);
      const after = s.slice(at);
      const joined = `${before}${half}${after}`;
      const pairs = /[\ud800-\udbff][\udc00-\udfff]/g;
      if (joined.replace(pairs, "").match(/[\ud800-\udfff]/) === null) return; // the half completed a pair
      expect(faultOf(joined)).toBe("lone_surrogate");
      expect(faultOf(objectOf([[joined, 0]]))).toBe("lone_surrogate");
    });
  });

  it("takes a well-formed pair and writes it as itself", () => {
    expect(canon("😀")).toBe('"😀"');
    expect(canon(String.fromCodePoint(0x10ffff))).toBe(`"${String.fromCodePoint(0x10ffff)}"`);
  });

  it("escapes exactly as RFC 8785 says", () => {
    expect(canon('"\\')).toBe('"\\"\\\\"');
    expect(canon("\b\f\n\r\t")).toBe('"\\b\\f\\n\\r\\t"');
    expect(canon("\u0000\u0001\u000b\u001f")).toBe('"\\u0000\\u0001\\u000b\\u001f"');
    // Left alone: slash, DEL, the line and paragraph separators, a byte order mark, Latin-1.
    expect(canon("/\u007f  ﻿é")).toBe('"/\u007f  ﻿é"');
  });
});

describe("canon: key order", () => {
  it("sorts by UTF-16 code units, as the RFC 8785 sorting example shows", () => {
    const value = objectOf([
      ["€", "Euro Sign"],
      ["\r", "Carriage Return"],
      ["דּ", "Hebrew Letter Dalet With Dagesh"],
      ["1", "One"],
      ["😀", "Emoji: Grinning Face"],
      ["\u0080", "Control"],
      ["ö", "Latin Small Letter O With Diaeresis"],
    ]);
    // RFC 8785's expected order, read from the text itself: a parsed object would list the integer-like "1" first.
    const text = canon(value);
    const order = ["\\r", "1", "\u0080", "ö", "€", "😀", "דּ"].map((k) => text.indexOf(`"${k}":`));
    expect(order.every((at) => at > 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
  });

  it("puts a pair before U+FFFD, which code point order would not", () => {
    expect(canon({ "�": 1, "😀": 2 })).toBe('{"😀":2,"�":1}');
  });

  it("does not depend on insertion order", () => {
    property({ seed: 0x0a1_05, runs: 2_000 }, (rand) => {
      const keys = Array.from({ length: rand.int(0, 8) }, () => codeUnitString(rand, 4));
      const entries = [...new Set(keys)].map((k): [string, unknown] => [k, rand.int(-5, 5)]);
      const shuffled = [...entries].sort(() => (rand.chance(0.5) ? 1 : -1));
      expect(canon(objectOf(shuffled))).toBe(canon(objectOf(entries)));
    });
  });
});

describe("canon: only plain JSON values", () => {
  class Thing {
    a = 1;
  }

  it("refuses values JSON has no form for", () => {
    for (const v of [undefined, () => 1, Symbol("s"), 1n]) {
      expect(faultOf(v)).toBe("bad_type");
      expect(faultOf([v])).toBe("bad_type");
      expect(faultOf({ a: v })).toBe("bad_type");
    }
  });

  it("refuses objects that are not plain, and a toJSON hook is only a function value", () => {
    const cases: unknown[] = [
      new Date(0),
      new Map(),
      new Set(),
      /x/,
      new Thing(),
      new Uint8Array(2),
      Object("boxed"),
      Object(1),
      new Error("e"),
    ];
    for (const v of cases) {
      expect(faultOf(v)).toBe("not_plain_object");
    }
    expect(faultOf({ toJSON: () => 1 })).toBe("bad_type");
  });

  it("refuses a sparse array, an array with a foreign prototype and an object with a symbol key", () => {
    // biome-ignore lint/suspicious/noSparseArray: the hole is the case under test.
    expect(faultOf([1, , 3])).toBe("sparse_array");
    class List extends Array<number> {}
    expect(faultOf(List.from([1]))).toBe("not_plain_object");
    expect(faultOf({ a: 1, [Symbol("s")]: 2 })).toBe("symbol_key");
  });

  it("takes an object with no prototype and a frozen object", () => {
    const bare = Object.create(null) as Record<string, unknown>;
    bare.b = 2;
    bare.a = [true, false, null];
    expect(canon(bare)).toBe('{"a":[true,false,null],"b":2}');
    expect(canon(Object.freeze({ z: "", y: {} }))).toBe('{"y":{},"z":""}');
  });

  it(`takes ${MAX_DEPTH} nested containers and refuses ${MAX_DEPTH + 1}, so it never signs what it cannot read`, () => {
    expect(faultOf(nest(MAX_DEPTH))).toBe("none");
    expect(parseStrict(canon(nest(MAX_DEPTH))).ok).toBe(true);
    expect(faultOf(nest(MAX_DEPTH + 1))).toBe("too_deep");
  });

  it("refuses a cycle as too deep rather than running out of stack", () => {
    const a: unknown[] = [];
    a.push(a);
    expect(faultOf(a)).toBe("too_deep");
    const o: Record<string, unknown> = {};
    o.self = o;
    expect(faultOf(o)).toBe("too_deep");
  });

  it("tryCanon reports the fault instead of throwing", () => {
    expect(tryCanon({ a: 1.5 })).toEqual({ ok: false, fault: "not_integer" });
    expect(tryCanon({ b: 1, a: 2 })).toEqual({ ok: true, text: '{"a":2,"b":1}' });
  });

  it("names the fault and never the value in its error", () => {
    try {
      canon({ "secret-key-name": "x\ud800 secret-value" });
      expect.unreachable();
    } catch (e) {
      expect((e as Error).message).not.toContain("secret");
    }
  });
});

describe("parseCanonical: the stored text must be the canonical text, byte for byte", () => {
  it("takes canonical text", () => {
    for (const text of ['{"a":[1,-2,"x"],"b":null}', "[]", "{}", '"\\u001f"', "0", "-9007199254740991", "true"]) {
      const r = parseCanonical(text);
      expect(r.ok, text).toBe(true);
    }
  });

  it("refuses text that parses but is not canonical", () => {
    const cases = [
      '{"b":1,"a":2}', // key order
      '{"a": 1}', // whitespace
      " {}",
      "{}\n",
      "[1,2 ]",
      "1.0", // a decimal point on an integer
      "1e2", // an exponent
      "10E0",
      '"\\/"', // an escape JSON does not need
      '"\\u0041"',
      '"\\u001F"', // upper-case hex
      '"\\u0008"', // the long form of \b
    ];
    for (const text of cases) {
      expect(parseCanonical(text), text).toEqual({ ok: false, fault: "not_canonical" });
    }
  });

  it("refuses text outside the subset with the subset's fault", () => {
    expect(parseCanonical("-0")).toEqual({ ok: false, fault: "negative_zero" });
    expect(parseCanonical("1.5")).toEqual({ ok: false, fault: "not_integer" });
    expect(parseCanonical("9007199254740992")).toEqual({ ok: false, fault: "unsafe_integer" });
    expect(parseCanonical("123456789012345678901234567890")).toEqual({ ok: false, fault: "unsafe_integer" });
  });

  it("refuses text strict JSON refuses, with strict JSON's fault", () => {
    expect(parseCanonical('{"a":1,"a":1}')).toEqual({ ok: false, fault: "duplicate_key" });
    expect(parseCanonical("﻿{}")).toEqual({ ok: false, fault: "bom" });
    expect(parseCanonical("{}{}")).toEqual({ ok: false, fault: "trailing_data" });
    expect(parseCanonical('"\\ud800"')).toEqual({ ok: false, fault: "lone_surrogate" });
    expect(parseCanonical("[".repeat(MAX_DEPTH + 1) + "]".repeat(MAX_DEPTH + 1))).toEqual({
      ok: false,
      fault: "too_deep",
    });
    expect(parseCanonical("{")).toEqual({ ok: false, fault: "syntax" });
  });

  it("refuses any generated canonical text with one space added between tokens", () => {
    property({ seed: 0x0a1_06, runs: 2_000 }, (rand) => {
      const text = canon(body(rand, rand.int(1, 4)));
      // Offsets just after a structural character that is not inside a string.
      const spots: number[] = [];
      let inString = false;
      for (let i = 0; i < text.length; i += 1) {
        const c = text[i];
        if (inString) {
          if (c === "\\") i += 1;
          else if (c === '"') inString = false;
          continue;
        }
        if (c === '"') inString = true;
        else if (c === "," || c === ":" || c === "[" || c === "{") spots.push(i + 1);
      }
      if (spots.length === 0) return;
      const at = rand.pick(spots);
      const spaced = `${text.slice(0, at)}${rand.pick([" ", "\n", "\t", "\r"])}${text.slice(at)}`;
      expect(parseCanonical(spaced)).toEqual({ ok: false, fault: "not_canonical" });
    });
  });
});

describe("hasHiddenChar: the free-text rule, moved from the signer into the kernel", () => {
  it("finds control, format and bidi characters and lone surrogates", () => {
    const hidden = [
      "\u0000",
      "a\nb",
      "\u007f",
      "\u0085",
      "­", // soft hyphen
      "؜", // Arabic letter mark
      "​", // zero-width space
      "‎",
      "‏",
      "‪",
      "‮", // right-to-left override
      "⁦",
      "⁩",
      "﻿",
      "\ud800",
      "ok\udc00",
    ];
    for (const s of hidden) expect(hasHiddenChar(s), JSON.stringify(s)).toBe(true);
  });

  it("passes ordinary text in any script", () => {
    for (const s of ["", "Rotate the key", "café", "日本", "😀 ok", "a b"]) {
      expect(hasHiddenChar(s), s).toBe(false);
    }
  });
});

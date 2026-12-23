import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseTemplate } from "../../tools/cfn.js";
import { CanonError, canonicalJson, canonTemplate, type Json, parseTemplateStrict } from "./canon.js";

const TEMPLATES = join(import.meta.dirname, "..", "..", "infra", "cloudformation");

// The reference reader: the yaml library through tools/cfn.ts, which spells `!Condition` as `Fn::Condition`; the
// long form CloudFormation documents is `{"Condition": name}`, which is what canon.ts writes.
function reference(text: string): string {
  const fix = (v: Json): Json => {
    if (Array.isArray(v)) return v.map(fix);
    if (v === null || typeof v !== "object") return v;
    const out: { [k: string]: Json } = {};
    for (const [k, x] of Object.entries(v)) out[k === "Fn::Condition" ? "Condition" : k] = fix(x);
    return out;
  };
  return canonicalJson(fix(parseTemplate(text) as Json));
}

const canon = (text: string) => canonTemplate(Buffer.from(text)).toString("utf8");
const refused = (text: string): string => {
  try {
    parseTemplateStrict(Buffer.from(text));
    return "accepted";
  } catch (e) {
    return e instanceof CanonError ? e.code : `threw ${String(e)}`;
  }
};

describe("every template in the repository", () => {
  const files = readdirSync(TEMPLATES).filter((f) => f.endsWith(".yaml"));

  it("canonicalises, to the same JSON the yaml library reads", () => {
    expect(files.length).toBeGreaterThan(5);
    for (const f of files) {
      const text = readFileSync(join(TEMPLATES, f), "utf8");
      expect([f, canon(text)]).toEqual([f, reference(text)]);
    }
  });
});

describe("the subset agrees with the yaml library on the constructs templates use", () => {
  const snippets = [
    "A: 1\nB: -2\nC: 3.25\nD: true\nE: null\nF: ~\nG:\nH: text with spaces\nI: 'single ''q'''\nJ: \"d\\tq\\u00e9\"\n",
    "A:\n  - x\n  - p: 1\n    q: 2\n  -\n    - nested\n  - - deeper\n    - more\n",
    "A:\n- same indent\n- items\nB: after\n",
    "A: |\n  line one\n    kept indent\n\n  line three\nB: |-\n  stripped\n\n\nC: |+\n  kept\n\n\nD: x\n",
    "A: >-\n  folded\n  into one\n\n  new para\n    more indented\n  back\nB: >\n  clip\n",
    "A: plain that\n  continues here\n  and here\nB: 2\n",
    'A: {k: v, "q": [1, 2, {x: z}]}\nB: [a, b,\n  c, d]\nC: {"Version":"2012-10-17",\n  "S":[!Sub "x$[A]", !Ref B]}\n',
    "A: !If\n  - Cond\n  - !Ref X\n  - !GetAtt R.Arn\nB: !Join ['', [a, !Ref B]]\nC: !Sub |\n  multi $[X]\n",
    "# a comment\nA: x # trailing\n\n# between\nB: 'x # not a comment'\nC: http://a/b#c\nD: AWS::IAM::Role\n",
    "A: !Not [!Condition C]\nB: !Equals [!Ref P, '']\nC: !Select [0, !GetAZs '']\nD: !Split [',', !Ref L]\n",
    "A: 0\nB: '0755'\nC: \"on\"\nD: '2027-01-01'\nE: '1:20'\nF: 10.0.0.0/16\nG: v1.2.3\nH: -x\n",
  ];
  it("for each snippet", () => {
    for (const s of snippets) expect([s, canon(s)]).toEqual([s, reference(s)]);
  });
});

describe("short and long forms", () => {
  it("give the same bytes", () => {
    const pairs: [string, string][] = [
      ["A: !Ref X\n", "A:\n  Ref: X\n"],
      ["A: !GetAtt R.Arn\n", "A:\n  Fn::GetAtt: [R, Arn]\n"],
      ["A: !GetAtt R.Endpoint.Address\n", "A: {'Fn::GetAtt': [R, Endpoint.Address]}\n"],
      ["A: !Sub 'x-$[Y]'\n", "A:\n  Fn::Sub: x-$[Y]\n"],
      ["A: !Join ['', [a, b]]\n", 'A: {"Fn::Join": ["", [a, b]]}\n'],
      ["A: !If [C, 1, !Ref AWS::NoValue]\n", "A:\n  Fn::If:\n    - C\n    - 1\n    - Ref: AWS::NoValue\n"],
      ["A: !Condition C\n", "A: {Condition: C}\n"],
    ];
    for (const [short, long] of pairs) expect(canon(short)).toBe(canon(long));
  });

  it("is RFC 8785: sorted keys, no whitespace", () => {
    expect(canon("b: 1\na: [x, {d: 2, c: 'é'}]\n")).toBe('{"a":["x",{"c":"é","d":2}],"b":1}');
    expect(canonicalJson({ "\u00e9": 1, z: 2, A: 3 })).toBe('{"A":3,"z":2,"é":1}');
  });
});

describe("template map keys and nesting", () => {
  it("includes __proto__ as an own key in block and flow templates and their digests", () => {
    const plain = "Resources:\n  A: 1\n";
    const block = `${plain}  __proto__:\n    B: 2\n`;
    const flow = '{"Resources":{"A":1,"__proto__":{"B":2}}}';
    const digest = (text: string) =>
      createHash("sha256")
        .update(canonTemplate(Buffer.from(text)))
        .digest("hex");
    for (const text of [block, flow]) {
      const parsed = parseTemplateStrict(Buffer.from(text)) as { Resources: Record<string, Json> };
      expect(Object.getPrototypeOf(parsed.Resources)).toBeNull();
      expect(Object.hasOwn(parsed.Resources, "__proto__")).toBe(true);
      expect(canon(text)).toBe(flow);
      expect(digest(text)).not.toBe(digest(plain));
    }
    expect(canon("__proto__: null\nconstructor: [1]\n")).toBe('{"__proto__":null,"constructor":[1]}');
    expect(refused("__proto__: 1\n'__proto__': 2\n")).toBe("CANON_DUPLICATE_KEY");
    expect(refused('{"__proto__":{}, "__proto__":[]}')).toBe("CANON_DUPLICATE_KEY");
  });

  it("bounds block, flow and intrinsic nesting with a typed failure", () => {
    const array = (n: number) => `${"[".repeat(n)}0${"]".repeat(n)}`;
    expect(canon(array(64))).toBe(array(64));
    expect(canon(`[\n  ${array(63)},\n  ${array(63)}\n]`)).toBe(`[${array(63)},${array(63)}]`);
    for (const text of [
      array(65),
      array(20_000),
      `${'{"a":'.repeat(65)}1${"}".repeat(65)}`,
      `${"- ".repeat(1000)}1`,
      `${Array.from({ length: 33 }, (_, i) => `a:\n${"  ".repeat(i)}- `).join("")}1`,
      `${"!Sub ".repeat(1000)}x`,
      `[${"!Sub ".repeat(64)}x]`,
      `A: !Sub ${array(63)}`,
    ]) {
      expect(refused(text)).toBe("CANON_YAML");
    }
    const mapping = Array.from({ length: 65 }, (_, i) => `${"  ".repeat(i)}A:`).join("\n");
    expect(() => parseTemplateStrict(Buffer.from(mapping))).toThrow("CANON_YAML at line 65");
  });

  it("also bounds canonical JSON supplied directly", () => {
    let value: Json = 0;
    for (let i = 0; i < 64; i++) value = i % 2 ? { k: value } : [value];
    expect(() => canonicalJson(value)).not.toThrow();
    expect(() => canonicalJson([value])).toThrow(CanonError);
    expect(() => canonicalJson({ k: value })).toThrow("CANON_YAML at line 0");
  });
});

describe("refusals", () => {
  it("anchors, aliases, merge keys, duplicate keys, complex keys and document markers", () => {
    expect(refused("A: &x 1\nB: *x\n")).toBe("CANON_REFUSED_CONSTRUCT");
    expect(refused("A: *x\n")).toBe("CANON_REFUSED_CONSTRUCT");
    expect(refused("A:\n  <<: {b: 1}\n")).toBe("CANON_REFUSED_CONSTRUCT");
    expect(refused("A: {<<: {b: 1}}\n")).toBe("CANON_REFUSED_CONSTRUCT");
    expect(refused("A: 1\nA: 2\n")).toBe("CANON_DUPLICATE_KEY");
    expect(refused("A: 1\n'A': 2\n")).toBe("CANON_DUPLICATE_KEY");
    expect(refused("A: {x: 1, x: 2}\n")).toBe("CANON_DUPLICATE_KEY");
    expect(refused("? A\n: 1\n")).toBe("CANON_REFUSED_CONSTRUCT");
    expect(refused("---\nA: 1\n")).toBe("CANON_REFUSED_CONSTRUCT");
    expect(refused('A: "multi\n  line"\n')).toBe("CANON_REFUSED_CONSTRUCT");
  });

  it("every plain scalar YAML 1.1 and 1.2 read differently", () => {
    for (const v of [
      "on",
      "Off",
      "ON",
      "yes",
      "No",
      "y",
      "n",
      "Y",
      "0755",
      "00",
      "0o17",
      "0b101",
      "0x1F",
      "1_000",
      "1:20",
      "190:20:30",
      "2027-01-01",
      "2027-01-01T00:00:00Z",
      "2027-1-1 10:00",
      "1e3",
      "1.5e3",
      ".inf",
      "-.Inf",
      ".NaN",
      "=",
      "<<",
    ]) {
      expect([v, refused(`A: ${v}\n`)]).toEqual([v, "CANON_AMBIGUOUS"]);
      expect([v, refused(`A: [${v}]\n`)]).toEqual([v, "CANON_AMBIGUOUS"]);
    }
    expect(refused("on: 1\n")).toBe("CANON_AMBIGUOUS");
    // Quoted, each is a string and is accepted.
    expect(canon("A: ['on', \"0755\", '1:20', '2027-01-01']\n")).toBe('{"A":["on","0755","1:20","2027-01-01"]}');
  });

  it("unknown tags, tabs, carriage returns and invalid UTF-8", () => {
    expect(refused("A: !Unknown x\n")).toBe("CANON_TAG");
    expect(refused("A: !!str x\n")).toBe("CANON_TAG");
    expect(refused("A: !Ref [x]\n")).toBe("CANON_TAG");
    expect(refused("A:\n\t- x\n")).toBe("CANON_YAML");
    expect(refused("A: 1\r\n")).toBe("CANON_YAML");
    expect(() => parseTemplateStrict(Buffer.from([0x41, 0x3a, 0x20, 0xff, 0x0a]))).toThrow(CanonError);
  });

  it("names a code and a line, never the template's text", () => {
    try {
      parseTemplateStrict(Buffer.from("A: 1\nSecretWord: yes\n"));
    } catch (e) {
      expect(String(e)).toBe("CanonError: CANON_AMBIGUOUS at line 2");
    }
  });
});

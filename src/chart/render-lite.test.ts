import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import canonicalize from "canonicalize";
import { describe, expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { fullEnv } from "../install/__fixtures__/value-env.js";
import { resolveChartValues } from "../install/values.js";
import { chartValues, configSha16 as packageSha16, readChart, renderChart } from "./render.js";
import { ChartRenderError, configSha16, renderChartLite, yamlDocuments } from "./render-lite.js";

// The gate's package-free renderer against the package renderer it replaces in the gate: over every template of the
// shipped chart, with the chart's own values, the gate's full resolved values and a mutation set of both, the two
// give the same files, notes and objects (same values, same types, same key order), or both refuse. The YAML reader is
// also held to the `yaml` package over a corpus of the constructs it takes, and to refusing the ones it does not.

const CHART = fileURLToPath(new URL("../../charts/wardensec", import.meta.url));
const chart = readChart(CHART);

type Outcome = { ok: true; files: [string, string][]; notes: string; objects: string } | { ok: false };

/** An object tree with its types and key order, so -0, NaN and order differences all show. */
const typed = (v: unknown): string =>
  JSON.stringify(v, (_k, x) =>
    typeof x === "number" ? `num:${Object.is(x, -0) ? "-0" : String(x)}` : typeof x === "string" ? `str:${x}` : x,
  );

function outcome(render: typeof renderChart, values: unknown): Outcome {
  try {
    const r = render(chart, values);
    return { ok: true, files: [...r.files], notes: r.notes, objects: typed(r.objects) };
  } catch (e) {
    if (!(e instanceof ChartRenderError)) throw e;
    return { ok: false };
  }
}

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

/** Recompute every `{sha16, data}` address, so a mutated data map still passes the content-address gate. */
function readdress(v: unknown): void {
  if (!isObject(v)) return;
  if (Object.keys(v).sort().join(",") === "data,sha16" && isObject(v.data)) {
    const d = v.data as Record<string, string>;
    if (Object.values(d).every((x) => typeof x === "string")) v.sha16 = packageSha16(d);
    return;
  }
  for (const x of Object.values(v)) readdress(x);
}

const STRINGS = [
  "",
  "true",
  "False",
  "null",
  "~",
  "123",
  "-0",
  "0440",
  "0o17",
  "0x1F",
  "1e3",
  ".5",
  ".inf",
  ".NaN",
  "a: b",
  "a #b",
  "a#b",
  "- x",
  "'q'",
  '"q"',
  "x\ny",
  "<&>",
  "é",
  "*a",
  "&a",
  "!t",
  "@x",
  "{a}",
  "[a]",
  " lead",
  "trail ",
  "a\\b",
  "a\tb",
  "10.0.0.1/32",
  "eu-west-1",
];
const DATA_MAPS: Record<string, string>[] = [
  { "config.yaml": 'a: 1\nb: "two"\n\tc: <x> & y\n', "z.json": '{"k":"\\u2028"}' },
  { "x.txt": "line\u2028\u2029 \b\f end", "y.txt": "" },
];

/** Each value tree once per mutation: every string leaf to each tricky string, booleans flipped, lists emptied. */
function* mutations(values: unknown): Generator<unknown> {
  const leaves: { path: (string | number)[]; v: unknown }[] = [];
  const walk = (v: unknown, path: (string | number)[]) => {
    if (Array.isArray(v)) {
      leaves.push({ path, v });
      for (const [i, x] of v.entries()) walk(x, [...path, i]);
    } else if (isObject(v)) {
      if (path.at(-1) === "data") leaves.push({ path, v });
      for (const [k, x] of Object.entries(v)) walk(x, [...path, k]);
    } else leaves.push({ path, v });
  };
  walk(values, []);
  const at = (root: unknown, path: (string | number)[], next: unknown) => {
    let o = root as Record<string | number, unknown>;
    for (const k of path.slice(0, -1)) o = o[k] as Record<string | number, unknown>;
    o[path.at(-1) as string | number] = next;
  };
  for (const { path, v } of leaves) {
    const nexts: unknown[] =
      typeof v === "string"
        ? STRINGS
        : typeof v === "boolean"
          ? [!v]
          : Array.isArray(v)
            ? [[], [...v, ...v]]
            : isObject(v)
              ? DATA_MAPS
              : [];
    for (const n of nexts) {
      const copy = structuredClone(values);
      at(copy, path, structuredClone(n));
      readdress(copy);
      yield copy;
    }
  }
}

describe("render-lite against the package renderer", () => {
  const full = resolveChartValues(fullEnv());
  if (!full.ok) throw new Error(`fixture values: ${full.reasons.join("; ")}`);
  const bases: [string, unknown][] = [
    ["the chart's values.yaml", chartValues(chart)],
    ["the gate's resolved values", full.values],
  ];

  for (const [name, base] of bases) {
    it(`renders ${name} identically over every template`, () => {
      const a = outcome(renderChart, base);
      expect(a.ok).toBe(true);
      expect(outcome(renderChartLite, base)).toEqual(a);
      if (a.ok)
        expect(a.files.map(([f]) => f).sort()).toEqual(
          [...chart.templates.keys()].filter((f) => f !== "NOTES.txt").sort(),
        );
    });

    it(`agrees with it over a mutation set of ${name}`, { timeout: 120_000 }, () => {
      let accepted = 0;
      let refused = 0;
      for (const m of mutations(base)) {
        const a = outcome(renderChart, m);
        const b = outcome(renderChartLite, m);
        if (!isDeepStrictEqual(a, b)) expect(b, JSON.stringify(m).slice(0, 2000)).toEqual(a);
        if (a.ok) accepted++;
        else refused++;
      }
      // The set reaches both sides of the values gate: renders that differ from the base, and refusals.
      expect(accepted).toBeGreaterThan(20);
      expect(refused).toBeGreaterThan(20);
    });
  }

  it("addresses a data map as RFC 8785 does", () => {
    for (const d of [
      {},
      { b: "2", a: "1" },
      ...DATA_MAPS,
      { é: "x", e: "y", Z: "\u0000\u001f\u007f", "\u{1f600}": "\u{10ffff}" },
    ]) {
      expect(configSha16(d as Record<string, string>)).toBe(packageSha16(d as Record<string, string>));
      expect(configSha16(d as Record<string, string>)).toMatch(/^[0-9a-f]{16}$/);
      expect(canonicalize(d)).toBeDefined();
    }
    expect(() => configSha16({ a: 1 } as unknown as Record<string, string>)).toThrow(ChartRenderError);
    // A lone surrogate has no RFC 8785 form: the package throws, and so does this, as a refusal.
    expect(() => packageSha16({ a: "\ud800" })).toThrow();
    expect(() => configSha16({ a: "\ud800" })).toThrow(ChartRenderError);
    expect(() => configSha16({ "\udc00": "a" })).toThrow(ChartRenderError);
  });
});

// ---- the YAML reader ------------------------------------------------------------------------------------------------

const pkg = (text: string): unknown[] | "refused" => {
  const docs = parseAllDocuments(text);
  const list = Array.isArray(docs) ? docs : [docs];
  if (list.some((d) => d.errors.length > 0)) return "refused";
  return list.map((d) => d.toJS() as unknown).filter((x) => x !== null);
};
const lite = (text: string): unknown[] | "refused" => {
  try {
    return yamlDocuments(text, "t.yaml").filter((x) => x !== null);
  } catch (e) {
    if (e instanceof ChartRenderError) return "refused";
    throw e;
  }
};

describe("the YAML reader", () => {
  const SAME = [
    "a: 1\nb: x\n",
    "a:\n  b:\n    c: d\n  e: [1, 2, {f: g}]\n",
    "l:\n- a\n- b: c\n  d: e\n-\n  - x\n  - y\n- - z\n",
    "a: ~\nb: null\nc: Null\nd:\ne: true\nf: False\ng: TRUE\nh: yes\ni: on\n",
    "a: 0440\nb: 0o17\nc: 0x1F\nd: -0\ne: +5\nf: 1e3\ng: .5\nh: 1.\ni: .inf\nj: -.Inf\nk: 1_000\nl: 12:30\nm: 2001-12-14\n",
    'a: "x \\" \\\\ \\n \\t \\u2028 \\x41 \\U0001f600 \\/ \\0 \\e \\N \\_ \\L \\P"\n',
    "a: 'it''s'\nb: '#x'\nc: \"#y\"\n",
    'a: x # c\nb: "y" # c\nc: [a, b] # c\n# only\nd: e#f\n',
    "a: |\n  one\n  two\n\n  three\n\n\nb: x\n",
    "a: |-\n  one\n   two\nb: |+\n  keep\n\n\nc: x\n",
    "a: >-\n  one\n  two\n\n  three\n    more\n  four\n\n  five\nb: >\n  x\n  y\n",
    "a: >+\n  x\n\n",
    "a: >+\n  x",
    "a: |\n  x",
    "a: >+\n  x\n\n\n---\nb: 1\n",
    "a: |\n x\n  \n",
    "a: |\n  x\n\n  \n",
    "a: |\n  # not a comment\n  b: c\n",
    "- |\n  x\n- >-\n  y\n  z\n",
    'd: {"k":"v","z":"a\\nb\\u003c\\u0026"}\n',
    "a: {x: [1, [2, 3], {}], y: [], z: {}}\n",
    "a: [x,\n  y,\n  z]\nb: {k: v,\n  l: w}\n",
    "a: [x, y,]\n",
    'u: http://h:3128/p\nk: {app.kubernetes.io/part-of: f, wardensec.ai/x: "y"}\n',
    "b: -1\nc: -x\nd: :x\n",
    "a: \"one\n  two\n\n  three\"\nb: 'x\n  y'\n",
    "a: b\n---\nc: d\n---\n# empty\n---\n",
    "---\na: 1\n",
    "\"q k\": 1\n'r k': 2\nk : 3\n",
    "a:\n  - x\n  - y\n",
    "a:\n- x\nb: 1\n",
    "s: plain with spaces   \n",
    'a: ["x", \'y\', ""]\n',
  ];
  for (const t of SAME) {
    it(`reads as the yaml package does: ${JSON.stringify(t).slice(0, 60)}`, () => {
      const want = pkg(t);
      expect(want).not.toBe("refused");
      expect(typed(lite(t))).toBe(typed(want));
    });
  }

  const REFUSED = [
    "a: &x 1\nb: *x\n",
    "a: */15 * * * *\n",
    "a: !!str 1\n",
    "%YAML 1.2\n---\na: 1\n",
    "a: 1\n...\n",
    "? a\n: b\n",
    "[a]: b\n",
    "{a: b}: c\n",
    "a: |2\n  x\n",
    "a: x\n  y\n",
    "a: [x\n  y]\n",
    "a:\tb\n\tc: d\n",
    "a: 1\r\n",
    "a: 1\na: 2\n",
    "a: {k: 1, k: 2}\n",
    "a: b: c\n",
    "- a\nb: c\n",
    "a: [x: y]\n",
    "a: {x}\n",
    'a: "\\q"\n',
    "a: @x\n",
    "a: `x`\n",
    "__proto__: 1\n",
    "a: [x\n",
    '"unclosed\n',
    "a: 1\n   b: 2\n",
    "--- a\n",
  ];
  for (const t of REFUSED) {
    it(`refuses what is outside the subset: ${JSON.stringify(t).slice(0, 60)}`, () => {
      expect(lite(t)).toBe("refused");
    });
  }

  it("never reads a value the yaml package refuses or reads otherwise, over generated scalars", () => {
    const pieces = ["a", " ", ":", "#", "-", "'", '"', "[", "]", "{", "}", ",", "\\", "0", "x", "\n", "  ", "|", ">"];
    let n = 0;
    let agreed = 0;
    for (const p1 of pieces)
      for (const p2 of pieces)
        for (const p3 of pieces) {
          const t = `k: ${p1}${p2}${p3}\nz: [${p3}${p1}]\n`;
          const b = lite(t);
          n++;
          if (b === "refused") continue;
          expect(typed(b), JSON.stringify(t)).toBe(typed(pkg(t)));
          agreed++;
        }
    expect(n).toBe(pieces.length ** 3);
    expect(agreed).toBeGreaterThan(500);
  });

  it("names the line it refuses, never the text on it", () => {
    expect(() => yamlDocuments("a: 1\nb: &secret 2\n", "t.yaml")).toThrow(/t\.yaml: .*line 2/);
    expect(() => yamlDocuments("a: 1\nb: &secret 2\n", "t.yaml")).not.toThrow(/secret/);
  });
});

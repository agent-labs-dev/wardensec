import { describe, expect, it } from "vitest";
import { HOSTNAME_CASES } from "../model/__fixtures__/hostnames.js";
import { valuesForRender } from "./__fixtures__/value-env.js";
import { readEdgeValues } from "./edge-values.js";
import { parseValuesForRender } from "./values-for-render.js";

// The gate's package-free reader of the edge stack's line against parseValuesForRender: the same answer (good, and
// the same line; or refused) over the fixture and a mutation of every field, apart from the public-suffix rule the
// gate's reader does not hold (it carries no suffix list), which the last case shows on its own.

type Line = Record<string, unknown>;
const base = (): Line => structuredClone(valuesForRender) as Line;

const NEAR = [
  "",
  "x",
  1,
  null,
  true,
  [],
  {},
  "eu-west-1",
  "111111111111",
  "222222222222",
  "a.example.com",
  "10.0.192.0/26",
  "10.0.192.0/27",
  "10.0.193.0/26",
  "192.168.0.0/26",
  "8.8.8.0/26",
  "10.0.192.1/26",
  "OPERATOR@example.com",
];

function* mutations(): Generator<[string, Line]> {
  for (const k of Object.keys(base())) {
    const drop = base();
    delete drop[k];
    yield [`without ${k}`, drop];
    for (const n of NEAR) {
      const m = base();
      m[k] = n;
      yield [`${k} = ${JSON.stringify(n)}`, m];
    }
    const v = base()[k];
    if (typeof v === "string") {
      for (const m of [`${v}x`, v.slice(1), v.toUpperCase(), v.replace(/1/g, "2"), v.replace("edge", "edgy")]) {
        const line = base();
        line[k] = m;
        yield [`${k} edited`, line];
      }
    }
    if (Array.isArray(v)) {
      for (const m of [[...v, v[0]], v.slice(1), [v[0], v[0]], [...v].reverse()]) {
        const line = base();
        line[k] = m;
        yield [`${k} list edited`, line];
      }
    }
  }
  yield ["an extra key", { ...base(), extra: "x" }];
  yield ["region elsewhere", { ...base(), region: "us-east-1" }];
  yield ["zone elsewhere", { ...base(), zone: "other.example.com" }];
  yield ["signing under console", { ...base(), signing_hostname: "sign.console.wardensec.example.com" }];
  yield ["overlapping subnets", { ...base(), edge_subnet_cidrs: ["10.0.192.0/26", "10.0.192.0/27"] }];
  yield [
    "a name server twice",
    { ...base(), zone_name_servers: ["a.example.com", "a.example.com", "b.example.com", "c.example.com"] },
  ];
}

const pkg = (text: string) => {
  const r = parseValuesForRender(text);
  return r.ok ? r.value : null;
};

describe("the gate's reader of the edge stack's line", () => {
  it("takes the fixture's line, as parseValuesForRender does", () => {
    const text = JSON.stringify(base());
    expect(pkg(text)).not.toBeNull();
    expect(readEdgeValues(text)).toEqual(pkg(text));
    expect(readEdgeValues(` ${text}\n`)).toEqual(pkg(text));
  });

  it("agrees with parseValuesForRender over a mutation of every field", () => {
    let accepted = 0;
    let n = 0;
    for (const [name, line] of mutations()) {
      const text = JSON.stringify(line);
      expect(readEdgeValues(text), name).toEqual(pkg(text));
      n++;
      if (pkg(text) !== null) accepted++;
    }
    expect(n).toBeGreaterThan(300);
    expect(accepted).toBeGreaterThan(3);
  });

  it("refuses what is not one JSON object of at most 8,192 bytes", () => {
    for (const t of [
      "",
      "{",
      "[]",
      "null",
      `${JSON.stringify(base())} x`,
      JSON.stringify({ ...base(), pad: "x".repeat(9000) }),
    ])
      expect(readEdgeValues(t), t.slice(0, 20)).toBeNull();
  });

  it("does not hold the public-suffix rule, which needs a list the gate does not carry", () => {
    // The hostnames fixture's zone that is itself a public suffix (published data, so it may be named there).
    const suffix = HOSTNAME_CASES.find((c) => c.refused.some((r) => /is a public suffix/.test(r.source)));
    if (suffix === undefined) throw new Error("the hostnames fixture has no public-suffix zone");
    const line = { ...base(), zone: suffix.zone, console_hostname: suffix.console, signing_hostname: suffix.signer };
    const text = JSON.stringify(line);
    expect(pkg(text)).toBeNull();
    expect(readEdgeValues(text)).not.toBeNull();
  });
});

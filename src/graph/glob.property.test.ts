import { describe, expect, it } from "vitest";
import { CONTRACT } from "../intel/obs.contract.js";
import { ACCOUNT, RUN_ID, T0 } from "../model/__fixtures__/samples.js";
import { type KeyedHash, sha256Hex } from "../model/index.js";
import { keyedHasher, seededRng } from "../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../normalise/evidence.js";
import { type GlobRegistries, newGlobRegistries, parseArn, wildcardCount } from "../normalise/globs.js";
import { HandleTable } from "../normalise/handles.js";
import { OP_BUDGETS } from "../run/budgets.js";
import { emptyArtifacts } from "../run/lifecycle.js";
import { boundedFacts, stage as graphStage } from "../run/steps/graph.js";
import { STEP_REGISTRY } from "../run/steps/registry.js";
import { property, type Rand } from "../testing/rng.js";
import {
  GLOB_BOUNDED_TOP,
  GLOB_INPUT_MAX,
  GLOB_PATTERN_MAX,
  GLOB_WILDCARDS_MAX,
  type GlobMode,
  globCost,
  globMatch,
  opCounter,
  resolveGlobs,
} from "./glob.js";

// The matcher is checked against a reference built here from a closed generated alphabet (the product never builds a
// regular expression from estate text), its cost against its bound, its budget against its limit; resolution against
// the registries normalise fills.

const keyed = keyedHasher();

// The reference: the same semantics as a regular expression over generated text only.
function reference(pattern: string, text: string, mode: GlobMode, ci = false): boolean {
  let src = "^";
  for (let k = 0; k < pattern.length; k++) {
    const c = pattern[k] as string;
    if (c === "*") {
      const crosses = mode === "plain" || k === pattern.length - 1 || pattern[k + 1] === ":";
      src += crosses ? "[\\s\\S]*" : "[^:]*";
    } else if (c === "?") src += mode === "plain" ? "[\\s\\S]" : "[^:]";
    else src += c.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  }
  return new RegExp(`${src}$`, ci ? "i" : "").test(text);
}

const ALPHABET = ["a", "b", "A", ":", "/", "-"];
function word(r: Rand, max: number, extra: readonly string[] = []): string {
  const pool = [...ALPHABET, ...extra];
  let s = "";
  const n = r.int(0, max);
  for (let i = 0; i < n; i++) s += r.pick(pool);
  return s;
}

describe("globMatch agrees with the reference", () => {
  for (const mode of ["resource", "plain"] as const) {
    it(`in ${mode} mode, case-sensitively and not`, () => {
      property({ seed: mode === "resource" ? 59 : 61, runs: 3000 }, (r) => {
        const pattern = word(r, 10, ["*", "*", "?"]);
        const text = r.chance(0.5) ? word(r, 14) : fill(r, pattern);
        const ci = r.chance(0.3);
        expect(globMatch(pattern, text, { mode, caseInsensitive: ci })).toBe(reference(pattern, text, mode, ci));
      });
    });
  }

  it("follows AWS's resource rule: a mid-segment * stays in its segment, a segment-final * crosses colons", () => {
    expect(globMatch("arn:aws:s3:::logs-*", "arn:aws:s3:::logs-2026/a:b")).toBe(true);
    expect(globMatch("arn:aws:iam::*:role/x", "arn:aws:iam::123456789012:role/x")).toBe(true);
    expect(globMatch("arn:aws:iam::12*9012:role/x", "arn:aws:iam::12:34:9012:role/x")).toBe(false);
    expect(
      globMatch("arn:aws:lambda:*:123456789012:function:f?", "arn:aws:lambda:us-east-1:123456789012:function:f:"),
    ).toBe(false);
    expect(globMatch("S3:Get*", "s3:getobject", { mode: "plain", caseInsensitive: true })).toBe(true);
    expect(globMatch("arn:aws:s3:::Logs", "arn:aws:s3:::logs")).toBe(false);
  });
});

// A text the pattern is likely to match: each wildcard replaced by a short draw.
function fill(r: Rand, pattern: string): string {
  let s = "";
  for (const c of pattern) {
    if (c === "*") s += word(r, 3);
    else if (c === "?") s += r.pick(ALPHABET);
    else s += c;
  }
  return s;
}

describe("the matcher's cost and budget", () => {
  it("never spends more than globCost, and never past a budget's limit", () => {
    property({ seed: 7, runs: 2000 }, (r) => {
      const pattern = word(r, 12, ["*", "?"]);
      const text = word(r, 30);
      const budget = opCounter(r.int(0, 400));
      const before = budget.used;
      const got = globMatch(pattern, text, { budget });
      expect(budget.used).toBeLessThanOrEqual(budget.limit);
      if (got === null) expect(budget.used).toBe(before);
      else {
        expect(budget.used - before).toBeLessThanOrEqual(globCost(pattern, text));
        expect(got).toBe(reference(pattern, text, "resource"));
      }
    });
  });

  it("is O(n·m) on the adversarial pattern a backtracking matcher explodes on", () => {
    const pattern = `${"a*".repeat(200)}b`;
    const text = "a".repeat(2000);
    const budget = opCounter(10_000_000);
    expect(globMatch(pattern, text, { mode: "plain", budget })).toBe(false);
    expect(budget.used).toBeLessThanOrEqual(globCost(pattern, text));
  });

  it("refuses an input over the cap without reading it", () => {
    const budget = opCounter(1e9);
    expect(globMatch("*", "a".repeat(GLOB_INPUT_MAX + 1), { budget })).toBeNull();
    expect(globMatch(`${"a".repeat(GLOB_INPUT_MAX)}*`, "a", { budget })).toBeNull();
    expect(budget.used).toBe(0);
  });
});

// ---- registries and resolution --------------------------------------------------------------------------------

const OWNER_A = keyed("owner-a");
const OWNER_B = keyed("owner-b");

function registries(patterns: [string, KeyedHash][], arns: string[]): GlobRegistries {
  const g = newGlobRegistries();
  for (const [raw, owner] of patterns) g.patterns.add(`wild:${keyed(raw)}`, raw, owner);
  for (const a of arns) g.arns.add(a, keyed(a));
  return g;
}

const ESTATE = [
  `arn:aws:s3:::logs-2026`,
  `arn:aws:s3:::logs-2025`,
  `arn:aws:s3:::data`,
  `arn:aws:iam::${ACCOUNT}:role/deploy-a`,
  `arn:aws:iam::${ACCOUNT}:role/deploy-b`,
  `arn:aws:iam::210987654321:role/deploy-c`,
  `arn:aws-cn:iam::${ACCOUNT}:role/deploy-a`,
];

describe("resolveGlobs", () => {
  it("resolves each pattern to the keyed ARNs it matches, per partition, service and account", () => {
    const g = registries(
      [
        ["arn:aws:s3:::logs-*", OWNER_A],
        ["arn:aws:iam::*:role/deploy-*", OWNER_B],
      ],
      ESTATE,
    );
    const r = resolveGlobs(g, opCounter(OP_BUDGETS.glob_ops));
    const logs = r.patterns.get(`wild:${keyed("arn:aws:s3:::logs-*")}`);
    expect(logs?.complete).toBe(true);
    expect([...(logs?.members ?? [])].sort()).toEqual([keyed(ESTATE[0] as string), keyed(ESTATE[1] as string)].sort());
    const deploy = r.patterns.get(`wild:${keyed("arn:aws:iam::*:role/deploy-*")}`);
    // The aws-cn role is another partition: never a member.
    expect(deploy?.members.size).toBe(3);
    expect(r.records.filter((x) => x.pattern_h === `wild:${keyed("arn:aws:iam::*:role/deploy-*")}`)).toHaveLength(2);
    expect(r.exhausted).toBe(false);
    expect(r.top).toEqual([]);
  });

  it("cuts a pattern over the wildcard or length cap at once: incomplete, unmatched, nothing spent", () => {
    const many = `arn:aws:s3:::${"a*".repeat(GLOB_WILDCARDS_MAX + 1)}`;
    const long = `arn:aws:s3:::${"x".repeat(GLOB_PATTERN_MAX)}*`;
    expect(wildcardCount(many)).toBe(GLOB_WILDCARDS_MAX + 1);
    const g = registries(
      [
        [many, OWNER_A],
        [long, OWNER_A],
      ],
      ESTATE,
    );
    const budget = opCounter(OP_BUDGETS.glob_ops);
    const r = resolveGlobs(g, budget);
    for (const p of r.patterns.values()) {
      expect(p).toMatchObject({ complete: false, reason: "complex" });
      expect(p.members.size).toBe(0);
    }
    expect(r.complex).toBe(2);
    expect(budget.used).toBe(0);
  });

  it("on exhaustion leaves the rest incomplete, keeps no part-resolved pattern, and names who spent it", () => {
    const g = registries(
      [
        ["arn:aws:s3:::l*", OWNER_A],
        ["arn:aws:iam::*:role/deploy-*", OWNER_B],
        ["arn:aws:iam::*:role/deploy-a*", OWNER_B],
      ],
      ESTATE,
    );
    const full = resolveGlobs(g, opCounter(OP_BUDGETS.glob_ops));
    const budget = opCounter(Math.floor(full.ops.used / 2));
    const r = resolveGlobs(g, budget);
    expect(r.exhausted).toBe(true);
    expect(budget.used).toBeLessThanOrEqual(budget.limit);
    const bounded = [...r.patterns.values()].filter((p) => !p.complete);
    expect(bounded.length).toBeGreaterThan(0);
    for (const p of bounded) {
      expect(p.reason).toBe("budget");
      expect(p.members.size).toBe(0);
    }
    expect(r.top.length).toBeGreaterThan(0);
    expect(r.top.length).toBeLessThanOrEqual(GLOB_BOUNDED_TOP);
    const facts = boundedFacts(r);
    expect(facts.top_1).toBe(r.top[0]?.owner);
    expect(facts.patterns_bounded).toBe(bounded.length);
  });

  it("is monotone in its budget and independent of registration order", () => {
    property({ seed: 63, runs: 200 }, (r) => {
      const pats: [string, KeyedHash][] = Array.from({ length: r.int(1, 6) }, () => [
        `arn:aws:${r.pick(["s3", "iam"])}::${r.pick(["*", ACCOUNT, ""])}:${word(r, 4, ["*", "?"])}*`,
        r.pick([OWNER_A, OWNER_B]),
      ]);
      const arns = Array.from(
        { length: r.int(1, 12) },
        () => `arn:aws:${r.pick(["s3", "iam"])}::${r.pick([ACCOUNT, ""])}:${word(r, 6)}`,
      );
      const a = resolveGlobs(registries(pats, arns), opCounter(r.int(0, 3000)));
      const big = resolveGlobs(registries(r.shuffle(pats), r.shuffle(arns)), opCounter(OP_BUDGETS.glob_ops));
      for (const [entry, p] of a.patterns) {
        const q = big.patterns.get(entry);
        expect(q?.complete).toBe(true);
        for (const h of p.members) expect(q?.members.has(h)).toBe(true);
        if (p.complete) expect([...p.members].sort()).toEqual([...(q?.members ?? [])].sort());
      }
    });
  });

  it("leaves variable patterns to the evaluator", () => {
    const home = `arn:aws:s3:::home/${"$"}{aws:username}/*`;
    const g = newGlobRegistries();
    g.patterns.add(`wild:${keyed(home)}`, home, OWNER_A);
    g.arns.add("arn:aws:s3:::home", keyed("arn:aws:s3:::home"));
    expect(resolveGlobs(g, opCounter(1000)).patterns.size).toBe(0);
  });
});

describe("normalise fills the registries; it matches nothing", () => {
  function ctx(globs: GlobRegistries): NormaliseContext {
    return {
      run_id: RUN_ID,
      account: ACCOUNT,
      region: "global",
      observed_at: T0,
      source: { api: "iam:GetAccountAuthorizationDetails", page: 1, response_sha256: sha256Hex("p"), request: {} },
      keyed,
      handles: new HandleTable({ rng: seededRng(5) }),
      globs,
    };
  }
  const policy = {
    Version: "2012-10-17",
    Statement: [
      { Effect: "Allow", Action: "s3:GetObject", Resource: ["arn:aws:s3:::logs-*/*", "arn:aws:s3:::exact"] },
      { Effect: "Allow", Action: "iam:GetUser", Resource: `arn:aws:iam::${ACCOUNT}:user/\${aws:username}` },
      {
        Effect: "Allow",
        Action: "sts:AssumeRole",
        Resource: "*",
        Condition: { ArnLike: { "aws:PrincipalArn": `arn:aws:iam::${ACCOUNT}:role/ci-*` } },
      },
    ],
  };
  const role = {
    RoleName: "r",
    RoleId: "AROAEXAMPLE000000001",
    Arn: `arn:aws:iam::${ACCOUNT}:role/r`,
    Path: "/",
    CreateDate: "2026-01-01T00:00:00Z",
    AssumeRolePolicyDocument: { Version: "2012-10-17", Statement: [] },
    RolePolicyList: [{ PolicyName: "p", PolicyDocument: policy }],
  };

  it("registers an accepted record's raw patterns under the entries its normalised policy carries, and its ARN", () => {
    const g = newGlobRegistries();
    const r = normaliseEvidence("iam.role", role, ctx(g));
    if (!r.ok) throw new Error(r.detail);
    const text = JSON.stringify(r.record.material);
    for (const raw of [
      "arn:aws:s3:::logs-*/*",
      `arn:aws:iam::${ACCOUNT}:role/ci-*`,
      `arn:aws:iam::${ACCOUNT}:user/\${aws:username}`,
    ]) {
      const e = [...g.patterns.entries()].find((x) => x.raw === raw);
      expect(e, raw).toBeDefined();
      expect(text).toContain(e?.entry);
      expect(e?.owners.has(r.record.resource.stable_id_h)).toBe(true);
    }
    // An exact resource is no pattern; the raw text never reaches the record.
    expect([...g.patterns.entries()].map((x) => x.raw)).not.toContain("arn:aws:s3:::exact");
    expect(text).not.toContain("logs-");
    expect(g.arns.arnOf(keyed(role.Arn))).toBe(role.Arn);
    expect(g.patterns.get(`wild:${keyed("arn:aws:s3:::logs-*/*")}`)?.variable).toBe(false);
  });

  it("registers nothing for a rejected record, and a bucket's ARN without moving its handle", () => {
    const g = newGlobRegistries();
    expect(normaliseEvidence("iam.role", { ...role, RoleId: undefined }, ctx(g)).ok).toBe(false);
    expect(g.patterns.size).toBe(0);
    expect(g.arns.size).toBe(0);
    const b = normaliseEvidence("s3.bucket", { Name: "logs-2026", Arn: "arn:aws:s3:::logs-2026" }, ctx(g));
    expect(b.ok).toBe(true);
    expect(g.arns.arnOf(keyed("arn:aws:s3:::logs-2026"))).toBe("arn:aws:s3:::logs-2026");
    expect(parseArn("arn:aws:s3:::logs-2026")).toEqual({
      partition: "aws",
      service: "s3",
      region: "",
      account: "",
      resource: "logs-2026",
    });
  });
});

describe("the graph step", () => {
  it("is registered after diff and before rules, under both budgets, and declared in the contract", () => {
    const names = STEP_REGISTRY.map((e) => e.name);
    expect(names.indexOf("graph")).toBe(names.indexOf("diff") + 1);
    expect(names.indexOf("rules")).toBe(names.indexOf("graph") + 1);
    expect(STEP_REGISTRY.find((e) => e.name === "graph")?.budgets).toEqual(["graph_ops", "glob_ops"]);
    expect(CONTRACT.steps.find((s) => s.name === "graph")?.budgets).toEqual(["graph_ops", "glob_ops"]);
  });

  it("reports graph_ops and glob_ops on its step record, even with nothing to resolve", async () => {
    const out = await graphStage()({} as never, emptyArtifacts());
    expect(out.state).toBeUndefined();
    expect(out.ops).toEqual([
      { budget: "graph_ops", used: 0, limit: OP_BUDGETS.graph_ops },
      { budget: "glob_ops", used: 0, limit: OP_BUDGETS.glob_ops },
    ]);
  });
});

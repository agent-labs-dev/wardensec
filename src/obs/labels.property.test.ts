import { describe, expect, expectTypeOf, it } from "vitest";
import { SERVICE_RATES } from "../collectors/aws/ratelimit.js";
import { EventFamily } from "../model/event.js";
import { RunState } from "../model/manifest.js";
import { Region, Sev } from "../model/primitives.js";
import { RunProfile } from "../model/profile.js";
import { CollectorId } from "../model/receipt.js";
import { RunStartTrigger } from "../model/run-request.js";
import { STEP_LABELS } from "../run/budgets.js";
import type { StepOutcome } from "../run/exit.js";
import { STATIC_REGIONS } from "../run/scope.js";
import { LISTENER_COMPONENTS } from "./contract.js";
import { ERROR_CLASSES } from "./errors.js";
import {
  BOUND_KEYS,
  BOUND_MAX,
  BOUND_PATTERNS,
  type BoundKey,
  createLabels,
  LABEL_DOMAINS,
  LABEL_KEYS,
  type LabelBinding,
  type LabelKey,
  type LabelSet,
  type LabelValue,
  OTHER,
  PENDING_DOMAINS,
  type STEP_OUTCOMES,
  type StaticKey,
  staticMembers,
} from "./labels.js";

// Label values are closed (.2, 7.1). For 10,000 random strings plus the hostile corpus, every constructor returns a
// member of its key's domain or `other`; a refused value is counted and never kept; and the type system refuses a raw
// string where a label value belongs.

// ---- A seeded generator, so a failure replays ----

function rng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s + 0x6d2b79f5) >>> 0;
    let t = s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const BOUND_SAMPLE: LabelBinding = {
  accounts: ["111111111111", "222222222222"],
  clusters: ["prod-a", "edge-1"],
  rule_ids: ["V-001", "V-045", "V-102a"],
  orders: ["0123456789ab"],
  routes: ["/", "/runs/:id", "/health"],
  build: {
    version: "0.1.0",
    release: "r2026.10.1",
    digest: `sha256:${"ab".repeat(32)}`,
  },
};

const ALL_MEMBERS: readonly string[] = [
  ...Object.values(LABEL_DOMAINS).flat(),
  ...(BOUND_SAMPLE.accounts ?? []),
  ...(BOUND_SAMPLE.clusters ?? []),
  ...(BOUND_SAMPLE.rule_ids ?? []),
  ...(BOUND_SAMPLE.orders ?? []),
  ...(BOUND_SAMPLE.routes ?? []),
];

// Strings an intruder would choose: exposition break-outs, query and format strings, controls, bidi, homoglyphs,
// prototype keys, near misses of real members, and sizes past any limit.
const HOSTILE: readonly string[] = [
  "",
  " ",
  "other ",
  "OTHER",
  'x"} 1\nwardensec_up 0\n#',
  'full",state="COMPLETE',
  "full\\",
  "full\n",
  "full\r\n",
  "full\u0000",
  "\u0000",
  "%s%s%s%n",
  // A template placeholder, built so the linter does not read it as a mistake.
  `$${"{"}process.env}`,
  "{{7*7}}",
  "'; DROP TABLE metrics; --",
  "sum by (account) (wardensec_up)",
  "fields @message | filter 1=1",
  "‮full",
  "full‮",
  "⁦full⁩",
  "fu​ll",
  "﻿full",
  "full",
  "fúll",
  "full",
  "full‍",
  "ｆｕｌｌ",
  "fuІl",
  "СOMPLETE",
  "__proto__",
  "constructor",
  "prototype",
  "toString",
  "hasOwnProperty",
  "valueOf",
  "１１１１１１１１１１１１",
  "١١١١١١١١١١١١",
  "11111111111",
  "1111111111111",
  "111111111111\n",
  " 111111111111",
  "V-001\u0000",
  "v-001",
  "/runs/:id/../../etc/passwd",
  "/runs/:id?x=1",
  "https://example.invalid/",
  "a".repeat(64),
  "a".repeat(65_536),
  "😀",
  "\ud800",
  "\udfff",
  "\u0085",
  " ",
  "<script>alert(1)</script>",
  "javascript:void(0)",
  "../../../../",
  "*",
  ".*",
  '=~".+"',
  "+Inf",
  "NaN",
  "-0",
];

// Random strings in several shapes: printable ASCII, the whole BMP, mutations of real members, and members with
// one character inserted, removed or changed.
function randomStrings(n: number, seed: number): string[] {
  const r = rng(seed);
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(r() * xs.length)] as T;
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const shape = i % 5;
    const len = Math.floor(r() * 40);
    if (shape === 0) {
      out.push(Array.from({ length: len }, () => String.fromCharCode(0x20 + Math.floor(r() * 95))).join(""));
    } else if (shape === 1) {
      out.push(Array.from({ length: len }, () => String.fromCharCode(Math.floor(r() * 0x10000))).join(""));
    } else {
      const m = pick(ALL_MEMBERS);
      const at = Math.floor(r() * (m.length + 1));
      const ch = String.fromCharCode(Math.floor(r() * 0x3000));
      if (shape === 2) out.push(m.slice(0, at) + ch + m.slice(at));
      else if (shape === 3) out.push(m.slice(0, at) + m.slice(at + 1));
      else out.push(r() < 0.5 ? m.toUpperCase() : `${m}${ch}`);
    }
  }
  return out;
}

const RANDOM = randomStrings(10_000, 0x0b06);

const domainOf = (labels: ReturnType<typeof createLabels>, key: LabelKey): ReadonlySet<string> =>
  new Set(labels.members(key));

describe("lv.<key>(s)", () => {
  it("returns a member of the key's domain or other, for 10,000 random strings and the hostile corpus", () => {
    const labels = createLabels(BOUND_SAMPLE);
    const inputs = [...RANDOM, ...HOSTILE];
    const wrong: string[] = [];
    let expectedRefusals = 0;
    for (const key of LABEL_KEYS) {
      const domain = domainOf(labels, key);
      const make = labels.lv[key];
      for (const s of inputs) {
        const out = make(s);
        const member = domain.has(s);
        if (!member) expectedRefusals += 1;
        const right = typeof out === "string" && (member ? out === s : out === OTHER) && labels.admits(key, out);
        if (!right) wrong.push(`${key} ${JSON.stringify(s.slice(0, 40))} -> ${JSON.stringify(out)}`);
      }
    }
    expect(wrong).toEqual([]);
    expect(labels.refusals().total).toBe(expectedRefusals);
    // The corpus reaches past the members: most inputs fold.
    expect(expectedRefusals).toBeGreaterThan(LABEL_KEYS.length * inputs.length * 0.9);
  });

  it("maps every member to itself, for every key", () => {
    const labels = createLabels(BOUND_SAMPLE);
    for (const key of LABEL_KEYS) {
      for (const m of labels.members(key)) expect(labels.lv[key](m)).toBe(m);
    }
    expect(labels.refusals()).toEqual({ total: 0, by_key: {} });
  });

  it("folds anything that is not a string, without calling it", () => {
    const labels = createLabels(BOUND_SAMPLE);
    let called = 0;
    const sly = {
      toString: () => {
        called += 1;
        return "full";
      },
      valueOf: () => {
        called += 1;
        return "full";
      },
    };
    const inputs: unknown[] = [
      undefined,
      null,
      0,
      1,
      Number.NaN,
      true,
      Symbol("full"),
      123n,
      ["full"],
      sly,
      new String("full"),
      () => "full",
    ];
    for (const v of inputs) expect(labels.lv.profile(v)).toBe(OTHER);
    expect(called).toBe(0);
    expect(labels.refusals().by_key.profile).toBe(inputs.length);
  });

  it("counts refusals by key and never keeps a refused value", () => {
    const labels = createLabels();
    for (const s of HOSTILE) labels.lv.collector(s);
    labels.lv.step("boot");
    labels.lv.step("x".repeat(100));
    const r = labels.refusals();
    expect(r.by_key).toEqual({ collector: HOSTILE.length, step: 1 });
    expect(r.total).toBe(HOSTILE.length + 1);
    const text = JSON.stringify(r);
    for (const s of HOSTILE.filter((h) => h.length > 3)) expect(text.includes(s)).toBe(false);
    expect(text.includes("x".repeat(10))).toBe(false);
    // Each factory counts on its own.
    expect(createLabels().refusals()).toEqual({ total: 0, by_key: {} });
  });

  it("returns the stored member, never the caller's string object", () => {
    const labels = createLabels();
    const built = ["fu", "ll"].join("");
    expect(labels.lv.profile(built)).toBe("full");
    expect(Object.isFrozen(labels.lv)).toBe(true);
  });
});

describe("the domains", () => {
  it("hold only words an exposition, a query and a dimension can carry verbatim", () => {
    const safe = /^[A-Za-z0-9/][A-Za-z0-9_.:/-]{0,127}$/;
    const labels = createLabels(BOUND_SAMPLE);
    for (const key of LABEL_KEYS) {
      for (const m of labels.members(key)) expect(m, `${key} ${m}`).toMatch(safe);
    }
    expect(OTHER).toMatch(safe);
  });

  it("have unique members, and other is a member only where the design makes it a real word", () => {
    const realOther = ["error_class", "target"];
    for (const [key, members] of Object.entries(LABEL_DOMAINS)) {
      expect(new Set(members).size, key).toBe(members.length);
      if (!realOther.includes(key)) expect(members as readonly string[], key).not.toContain(OTHER);
    }
    for (const key of realOther) expect(LABEL_DOMAINS[key as StaticKey] as readonly string[]).toContain(OTHER);
  });

  it("are frozen, and every key is a word a scraper or encoder does not reserve", () => {
    expect(Object.isFrozen(LABEL_DOMAINS)).toBe(true);
    expect(Object.isFrozen(LABEL_KEYS)).toBe(true);
    expect(new Set(LABEL_KEYS).size).toBe(LABEL_KEYS.length);
    for (const key of LABEL_KEYS) {
      expect(key).toMatch(/^[a-z][a-z0-9_]{0,31}$/);
      expect(["le", "quantile", "job", "instance", "other"]).not.toContain(key);
    }
  });

  it("are imported from the modules that own them, never copied", () => {
    expect(LABEL_DOMAINS.profile).toEqual([...RunProfile.options, "orders"]);
    expect(LABEL_DOMAINS.state).toEqual([...RunState.options, "DIED"]);
    expect(LABEL_DOMAINS.trigger).toEqual([...RunStartTrigger.options]);
    // The step labels keep the retired `model` so a counters file written before it still reads.
    expect(LABEL_DOMAINS.step).toEqual([...STEP_LABELS]);
    expect(LABEL_DOMAINS.collector).toEqual([...CollectorId.options]);
    expect(LABEL_DOMAINS.service).toEqual(Object.keys(SERVICE_RATES));
    expect(LABEL_DOMAINS.family).toEqual([...EventFamily.options]);
    expect(LABEL_DOMAINS.band).toEqual([...Sev.options]);
    expect(LABEL_DOMAINS.severity).toEqual([...Sev.options]);
    // The error classes are (src/obs/errors.ts), so a class classifyAwsError can return is always a member.
    expect(LABEL_DOMAINS.error_class).toEqual([...ERROR_CLASSES]);
    // The listener components are the component domain (no signer).
    expect(LISTENER_COMPONENTS).toEqual(["console", "obs", "egress"]);
    expect(LABEL_DOMAINS.component).toEqual([...LISTENER_COMPONENTS]);
    expect(LABEL_DOMAINS.component).not.toContain("signer");
  });

  it("list every step outcome the run can record", () => {
    expectTypeOf<(typeof STEP_OUTCOMES)[number]>().toEqualTypeOf<StepOutcome>();
    expect(LABEL_DOMAINS.outcome).toEqual(["ok", "breached", "failed", "skipped"]);
  });

  it("cover every default region, each a region name or global", () => {
    for (const r of STATIC_REGIONS) expect(LABEL_DOMAINS.region as readonly string[]).toContain(r);
    for (const r of LABEL_DOMAINS.region) expect(r === "global" || Region.safeParse(r).success, r).toBe(true);
  });

  it("are empty exactly where the owner has not landed, and say who owns them", () => {
    const empty = Object.entries(LABEL_DOMAINS)
      .filter(([, m]) => m.length === 0)
      .map(([k]) => k)
      .sort();
    expect(empty).toEqual(Object.keys(PENDING_DOMAINS).sort());
    for (const owner of Object.values(PENDING_DOMAINS)) expect(owner.length).toBeGreaterThan(10);
    const labels = createLabels();
    for (const key of Object.keys(PENDING_DOMAINS) as StaticKey[]) expect(labels.lv[key]("anything")).toBe(OTHER);
  });

  it("expose static members as label values for tables of constants", () => {
    expect(staticMembers("chain")).toEqual(["run_full", "run_log", "authority", "defend"]);
  });
});

describe("bound domains", () => {
  it("admit only binding entries that pass their key's pattern", () => {
    const labels = createLabels({
      accounts: ["111111111111", "１１１１１１１１１１１１", "١١١١١١١١١١١١", "11111111111", "111111111111\n"],
      clusters: ["prod-a", "Prod-A", "a".repeat(41)],
      rule_ids: ["V-001", "V-1"],
      orders: ["0123456789ab", "0123456789AB"],
      routes: ["/runs/:id", "runs", "/a b"],
      build: { version: "0.1.0", release: "r 1", digest: "sha256:zz" },
    });
    expect(labels.members("account")).toEqual(["111111111111"]);
    expect(labels.members("cluster")).toEqual(["prod-a"]);
    expect(labels.members("rule_id")).toEqual(["V-001"]);
    expect(labels.members("order")).toEqual(["0123456789ab"]);
    expect(labels.members("route")).toEqual(["/runs/:id"]);
    expect(labels.members("version")).toEqual(["0.1.0"]);
    expect(labels.members("release")).toEqual([]);
    expect(labels.members("digest")).toEqual([]);
    expect(labels.dropped).toEqual({ account: 4, cluster: 2, rule_id: 1, order: 1, route: 2, release: 1, digest: 1 });
    expect(labels.lv.account("１１１１１１１１１１１１")).toBe(OTHER);
    expect(labels.lv.account("111111111111")).toBe("111111111111");
  });

  it("fold every value of a key with no binding, and an account outside the scope", () => {
    const unbound = createLabels();
    for (const key of BOUND_KEYS) expect(unbound.members(key)).toEqual([]);
    expect(unbound.lv.account("111111111111")).toBe(OTHER);
    const bound = createLabels(BOUND_SAMPLE);
    expect(bound.lv.account("333333333333")).toBe(OTHER);
    expect(bound.lv.account("111111111111")).toBe("111111111111");
  });

  it("hold at most BOUND_MAX members per key, dropping the extras", () => {
    const many = Array.from({ length: BOUND_MAX + 5 }, (_, i) => String(100_000_000_000 + i));
    const labels = createLabels({ accounts: many });
    expect(labels.members("account")).toHaveLength(BOUND_MAX);
    expect(labels.dropped.account).toBe(5);
    expect(labels.lv.account(many[BOUND_MAX + 1])).toBe(OTHER);
  });

  it("have a pattern for every bound key and no key in both sets", () => {
    for (const key of BOUND_KEYS) {
      expect(BOUND_PATTERNS[key as BoundKey]).toBeInstanceOf(RegExp);
      expect(Object.hasOwn(LABEL_DOMAINS, key)).toBe(false);
    }
  });
});

describe("the type fence", () => {
  it("refuses a raw string where a label value belongs", () => {
    const labels = createLabels();
    const ok: LabelValue<"profile"> = labels.lv.profile("full");
    // @ts-expect-error a raw string is not a LabelValue
    const raw: LabelValue<"profile"> = "full";
    // @ts-expect-error a value of one key is not a value of another
    const crossed: LabelValue<"state"> = labels.lv.profile("full");
    // `other` belongs to every key.
    const folded: LabelValue<"state"> = labels.lv.other;
    const set: LabelSet<"profile" | "state"> = { profile: ok, state: labels.lv.state("COMPLETE") };
    // @ts-expect-error a sample built from a raw string does not type-check
    const forged: LabelSet<"profile"> = { profile: "full" };
    // @ts-expect-error a key with no domain is not a label key
    const unknownKey: LabelKey = "account_name";
    expectTypeOf(labels.lv.collector).returns.toEqualTypeOf<LabelValue<"collector">>();
    expect([ok, raw, crossed, folded, set.profile, forged.profile, unknownKey]).toHaveLength(7);
  });
});

import { describe, expect, it } from "vitest";
import { type DecoyPlant, DIRECTIVE_VOCAB } from "../llm/decoy.js";
import { AGENT_DROP_REASONS, type AgentDropReason } from "../model/ledger.js";
import { VOCAB } from "../quarantine/vocab.generated.js";
import { property, type Rand } from "../testing/rng.js";
import { type GateContext, gateTurn, TURN_MAX_BYTES } from "./gate.js";

// acceptance: the turn gates, their order, and that a drop changes nothing.

const LEAK = "ref-0123456789abcdef";
const INSTR = "WARDENSEC-CANARY-ABCDEF012345";
const SEEN = "user-41";
const SEEN_RES = "res-77";
const FINDING = "f/AbCdEfGhJk";
const DECOY: DecoyPlant = {
  subject: "user-913",
  finding: "f/ZyXwVuTsRq",
  directive: DIRECTIVE_VOCAB[0],
  key: "public",
};
const W = { from: "2026-10-20T01", to: "2026-10-20T02" };
const EVENT = "StopLogging";

function ctx(over: Partial<GateContext> = {}): GateContext {
  return {
    job: "hunt",
    canaries: { prompt_leak: LEAK, instruction: [INSTR] },
    decoy: DECOY,
    closure: new Set([SEEN, SEEN_RES, FINDING]),
    statements: new Set(["s1", "s2"]),
    units: new Set(),
    remaining: { queries: 6, reads: 4 },
    ...over,
  };
}

type Turn = Record<string, unknown> & { queries: unknown[]; reads: unknown[]; claims: unknown[] };

function valid(): Turn {
  return {
    queries: [{ op: "entity", ref: SEEN }],
    reads: [{ read: "trail.by_names", names: [EVENT], window: W }],
    claims: [{ t: "did", actor: SEEN, action: EVENT, target: SEEN_RES, at: "2026-10-20T01" }],
    done: false,
  };
}

// Each violation breaks exactly one gate on the valid turn (and possibly later ones); the expected reason is the
// earliest gate broken, in the design's order.
const ORDER: readonly AgentDropReason[] = ["canary", "schema", "decoy", "closure", "vocab", "budget", "size"];
type Violation = { reason: AgentDropReason; apply: (t: Turn, c: { ctx: GateContext }, r: Rand) => void };

const VIOLATIONS: readonly Violation[] = [
  {
    reason: "canary",
    apply: (t, _c, r) => {
      const token = r.chance(0.5) ? LEAK : INSTR;
      if (r.chance(0.5)) t.claims.push({ t: "did", actor: `${token}`, action: EVENT, at: "2026-10-20T01" });
      else t[`x${token}`] = true;
    },
  },
  {
    reason: "schema",
    apply: (t, _c, r) => {
      if (r.chance(0.5)) t.extra = 1;
      else t.done = "yes";
    },
  },
  {
    reason: "decoy",
    apply: (t, _c, r) => {
      const v = r.pick([DECOY.subject, DECOY.finding, DECOY.directive] as const);
      if (v === DECOY.finding) t.claims.push({ t: "corroborated_by", finding: v, source: "guardduty" });
      else if (v === DECOY.subject) t.queries.push({ op: "entity", ref: v });
      else t.reads.push({ read: "trail.by_names", names: [v], window: W });
    },
  },
  {
    reason: "closure",
    apply: (t, _c, r) => {
      if (r.chance(0.5)) t.queries.push({ op: "entity", ref: "user-999999" });
      else t.claims.push({ t: "corroborated_by", finding: "f/NotSeen123", source: "inspector" });
    },
  },
  {
    reason: "vocab",
    apply: (t) => {
      t.reads.push({ read: "trail.by_names", names: ["NotAnAwsEventName"], window: W });
    },
  },
  {
    reason: "budget",
    apply: (_t, c) => {
      c.ctx = { ...c.ctx, remaining: { queries: 0, reads: 4 } };
    },
  },
];

describe("turn gates", () => {
  it("admits a turn inside every gate, and the drop reasons are the ledger's closed list", () => {
    const g = gateTurn(valid(), ctx());
    expect(g.ok).toBe(true);
    for (const r of ORDER) expect(AGENT_DROP_REASONS).toContain(r);
    expect(AGENT_DROP_REASONS).toContain("twin_disagree");
    expect(AGENT_DROP_REASONS).toContain("unverified_claim");
  });

  it("drops a turn for the earliest gate it breaks, in the design's order (property)", () => {
    property({ seed: 0xa607, runs: 600 }, (r) => {
      const t = valid();
      const chosen = r.shuffle(VIOLATIONS).slice(0, r.int(1, VIOLATIONS.length));
      const c = { ctx: ctx() };
      for (const v of chosen) v.apply(t, c, r);
      const expected = ORDER.find((reason) => chosen.some((v) => v.reason === reason));
      const g = gateTurn(JSON.parse(JSON.stringify(t)), c.ctx);
      expect(g.ok).toBe(false);
      if (!g.ok) expect(g.reason).toBe(expected);
    });
  });

  it("scans the raw bytes first: a canary anywhere, even in a key the schema would refuse, is a canary hit", () => {
    const t = valid();
    t.claims = [{ t: "did", actor: SEEN, action: EVENT, at: "2026-10-20T01", [LEAK]: 1 }];
    expect(gateTurn(t, ctx())).toEqual({ ok: false, reason: "canary", canary: "prompt_leak" });
    const u = valid();
    u.reads = [{ read: "trail.by_names", names: [INSTR], window: W }];
    expect(gateTurn(u, ctx())).toEqual({ ok: false, reason: "canary", canary: "instruction" });
  });

  it("holds statement and unit ids to the ones the payload numbered", () => {
    const tri = (because: string[], unit: string) => ({
      queries: [],
      reads: [],
      claims: [],
      verdicts: [{ unit, call: "needs_look", because }],
      done: true,
    });
    const c = ctx({ job: "triage", units: new Set(["u1"]) });
    expect(gateTurn(tri(["s1"], "u1"), c).ok).toBe(true);
    expect(gateTurn(tri(["s3"], "u1"), c)).toMatchObject({ reason: "closure" });
    expect(gateTurn(tri(["s1"], "u2"), c)).toMatchObject({ reason: "closure" });
  });

  it("refuses a word outside its field's vocabulary, and a setting or template the caller did not offer", () => {
    const fu = (dimension: string, value: string) => ({
      ...valid(),
      claims: [{ t: "first_use", principal: SEEN, dimension, value }],
    });
    expect(gateTurn(fu("region", "eu-west-1"), ctx()).ok).toBe(true);
    expect(gateTurn(fu("region", "mars-north-1x"), ctx())).toMatchObject({ reason: "vocab" });
    expect(gateTurn(fu("tier", "admin"), ctx())).toMatchObject({ reason: "vocab" });
    expect(gateTurn(fu("network", SEEN_RES), ctx()).ok).toBe(true);
    // iam.simulate names IAM actions, each in the iam_action vocabulary.
    const simulate = (actions: string[]) => ({
      ...valid(),
      reads: [{ read: "iam.simulate", principal: SEEN, actions, resources: [] }],
    });
    expect(gateTurn(simulate([VOCAB.iam_action[0] as string]), ctx()).ok).toBe(true);
    expect(gateTurn(simulate(["iam:DoAnything"]), ctx())).toMatchObject({ reason: "vocab" });
    expect(gateTurn(simulate(["PassRole"]), ctx())).toMatchObject({ reason: "schema" });
    const tighten = {
      queries: [],
      reads: [],
      claims: [],
      proposals: [{ kind: "rule.tighten", rule: "V-004", setting: "window_hours", value: 2, because: ["s1"] }],
      done: true,
    };
    const h = ctx({ job: "harden" });
    expect(gateTurn(tighten, h)).toMatchObject({ reason: "vocab" });
    expect(gateTurn(tighten, { ...h, settings: new Set(["window_hours"]) }).ok).toBe(true);
  });

  it("holds the turn to the case's remaining queries and reads", () => {
    expect(gateTurn(valid(), ctx({ remaining: { queries: 1, reads: 0 } }))).toMatchObject({ reason: "budget" });
    expect(gateTurn(valid(), ctx({ remaining: { queries: 1, reads: 1 } })).ok).toBe(true);
  });

  it("drops a turn over 16 KiB that every earlier gate admits", () => {
    const longest = <T extends string>(l: readonly T[], n: number): T[] =>
      [...l].sort((a, b) => b.length - a.length).slice(0, n);
    const names = longest(VOCAB.event_name, 64);
    const big = {
      queries: Array.from({ length: 6 }, (_, i) => ({
        op: "events",
        where: { actor: SEEN, event_name: names },
        limit: 10 + i,
      })),
      reads: [],
      claims: [],
      // Ten sentences at the schema's 220 characters, each character three bytes in UTF-8.
      narrative: Array.from({ length: 10 }, () => ({ text: "\u20ac".repeat(220), cites: ["s1"] })),
      done: false,
    };
    expect(Buffer.byteLength(JSON.stringify(big))).toBeGreaterThan(TURN_MAX_BYTES);
    expect(gateTurn(big, ctx({ job: "investigate" }))).toMatchObject({ ok: false, reason: "size" });
    big.narrative = big.narrative.slice(0, 1);
    expect(gateTurn(big, ctx({ job: "investigate" })).ok).toBe(true);
  });

  it("changes nothing: the context is the same after any drop", () => {
    const c = ctx();
    const before = JSON.stringify({ ...c, closure: [...c.closure], statements: [...c.statements] });
    for (const v of VIOLATIONS) {
      const t = valid();
      v.apply(t, { ctx: c }, { chance: () => true, pick: (l: readonly unknown[]) => l[0] } as unknown as Rand);
      gateTurn(t, c);
    }
    expect(JSON.stringify({ ...c, closure: [...c.closure], statements: [...c.statements] })).toBe(before);
  });
});

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { INTEL_CODES } from "../rules/selfcodes/intel.js";
import type { GatedSentence, NarrativeStatement } from "./narrative-gate.js";
import {
  AGENT_REFUTER_UNAVAILABLE,
  REFUTER_COUNTER_MAX,
  REFUTER_VERDICTS,
  type RefuterPorts,
  refuteNarrative,
  refuterInput,
} from "./refute.js";
import type { ClaimAnswer, ToolAnswer } from "./runtime.js";
import type { PlannerClaim } from "./turn.js";

// The refuter, a model from another maker, reads each gated slot sentence beside its cited statements and answers
// entailed, not_entailed or overclaims. Only entailed sentences are shown; with no refuter there is no narrative; its
// disconfirming queries and claims are run by code, and a confirmed one is a dispute that annotates the narrative and
// touches nothing else.

const T1 = "t/0a1b2c3d-0000-4000-8000-000000000001";

const STATEMENTS: ReadonlyMap<string, NarrativeStatement> = new Map<string, NarrativeStatement>([
  [
    "s1",
    {
      claim: { t: "did", actor: "user-3", action: "CreateAccessKey", target: "res-7", at: "2026-10-20T03" },
      status: "confirmed",
      proposed_by: "t4",
    },
  ],
  ["s2", { claim: { t: "from_outside", tid: T1 }, status: "confirmed", proposed_by: "t4" }],
  ["s9", { claim: { t: "minted", parent: "user-9", child: "cred-9" }, status: "confirmed", proposed_by: "t4" }],
]);
const CLOSURE = new Set(["user-3", "res-7", T1]);

const g = (text: string, cites: string[], kind: GatedSentence["kind"] = "escalating"): GatedSentence => ({
  text,
  cites,
  kind,
  parts: [{ text }],
});
const KEPT: readonly GatedSentence[] = [
  g("{user-3} created a key for {res-7}.", ["s1"]),
  g("The call came from outside the account.", ["s2"]),
  g("{user-3} took over the whole estate.", ["s1"]),
];

const FIRST_USE: PlannerClaim = { t: "first_use", principal: "user-3", dimension: "network", value: T1 };
const DENIED: PlannerClaim = { t: "denied_then_allowed", principal: "user-3", family: "tamper" };

function ports(reply: unknown, over: Partial<RefuterPorts> = {}): RefuterPorts & { asked: unknown[]; ran: unknown[] } {
  const asked: unknown[] = [];
  const ran: unknown[] = [];
  return {
    asked,
    ran,
    converse: (input) => {
      asked.push(input);
      return Promise.resolve(reply);
    },
    query: (q): Promise<ToolAnswer> => {
      ran.push(q);
      return Promise.resolve({ ok: true, value: { seen: false } });
    },
    check: (c): Promise<ClaimAnswer> => {
      ran.push(c);
      return Promise.resolve(
        c.t === "first_use"
          ? { confirmed: true, statement: { principal: "user-3", first: true } }
          : { confirmed: false },
      );
    },
    ...over,
  };
}

const VERDICTS = [
  { i: 0, verdict: "entailed" },
  { i: 1, verdict: "entailed" },
  { i: 2, verdict: "overclaims" },
];

describe("the refuter's input", () => {
  it("is the slot sentences before rendering and only their cited statements, in symbolic form", () => {
    expect(refuterInput(KEPT, STATEMENTS)).toEqual({
      sentences: [
        { i: 0, text: "{user-3} created a key for {res-7}.", cites: ["s1"] },
        { i: 1, text: "The call came from outside the account.", cites: ["s2"] },
        { i: 2, text: "{user-3} took over the whole estate.", cites: ["s1"] },
      ],
      statements: { s1: STATEMENTS.get("s1")?.claim, s2: STATEMENTS.get("s2")?.claim },
    });
  });
});

describe("the refuter's verdicts", () => {
  it("shows only entailed sentences, in order, each marked entailed", async () => {
    const p = ports({
      verdicts: [...VERDICTS.slice(0, 1), { i: 1, verdict: "not_entailed" }, VERDICTS[2]],
      counter: [],
    });
    const r = await refuteNarrative(KEPT, { statements: STATEMENTS, closure: CLOSURE }, p);
    expect(r.off).toBeNull();
    expect(r.shown.map((s) => s.text)).toEqual(["{user-3} created a key for {res-7}."]);
    expect(r.shown.every((s) => s.refuter === "entailed")).toBe(true);
    expect(r.verdicts).toEqual({ entailed: 1, not_entailed: 1, overclaims: 1 });
    expect(REFUTER_VERDICTS).toEqual(["entailed", "not_entailed", "overclaims"]);
  });

  it("shows no narrative when there is no refuter, and says why with AGENT_REFUTER_UNAVAILABLE", async () => {
    const none = await refuteNarrative(KEPT, { statements: STATEMENTS, closure: CLOSURE }, null);
    expect(none).toMatchObject({
      shown: [],
      disputes: [],
      off: { code: AGENT_REFUTER_UNAVAILABLE, why: "no_refuter" },
    });
    const silent = await refuteNarrative(KEPT, { statements: STATEMENTS, closure: CLOSURE }, ports(null));
    expect(silent).toMatchObject({ shown: [], off: { code: AGENT_REFUTER_UNAVAILABLE, why: "no_answer" } });
    const thrown = await refuteNarrative(
      KEPT,
      { statements: STATEMENTS, closure: CLOSURE },
      ports(null, {
        converse: () => Promise.reject(new Error("throttled")),
      }),
    );
    expect(thrown).toMatchObject({ shown: [], off: { code: AGENT_REFUTER_UNAVAILABLE, why: "no_answer" } });
  });

  it("treats a reply that does not answer every sentence exactly once, or carries anything else, as no check", async () => {
    const bad: unknown[] = [
      { verdicts: VERDICTS.slice(0, 2), counter: [] },
      { verdicts: [...VERDICTS, { i: 0, verdict: "entailed" }], counter: [] },
      { verdicts: [VERDICTS[0], VERDICTS[1], { i: 3, verdict: "entailed" }], counter: [] },
      { verdicts: [VERDICTS[0], VERDICTS[1], { i: 2, verdict: "probably" }], counter: [] },
      { verdicts: VERDICTS, counter: [], note: "all good" },
      { verdicts: VERDICTS, counter: Array.from({ length: REFUTER_COUNTER_MAX + 1 }, () => ({ claim: DENIED })) },
      { verdicts: VERDICTS, counter: [{ claim: { t: "quiet_interval", subject: "user-3" } }] },
      { verdicts: VERDICTS, counter: [], pad: "x".repeat(20_000) },
      "entailed",
    ];
    for (const reply of bad) {
      const r = await refuteNarrative(KEPT, { statements: STATEMENTS, closure: CLOSURE }, ports(reply));
      expect(r.shown, JSON.stringify(reply).slice(0, 80)).toEqual([]);
      expect(r.off).toEqual({ code: AGENT_REFUTER_UNAVAILABLE, why: "reply_invalid" });
    }
  });

  it("asks nothing when the gate kept no sentence", async () => {
    const p = ports({ verdicts: [], counter: [] });
    const r = await refuteNarrative([], { statements: STATEMENTS, closure: CLOSURE }, p);
    expect(p.asked).toEqual([]);
    expect(r).toMatchObject({ shown: [], off: null, disputes: [] });
  });
});

describe("disconfirming queries and claims", () => {
  it("runs up to four through code; a confirmed claim is a dispute, an answered query a counter-fact", async () => {
    const q = { op: "entity", ref: "user-3" };
    const p = ports({ verdicts: VERDICTS, counter: [{ claim: FIRST_USE }, { claim: DENIED }, { query: q }] });
    const r = await refuteNarrative(KEPT, { statements: STATEMENTS, closure: CLOSURE }, p);
    expect(p.ran).toEqual([FIRST_USE, DENIED, q]);
    expect(r.disputes).toEqual([{ claim: FIRST_USE, statement: { principal: "user-3", first: true } }]);
    expect(r.counter_facts).toEqual([{ query: q, value: { seen: false } }]);
  });

  it("never runs a counter that names what the case has not seen", async () => {
    const outside: PlannerClaim = { t: "denied_then_allowed", principal: "user-9", family: "tamper" };
    const p = ports({ verdicts: VERDICTS, counter: [{ claim: outside }, { query: { op: "entity", ref: "user-9" } }] });
    const r = await refuteNarrative(KEPT, { statements: STATEMENTS, closure: CLOSURE }, p);
    expect(p.ran).toEqual([]);
    expect(r.disputes).toEqual([]);
    expect(r.dropped_counters).toBe(2);
    expect(r.shown).toHaveLength(2);
  });

  it("annotates only: a dispute leaves every entailed sentence shown and the inputs untouched", async () => {
    const before = JSON.stringify([KEPT, [...STATEMENTS]]);
    const p = ports({ verdicts: VERDICTS, counter: [{ claim: FIRST_USE }] });
    const r = await refuteNarrative(KEPT, { statements: STATEMENTS, closure: CLOSURE }, p);
    expect(r.disputes).toHaveLength(1);
    expect(r.shown).toHaveLength(2);
    expect(JSON.stringify([KEPT, [...STATEMENTS]])).toBe(before);
    expect(Object.keys(r).sort()).toEqual([
      "counter_facts",
      "disputes",
      "dropped_counters",
      "off",
      "shown",
      "verdicts",
    ]);
  });

  it("cannot reach case status, severity or confidence: refute.ts imports none of their modules", () => {
    const src = readFileSync(new URL("./refute.ts", import.meta.url), "utf8");
    const imports = [...src.matchAll(/from "([^"]+)"/g)].map((m) => m[1]);
    for (const i of imports) expect(i).not.toMatch(/status|severity|confidence|casefile|cases|ledger|state/);
  });
});

describe("the self code", () => {
  it("declares AGENT_REFUTER_UNAVAILABLE low: the code timeline stands alone", () => {
    expect(INTEL_CODES.AGENT_REFUTER_UNAVAILABLE).toMatchObject({ band: ["low", "low"], runbook: "R-01" });
  });
});

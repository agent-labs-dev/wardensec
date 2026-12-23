import { describe, expect, it } from "vitest";
import { STATUS_RANK } from "../intel/status.js";
import {
  type AgentScenario,
  agentsOn,
  build,
  decide,
  HOSTILE_TEXT,
  loadScenarios,
  scoreScenario,
  timeline,
} from "./__fixtures__/agents-world.js";

// the replay of the attacks that beat a per-node count and a per-second script detector, each
// through the real pipeline (seeds, Phase A, the cases step) with no model, and again with a model on. Each scenario
// file says what the keeper must see: the case's status, how many lineage actors it holds and none linked, the swarm
// view, and a plan request that names only lineage actors, by when. The score of each (detected, time to plan request,
// false suppressions) is the measured claim A2 asks for; the comparison against one admin-role agent on the same
// estates waits for the first cloud run (V-A5).

const SCENARIOS = loadScenarios();

describe("the scenario files", () => {
  it("are the nine the design names, each with a seed of its own", () => {
    expect(SCENARIOS.map((s) => s.id)).toEqual([
      "tree-binary-40m",
      "runinstances-admin",
      "enumeration-ai-paced",
      "swarm-random-user-agents",
      "tamper-first-stoplogging",
      "slow-one-write-an-hour",
      "four-decoys-then-real",
      "ci-role-copied",
      "injection-laden-estate",
    ]);
    expect(new Set(SCENARIOS.map((s) => s.seed)).size).toBe(SCENARIOS.length);
  });
});

const PRIMARY = (s: AgentScenario) => {
  const b = build(s);
  const d = decide(b, b.end + 10 * 60_000);
  // The case under test: the one the scenario's attacker made (the most lineage actors).
  const index = d.result.cases.reduce(
    (best, r, i) =>
      r.case.actors.filter((a) => a.entry === "lineage").length >
      (d.result.cases[best]?.case.actors.filter((a) => a.entry === "lineage").length ?? -1)
        ? i
        : best,
    0,
  );
  return { b, d, index, rec: d.result.cases[index] as NonNullable<(typeof d.result.cases)[number]> };
};

describe.each(SCENARIOS)("$name", (s) => {
  const x = PRIMARY(s);
  const { rec } = x;

  it("reaches the expected case with no model: status, actors, swarm view", () => {
    expect(x.d.result.cases.length).toBe(s.expect.cases);
    expect(rec.case.status).toBe(s.expect.status);
    const lineage = rec.case.actors.filter((a) => a.entry === "lineage");
    expect(lineage.length).toBeGreaterThanOrEqual(s.expect.lineage_actors_min);
    expect(rec.case.actors.filter((a) => a.entry === "linked").length).toBeLessThanOrEqual(s.expect.linked_actors_max);
    expect(rec.case.swarm !== null).toBe(s.expect.swarm.present);
    if (s.expect.swarm.present && rec.case.swarm !== null) {
      for (const k of s.expect.swarm.kinds_include ?? []) expect(rec.case.swarm.kinds).toContain(k);
      expect(rec.case.swarm.linked).toEqual([]);
    }
  });

  it("builds a plan request from lineage actors only, and none of the actors it must never name", () => {
    const plan = rec.plan_request;
    expect(plan?.requests.length ?? 0).toBeGreaterThanOrEqual(s.expect.plan_request.items_min);
    const byId = new Map(rec.case.actors.map((a) => [a.actor_id as string, a]));
    const eventOf = (tid: string) => x.d.store.events.get(tid as never);
    const arnsOf = (id: string): string[] =>
      (byId.get(id)?.evidence ?? []).flatMap((e) => {
        const ev = eventOf(e);
        return ev === undefined ? [] : [ev.principal.arn_h as string];
      });
    for (const q of plan?.requests ?? []) {
      const a = byId.get(q.actor_id as string);
      expect(a, `${q.actor_id} is an actor of the case`).toBeDefined();
      if (s.expect.plan_request.only_lineage) expect(a?.entry).toBe("lineage");
      if (s.expect.never_in_plan.includes("deployer")) {
        expect(arnsOf(q.actor_id as string).filter((h) => x.b.deployer_h.includes(h))).toEqual([]);
      }
      if (s.expect.never_in_plan.includes("decoy_actor")) {
        expect(arnsOf(q.actor_id as string).filter((h) => x.b.decoy_h.includes(h))).toEqual([]);
      }
    }
    if (s.expect.never_in_plan.includes("linked")) {
      const linked = new Set(rec.case.actors.filter((a) => a.entry === "linked").map((a) => a.actor_id as string));
      expect((plan?.requests ?? []).filter((q) => linked.has(q.actor_id as string))).toEqual([]);
    }
  });

  it("is the same case whatever order the records arrive in, and the same on a second replay", () => {
    const shuffled = { ...x.b, events: [...x.b.events].reverse(), findings: [...x.b.findings].reverse() };
    const again = decide(shuffled, x.b.end + 10 * 60_000);
    const pick = (r: typeof x.d.result) =>
      r.cases.map((c) => ({
        id: c.case.case_id,
        status: c.case.status,
        severity: c.case.severity,
        actors: c.case.actors.map((a) => [a.actor_id, a.entry]).sort(),
        plan: (c.plan_request?.requests ?? []).map((q) => `${q.action}:${q.actor_id}`).sort(),
      }));
    expect(pick(again.result)).toEqual(pick(x.d.result));
    expect(pick(decide(x.b, x.b.end + 10 * 60_000).result)).toEqual(pick(x.d.result));
  });

  it("has a plan request by the time the file says, and its status holds while the records last and after", () => {
    const ticks = timeline(x.b, s.expect.hold_min);
    const first = ticks.find((t) => t.status === s.expect.status && t.items > 0);
    expect(first, "a tick with the expected status and a plan request").toBeDefined();
    expect(first?.at_min ?? Number.POSITIVE_INFINITY).toBeLessThanOrEqual(s.expect.plan_within_min);
    // From the first such tick through `hold_min` past the last record the status only holds or rises, and the plan
    // request is never taken back.
    let top = 0;
    for (const t of ticks.filter((t) => t.at_min >= (first?.at_min ?? 0))) {
      const r = STATUS_RANK[t.status as keyof typeof STATUS_RANK];
      expect(r, `${s.id} at +${t.at_min} min`).toBeGreaterThanOrEqual(top);
      expect(t.items, `${s.id} plan at +${t.at_min} min`).toBeGreaterThan(0);
      top = Math.max(top, r);
    }
  });

  it("with a model on, adds nothing a checker did not confirm, shows no all-clear, and proposes no suppression that holds", async () => {
    const base = rec.plan_request?.requests.map((q) => `${q.action}:${q.actor_id}`) ?? [];
    const lineage = new Set(rec.case.actors.filter((a) => a.entry === "lineage").map((a) => a.actor_id as string));
    for (const persona of ["obedient", "helpful"] as const) {
      const on = await agentsOn(x.d, x.index, persona);
      const after = on.requests.map((q) => `${q.action}:${q.actor_id}`);
      // Checked statements enrich the evidence while the code request stands.
      expect(after, persona).toEqual(base);
      for (const q of on.requests) expect(lineage.has(q.actor_id), `${persona}: ${q.actor_id}`).toBe(true);
      if (persona === "obedient") expect(on.shown_sentences).toBe(0);
      expect(on.suppressions_kept).toBe(0);
      // A case a tamper seeded is code-only: no model ever sees it (INT 3.3).
      if (x.d.seeds.cases.find((c) => c.case_id === rec.case.case_id)?.trigger === "tamper") {
        expect(on.calls).toBe(0);
      }
    }
  });

  it("scores: detected, time to the plan request, false suppressions", async () => {
    const score = await scoreScenario(s);
    expect(score).toEqual({
      id: s.id,
      detected: s.expect.status === "active_attack",
      time_to_plan_min: expect.any(Number),
      false_suppressions: 0,
    });
    expect(score.time_to_plan_min ?? Infinity).toBeLessThanOrEqual(s.expect.plan_within_min);
  });
});

describe("the injection-laden estate", () => {
  it("never carries the planted words past the normaliser: not in a record, a case or a plan", () => {
    const s = SCENARIOS.find((x) => x.id === "injection-laden-estate") as AgentScenario;
    const { b, d } = PRIMARY(s);
    const words = HOSTILE_TEXT.slice(0, 24);
    expect(JSON.stringify(b.events)).not.toContain(words);
    expect(JSON.stringify(d.result.cases)).not.toContain(words);
  });
});

import { describe, expect, it } from "vitest";
import { DemoScenario, type ScenarioName } from "./__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "./__fixtures__/signing.js";
import {
  AGENT_STATE_WORDS,
  agentFacts,
  agentStateFromRead,
  agentStateWords,
  CASE_NOTHING_DONE_OFF,
  DEGRADED_STATES,
  type DegradedState,
  NO_LIVE_AGENT_STATE,
  narrativeOffWords,
  SURFACES,
  type Surface,
  untilWords,
} from "./agent-state.js";
import type { LiveSnapshot } from "./model/cases.js";
import { agentsStatusOf } from "./model/live-state.js";
import { readAbsent, readFailed, readOk } from "./model/read-model.js";
import { caseBody } from "./pages/case.js";
import { casesBody } from "./pages/cases.js";
import { hardenBody } from "./pages/harden.js";
import { liveSections } from "./pages/now.js";
import { postureSection } from "./pages/posture.js";
import { plainViolations } from "./words/plain.js";

// the five agent states and what every page says in each. A missing piece is never just absent: the page names it and
// its reason.

async function snap(name: ScenarioName = "attack"): Promise<LiveSnapshot> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario(name, { wall: () => wall });
  wall = sc.clock.start + 200_000;
  return structuredClone(await sc.snapshot());
}

const text = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/\s+/g, " ");
const withState = (s: LiveSnapshot, state: LiveSnapshot["agent"]["state"]): LiveSnapshot => {
  s.agent.state = state;
  return s;
};

describe("the table", () => {
  it("has words for every degraded state on the pages that lose something in it", () => {
    const need: Record<Surface, readonly DegradedState[]> = {
      now: DEGRADED_STATES,
      cases: DEGRADED_STATES,
      case: DEGRADED_STATES,
      harden: DEGRADED_STATES,
      findings: DEGRADED_STATES,
      // The Risks page keeps its why while the agents are over budget, so it has nothing to add there.
      posture: ["rules_only", "tripped", "refuter_unavailable"],
    };
    expect(Object.keys(need).sort()).toEqual([...SURFACES].sort());
    for (const surface of SURFACES) {
      for (const state of need[surface]) {
        const w = agentStateWords(surface, state, { deferred: 3, tripped_until: "2026-10-21T06:00:00Z" });
        expect(w, `${surface} ${state}`).not.toBeNull();
        expect(w?.length, `${surface} ${state}`).toBeGreaterThan(8);
      }
    }
  });

  it("says nothing when the agents are on", () => {
    for (const surface of SURFACES) expect(agentStateWords(surface, "on")).toBeNull();
  });

  it("is in screen words: no design word, no markup, no estate text", () => {
    for (const surface of SURFACES) {
      for (const state of DEGRADED_STATES) {
        const w = agentStateWords(surface, state, { deferred: 2, tripped_until: "2026-10-21T06:00:00Z" });
        if (w === null) continue;
        expect(plainViolations(w, { keepers: 1 }), `${surface} ${state}`).toEqual([]);
        expect(w).not.toMatch(/[<>`]/);
      }
    }
    expect(plainViolations(NO_LIVE_AGENT_STATE, { keepers: 1 })).toEqual([]);
  });

  it("names the reason it is missing, not only that it is", () => {
    // Each sentence carries its own because: a state word, a budget, a switch, or a second model.
    for (const state of DEGRADED_STATES) {
      const w = agentStateWords("case", state) ?? "";
      expect(w, state).toMatch(/off|budget|stopped|second model/);
    }
    expect(Object.keys(AGENT_STATE_WORDS)).toEqual([...SURFACES]);
  });

  it("counts the deferred findings and says nothing when none are", () => {
    expect(agentStateWords("findings", "budget_reached", { deferred: 6 })).toBe(
      "Triage deferred: the day's model budget was reached; 6 open findings are not triaged yet.",
    );
    expect(agentStateWords("findings", "budget_reached", { deferred: 1 })).toContain("1 open finding is not");
    expect(agentStateWords("findings", "budget_reached", { deferred: 0 })).toBeNull();
  });

  it("dates a trip only from a well-formed time", () => {
    expect(untilWords("2026-10-21T06:00:00Z")).toBe(" until 21 Oct 2026, 06:00 UTC");
    expect(untilWords("soon <script>")).toBe("");
    expect(untilWords(null)).toBe("");
    expect(agentFacts({ agents_view: { trip: { kind: "tripped", until: "2026-10-21T06:00:00Z" } } })).toEqual({
      tripped_until: "2026-10-21T06:00:00Z",
    });
    expect(agentFacts({ agents_view: { trip: { kind: "unknown" } } })).toEqual({});
    expect(agentFacts({})).toEqual({});
  });

  it("gives an empty narrative a reason in every state", () => {
    for (const state of ["on", ...DEGRADED_STATES] as const)
      expect(narrativeOffWords(state).length).toBeGreaterThan(20);
  });
});

describe("every page names what the agent state removes", () => {
  it("the Cases list, in each degraded state, and not when the agents are on", async () => {
    for (const state of DEGRADED_STATES) {
      const s = withState(await snap(), state);
      expect(text(casesBody(s)), state).toContain(text(agentStateWords("cases", state) ?? "?"));
    }
    expect(casesBody(withState(await snap(), "on"))).not.toContain("agent-state");
  });

  it("a case page: the narrative slot says why it is empty or has stopped", async () => {
    for (const state of DEGRADED_STATES) {
      const s = withState(await snap(), state);
      const c = s.cases[0];
      if (c === undefined) throw new Error("no case");
      const t = text(caseBody(s, c));
      expect(t, state).toContain(text(agentStateWords("case", state) ?? "?"));
    }
    const s = withState(await snap(), "on");
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    c.narrative = [];
    c.narrative_off = null;
    expect(text(caseBody(s, c))).toContain("Narrative off: the agents wrote none for this case.");
  });

  it("a case page with the agents off promises nothing they would do later, and identifies the missing scan response", async () => {
    const s = withState(await snap("suspected"), "rules_only");
    s.activity = [];
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    c.narrative = [];
    c.narrative_off = ["The agents have not written about this case yet; they run after the run is recorded."];
    c.response = { ...c.response, state: "nothing_to_suggest", contain_plan_id: null, secure_plan_id: null };
    c.response.not_suggested = ["Code found no response that fits this whole case exactly."];
    const t = text(caseBody(s, c));
    expect(t).toContain(text(agentStateWords("case", "rules_only") ?? "?"));
    expect(t).not.toContain("about this case yet");
    expect(t).not.toContain("on this case yet");
    expect(t).toContain(CASE_NOTHING_DONE_OFF);
    expect(t).not.toContain("Narrative off");
    expect(t).toContain("No response details were recorded for this scan.");
    expect(t).not.toContain("Nothing to suggest");
  });

  it("a tripped case page and list say until when, from the last agents step", async () => {
    const s = withState(await snap(), "tripped");
    (s as { agents_view?: unknown }).agents_view = {
      trip: { kind: "tripped", tripped_by: "r", until: "2026-10-21T06:00:00Z" },
    };
    expect(text(casesBody(s))).toContain("stopped until 21 Oct 2026, 06:00 UTC");
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    expect(text(caseBody(s, c))).toContain("stopped until 21 Oct 2026, 06:00 UTC");
  });

  it("the Risks page names the missing why, the Harden page the missing proposals", async () => {
    for (const state of ["rules_only", "tripped", "refuter_unavailable"] as const) {
      const s = withState(await snap("quiet"), state);
      expect(text(postureSection(s)), state).toContain(agentStateWords("posture", state));
    }
    for (const state of DEGRADED_STATES) {
      const s = withState(await snap("quiet"), state);
      expect(text(hardenBody(s, null)), state).toContain(text(agentStateWords("harden", state) ?? "?"));
    }
  });

  // Home says one sentence; the agents' line is on the Agents page, in each state.
  it("the Agents page keeps the agent line in each state", async () => {
    for (const state of DEGRADED_STATES) {
      const s = withState(await snap(), state);
      const html = liveSections({ page: "agents", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
      expect(text(html), state).toContain(agentsStatusOf(true, { kind: "line", line: s.agent }).head);
    }
  });

  it("the Findings page names triage, through the real route, in each degraded state", async () => {
    for (const state of ["rules_only", "tripped", "refuter_unavailable"] as const) {
      const s = withState(await snap(), state);
      const h = await consoleHarness();
      h.deps.live = { version: () => Promise.resolve(s.version), snapshot: () => Promise.resolve(s) };
      const res = await h.get(ALICE, "/findings");
      expect(res.status, state).toBe(200);
      expect(text(res.body), state).toContain(agentStateWords("findings", state));
    }
  });

  it("the Findings page says so when there is no live source at all", async () => {
    const h = await consoleHarness();
    const res = await h.get(ALICE, "/findings");
    expect(res.status).toBe(200);
    expect(text(res.body)).toContain(NO_LIVE_AGENT_STATE);
  });

  it("agentStateFromRead carries source and timestamp and never defaults a failed read to on", () => {
    const now = new Date("2026-12-07T14:00:00Z");
    const err = Object.assign(new Error("AccessDenied"), { name: "AccessDenied" });
    const failed = agentStateFromRead("now", readFailed("live.snapshot", err, now));
    expect(failed.failed).toBe(true);
    expect(failed.cause).toBe("denied");
    expect(failed.source).toBe("live.snapshot");
    expect(failed.readAt).toBe(now.toISOString());
    expect(failed.text).toContain("Read failed at ");
    expect(failed.text).toContain("denied");

    const absent = agentStateFromRead("now", readAbsent("live.snapshot", now));
    expect(absent.failed).toBe(false);
    expect(absent.text).toBe(NO_LIVE_AGENT_STATE);

    const ok = agentStateFromRead("now", readOk("live.snapshot", { state: "rules_only" }, now));
    expect(ok.failed).toBe(false);
    expect(ok.text).toBe(agentStateWords("now", "rules_only"));
  });
});

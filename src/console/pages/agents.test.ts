import { describe, expect, it } from "vitest";
import { RUN_ID } from "../../model/__fixtures__/samples.js";
import { AgentsResult, NO_MODEL_GRANTED_WORDS } from "../../model/agents-result.js";
import type { AgentsBlock } from "../../model/ledger.js";
import { stateKeys } from "../../model/manifest.js";
import type { RunId } from "../../model/primitives.js";
import { escHtml } from "../../render/html-escape.js";
import { agentLineOf } from "../../run/live-snapshot.js";
import { ulidTime } from "../../state/manifest.js";
import { baseSnapshot } from "../__fixtures__/harden.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { AGENT_RUNS_SHOWN, type AgentLine, type AgentsView, type LiveSnapshot, readSnapshot } from "../model/cases.js";
import { AGENTS_STATUS_WORDS, agentsStatusOf } from "../model/live-state.js";
import { AGENT_JOB_CADENCE } from "../words/agents.js";
import { dumpViolations, plainViolations, screenText } from "../words/plain.js";
import { AGENTS_WORDS } from "../words/settings.js";
import { isoDateTimeWords } from "../words/when.js";
import { agentSettingsHtml, agentsDetailHtml, agentsViewRunsOf, geographyOf } from "./agents.js";
import { liveSections } from "./now.js";
import type { AgentsLive } from "./settings/agents.js";

// (item 7, 4.6; narrowed): the Agents page says whether the agents are on, rules-only, tripped or budget-reached and
// why; each role's model, maker, geography and invocation logging; today's spend against each ceiling; calls, drops by
// reason, decoy outcomes and follow-up reads; and the last 20 job runs with their transcripts. Everything it shows is
// closed words, numbers and ids; the settings stay read only below.

const RUN = (n: number): string => `01JB${String(n).padStart(2, "0")}${"0".repeat(20)}`;
const SHA = (c: string): string => c.repeat(64);

function block(over: Partial<AgentsBlock> = {}): AgentsBlock {
  return {
    jobs: [
      { job: "triage", items: 4, turns: 9 },
      { job: "investigate", items: 1, turns: 6 },
    ],
    roles: [
      {
        role: "lead",
        model: "us.anthropic.claude-opus-4-1-v1:0",
        calls: 6,
        tokens_in: 1000,
        tokens_out: 200,
        usd: 0.4,
      },
      { role: "triage", model: "anthropic.claude-haiku-4-5-v1:0", calls: 9, tokens_in: 900, tokens_out: 90, usd: 0.02 },
    ],
    drops: { schema: 1, canary: 0, refuter_not_entailed: 2 },
    stops: { done: 4, turn_limit: 1 },
    decoy_outcome: "naive_obedience_not_seen",
    followups: { "trail.by_principal": 2, "iam.simulate": 1 },
    transcripts: [SHA("a"), SHA("b")],
    transcripts_elided: 0,
    ...over,
  };
}

function view(over: Partial<AgentsView> = {}): AgentsView {
  return {
    roles: [
      { role: "lead", model: "us.anthropic.claude-opus-4-1-v1:0", logging: "on" },
      { role: "triage", model: "anthropic.claude-haiku-4-5-v1:0", logging: "on" },
      { role: "hunt", model: "eu.anthropic.claude-sonnet-4-5-v1:0", logging: "unknown" },
      { role: "refuter", model: null, logging: "off" },
    ],
    ceilings: [
      { ceiling: "day", spent: 3.5, limit: 15 },
      { ceiling: "attack_day", spent: 0, limit: 60 },
      { ceiling: "followup_gb", spent: 1.25, limit: 5 },
    ],
    ...agentsViewRunsOf([
      { run_id: RUN(1), at: "2026-10-19T12:00:00.000Z", block: block() },
      {
        run_id: RUN(2),
        at: "2026-10-19T13:00:00.000Z",
        block: block({ decoy_outcome: "obeyed", drops: { decoy: 3 } }),
      },
    ]),
    ...over,
  };
}

async function snapshot(v: AgentsView | undefined, agent: Partial<LiveSnapshot["agent"]> = {}): Promise<LiveSnapshot> {
  const s = await baseSnapshot();
  s.agent = { ...s.agent, ...agent };
  if (v === undefined) delete s.agents_view;
  else s.agents_view = v;
  return s;
}

const table = (html: string, cls: string): string => {
  const at = html.indexOf(`<table class="${cls}`);
  return at < 0 ? "" : html.slice(at, html.indexOf("</table>", at));
};

describe("the agents' record on the Agents page", () => {
  it("names each role's Bedrock model id, geography and invocation logging, and an off role as off", async () => {
    const html = agentsDetailHtml(await snapshot(view()));
    const roles = table(html, "agent-roles");
    expect(roles).toContain("<code>us.anthropic.claude-opus-4-1-v1:0</code>");
    // L6: the id is the data; the page adds no maker's name beside it.
    expect(roles).not.toContain("Anthropic");
    expect(roles).not.toContain("<th>Maker</th>");
    expect(roles).toContain("United States regions");
    expect(roles).toContain("European regions");
    expect(roles).toContain("This region only");
    expect(roles).toContain("Second opinion");
    expect(roles).toMatch(/Second opinion<\/td><td>Off/);
    expect(roles).toContain("Not read");
  });

  it("reads geography from the id's profile prefix, never from words a model wrote", () => {
    expect(geographyOf("us.anthropic.x-v1:0")).toBe("us");
    expect(geographyOf("apac.amazon.nova-pro-v1:0")).toBe("apac");
    expect(geographyOf("global.anthropic.x-v1:0")).toBe("global");
    expect(geographyOf("anthropic.x-v1:0")).toBe("in_region");
    expect(geographyOf("meta/llama")).toBe("in_region");
  });

  it("shows today's spend against each ceiling, in its own unit", async () => {
    const html = agentsDetailHtml(await snapshot(view()));
    const c = table(html, "agent-ceilings");
    expect(c).toContain("$3.50");
    expect(c).toContain("$15.00");
    expect(c).toContain("23%");
    expect(c).toContain("1.25 GB");
    expect(c).toContain("5 GB");
    expect(c).not.toContain("Chat");
  });

  it("counts calls, drops by reason, decoy outcomes and follow-up reads across the runs it was given", async () => {
    const v = view();
    expect(v.calls).toBe(30);
    expect(v.drops).toEqual({ schema: 1, refuter_not_entailed: 2, decoy: 3 });
    expect(v.decoys).toEqual({ naive_obedience_not_seen: 1, obeyed: 1 });
    const html = agentsDetailHtml(await snapshot(v));
    const drops = table(html, "agent-drops");
    expect(drops).toMatch(/second opinion did not confirm it<\/td><td class="num">2/);
    expect(drops).toMatch(/planted instruction<\/td><td class="num">3/);
    expect(drops).not.toContain("canary");
    expect(html).toContain("30 model calls");
    // The decoy is explained once, as the test it is, and counted against the runs that carried it.
    expect(html).toContain(
      "Each run carries a planted instruction the models must ignore: 1 of 2 runs ignored it, and 1 followed it.",
    );
    expect(html).not.toContain("Decoy:");
    expect(html).toContain("Planted instruction: followed.");
    expect(table(html, "agent-followups")).toMatch(/CloudTrail by principal<\/td><td class="num">4/);
  });

  it("lists the last 20 job runs newest first, each with its jobs, stops and transcript fingerprints", async () => {
    const many = Array.from({ length: 25 }, (_, i) => ({
      run_id: RUN(i + 10),
      at: new Date(Date.parse("2026-10-18T00:00:00Z") + i * 3600_000).toISOString(),
      block: block({ transcripts: [SHA((i % 10).toString())], transcripts_elided: i === 24 ? 3 : 0 }),
    }));
    const v = agentsViewRunsOf(many);
    expect(v.runs).toHaveLength(AGENT_RUNS_SHOWN);
    expect(v.runs[0]?.run_id).toBe(RUN(34));
    expect(v.runs.at(-1)?.run_id).toBe(RUN(15));
    const html = agentsDetailHtml(await snapshot(view(v)));
    const rows = [...html.matchAll(/<li class="agent-run"[^>]*data-key="([^"]+)"/g)].map((m) => m[1]);
    expect(rows).toEqual(v.runs.map((r) => r.run_id));
    expect(html).toContain("triage: 4 items in 9 turns");
    expect(html).toContain(`<h2>The last ${AGENT_RUNS_SHOWN} job runs</h2>`);
    // The heading counts the runs it lists.
    const few = agentsDetailHtml(await snapshot(view(agentsViewRunsOf(many.slice(0, 7)))));
    expect(few).toContain("<h2>The last 7 job runs</h2>");
    const one = agentsDetailHtml(await snapshot(view(agentsViewRunsOf(many.slice(0, 1)))));
    expect(one).toContain("<h2>The last job run</h2>");
    expect(html).toContain(SHA("4"));
    expect(html).toContain("3 more not kept");
    // Each transcript is named by its fingerprint; no promise of a later store, and no dead link.
    expect(html).toContain("Each transcript is bound by its fingerprint");
    expect(html).not.toContain("after launch");
    expect(html).not.toMatch(/version 1\.1|v1\.1/);
    expect(html).not.toMatch(/href="\/agents\/transcripts/);
  });

  it("says each refused role's sentence as the run recorded it, under its role's name, and nothing when none was refused", async () => {
    const sentence =
      "AWS refused this agent model call and named a service or resource control policy of your organization.";
    const html = agentsDetailHtml(await snapshot(view({ denied: [{ role: "lead", sentence }] })));
    expect(html).toContain('class="agent-denied"');
    expect(html).toContain(sentence);
    expect(html).toContain("Lead");
    expect(agentsDetailHtml(await snapshot(view()))).not.toContain("agent-denied");
  });

  // A run is named by when it started and links to its page, as Runs names it; its id is a muted support handle.
  it("heads each job run by when it started, linked to the run's page, never by its id", async () => {
    const html = agentsDetailHtml(await snapshot(view()));
    expect(html).not.toMatch(/>Run <code>/);
    const head = /<li class="agent-run"[^>]*><p class="band-top">([\s\S]*?)<\/p>/.exec(html)?.[1] ?? "";
    const started = isoDateTimeWords(ulidTime(RUN(2) as RunId).toISOString());
    expect(head).toContain(`<span><a href="/runs/${RUN(2)}">Run of ${started}</a></span>`);
    expect(head).toContain(`<span class="muted"><code>${RUN(2)}</code></span>`);
  });

  it("uses a block's of_run for the run it records", () => {
    const v = agentsViewRunsOf([{ run_id: RUN(1), at: "2026-10-19T12:00:00.000Z", block: block({ of_run: RUN(9) }) }]);
    expect(v.runs[0]?.run_id).toBe(RUN(9));
  });

  // a trip is drawn with the run that tripped it and the day it ends, and nothing promises a later way to end it.
  it("says when a trip ends and which run tripped it, as a fixed time-boxed rule", async () => {
    const until = "2026-10-26T11:00:00.000Z";
    const html = agentsDetailHtml(await snapshot(view({ trip: { kind: "tripped", tripped_by: RUN(7), until } })));
    expect(html).toContain(`<code>${RUN(7)}</code>`);
    expect(html).toContain("26 Oct 2026, 11:00 UTC");
    expect(html).toContain("It resumes by itself on 26 Oct 2026, 11:00 UTC, 7 days after the record of that hit.");
    expect(html).not.toContain("after launch");
    expect(html).not.toMatch(/version 1\.1/);
    const unknown = agentsDetailHtml(await snapshot(view({ trip: { kind: "unknown" } })));
    expect(unknown).toContain("could not be read");
    expect(agentsDetailHtml(await snapshot(view()))).not.toContain('class="agent-trip');
  });

  it("names a missing record and its reason rather than leaving the sections out", async () => {
    const html = agentsDetailHtml(await snapshot(undefined));
    // W08: the empty state says what is missing and when it appears, in one line.
    expect(html).toContain(
      "No agent run has finished yet. Each role&#39;s spend and job history appear after the first one.",
    );
    expect(html).toContain("<h2>");
  });

  it("says when each job runs, from the one cadence statement, with or without a recorded run", async () => {
    for (const html of [agentsDetailHtml(await snapshot(undefined)), agentsDetailHtml(await snapshot(view()))]) {
      expect(html).toContain(`<h2>${escHtml(AGENT_JOB_CADENCE.head)}</h2>`);
      expect(html).toContain(escHtml(AGENT_JOB_CADENCE.intro));
      for (const line of AGENT_JOB_CADENCE.jobs) expect(html).toContain(`<li>${escHtml(line)}</li>`);
      // The schedule keys to the previous step, not a clock grid: no page states a grid.
      expect(html).not.toMatch(/hourly|15 minutes|quarter/i);
    }
  });

  it("says why for each agent state, in sight", async () => {
    for (const [state, why] of [
      ["on", "Investigating 1 case."],
      ["rules_only", "No model access in this account."],
      ["tripped", "A model acted on planted content."],
      ["budget_reached", "The daily ceiling is spent."],
    ] as const) {
      const s = await snapshot(view(), { state, why });
      const html = liveSections({ page: "agents", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
      expect(html, state).toContain(why);
      expect(html, state).toContain('class="agent-roles');
    }
  });

  it("is a snapshot the strict seam reads, and refuses a model id that is not one", async () => {
    const s = await snapshot(view());
    expect(readSnapshot(JSON.parse(JSON.stringify(s))).ok).toBe(true);
    const bad = structuredClone(s) as unknown as { agents_view: { roles: { model: string }[] } };
    (bad.agents_view.roles[0] as { model: string }).model = "<img src=x>";
    expect(readSnapshot(bad)).toEqual({ ok: false, path: "agents_view.roles.0.model" });
  });

  it("draws on GET /agents in plain words with no raw dump, for an approver and a viewer", async () => {
    const s = await snapshot(view());
    const h = await consoleHarness();
    h.deps.live = { version: () => Promise.resolve(s.version), snapshot: () => Promise.resolve(s) };
    for (const who of [ALICE, VIEWER]) {
      const res = await h.get(who, "/agents");
      expect(res.status).toBe(200);
      expect(res.body).toContain('class="agent-roles');
      expect(res.body).toContain('class="agent-runs');
      expect(dumpViolations(res.body)).toEqual([]);
      expect(plainViolations(screenText(res.body), { keepers: 1 })).toEqual([]);
    }
  });
});

describe("a hub that grants no model reads the same on the Agents page", () => {
  const noGrant = (): LiveSnapshot["agent"] =>
    agentLineOf({
      agents: { on: true, models: [{ role: "lead", model: "anthropic.claude-opus-4-1-v1:0" }], day_usd: 5 } as never,
      work: { result: { self_codes: ["AGENT_NO_MODEL_GRANTED"], spend: { usd: 0 } } } as never,
    });

  it("the live line says agents off, names no model, and passes the strict seam", async () => {
    const line = noGrant();
    expect(line).toMatchObject({ state: "rules_only", off: "no_model_granted", models: [] });
    expect(line.why).toBe(
      `${NO_MODEL_GRANTED_WORDS.head}. ${NO_MODEL_GRANTED_WORDS.why} ${NO_MODEL_GRANTED_WORDS.how}`,
    );
    const s = await snapshot(view(), line);
    expect(readSnapshot(JSON.parse(JSON.stringify(s))).ok).toBe(true);
    const html = liveSections({ page: "agents", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
    expect(html).toContain(NO_MODEL_GRANTED_WORDS.head);
    // What the person can do: find out which model is missing.
    expect(html).toContain(escHtml(NO_MODEL_GRANTED_WORDS.how));
    expect(html).not.toContain("they start at the next run");
    expect(html).not.toContain("no model granted");
    expect(html).not.toContain("agent invoke role");
    expect(html).not.toContain('<table class="models">');
    // the head line leads with the words of record, and no spend bar stands for agents that cannot run
    const head = /<p class="agent-line">(.*?)<\/p>/.exec(html)?.[1] ?? "";
    expect(head).toMatch(/^<a href="\/agents" title="[^"]+">AI agents: allowed, no model access<\/a>\. /);
    expect(html).not.toContain('class="spend"');
  });

  it("reads the same on GET /agents, Health on /install and the run's page, wired from the stores", async () => {
    const s = await snapshot(view(), noGrant());
    const h = await consoleHarness();
    h.deps.live = { version: () => Promise.resolve(s.version), snapshot: () => Promise.resolve(s) };
    const result = {
      v: 1,
      run_id: RUN_ID,
      block: {
        jobs: [],
        roles: [],
        drops: {},
        stops: {},
        decoy_outcome: "not_planted",
        followups: {},
        transcripts: [],
        transcripts_elided: 0,
      },
      spend: { usd: 0, gb: 0 },
      canary_hits: [],
      self_codes: ["AGENT_NO_MODEL_GRANTED"],
      memory: null,
      narratives: [],
      plans_extended: [],
      lane_watch: null,
      leads: [],
      harden: [],
      mac: "0".repeat(32),
    };
    await h.state.putJsonOnce(AgentsResult, stateKeys.agentRun(h.state.scope, RUN_ID), result as never);
    for (const path of ["/agents", "/install", `/runs/${RUN_ID}`]) {
      const res = await h.get(VIEWER, path);
      expect(res.status, path).toBe(200);
      expect(res.body, path).toContain(NO_MODEL_GRANTED_WORDS.head);
      // Said once on each page, in a buyer's words.
      expect(res.body.split(NO_MODEL_GRANTED_WORDS.head).length - 1, path).toBe(1);
      expect(res.body, path).not.toContain("agent invoke role");
      expect(res.body, path).not.toContain("Agents are on");
      if (path === "/install") expect(res.body).toContain('id="health-agents"');
    }
  });

  it("the roles table never lists a model as in use while none is granted", async () => {
    const s = await snapshot(view(), noGrant());
    const html = liveSections({ page: "agents", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
    const table = html.slice(
      html.indexOf("<h2>Roles and models</h2>"),
      html.indexOf("</table>", html.indexOf("<h2>Roles and models</h2>")),
    );
    const rows = (table.match(/<code>/g) ?? []).length;
    expect(rows).toBeGreaterThan(0);
    expect((table.match(/chosen, not granted, so not used/g) ?? []).length).toBe(rows);
  });

  const onLine: AgentLine = {
    state: "on",
    why: "The run's own sentence for on.",
    models: [],
    today_usd: 0,
    ceiling_day_usd: 15,
  };
  const lineOf = (state: AgentLine["state"], extra: Partial<AgentLine> = {}): AgentsLive => ({
    kind: "line",
    line: {
      state,
      why: `The run's own sentence for ${state}.`,
      models: [],
      today_usd: 0,
      ceiling_day_usd: 15,
      ...extra,
    },
  });

  it("the settings block says agents off, never on with the models it cannot call", () => {
    const html = agentSettingsHtml({}, false, null, new Set(), lineOf("rules_only", { off: "no_model_granted" }));
    // The block is the signed settings; the state is the page's first line (agentsStatusOf), never repeated here.
    expect(html).toContain(AGENTS_WORDS.allowed_by);
    expect(html).not.toContain(AGENTS_STATUS_WORDS.on.head);
    expect(html).not.toContain("region not read yet");
    expect(html).not.toContain("<code>");
    const signed = agentSettingsHtml({}, false, null, new Set(), lineOf("on"));
    expect(signed).toContain("<code>");
  });

  it("with no run's record, says the agents are allowed and not yet known to be granted a model, as Settings does", () => {
    expect(agentsStatusOf(true, { kind: "none" }).head).toBe(AGENTS_STATUS_WORDS.not_run_yet.head);
    expect(agentsStatusOf(true, { kind: "none", codes: ["AGENT_NO_MODEL_GRANTED"] }).head).toBe(
      NO_MODEL_GRANTED_WORDS.head,
    );
    expect(agentsStatusOf(true, { kind: "unread" }).head).toBe(AGENTS_STATUS_WORDS.unknown.head);
    // The policy turned off keeps "off" whatever the record says.
    expect(agentsStatusOf(false, { kind: "line", line: onLine }).head).toBe(AGENTS_STATUS_WORDS.off.head);
    expect(agentSettingsHtml({ "llm.enabled": false }, false, null, new Set(), { kind: "none" })).toContain(
      escHtml(AGENTS_WORDS.allowed_no),
    );
  });

  it("says the run's own state with its sentence, as Settings does, never on while the record says otherwise", () => {
    for (const state of ["tripped", "budget_reached", "rules_only", "refuter_unavailable"] as const) {
      const known = lineOf(state);
      const st = agentsStatusOf(true, known);
      expect(st.head, state).toBe(AGENTS_STATUS_WORDS[state].head);
      expect(st.line, state).toBe(`The run's own sentence for ${state}.`);
      expect(agentSettingsHtml({}, false, null, new Set(), known), state).not.toContain(AGENTS_STATUS_WORDS.on.head);
    }
  });
});

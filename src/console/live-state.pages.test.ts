import { describe, expect, it } from "vitest";
import { RUN_ID } from "../model/__fixtures__/samples.js";
import { AgentsResult } from "../model/agents-result.js";
import { stateKeys } from "../model/index.js";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "./__fixtures__/signing.js";
import { recordsChat } from "./code-chat.js";
import type { LiveSnapshot } from "./model/cases.js";
import {
  AGENTS_STATUS_WORDS,
  agentsStatusOf,
  CHAT_STATE_WORDS,
  NO_CASE_WORDS,
  RECORD_WORDS,
} from "./model/live-state.js";
import { CODE_CHAT_DESCRIPTION } from "./words/code-chat.js";

// The record of cases and the AI agents' state, said once and the same on every page (CONSOLE-CRITIQUE "Across pages":
// five wordings for the agents, "no live record" for "no case opened"). Each page is rendered through the real routes
// from one stored state, and the words each one states are compared.

const text = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");

// Words no page may say once a full scan has finished.
const NEVER = [
  "Agent not running",
  "This view fills in once a scan has finished",
  "no live record of cases",
  "live record of cases is there",
  "Case mail still names every case",
  "Cases could not be read",
  "No run has said yet whether the hub grants them a model",
  "The AI agents are not switched on",
];

// Settings opens as an index now, so this is read on its section page.
const PAGES = ["/", "/agents", "/cases", "/chat", "/settings?tab=agents"] as const;

function agentsRecord(codes: AgentsResult["self_codes"]): AgentsResult {
  return AgentsResult.parse({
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
    self_codes: codes,
    memory: null,
    narratives: [],
    plans_extended: [],
    lane_watch: null,
    leads: [],
    harden: [],
    mac: "0".repeat(32),
  });
}

async function pagesOf(h: Awaited<ReturnType<typeof consoleHarness>>): Promise<Record<string, string>> {
  // The deployed console's chat (command.ts): code only, over the record of cases.
  h.deps.recordsChat = recordsChat(h.deps);
  delete h.deps.chat;
  const out: Record<string, string> = {};
  for (const p of PAGES) {
    const res = await h.get(ALICE, p);
    expect(res.status, p).toBe(200);
    out[p] = text(res.body);
  }
  return out;
}

describe("a finished scan whose record of cases has not arrived (LIVE-DIAGNOSIS fault 1)", () => {
  it("every page says the same record state and the same agents state, and none says the agent is not running", async () => {
    const h = await consoleHarness();
    // The scan's agents step found no model granted, as on the sandbox install; no record of cases was written.
    await h.state.putJsonOnce(
      AgentsResult,
      stateKeys.agentRun(h.state.scope, RUN_ID),
      agentsRecord(["AGENT_NO_MODEL_GRANTED"]),
    );
    const pages = await pagesOf(h);
    for (const [p, body] of Object.entries(pages)) {
      for (const w of NEVER) expect(body, `${p}: ${w}`).not.toContain(w);
    }
    // The record state: one sentence on Cases and Agents, and the chat's own line that names the same fact.
    const said = pages["/cases"]?.match(
      /The full scan that finished ([0-9]{1,2} [A-Z][a-z]{2} [0-9]{4}, [0-9:]+ UTC) did not publish/,
    )?.[1];
    expect(said).toBeDefined();
    const sentence = RECORD_WORDS.not_published(said ?? "");
    expect(pages["/cases"]).toContain(sentence);
    expect(pages["/agents"]).toContain(sentence);
    expect(pages["/chat"]).toContain(CHAT_STATE_WORDS.record_questions);
    expect(pages["/chat"]).not.toContain(CHAT_STATE_WORDS.no_record);
    // Home keeps one line about Warden: it names the same scan by its start, and says nothing about cases.
    expect(said).toBe("10 Sep 2026, 06:04 UTC");
    expect(pages["/"]).toContain("Last full scan 10 September, 06:00 UTC.");
    expect(pages["/"]).not.toMatch(/\bno (?:open )?cases?\b/i);
    // The agents state: one head and one sentence wherever the agents are named.
    const st = AGENTS_STATUS_WORDS.no_model;
    // Home says one sentence; the agents' state is named where the agents are.
    for (const p of ["/agents"] as const) {
      expect(pages[p], p).toContain(st.head);
      expect(pages[p], p).toContain(st.line);
    }
  });

  it("with no agents record, the agents are allowed and not run yet, said on Agents", async () => {
    const pages = await pagesOf(await consoleHarness());
    const st = AGENTS_STATUS_WORDS.not_run_yet;
    for (const p of ["/agents"] as const) {
      expect(pages[p], p).toContain(st.head);
      expect(pages[p], p).toContain(st.line);
    }
  });
});

describe("a published record that holds no case", () => {
  async function quiet(): Promise<LiveSnapshot> {
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("quiet", { wall: () => wall });
    wall = sc.clock.start + 200_000;
    const s = structuredClone(await sc.snapshot());
    return { ...s, cases: [], plans: [], previews: [], needs_you: [] };
  }

  it("Cases says no case has opened, what opens one and what to do; Chat says what it answers; agents agree", async () => {
    const s = await quiet();
    const h = await consoleHarness();
    h.deps.live = { version: () => Promise.resolve(s.version), snapshot: () => Promise.resolve(s) };
    const pages = await pagesOf(h);
    for (const [p, body] of Object.entries(pages)) {
      for (const w of NEVER) expect(body, `${p}: ${w}`).not.toContain(w);
    }
    expect(pages["/cases"]).toContain(NO_CASE_WORDS.head);
    expect(pages["/cases"]).toContain(NO_CASE_WORDS.what);
    expect(pages["/cases"]).not.toContain("Nothing in progress.");
    expect(pages["/chat"]).toContain(CODE_CHAT_DESCRIPTION);
    expect(pages["/chat"]).toContain("What is the coverage?");
    const st = agentsStatusOf(true, { kind: "line", line: s.agent });
    expect(pages["/agents"]).toContain(st.head);
  });
});

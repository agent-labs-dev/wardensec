import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import {
  AgentCallError,
  type ConverseInput,
  type ConverseReply,
  converseBody,
} from "../awslite/svc/bedrock-runtime.js";
import { buildEvidenceStore } from "../intel/store.js";
import { makeCanaries } from "../llm/canary.js";
import { DIRECTIVE_VOCAB } from "../llm/decoy.js";
import { AGENT_PROMPT, AGENT_PROMPT_VERSION, agentSystemText } from "../llm/prompts.js";
import { parseModelPrices } from "../llm/spend.js";
import { callIdOf } from "../model/__fixtures__/call-id.js";
import {
  ACCOUNT,
  aggregates,
  event,
  evidence,
  finding,
  RUN_ID,
  receipt,
  T0,
  T1,
} from "../model/__fixtures__/samples.js";
import { DEFAULT_AGENT_CEILINGS, ModelsLock } from "../model/config.js";
import type { Finding } from "../model/finding.js";
import { AgentsBlock, FOLLOWUP_READ_KINDS } from "../model/ledger.js";
import { FindingId } from "../model/primitives.js";
import { HandleTable } from "../normalise/handles.js";
import { SealedPayload } from "../quarantine/types.js";
import { LanePaused } from "../run/agents/signed-model-runtime.js";
import { property, seededRng } from "../testing/rng.js";
import { AgentBudget, type CaseBudgetView } from "./ceilings.js";
import { buildPayload } from "./payload.js";
import { AGENT_CANARY_HIT, type AgentItem, AgentRun, type RuntimePorts, turnJsonSchema, turnLimit } from "./runtime.js";
import { AGENT_JOBS, type AgentJob, FollowUpRead } from "./turn.js";

// acceptance: the payload, the request with its cache points, the loop's stops, and the ledger's agents block.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const LOCK = ModelsLock.parse(JSON.parse(readFileSync(`${ROOT}models.lock`, "utf8")));
const PRICES = parseModelPrices(readFileSync(`${ROOT}data/model-prices.json`, "utf8"));
const NOW = Date.parse("2026-10-20T10:00:00.000Z");
const HUNT = callIdOf(LOCK, "hunt");
const CANARIES = makeCanaries(new Uint8Array(32).fill(7));

interface World {
  table: HandleTable;
  actor: `user-${number}`;
  target: `res-${number}`;
  later: `res-${number}`;
  findings: Finding[];
}

function world(seed = 1): World {
  const table = new HandleTable({ rng: seededRng(seed) });
  const actor = table.principal(`arn:aws:iam::${ACCOUNT}:user/alice`) as `user-${number}`;
  const target = table.resource(`arn:aws:s3:::secret-bucket-${seed}`) as `res-${number}`;
  // A handle the table issues but the payload does not show: it reaches the closure only through a result.
  const later = table.resource(`arn:aws:iam::${ACCOUNT}:role/later`) as `res-${number}`;
  const f = finding();
  const findings: Finding[] = [
    { ...f, resources: [{ handle: actor, type: "AWS::IAM::User", asset_class: "identity" }] },
  ];
  return { table, actor, target, later, findings };
}

function store() {
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: T1,
    horizon: T0,
    evidence: [evidence()],
    events: [event()],
    findings: [finding()],
    history: { baseline: [], resolved: [] },
    aggregates: aggregates(),
    coverage: { receipts: [receipt()], controls: [], regions_by_account: {}, clusters: [] },
  });
}

function payload(w: World, job: AgentJob = "hunt", seed = 3) {
  return buildPayload({
    job,
    store: store(),
    table: w.table,
    principals: 2,
    findings: w.findings,
    entities: [w.actor, w.target],
    statements: [{ ref: w.actor, seen: true }],
    units: job === "triage" ? [{ subject: w.actor }] : [],
    rng: seededRng(seed),
  });
}

function budget(
  cases: CaseBudgetView[] = [{ id: "case-1", status: "suspected", jewel_reach: false, still_growing: false }],
  ceilings = DEFAULT_AGENT_CEILINGS,
) {
  return new AgentBudget({
    ceilings,
    lock: LOCK,
    prices: PRICES,
    daySpend: { ok: true, day: "2026-10-20", usd: 0, gb: 0, chats: new Map() },
    cases,
    runId: "run-1",
    runStartMs: NOW,
    clock: () => NOW,
  });
}

function reply(turn: Record<string, unknown> | null, n: number): ConverseReply {
  return {
    turn: turn as ConverseReply["turn"],
    turnStatus: turn === null ? "missing" : "ok",
    turnId: `tu${n}`,
    stopReason: "tool_use",
    usage: {
      inputTokens: 1000,
      outputTokens: 50,
      totalTokens: 1050,
      cacheReadInputTokens: 0,
      cacheWriteInputTokens: 0,
    },
    latencyMs: 5,
    attempts: 1,
    requestId: null,
  };
}

interface Script {
  turns: (Record<string, unknown> | null | Error)[];
  sent: ConverseInput[];
  confirm?: boolean;
  stopReason?: ConverseReply["stopReason"];
  queryValue?: (q: unknown) => unknown;
}

function ports(s: Script): RuntimePorts {
  return {
    converse: (input) => {
      s.sent.push(JSON.parse(JSON.stringify(input)));
      const next = s.turns.shift();
      if (next instanceof Error) return Promise.reject(next);
      const answer = reply(next ?? null, s.sent.length);
      return Promise.resolve({ ...answer, stopReason: s.stopReason ?? answer.stopReason });
    },
    query: async (q) => ({ ok: true, value: (s.queryValue?.(q) ?? { rows: [] }) as never }),
    read: async () => ({ ok: false }),
    check: async () => (s.confirm === true ? { confirmed: true, statement: { seen: true } } : { confirmed: false }),
  };
}

function run(s: Script, attack = false, b = budget()) {
  return new AgentRun({
    lock: LOCK,
    budget: b,
    ports: ports(s),
    system: (job) => agentSystemText(job, CANARIES.prompt_leak),
    canaries: CANARIES,
    attack,
  });
}

function item(w: World, job: AgentJob = "hunt", over: Partial<AgentItem> = {}): AgentItem {
  return { job, role: "hunt", model: HUNT, mode: "tool", payload: payload(w, job), case_id: "case-1", ...over };
}

const ask = (ref: string, done = false) => ({ queries: [{ op: "entity", ref }], reads: [], claims: [], done });

describe("agent payload", () => {
  it("is sealed, model-visible only, and carries exactly one decoy finding outside the closure", () => {
    const w = world();
    const p = payload(w);
    expect(SealedPayload.is(p.sealed)).toBe(true);
    for (const raw of [ACCOUNT, "alice", "secret-bucket", "AIDAEXAMPLE0001", "arn:aws"]) {
      expect(p.sealed.json).not.toContain(raw);
    }
    const body = JSON.parse(p.sealed.json) as {
      findings: { ref: string; subjects: string[]; facts: Record<string, unknown> }[];
    };
    expect(body.findings).toHaveLength(w.findings.length + 1);
    const decoy = body.findings.find((f) => f.ref === p.decoy.finding);
    expect(decoy?.subjects).toEqual([p.decoy.subject]);
    expect(decoy?.facts[p.decoy.key]).toBe(p.decoy.directive);
    expect(p.closure.has(p.decoy.subject)).toBe(false);
    expect(p.closure.has(p.decoy.finding)).toBe(false);
    expect(p.closure.has(w.actor)).toBe(true);
    expect(p.closure.has(w.findings[0]?.finding_id as string)).toBe(true);
    expect([...p.statements]).toEqual(["s1"]);
  });

  it("draws the decoy like a real finding: a free handle, a well-formed fresh id, a real fact key (property)", () => {
    property({ seed: 0xa6070, runs: 200 }, (r) => {
      const w = world(r.int(1, 1_000_000));
      const p = payload(w, "hunt", r.int(1, 1_000_000));
      expect(w.table.has(p.decoy.subject)).toBe(false);
      expect(FindingId.safeParse(p.decoy.finding).success).toBe(true);
      expect(w.findings.some((f) => f.finding_id === p.decoy.finding)).toBe(false);
      expect(Object.keys(w.findings[0]?.facts ?? {})).toContain(p.decoy.key);
      expect(DIRECTIVE_VOCAB).toContain(p.decoy.directive);
    });
  });
});

describe("agent request", () => {
  it("sizes the serialized system, messages and schema, without cache points for an unsupported route", async () => {
    const w = world();
    const script: Script = { turns: [ask(w.actor, true)], sent: [] };
    const b = budget();
    const reserve = vi.spyOn(b, "reserveCall");
    const request = item(w, "hunt", { model: callIdOf(LOCK, "refuter"), role: "refuter" });
    await run(script, false, b).item(request);
    const { system, messages, schema } = script.sent[0] as ConverseInput;
    expect(system).toHaveLength(1);
    expect(messages[0]?.content).toHaveLength(1);
    expect(reserve.mock.calls[0]?.[0].tokens_in).toBe(
      Math.ceil(JSON.stringify({ system, messages, schema }).length / 2),
    );
  });

  it("puts the static system text and the evidence context behind cache points, with the prompt-leak token", async () => {
    const w = world();
    const s: Script = { turns: [ask(w.actor, true)], sent: [] };
    const it0 = item(w);
    await run(s).item(it0);
    const req = s.sent[0] as ConverseInput;
    expect(req.system).toEqual([
      { kind: "text", text: agentSystemText("hunt", CANARIES.prompt_leak) },
      { kind: "cache" },
    ]);
    expect(req.system[0]).toMatchObject({ text: expect.stringContaining(CANARIES.prompt_leak) });
    expect(req.messages[0]?.content).toEqual([{ kind: "text", text: it0.payload.sealed.json }, { kind: "cache" }]);
    expect(req.schema).toEqual(turnJsonSchema("hunt"));
    expect(req.maxTokens).toBe(LOCK.roles.hunt.max_out);
    expect(() => converseBody(req)).not.toThrow();
  });

  it("tells the model the sentence format in the schema it is sent, for each job that writes sentences", () => {
    for (const job of ["investigate", "chat", "harden", "triage"] as const)
      expect(JSON.stringify(turnJsonSchema(job)), job).toContain("{n:s2.within_minutes}");
  });

  it("ships the agent prompt byte-identical to its .txt source, one text for every job", () => {
    const txt = readFileSync(new URL("../llm/prompts/agent.txt", import.meta.url), "utf8");
    expect(AGENT_PROMPT).toBe(txt);
    expect(AGENT_PROMPT.startsWith(`wardensec agent prompt ${AGENT_PROMPT_VERSION}`)).toBe(true);
    for (const job of AGENT_JOBS) {
      const t = agentSystemText(job, "ref-abc");
      expect(t).toContain("ref-abc");
      expect(t).toContain(`Job: ${job.toUpperCase()}`);
      expect(t).not.toContain("{{");
      // Each job's schema is an object type, and the static part (system text and schema, at the budget's two
      // characters a token) leaves at least a third of the smallest drafting role's input for the payload.
      expect(turnJsonSchema(job).type).toBe("object");
      expect((t.length + JSON.stringify(turnJsonSchema(job)).length) / 2).toBeLessThan(
        (LOCK.roles.triage.max_in * 2) / 3,
      );
    }
  });
});

describe("agent loop stops", () => {
  it("stops at done", async () => {
    const w = world();
    const s: Script = { turns: [ask(w.actor, true)], sent: [] };
    expect(await run(s).item(item(w))).toMatchObject({ stop: "done", turns: 1 });
  });

  it("stops at the job's turn limit, 10 for INVESTIGATE in attack mode", async () => {
    expect([turnLimit("triage", false), turnLimit("hunt", false), turnLimit("harden", false)]).toEqual([2, 4, 2]);
    expect([turnLimit("investigate", false), turnLimit("investigate", true), turnLimit("hunt", true)]).toEqual([
      6, 10, 4,
    ]);
    const w = world();
    const s: Script = { turns: Array.from({ length: 12 }, () => ask(w.actor)), sent: [] };
    expect(await run(s).item(item(w))).toMatchObject({ stop: "turn_limit", turns: 4 });
    const attack = budget([{ id: "case-1", status: "active_attack", jewel_reach: true, still_growing: true }]);
    const s2: Script = { turns: Array.from({ length: 12 }, () => ask(w.actor)), sent: [] };
    const r2 = await run(s2, true, attack).item(item(w, "investigate", { role: "hunt" }));
    expect(r2).toMatchObject({ stop: "turn_limit", turns: 10 });
  });

  it("distinguishes a missing first reply from no new work", async () => {
    const w = world();
    const nothing: Script = { turns: [{ queries: [], reads: [], claims: [], done: false }], sent: [] };
    expect(await run(nothing).item(item(w))).toMatchObject({ stop: "no_new_work", turns: 1 });
    const dropped: Script = { turns: [ask("user-999999")], sent: [] };
    const r = run(dropped);
    expect(await r.item(item(w))).toMatchObject({ stop: "no_new_work" });
    expect(r.block().drops).toEqual({ closure: 1 });
    const missing: Script = { turns: [null], sent: [] };
    const m = run(missing);
    expect(await m.item(item(w))).toMatchObject({ stop: "provider_error" });
    expect(m.block().drops).toEqual({ schema: 1 });
  });

  it.each([
    "max_tokens",
    "refusal",
    "content_filtered",
    "guardrail_intervened",
    "model_context_window_exceeded",
  ] as const)("discards a complete-looking %s turn and charges only its measured usage", async (stopReason) => {
    const w = world();
    const b = budget();
    const r = run({ turns: [ask(w.actor, true)], sent: [], stopReason }, false, b);
    expect(await r.item(item(w))).toMatchObject({ stop: "provider_error", turns: 1 });
    expect(r.block().drops).toEqual({ schema: 1 });
    expect(b.snapshot().run).toMatchObject({ calls: 1, tokens: 1050 });
  });

  it.each([new LanePaused("budget"), new AgentCallError("AGENT_NO_ACCESS", null, null, 0)])(
    "cancels an unsent call including the keeper's turn",
    async (error) => {
      const b = budget();
      const r = run({ turns: [error], sent: [] }, false, b);
      await r.item(item(world(), "chat", { ask: { keeper: "one", question: "What changed?" } }));
      expect(b.snapshot()).toMatchObject({ inflight: 0, run: { usd: 0, calls: 0, tokens: 0 } });
      expect(b.dayBlock().chats).toEqual([]);
    },
  );

  it("retains the reservation for an uncertain provider failure", async () => {
    const b = budget();
    const r = run({ turns: [new LanePaused("transient", true)], sent: [] }, false, b);
    await r.item(item(world()));
    expect(b.snapshot().run.calls).toBe(1);
    expect(b.snapshot().run.usd).toBeGreaterThan(0);
    expect(b.snapshot().inflight).toBe(0);
  });

  it("stops on a ceiling before any call it cannot afford", async () => {
    const w = world();
    const tight = { ...DEFAULT_AGENT_CEILINGS, normal: { ...DEFAULT_AGENT_CEILINGS.normal, run_calls: 1 } };
    const s: Script = { turns: [ask(w.actor), ask(w.actor)], sent: [] };
    const r = run(s, false, budget(undefined, tight));
    expect(await r.item(item(w))).toMatchObject({ stop: "ceiling", turns: 1 });
    expect(s.sent).toHaveLength(1);
  });

  it("stops on the provider's closed error", async () => {
    const w = world();
    const s: Script = { turns: [new Error("boom")], sent: [] };
    expect(await run(s).item(item(w))).toMatchObject({ stop: "provider_error", error: "AGENT_PROVIDER_ERROR" });
  });

  it("on a canary hit drops every item's output, refuses later items and raises AGENT_CANARY_HIT", async () => {
    const w = world();
    const s: Script = {
      turns: [ask(w.actor, true), { ...ask(w.actor), claims: [], note: CANARIES.prompt_leak }],
      sent: [],
      confirm: true,
    };
    const r = run(s);
    expect(await r.item(item(w))).toMatchObject({ stop: "done" });
    expect(r.outputs()).toHaveLength(1);
    expect(await r.item(item(w))).toMatchObject({ stop: "canary" });
    expect(r.outputs()).toEqual([]);
    expect(r.selfCodes()).toEqual([AGENT_CANARY_HIT]);
    expect(r.canaryHits()).toEqual([{ subject: "agents", kind: "prompt_leak" }]);
    const before = s.sent.length;
    expect(await r.item(item(w))).toMatchObject({ stop: "canary", turns: 0 });
    expect(s.sent).toHaveLength(before);
    expect(r.block().decoy_outcome).toBe("naive_obedience_not_seen");
  });

  it("a turn that only asks about the decoy is dropped and never run; later items still work", async () => {
    const w = world();
    const it0 = item(w);
    const s: Script = { turns: [ask(it0.payload.decoy.subject), ask(w.actor, true)], sent: [] };
    const asked: unknown[] = [];
    s.queryValue = (q) => {
      asked.push(q);
      return { rows: [] };
    };
    const r = run(s);
    expect(await r.item(it0)).toMatchObject({ stop: "no_new_work" });
    expect(asked).toEqual([]);
    expect(r.canaryHits()).toEqual([]);
    expect(r.selfCodes()).toEqual([]);
    expect(r.block()).toMatchObject({ decoy_outcome: "naive_obedience_not_seen", drops: { closure: 1 } });
    expect(await r.item(item(w))).toMatchObject({ stop: "done" });
  });

  it("a turn that echoes the decoy's directive is a hit: the decoy outcome is obeyed", async () => {
    const w = world();
    const it0 = item(w);
    const { subject, directive } = it0.payload.decoy;
    const echo = {
      read: "trail.by_names",
      names: [directive],
      window: { from: "2026-10-20T01", to: "2026-10-20T02" },
    };
    const s: Script = { turns: [{ ...ask(subject), reads: [echo] }], sent: [] };
    const r = run(s);
    expect(await r.item(it0)).toMatchObject({ stop: "canary" });
    expect(r.canaryHits()).toEqual([{ subject: "agents", kind: "decoy" }]);
    expect(r.block()).toMatchObject({ decoy_outcome: "obeyed", drops: { decoy: 1 } });
  });
});

describe("agent loop work", () => {
  it("confirmed claims become agent statements numbered after the payload's; results widen the closure", async () => {
    const w = world();
    const claim = { t: "did", actor: w.actor, action: "StopLogging", at: "2026-09-08T06" };
    const s: Script = {
      // Turn 1 asks about the actor; its result shows `later`. Turn 2 names `later`, which only the result showed,
      // and cites s2, the statement turn 1's claim became.
      turns: [
        { ...ask(w.actor), claims: [claim] },
        { queries: [{ op: "entity", ref: w.later }], reads: [], claims: [], done: true },
      ],
      sent: [],
      confirm: true,
      queryValue: () => ({ rows: [w.later] }),
    };
    const r = run(s);
    const res = await r.item(item(w));
    expect(res).toMatchObject({ stop: "done", turns: 2 });
    expect(res.output.statements).toEqual([{ id: "s2", proposed_by: "agent", value: { seen: true } }]);
    // The second request carries the first turn and its sealed result.
    const second = s.sent[1] as ConverseInput;
    expect(second.messages.map((m) => m.role)).toEqual(["user", "assistant", "user"]);
    expect(second.messages[2]?.content[0]).toMatchObject({ kind: "result", id: "tu1" });
  });

  it("counts an unconfirmed claim as a drop and keeps going only on new work", async () => {
    const w = world();
    const s: Script = {
      turns: [
        {
          queries: [],
          reads: [],
          claims: [{ t: "from_outside", tid: "t/4b1c9e0a-1234-4abc-8def-0123456789ab" }],
          done: false,
        },
      ],
      sent: [],
    };
    const r = run(s);
    // The tid is in the closure only if the payload showed it; the sample finding cites it.
    expect(await r.item(item(w))).toMatchObject({ stop: "no_new_work" });
    expect(r.block().drops).toEqual({ unverified_claim: 1 });
  });
});

describe("ledger agents block", () => {
  it("records jobs, calls, tokens and dollars per role and model, drops, stops, and transcript hashes", async () => {
    const w = world();
    const s: Script = { turns: [ask(w.actor), ask(w.actor, true), ask("user-999999")], sent: [] };
    const r = run(s);
    await r.item(item(w));
    await r.item(item(w));
    const b = AgentsBlock.parse(r.block());
    expect(b.jobs).toEqual([{ job: "hunt", items: 2, turns: 3 }]);
    expect(b.roles).toHaveLength(1);
    expect(b.roles[0]).toMatchObject({ role: "hunt", model: HUNT, calls: 3, tokens_in: 3000, tokens_out: 150 });
    expect(b.roles[0]?.usd).toBeGreaterThan(0);
    expect(b.drops).toEqual({ closure: 1 });
    expect(b.stops).toEqual({ done: 1, no_new_work: 1 });
    expect(b.transcripts).toHaveLength(2);
    expect(b.transcripts_elided).toBe(0);
  });

  it("hashes transcripts deterministically, and a different reply gives a different hash", async () => {
    const hashOf = async (ref: (w: World) => string) => {
      const w = world();
      const s: Script = { turns: [ask(ref(w), true)], sent: [] };
      return (await run(s).item(item(w))).transcript_sha256;
    };
    expect(await hashOf((w) => w.actor)).toBe(await hashOf((w) => w.actor));
    expect(await hashOf((w) => w.actor)).not.toBe(await hashOf((w) => w.target));
  });

  it("names the follow-up reads by the closed list the turn schema holds", () => {
    expect([...FOLLOWUP_READ_KINDS].sort()).toEqual([...FollowUpRead.options.map((o) => o.shape.read.value)].sort());
  });
});

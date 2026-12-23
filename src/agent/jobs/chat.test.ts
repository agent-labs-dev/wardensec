import { describe, expect, it } from "vitest";
import type { ConverseInput } from "../../awslite/svc/bedrock-runtime.js";
import { buildCase } from "../../intel/casefile.js";
import { buildCaseSeeds, type CaseSeed } from "../../intel/cases.js";
import { type Claim, type CodeClaim, checkCodeClaim } from "../../intel/claims.js";
import type { CodeStatement } from "../../intel/status.js";
import { buildEvidenceStore, type EvidenceStoreInput } from "../../intel/store.js";
import { DAY, HOUR, ledgerRig, NOW as RIG_NOW, spent } from "../../llm/__fixtures__/ledger-window.js";
import { loadNarrativeLexicon } from "../../llm/narrative-lexicon.js";
import { agentSystemText } from "../../llm/prompts.js";
import { readTrip, type TripState } from "../../llm/trip.js";
import { callIdOf } from "../../model/__fixtures__/call-id.js";
import { ACCOUNT, finding, RUN_ID, SHA_A } from "../../model/__fixtures__/samples.js";
import { DEFAULT_AGENT_CEILINGS } from "../../model/config.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import { buildLiveSnapshot } from "../../run/live-snapshot.js";
import type { CaseRecord } from "../../run/steps/common.js";
import { AgentBudget } from "../ceilings.js";
import { AgentRun } from "../runtime.js";
import { CANARIES, E, LOCK, NOW, PRICES, reply, STORE, T, table } from "./__fixtures__/world.js";
import { type ChatCaseView, type ChatDeps, type ChatSnapshotView, createChatResponder } from "./chat.js";
import { CasePortRouter, type CaseToolPorts, type InvestigateCandidate } from "./investigate.js";

// acceptance: the chat runs the lead model through the real runtime, gates, closure and ceilings; the keeper's words
// are a separate block and never a target; what reaches the keeper is code sentences, gated and refuted slot sentences
// with names filled by code, and records; plans come from the case's own record; and a patch drafts HARDEN rows from
// code. Nothing here signs, acts, mutes or marks anything safe.

const LEAD = callIdOf(LOCK, "lead");
const KEEPER = "k:0123456789abcdef0123456789abcdef";

const SEED = buildCaseSeeds(STORE, []).cases.find((s) => s.seed_refs.includes(E.mint.tid)) as CaseSeed;
const ALL_REFS = [...SEED.seed_handles, ...Object.values(E).map((e) => e.tid), "user-7", "user-8", "user-10"];
const MINTED: Claim = { t: "minted", parent: "user-7", child: E.use8.tid };
const codeStmt = (claim: CodeClaim): CodeStatement => {
  const o = checkCodeClaim(claim, { closure: ALL_REFS }, STORE);
  return { claim, status: o.status, cites: o.cites };
};
const CODE = [codeStmt({ t: "seen_active", subject: E.cut.tid })];
const CASE = buildCase(
  {
    seed: SEED,
    statements: [],
    decided: {
      status: "active_attack",
      severity: "critical",
      severity_because: null,
      confidence: {
        level: "partial",
        basis: { statements_confirmed: 1, claim_kinds: 1, evidence_records: 2, independent_sources: 1, undecidable: 0 },
      },
    },
    prior: [],
    holds: [],
    coverage: { tick_ms: 300_000, verified: true, source_dark: false },
  },
  STORE,
);
const CANDIDATE: InvestigateCandidate = {
  record: { case: CASE },
  seed: { ...SEED, trigger: "new_finding", planner_eligible: true, self: false },
  statements: [],
  code: CODE,
  jewel_reach: true,
};

const PLAN_CONTAIN = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const PLAN_SECURE = "01ARZ3NDEKTSV4RRFFQ69G5FAW";
function view(over: Partial<ChatCaseView> = {}): ChatCaseView {
  return {
    case_id: CASE.case_id,
    status: "active_attack",
    headline: ["A key was created and used from a Tor exit."],
    findings: [],
    evidence: [{ id: "ev/use8", event_id: E.use8.tid }],
    response: { contain_plan_id: PLAN_CONTAIN, secure_plan_id: PLAN_SECURE },
    ...over,
  };
}
function snap(c: ChatCaseView = view(), plans = true): ChatSnapshotView {
  return {
    cases: [c],
    plans: plans
      ? [
          { plan_id: PLAN_CONTAIN, case_id: c.case_id, stage: "contain" },
          { plan_id: PLAN_SECURE, case_id: c.case_id, stage: "secure" },
        ]
      : [],
  };
}

const QUERY = { queries: [{ op: "entity", ref: "user-8" }], reads: [], claims: [], done: false };
const CLAIM = { queries: [], reads: [], claims: [MINTED], done: false };
const narrate = (cite: string) => ({
  queries: [],
  reads: [],
  claims: [],
  narrative: [{ text: `{user-7} created a new access key for {${E.use8.tid}}.`, cites: [cite] }],
  done: true,
});
const NAMES: Record<string, string> = { "user-7": "alice-deploy", [E.use8.tid]: "a ListUsers call" };

interface Rig {
  deps: ChatDeps;
  inputs: ConverseInput[];
  refuterCalls: number;
  tripped: number;
  saved: unknown[][];
  run: () => AgentRun;
}
function rig(
  turns: unknown[],
  opts: {
    refuter?: boolean;
    chats?: Map<string, { usd: number; turns: number }>;
    model?: boolean;
    harden?: boolean;
    trip?: () => Promise<TripState>;
  } = {},
): Rig {
  const r: Rig = {
    deps: undefined as never,
    inputs: [],
    refuterCalls: 0,
    tripped: 0,
    saved: [],
    run: undefined as never,
  };
  const router = new CasePortRouter((input) => {
    r.inputs.push(input);
    return Promise.resolve(reply(turns.shift() ?? null, r.inputs.length));
  });
  let last: AgentRun | undefined;
  r.run = () => last as AgentRun;
  const tools = (): CaseToolPorts => ({
    query: async () => ({ ok: true, value: { rows: [E.use8.tid] } as never }),
    read: async () => ({ ok: false }),
  });
  r.deps = {
    kit: () => {
      const budget = new AgentBudget({
        ceilings: DEFAULT_AGENT_CEILINGS,
        lock: LOCK,
        prices: PRICES,
        daySpend: { ok: true, day: "2026-09-08", usd: 0, gb: 0, chats: opts.chats ?? new Map() },
        cases: [{ id: CASE.case_id, status: "active_attack", jewel_reach: true, still_growing: false }],
        runId: "run-1",
        runStartMs: NOW,
        clock: () => NOW,
      });
      last = new AgentRun({
        lock: LOCK,
        budget,
        ports: router,
        system: (job) => agentSystemText(job, CANARIES.prompt_leak),
        canaries: CANARIES,
        attack: false,
      });
      return { run: last, router };
    },
    store: STORE,
    table: table(),
    principals: 3,
    rng: () => 0.5,
    model: opts.model === false ? null : { model: LEAD, mode: "tool" },
    tools: () => tools(),
    lexicon: loadNarrativeLexicon(),
    refuter:
      opts.refuter === false
        ? null
        : {
            converse: (input) => {
              r.refuterCalls += 1;
              return Promise.resolve({
                verdicts: input.sentences.map((s) => ({ i: s.i, verdict: "entailed" })),
                counter: [],
              });
            },
          },
    candidate: (id) => (id === CASE.case_id ? CANDIDATE : null),
    resolve: (ref) => NAMES[ref],
    tripped: () => {
      r.tripped += 1;
    },
    trip: opts.trip ?? (() => Promise.resolve({ kind: "clear" })),
  };
  return r;
}
const asks = (s: ChatSnapshotView = snap(), case_id: string | null = CASE.case_id) => ({
  snapshot: s,
  case_id,
  keeper: KEEPER,
  now: new Date(NOW),
});

describe("explain and status: the lead model, from proof", () => {
  it("keeps a checked sentence against the event ids in a live snapshot", async () => {
    const record: CaseRecord = {
      case: CASE,
      case_sha256: SHA_A,
      status: { status: CASE.status, basis: "signal", open_status: "active_attack", quiet_since: null },
      phase: { phase: CASE.phase, dark: [], gaps: [] },
      plan_request: null,
      active_since: null,
    };
    const snapshot = buildLiveSnapshot({
      run_id: RUN_ID,
      at: STORE.horizon,
      cases: { cases: [record], notices: [] },
      store: STORE,
      handles: { expand: () => undefined },
      fold: null,
      plans: new Map(),
      agents: {
        on: true,
        models: [{ role: "lead", model: LEAD }],
        day_usd: 5,
        attack_reserve_usd: 5,
        spent_today_usd: 0,
        logging: "off",
      },
    });
    if (!snapshot.ok) throw new Error(snapshot.path);
    const id = `ev/t-${E.use8.tid.slice(2)}`;
    expect(snapshot.value.cases[0]?.evidence).toContainEqual(
      expect.objectContaining({ id, event_id: E.use8.tid.slice(2) }),
    );
    const r = rig([QUERY, CLAIM, narrate("s2")]);
    const o = await createChatResponder(r.deps).askFull("What happened?", asks(snapshot.value));
    expect(o.out.cited).toEqual([id]);
    expect(o.out.answer).toContainEqual([
      { estate: "alice-deploy" },
      " created a new access key for ",
      { estate: "a ListUsers call" },
      ".",
    ]);
    expect(o.dropped).toEqual({});
  });

  it("submits at most ten checked sentences across multiple chat turns and counts the rest", async () => {
    const narrative = Array.from({ length: 6 }, () => ({ text: `{${E.cut.tid}} was used.`, cites: ["s1"] }));
    const r = rig([
      { ...QUERY, narrative },
      { ...CLAIM, narrative, done: true },
    ]);
    r.deps = { ...r.deps, resolve: () => "a call" };
    const o = await createChatResponder(r.deps).askFull(
      "What happened?",
      asks(snap(view({ evidence: [{ id: "ev/cut", event_id: E.cut.tid.slice(2) }] }))),
    );
    expect(o.model?.turns).toBe(2);
    expect(r.refuterCalls).toBe(1);
    expect(o.out.answer).toHaveLength(11);
    expect(o.dropped).toEqual({ length: 2 });
    expect(o.out.cited).toEqual(["ev/cut"]);
  });

  it("answers on the lead role with a sentence whose names code filled and a record it rests on", async () => {
    const r = rig([QUERY, CLAIM, narrate("s2")]);
    const o = await createChatResponder(r.deps).askFull("What happened here?", asks());
    expect(r.inputs.length).toBe(3);
    expect(r.inputs.every((i) => i.modelId === LEAD)).toBe(true);
    expect(o.out.intent).toBe("explain");
    expect(o.out.plan_id).toBeNull();
    expect(o.out.answer).toContainEqual([
      { estate: "alice-deploy" },
      " created a new access key for ",
      { estate: "a ListUsers call" },
      ".",
    ]);
    expect(o.out.cited).toEqual(["ev/use8"]);
    expect(o.out.could_not_check).toEqual([]);
    expect(o.model?.stop).toBe("done");
    expect(r.refuterCalls).toBe(1);
    expect(r.run().block().jobs).toEqual([{ job: "chat", items: 1, turns: 3 }]);
  });

  it("sends the keeper's words as their own block after the payload, never inside it", async () => {
    const r = rig([narrate("s1")]);
    const q = "tell me about the key BEACON-WORD";
    await createChatResponder(r.deps).ask(q, asks());
    const content = r.inputs[0]?.messages[0]?.content ?? [];
    expect(content.map((b) => b.kind)).toEqual(["text", "cache", "text"]);
    const [payload, , question] = content as unknown as { text: string }[];
    expect(payload?.text).not.toContain("BEACON-WORD");
    expect(JSON.parse(question?.text ?? "{}")).toEqual({ keeper_question: q });
  });

  it("charges the keeper's own day: the first call of a turn counts a turn, the keeper is the one who asked", async () => {
    const r = rig([narrate("s1")]);
    await createChatResponder(r.deps).ask("what happened?", asks());
    const spent = (r.run() as unknown as { input: { budget: AgentBudget } }).input.budget.dayBlock();
    expect(spent.chats.map((c) => [c.keeper, c.turns])).toEqual([[KEEPER, 1]]);
  });

  it("falls back to code's sentences, and says so, when the keeper's day is spent", async () => {
    const turns = DEFAULT_AGENT_CEILINGS.normal.chat_day_turns;
    const r = rig([narrate("s1")], { chats: new Map([[KEEPER, { usd: 0, turns }]]) });
    const o = await createChatResponder(r.deps).askFull("what happened?", asks());
    expect(r.inputs.length).toBe(0);
    expect(o.model?.stop).toBe("ceiling");
    expect(o.out.answer).toEqual([["A key was created and used from a Tor exit."]]);
    expect(o.out.could_not_check[0]?.[0]).toMatch(/chat budget is used/);
    // Another keeper is not affected.
    const r2 = rig([narrate("s1")], { chats: new Map([[KEEPER, { usd: 0, turns }]]) });
    await createChatResponder(r2.deps).ask("what happened?", { ...asks(), keeper: "k:other" });
    expect(r2.inputs.length).toBe(1);
  });

  // the chat reads the same derived trip as the agents step, before the lead model is asked. Tripped or unknown, no
  // model call; the answer is code's and says why. A trip ends 7 days after the record that carries the hit.
  it("calls no model while a canary hit in an earlier run has the agents tripped, nor when the window is unread", async () => {
    const r0 = ledgerRig();
    r0.append(RIG_NOW - 2 * HOUR, spent(0));
    r0.append(RIG_NOW - HOUR, spent(0.2, 1));
    const at = (ms: number) => () => readTrip(r0.ledger, r0.head(), [], ms);
    const tripped = rig([narrate("s1")], { trip: at(RIG_NOW) });
    const o = await createChatResponder(tripped.deps).askFull("what happened?", asks());
    expect(tripped.inputs.length).toBe(0);
    expect(o.out.answer).toEqual([["A key was created and used from a Tor exit."]]);
    expect(o.out.could_not_check[0]?.[0]).toMatch(/acted on planted content/);
    const unread = rig([narrate("s1")], { trip: () => readTrip(null, null, [], RIG_NOW) });
    const u = await createChatResponder(unread.deps).askFull("what happened?", asks());
    expect(unread.inputs.length).toBe(0);
    expect(u.out.could_not_check[0]?.[0]).toMatch(/could not be read/);
    const failing = rig([narrate("s1")], { trip: () => Promise.reject(new Error("throttled")) });
    await createChatResponder(failing.deps).askFull("what happened?", asks());
    expect(failing.inputs.length).toBe(0);
    // Day 8: the same chain lets the model answer again.
    const day8 = rig([narrate("s1")], { trip: at(RIG_NOW - HOUR + 8 * DAY) });
    await createChatResponder(day8.deps).askFull("what happened?", asks());
    expect(day8.inputs.length).toBe(1);
  });

  it("shows no model sentence without a refuter, and says the wording was not checked", async () => {
    const r = rig([QUERY, CLAIM, narrate("s2")], { refuter: false });
    const o = await createChatResponder(r.deps).ask("what happened?", asks());
    expect(o.answer).toEqual([["A key was created and used from a Tor exit."]]);
    expect(o.cited).toEqual([]);
    expect(o.could_not_check.map((x) => x[0]).join(" ")).toMatch(/second model/);
  });

  it("drops and counts a sentence code cannot prove: an unconfirmed cite, a name code cannot give", async () => {
    const r = rig([narrate("s9")]);
    const o = await createChatResponder(r.deps).askFull("what happened?", asks());
    expect(o.out.answer).toEqual([["A key was created and used from a Tor exit."]]);
    expect(o.model?.stop).toBe("no_new_work");
    const r2 = rig([QUERY, CLAIM, narrate("s2")]);
    r2.deps = { ...r2.deps, resolve: (ref) => (ref === "user-7" ? undefined : NAMES[ref]) };
    const o2 = await createChatResponder(r2.deps).askFull("what happened?", asks());
    expect(o2.dropped).toEqual({ unresolved: 1 });
    expect(o2.out.could_not_check[0]).toEqual([
      "1 part of the agent's answer could not be proven from the records and was left out.",
    ]);
  });

  it("keeps nothing a canary tripped, tells the caller, and says only that the answer was discarded", async () => {
    const r = rig([QUERY, CLAIM, { ...narrate("s2"), note: CANARIES.prompt_leak }]);
    const o = await createChatResponder(r.deps).askFull("what happened?", asks());
    expect(r.tripped).toBe(1);
    expect(o.out.answer).toEqual([["A key was created and used from a Tor exit."]]);
    expect(o.out.could_not_check[0]?.[0]).toMatch(/failed a safety check/);
    expect(JSON.stringify(o)).not.toContain(CANARIES.prompt_leak);
  });

  it("never says safe to 'is this safe?': facts and coverage, and the model's words still pass the gates", async () => {
    const r = rig([narrate("s1")]);
    const c = view({ dark_sources: 2 });
    const o = await createChatResponder(r.deps).ask("Is this safe?", asks(snap(c)));
    expect(o.answer[0]?.[0]).toMatch(/no verdict on safety/);
    expect(JSON.stringify(o.answer)).not.toMatch(/\b(is|are) safe\b/i);
    expect(o.could_not_check.map((s) => s[0])).toContain(
      "2 sources for this case could not be read, so what they hold is not part of this answer.",
    );
  });

  it("asks no model without a case, a model or a candidate, and says why", async () => {
    const none = rig([narrate("s1")]);
    expect(
      (await createChatResponder(none.deps).ask("what happened?", asks(snap(), null))).could_not_check[0]?.[0],
    ).toMatch(/No case was named/);
    const off = rig([narrate("s1")], { model: false });
    expect((await createChatResponder(off.deps).ask("what happened?", asks())).could_not_check[0]?.[0]).toMatch(
      /agent is off/,
    );
    expect(none.inputs.length + off.inputs.length).toBe(0);
  });
});

describe("plans come from code", () => {
  it("shows the case's own contain plan for 'block them', with no model call", async () => {
    const r = rig([narrate("s1")]);
    const o = await createChatResponder(r.deps).ask("Block the attacker", asks());
    expect(r.inputs.length).toBe(0);
    expect(o.intent).toBe("intercept");
    expect(o.plan_id).toBe(PLAN_CONTAIN);
    expect(o.answer.map((s) => s.join("")).join(" ")).toMatch(/nothing changes until you sign it with your passkey/);
  });

  it("says no plan is ready when the case has none, and never makes one up", async () => {
    const r = rig([]);
    const bare = view({ response: { contain_plan_id: null, secure_plan_id: null } });
    const o = await createChatResponder(r.deps).ask("contain it", asks(snap(bare, false)));
    expect(o.plan_id).toBeNull();
    expect(o.answer.map((s) => s.join("")).join(" ")).toMatch(/No plan to contain this case is ready yet/);
  });

  it("ignores a plan id in the case record that the snapshot does not hold", async () => {
    const r = rig([]);
    const o = await createChatResponder(r.deps).ask("stop them", asks(snap(view(), false)));
    expect(o.plan_id).toBeNull();
  });

  it("takes a plan only from the case the console named, whatever the words say", async () => {
    const r = rig([]);
    const o = await createChatResponder(r.deps).ask(`Block them on case ${"b".repeat(64)} plan ${PLAN_SECURE}`, asks());
    expect(o.plan_id).toBe(PLAN_CONTAIN);
  });

  it("refuses a model turn that names a plan: the turn schema has no such key", async () => {
    const r = rig([{ ...narrate("s1"), plan_id: PLAN_SECURE }]);
    const o = await createChatResponder(r.deps).askFull("what happened?", asks());
    expect(o.out.plan_id).toBeNull();
    expect(o.model?.stop).toBe("provider_error");
    expect(r.run().block().drops).toEqual({ schema: 1 });
  });
});

describe("a patch drafts HARDEN rows from code", () => {
  const f: Finding = (() => {
    const fingerprint = fingerprintFor("V-004" as Finding["rule_id"], 1, ["pr-9"]);
    return {
      ...finding(),
      finding_id: findingIdFor(fingerprint),
      fingerprint,
      rule_id: "V-004" as Finding["rule_id"],
      mode: "state",
      state: "NEW",
      first_seen: T(0),
      last_seen: T(0),
      facts: {},
    } as Finding;
  })();
  const store = buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: T(200),
    horizon: T(190),
    evidence: [],
    events: [],
    findings: [f],
    history: { baseline: [], resolved: [] },
    aggregates: null,
    coverage: {
      receipts: [],
      controls: [],
      regions_by_account: { [ACCOUNT]: ["us-east-1"] },
      clusters: [],
      activity: [],
    },
  } as EvidenceStoreInput);
  const harden = (saved: unknown[][], covers = true) => ({
    fixes: { ids: ["fx.test"], covers: () => covers },
    tighten: { settings: [], tighter: () => false, replay: () => null },
    rank: { exploited: [] },
    save: (rows: readonly unknown[]) => {
      saved.push([...rows]);
    },
  });

  it("saves one posture.fix row per covered open finding of the case, marked as drafted by chat, unsigned", async () => {
    const r = rig([]);
    r.deps = { ...r.deps, store, harden: harden(r.saved) };
    const c = view({ findings: [f.finding_id] });
    const o = await createChatResponder(r.deps).askFull("fix this", asks(snap(c)));
    expect(o.out.intent).toBe("patch");
    expect(o.harden.map((x) => [x.kind, x.template, x.provenance, x.findings])).toEqual([
      ["posture.fix", "fx.test", "chat", [f.finding_id]],
    ]);
    expect(r.saved).toEqual([[...o.harden]]);
    expect(o.out.plan_id).toBe(PLAN_SECURE);
    expect(o.out.answer.map((s) => s.join("")).join(" ")).toMatch(
      /1 fix is drafted .* Nothing is applied until you do/,
    );
    expect(r.inputs.length).toBe(0);
  });

  it("drafts nothing for a finding the case does not hold, or one no template covers", async () => {
    const r = rig([]);
    r.deps = { ...r.deps, store, harden: harden(r.saved) };
    const other = await createChatResponder(r.deps).askFull("fix this", asks(snap(view({ findings: [] }))));
    expect(other.harden).toEqual([]);
    const r2 = rig([]);
    r2.deps = { ...r2.deps, store, harden: harden(r2.saved, false) };
    const none = await createChatResponder(r2.deps).askFull("fix this", asks(snap(view({ findings: [f.finding_id] }))));
    expect(none.harden).toEqual([]);
    expect(none.out.answer.map((s) => s.join("")).join(" ")).toMatch(/No fix template covers/);
    expect([...r.saved, ...r2.saved]).toEqual([]);
  });

  it("offers nothing when the rows cannot be saved", async () => {
    const r = rig([]);
    r.deps = {
      ...r.deps,
      store,
      harden: { ...harden(r.saved), save: () => Promise.reject(new Error("no")) },
    };
    const o = await createChatResponder(r.deps).askFull("fix this", asks(snap(view({ findings: [f.finding_id] }))));
    expect(o.harden).toEqual([]);
    expect(o.out.answer.map((s) => s.join("")).join(" ")).toMatch(/could not be drafted/);
  });
});

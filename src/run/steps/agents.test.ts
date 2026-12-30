import { readFileSync } from "node:fs";
import { Writable } from "node:stream";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { AgentBudget } from "../../agent/ceilings.js";
import type { ResolveContext } from "../../agent/followup.js";
import { NO_PREVIOUS_STEP, scheduleTick } from "../../agent/jobs/schedule.js";
import { FollowUpRead } from "../../agent/turn.js";
import { AgentCallError, type ConverseInput } from "../../awslite/svc/bedrock-runtime.js";
import { readSnapshot } from "../../console/model/cases.js";
import { AGENT_DENIED_WORDS, agentDeniedSentence } from "../../console/words/agents.js";
import { buildMatchSet, isWatchedValue } from "../../embers/match.js";
import { emberHash } from "../../embers/registry.js";
import { buildEvidenceStore } from "../../intel/store.js";
import { DAY, HOUR, ledgerRig, NOW as RIG_NOW, spent } from "../../llm/__fixtures__/ledger-window.js";
import { readTrip } from "../../llm/trip.js";
import { createObsLogger } from "../../log.js";
import { callIdOf } from "../../model/__fixtures__/call-id.js";
import { aggregates, event, evidence, finding, RUN_ID, receipt, T0, T1 } from "../../model/__fixtures__/samples.js";
import { NO_MODEL_GRANTED_WORDS } from "../../model/agents-result.js";
import { routeOf } from "../../model/bedrock-serving.js";
import { DEFAULT_AGENT_CEILINGS, ModelsLock, PolicyFile } from "../../model/config.js";
import { read } from "../../model/estate-read.js";
import type { EventRecord } from "../../model/index.js";
import type { AgentsBlock, RunLedgerRecord } from "../../model/ledger.js";
import { stateKeys } from "../../model/manifest.js";
import { sha256Hex } from "../../model/primitives.js";
import { ulid } from "../../model/ulid.js";
import { HandleTable } from "../../normalise/handles.js";
import { INSTANCE } from "../../state/__fixtures__/fakes.js";
import { AGENTS_LEASE_MS, takeFlight } from "../agents/ports.js";
import {
  chainedBlock,
  chainIntel,
  markStarted,
  type PriorAgents,
  priorSignals,
  readPriorAgents,
  readUnchainedAgents,
  sealResult,
  writeAgentsResult,
} from "../agents/result.js";
import type { AgentsSeams } from "../agents/seams.js";
import { type Composition, setComposition } from "../composition.js";
import { emptyArtifacts, type StepContext } from "../lifecycle.js";
import { agentLineOf } from "../live-snapshot.js";
import { FollowupExecutor, type FollowupPorts, stage } from "./agents.js";
import { loadPriorAgents, priorAgentsOf, setCases, setInvestigation, setPriorAgents } from "./common.js";

// the executor runs a resolved read through its ports, inside the budgets, filters by the actor in code, and puts what
// it found in the addendum.

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const LOCK = ModelsLock.parse(JSON.parse(readFileSync(`${ROOT}models.lock`, "utf8")));
const NOW = Date.parse("2026-10-20T10:00:00.000Z");
const KEY = "AKIAABCDEFGHIJKLMNOP";
const W = { from: "2026-09-08T05", to: "2026-09-08T06" };

function setup(
  urgency: "suspected" | "active_attack",
  over: Partial<FollowupPorts> = {},
  timing?: { deadline_ms: number; stop_grace_ms: number },
  embers: ResolveContext["embers"] = new Set(),
) {
  const table = new HandleTable();
  const cred = table.string(KEY);
  const store = buildEvidenceStore({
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
  const budget = new AgentBudget({
    ceilings: DEFAULT_AGENT_CEILINGS,
    lock: LOCK,
    prices: null,
    daySpend: { ok: true, day: "2026-10-20", usd: 0, gb: 0, chats: new Map() },
    cases: [{ id: "case-1", status: urgency, jewel_reach: false, still_growing: false }],
    runId: "r",
    runStartMs: NOW,
    clock: () => NOW,
  });
  const mine: EventRecord = { ...event(), tid: "t/00000000-0000-4000-8000-00000000abcd" };
  const sent: unknown[] = [];
  const ports: FollowupPorts = {
    lookupEvents: (req) => {
      sent.push(req);
      return Promise.resolve({ events: [mine] });
    },
    insights: (req) => {
      sent.push(req);
      return Promise.resolve({ events: [mine], gb_scanned: 0.5 });
    },
    iamEntity: (req) => {
      sent.push(req);
      return Promise.resolve({ evidence: [] });
    },
    simulate: (req) => {
      sent.push(req);
      return Promise.resolve({ evidence: [] });
    },
    sweepCache: () => ({ evidence: [] }),
    storedEvents: () => [],
    lookupSlack: () => 100,
    // The fixture event carries this keyed hash as its access key.
    keyed: (v) => (v === KEY ? "fedcba9876543210fedcba9876543210" : "00000000000000000000000000000000"),
    ...over,
  };
  const ctx: Omit<ResolveContext, "closure"> = {
    urgency,
    lookup: (h) => table.expand(h)?.text,
    k8s_identities: new Set(),
    embers,
  };
  const ex = new FollowupExecutor({
    ports,
    budget,
    store,
    table,
    resolve: ctx,
    case_id: "case-1",
    ...(timing === undefined ? {} : { timing }),
  });
  return { ex, cred, sent, budget };
}

const byCred = (cred: string) => FollowUpRead.parse({ read: "trail.by_credential", credential: cred, window: W });

describe("follow-up executor", () => {
  it("serves a suspected read from a window-only query, filters by the key in code and fills the addendum", async () => {
    const { ex, cred, sent } = setup("suspected");
    const a = await ex.read(byCred(cred), new Set([cred]));
    expect(a.ok).toBe(true);
    expect(JSON.stringify(sent)).not.toContain(KEY);
    expect(ex.addendum().events).toHaveLength(1);
    expect(ex.addendum().sha256).toMatch(/^[0-9a-f]{64}$/);
  });

  it("asks LookupEvents by key only in an active attack", async () => {
    const { ex, cred, sent } = setup("active_attack");
    expect((await ex.read(byCred(cred), new Set([cred]))).ok).toBe(true);
    expect(JSON.stringify(sent)).toContain(KEY);
  });

  it("holds the per-case read budget (8) and refuses the ninth", async () => {
    const { ex, cred } = setup("suspected");
    const results = [];
    for (let i = 0; i < 9; i++) results.push((await ex.read(byCred(cred), new Set([cred]))).ok);
    expect(results.slice(0, 8).every(Boolean)).toBe(true);
    expect(results[8]).toBe(false);
    expect(ex.refusals()).toMatchObject({ FOLLOWUP_BUDGET: 1 });
  });

  it("takes only the LookupEvents calls left after the reserved family slices", async () => {
    const { ex, cred, sent } = setup("active_attack", { lookupSlack: () => 0 });
    expect((await ex.read(byCred(cred), new Set([cred]))).ok).toBe(false);
    expect(sent).toEqual([]);
  });

  it("gives an Insights query 60 seconds and no more", async () => {
    let seen = 0;
    const { ex, cred } = setup("suspected", {
      insights: (_q, deadlineMs) => {
        seen = deadlineMs;
        return Promise.reject(new Error("timeout"));
      },
    });
    // (D4): the failed query leaves its own request unanswered; the plan's store read still answers.
    expect((await ex.read(byCred(cred), new Set([cred]))).ok).toBe(true);
    expect(seen).toBe(60_000);
  });

  // review: a query past its deadline is stopped, and what it scanned is charged; while a timed-out query's cost is
  // unknown, no further Insights read runs.
  it("stops an Insights query at its deadline and charges what it scanned, not the 1 GB hold", async () => {
    let stopped = false;
    const { ex, cred, budget } = setup(
      "suspected",
      {
        insights: (_q, _ms, signal) =>
          new Promise((_, reject) => {
            signal.addEventListener("abort", () => {
              stopped = true;
              reject(Object.assign(new Error("stopped"), { gb_scanned: 340 }));
            });
          }),
      },
      { deadline_ms: 5, stop_grace_ms: 50 },
    );
    const before = budget.dayBlock().gb;
    // (D4): the stopped query is unanswered and charged; the store read of the same plan still answers.
    expect((await ex.read(byCred(cred), new Set([cred]))).ok).toBe(true);
    expect(stopped).toBe(true);
    expect(budget.dayBlock().gb - before).toBeCloseTo(340);
  });

  it("refuses further Insights reads once a timed-out query's cost is unknown", async () => {
    let calls = 0;
    const { ex, cred } = setup(
      "suspected",
      {
        insights: () => {
          calls += 1;
          return new Promise(() => {
            // never answers: the port neither stops the query nor reports its scan
          });
        },
      },
      { deadline_ms: 5, stop_grace_ms: 5 },
    );
    // (D4): the first plan's store read answers; the second plan is refused before any Insights read runs.
    expect((await ex.read(byCred(cred), new Set([cred]))).ok).toBe(true);
    expect((await ex.read(byCred(cred), new Set([cred]))).ok).toBe(false);
    expect(calls).toBe(1);
    expect(ex.refusals()).toMatchObject({ FOLLOWUP_BUDGET: 1 });
  });

  it("charges a successful query by the scan its statistics report", async () => {
    const { ex, cred, budget } = setup("suspected", {
      insights: () => Promise.resolve({ events: [], gb_scanned: 3.25 }),
    });
    const before = budget.dayBlock().gb;
    expect((await ex.read(byCred(cred), new Set([cred]))).ok).toBe(true);
    expect(budget.dayBlock().gb - before).toBeCloseTo(3.25);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
//  acceptance: the agents step's schedule, its single flight, embers through the salted match set, the record's
// chaining, and a model that never reaches past the step's wall.

const SALT = "ab".repeat(32);

describe("embers are tested through the salted match set (CARRY FOLLOWUP_EMBER)", () => {
  it("refuses a read whose value names a watched ember, holding no ember identifier in the clear", async () => {
    const set = buildMatchSet(SALT, [{ kind: "access_key", h: emberHash(SALT, "access_key", KEY) }], null);
    expect(isWatchedValue(set, KEY)).toBe(true);
    expect(isWatchedValue(set, "AKIAZZZZZZZZZZZZZZZZ")).toBe(false);
    expect(JSON.stringify([...set.canonical])).not.toContain(KEY);
    const { ex, cred, sent } = setup("active_attack", {}, undefined, { has: (v) => isWatchedValue(set, v) });
    expect((await ex.read(byCred(cred), new Set([cred]))).ok).toBe(false);
    expect(ex.refusals().FOLLOWUP_EMBER).toBe(1);
    expect(sent).toEqual([]);
  });
});

describe("the job schedule", () => {
  const T = Date.parse("2026-10-20T06:20:00.000Z");
  // The day's first step ran at 06:05.
  const prev = {
    harden_at_ms: T - 15 * 60_000,
    hunt_at_ms: T - 15 * 60_000,
    day_hunt_at_ms: T - 15 * 60_000,
    closed: [],
  };
  const base = { prev, attack: false, fresh: 0, over_bar: 0, oddities: 0, case_closed: false };

  it("runs nothing on a quiet step after the day's first", () => {
    expect(scheduleTick({ ...base, now_ms: T }).jobs).toEqual([]);
  });

  it("runs TRIAGE and INVESTIGATE on every step there is work, HUNT with oddities, HARDEN on the day's first", () => {
    expect(scheduleTick({ ...base, now_ms: T, fresh: 3, over_bar: 1 }).jobs).toEqual(["triage", "investigate"]);
    expect(scheduleTick({ ...base, now_ms: T, oddities: 2 })).toMatchObject({ jobs: ["hunt"], hunt_window: "hour" });
    expect(scheduleTick({ ...base, now_ms: T + 86_400_000, oddities: 1 })).toMatchObject({
      jobs: ["hunt", "harden"],
      hunt_window: "day",
    });
    expect(scheduleTick({ ...base, now_ms: T, case_closed: true }).jobs).toEqual(["harden"]);
  });

  it("drops HUNT and HARDEN in attack mode and works the attack first", () => {
    const s = scheduleTick({
      ...base,
      prev: NO_PREVIOUS_STEP,
      now_ms: T,
      attack: true,
      fresh: 1,
      over_bar: 2,
      oddities: 4,
    });
    expect(s.jobs).toEqual(["investigate", "triage"]);
    expect(s.dropped_for_attack).toEqual(["hunt", "harden"]);
  });
});

// A state store with write-once puts, enough for the single flight.
function flightStore() {
  const objects = new Map<string, string>();
  const store = {
    scope: { instance_id: "wardensec" },
    getBytes: (k: string) => Promise.resolve(objects.has(k) ? new TextEncoder().encode(objects.get(k)) : null),
    getJson: (_s: unknown, k: string) => Promise.resolve(objects.has(k) ? JSON.parse(objects.get(k) as string) : null),
    putJsonOnce: (_s: unknown, k: string, v: unknown) => {
      if (objects.has(k)) return Promise.reject(new Error("STATE_OVERWRITE_REFUSED"));
      objects.set(k, JSON.stringify(v));
      return Promise.resolve("written");
    },
  };
  return { store: store as unknown as Parameters<typeof takeFlight>[0], objects };
}
const RUN_A = "01M1ZSM5R0BKKX9XAGV5VYNFFR";
const RUN_B = "01M1ZXB6QGBKKX9XAGV5VYNFFR";

describe("single flight is a durable write-once lease", () => {
  const start = Math.floor(NOW / AGENTS_LEASE_MS) * AGENTS_LEASE_MS;

  it("lets one run take a slot; a second in the same slot is skipped", async () => {
    const { store } = flightStore();
    expect(await takeFlight(store, RUN_A, start + 1_000)).toEqual({ ok: true });
    expect(await takeFlight(store, RUN_B, start + 2_000)).toEqual({ ok: false, held_by: RUN_A });
  });

  it("skips while the previous slot's run is in flight, and starts once it wrote its record or its lease ran out", async () => {
    const { store, objects } = flightStore();
    expect(await takeFlight(store, RUN_A, start + 500_000)).toEqual({ ok: true });
    expect(await takeFlight(store, RUN_B, start + AGENTS_LEASE_MS + 1_000)).toEqual({ ok: false, held_by: RUN_A });
    objects.set(stateKeys.agentRun({ instance_id: "wardensec" } as never, RUN_A as never), "{}");
    expect(await takeFlight(store, RUN_B, start + AGENTS_LEASE_MS + 2_000)).toEqual({ ok: true });
    const { store: s2 } = flightStore();
    expect(await takeFlight(s2, RUN_A, start + 1_000)).toEqual({ ok: true });
    // Crashed without a record: the lease runs out after AGENTS_LEASE_MS.
    expect(await takeFlight(s2, RUN_B, start + AGENTS_LEASE_MS + 2_000)).toEqual({ ok: true });
  });

  it("does not start when the store cannot answer", async () => {
    const broken = { scope: {}, getJson: () => Promise.reject(new Error("throttled")) };
    expect(await takeFlight(broken as never, RUN_A, start)).toEqual({ ok: false, held_by: "unread" });
  });
});

describe("the step's record and its chaining", () => {
  const keyed = (v: string) => sha256Hex(`k:${v}`).slice(0, 32);
  const body = {
    v: 1 as const,
    run_id: RUN_A,
    block: {
      jobs: [],
      roles: [],
      drops: {},
      stops: {},
      decoy_outcome: "not_planted" as const,
      followups: {},
      transcripts: [],
      transcripts_elided: 0,
      attack_mode: { on: true, quiet_ticks: 1 },
    },
    spend: { usd: 1.25, gb: 0.5 },
    canary_hits: [{ subject: "agents" as const, kind: "decoy" as const }],
    self_codes: ["AGENT_BUDGET_REACHED" as const],
    memory: null,
    narratives: [],
    plans_extended: [],
    lane_watch: null,
    // HUNT's leads ride the record too;: so do HARDEN's rows.
    leads: [],
    harden: [],
  };
  const intel = { usd: 0.1, canary: { hits: [] } };

  it("chains the spend, the hits, the block and the codes of a record whose keyed hash holds", async () => {
    const { store, objects } = flightStore();
    objects.set(
      stateKeys.agentRun({ instance_id: "wardensec" } as never, RUN_A as never),
      JSON.stringify(sealResult(body as never, keyed)),
    );
    const prior = await readPriorAgents(store, RUN_A as never, keyed as never);
    expect(prior.kind).toBe("ok");
    expect(chainIntel(intel, prior)).toEqual({
      usd: 1.35,
      gb: 0.5,
      canary: { hits: [{ subject: "agents", kind: "decoy" }] },
    });
    expect(chainedBlock(prior)?.of_run).toBe(RUN_A);
    expect(priorSignals(prior, "123456789012").map((x) => x.code)).toEqual(["AGENT_BUDGET_REACHED"]);
  });

  it("charges the worst case and raises a canary hit for a record that does not verify", async () => {
    const { store, objects } = flightStore();
    objects.set(
      stateKeys.agentRun({ instance_id: "wardensec" } as never, RUN_A as never),
      JSON.stringify({ ...sealResult(body as never, keyed), spend: { usd: 0, gb: 0 } }),
    );
    const prior = await readPriorAgents(store, RUN_A as never, keyed as never);
    expect(prior).toEqual({ kind: "unread", run_id: RUN_A, cause: "unverified" });
    const chained = chainIntel(intel, prior);
    expect(chained.usd).toBeCloseTo(0.1 + DEFAULT_AGENT_CEILINGS.attack.run_usd);
    expect(chained.canary.hits).toEqual([{ subject: "agents", kind: "unclassified" }]);
    expect(chainedBlock(prior)).toBeUndefined();
    expect(priorSignals(prior, "123456789012").map((x) => x.code)).toEqual(["AGENT_CANARY_HIT"]);
  });

  it("reads an unread record with no cause given as one that does not verify", () => {
    const prior: PriorAgents = { kind: "unread", run_id: RUN_A as never };
    expect(chainIntel(intel, prior).canary.hits).toEqual([{ subject: "agents", kind: "unclassified" }]);
    expect(priorSignals(prior, "123456789012").map((x) => x.code)).toEqual(["AGENT_CANARY_HIT"]);
  });

  it("chains nothing when the previous run left no record (agents off or skipped)", async () => {
    const { store } = flightStore();
    const prior = await readPriorAgents(store, RUN_A as never, keyed as never);
    expect(prior).toEqual({ kind: "none" });
    expect(chainIntel(intel, prior)).toBe(intel);
  });

  // A step that started the model and then left no record (it threw, its write failed, the pod was
  // killed) read as "none": its spend and any canary hit never reached the chained ledger.
  it("charges the worst case and raises a canary hit for a run that started its model and left no record", async () => {
    const { store, objects } = flightStore();
    await markStarted(store, RUN_A as never, NOW);
    expect(objects.has(stateKeys.agentStarted({ instance_id: "wardensec" } as never, RUN_A as never))).toBe(true);
    const prior = await readPriorAgents(store, RUN_A as never, keyed as never);
    expect(prior).toEqual({ kind: "unread", run_id: RUN_A, cause: "no_record" });
    const chained = chainIntel(intel, prior);
    expect(chained.usd).toBeCloseTo(0.1 + DEFAULT_AGENT_CEILINGS.attack.run_usd);
    expect(chained.gb).toBe(DEFAULT_AGENT_CEILINGS.attack.day_gb_scanned);
    expect(chained.canary.hits).toEqual([{ subject: "agents", kind: "unclassified" }]);
    expect(priorSignals(prior, "123456789012")).toEqual([
      { code: "AGENT_CANARY_HIT", account: "123456789012", subject: "agents_result_unread" },
    ]);
    // A marker the store cannot answer for is a failed read: charged the same, and read again before any model call.
    const broken = {
      ...store,
      getBytes: (k: string) =>
        k.includes("/agent/started/") ? Promise.reject(new Error("throttled")) : Promise.resolve(null),
    };
    expect(await readPriorAgents(broken as never, RUN_A as never, keyed as never)).toEqual({
      kind: "unread",
      run_id: RUN_A,
      cause: "unreadable",
    });
    // The marker is write-once: a second start of the same run is refused.
    await expect(markStarted(store, RUN_A as never, NOW + 1)).rejects.toThrow();
  });
});

// ---------------------------------------------------------------------------------------------------------------------
//  (wiring audit W03): the step derives the trip from the chained ledger window by the run's (AWS) clock before
// any model call. Tripped or unknown: no model access is even built this run, the step's record says why, and the next
// run's late meta raises LLM_TRIPPED naming the run whose agents tripped it. A trip ends 7 days after the record that
// carries the hit; the launch release has no signed clear (after launch).

describe("agents stop on a canary trip", () => {
  const LEAD = callIdOf(LOCK, "lead");
  const HUNT = callIdOf(LOCK, "hunt");
  const keyed = (v: string) => sha256Hex(`k:${v}`).slice(0, 32);
  const HIT_BLOCK = (of_run: string): AgentsBlock => ({
    jobs: [{ job: "investigate", items: 1, turns: 2 }],
    roles: [],
    drops: { canary: 1 },
    stops: { canary: 1 },
    decoy_outcome: "obeyed",
    followups: {},
    transcripts: [],
    transcripts_elided: 0,
    of_run: of_run as AgentsBlock["of_run"],
  });

  function stepRig(
    r: ReturnType<typeof ledgerRig>,
    nowMs: number,
    ledger: unknown = r.ledger,
    extra: Partial<AgentsSeams> = {},
    world: {
      readonly findings?: boolean;
      readonly log?: StepContext["log"];
      // the hub's IAM as the production grant read meets it: the step reads the grant itself, no seam.
      readonly hubIam?: () => unknown;
      // the run's own id, when the ledger holds its record.
      readonly runId?: string;
      // the hunt role signed on too, which HUNT and HARDEN call.
      readonly hunt?: boolean;
      readonly proposals?: readonly string[];
      // the cases step's records.
      readonly cases?: readonly unknown[];
      // an uncited call in the step's window, for HUNT.
      readonly oddity?: boolean;
      // what late meta read of the previous run's agents, and a state store that answers differently from the rig's.
      readonly prior?: PriorAgents;
      readonly store?: unknown;
      // the record the run chains from, when it is not the ledger's newest.
      readonly before?: RunLedgerRecord;
      // every role signed off.
      readonly off?: boolean;
    } = {},
  ) {
    const head = r.head();
    const runId = world.runId ?? ulid(nowMs, new Uint8Array(10).fill(200));
    const conversed: string[][] = [];
    const ctx = {
      run: {
        run_id: runId,
        clock: { now: () => nowMs },
        home_region: "us-east-1",
        config: {
          config: { scan: { profile: "full" }, instance_id: INSTANCE },
          models: LOCK,
          // The lead alone: the other roles are signed off, since an unsigned role takes its preferred route and runs.
          policy: PolicyFile.parse({
            agents: {
              models: {
                lead: world.off === true ? "off" : LEAD,
                triage: "off",
                hunt: world.hunt === true && world.off !== true ? HUNT : "off",
                refuter: "off",
              },
              ...(world.proposals ? { proposals: world.proposals } : {}),
            },
          }),
        },
      },
      deadline: { remaining: () => 400_000 },
      log: world.log ?? createObsLogger({ level: "silent" }),
      signal: new AbortController().signal,
      clients: {
        client: () => ({
          send: () => {
            try {
              return Promise.resolve(world.hubIam?.());
            } catch (e) {
              return Promise.reject(e);
            }
          },
        }),
      },
    } as unknown as StepContext;
    const a = emptyArtifacts();
    if (head !== null) a.ledger = head;
    if (world.hubIam !== undefined) a.hub = { kind: "hub", account: "111122223333", partition: "aws" } as never;
    const comp = {
      store: world.store ?? r.store,
      ledger,
      heads: { head: world.before ?? head },
      keyed,
      handles: new HandleTable(),
      // the run's canaries, which a model's prompt carries when a job runs.
      canaries:
        world.findings === true || world.oddity === true
          ? { prompt_leak: "wd-canary-7f3a", instruction: ["wd-instr-9c1e"] }
          : null,
      vulns: null,
    } as unknown as Composition;
    setComposition(a, comp);
    if (world.prior !== undefined) setPriorAgents(comp, world.prior);
    const evStore = buildEvidenceStore({
      run_id: runId,
      profile: "full",
      aws_now: new Date(nowMs).toISOString(),
      horizon: new Date(nowMs).toISOString(),
      evidence: world.findings === true ? [evidence()] : [],
      events: [
        ...(world.findings === true ? [event()] : []),
        // Ten denied calls and then the same call allowed, in this step's window: a denied retry, so HUNT has a row.
        ...(world.oddity === true
          ? Array.from({ length: 11 }, (_, i) => ({
              ...event(),
              tid: `t/0dd000${i.toString(16).padStart(2, "0")}-1234-4abc-8def-0123456789ab` as never,
              time: new Date(nowMs - HOUR + i * 60_000).toISOString(),
              ...(i < 10 ? { error_code: "AccessDenied" } : {}),
            }))
          : []),
      ],
      findings:
        world.findings === true ? [world.hunt === true ? { ...finding(), mode: "state" as const } : finding()] : [],
      history: { baseline: [], resolved: [] },
      aggregates: aggregates(),
      coverage: { receipts: [], controls: [], regions_by_account: {}, clusters: [] },
    });
    setInvestigation(comp, { result: { cases: [] } as never, store: evStore });
    setCases(comp, { cases: world.cases ?? [], notices: [] } as never);
    const run = stage({
      agents: {
        flight: () => Promise.resolve({ ok: true }),
        converse: (_c, _a, ids) => {
          conversed.push([...ids]);
          return Promise.resolve(null);
        },
        ...extra,
      },
    });
    return { run: () => run(ctx, a), conversed, runId };
  }

  // The same step with the ledger reachable but no record of this run in the artifacts.
  function stepRigWithoutRecord(r: ReturnType<typeof ledgerRig>, nowMs: number) {
    return stepRig({ ...r, head: () => null }, nowMs);
  }

  const resultOf = async (r: ReturnType<typeof ledgerRig>, runId: string) =>
    readPriorAgents(r.store, runId as never, keyed as never);

  it("a canary hit in run N stops every model call in run N+1, and LLM_TRIPPED names run N", async () => {
    const r = ledgerRig();
    r.append(RIG_NOW - 3 * DAY, spent(0));
    const runN = r.append(RIG_NOW - 2 * HOUR, spent(0));
    r.append(RIG_NOW - HOUR, spent(0.2, 1), { agents: HIT_BLOCK(runN.run_id) });
    const s = stepRig(r, RIG_NOW);
    expect(await s.run()).toEqual({ note: "LLM_TRIPPED" });
    expect(s.conversed).toEqual([]);
    const prior = await resultOf(r, s.runId);
    expect(prior.kind).toBe("ok");
    if (prior.kind !== "ok") return;
    expect(prior.result.self_codes).toEqual(["LLM_TRIPPED"]);
    expect(prior.result.trip).toEqual({
      kind: "tripped",
      tripped_by: runN.run_id,
      until: new Date(RIG_NOW - HOUR + 7 * DAY).toISOString(),
    });
    expect(prior.result.spend).toEqual({ usd: 0, gb: 0 });
    expect(priorSignals(prior, "123456789012")).toEqual([
      { code: "LLM_TRIPPED", account: "123456789012", subject: `trip:${runN.run_id}` },
    ]);
  });

  it("an incomplete window or no ledger stops them too, without claiming a trip", async () => {
    const r = ledgerRig();
    r.append(RIG_NOW - 9 * DAY, spent(0));
    const lost = r.append(RIG_NOW - 3 * DAY, spent(0));
    r.append(RIG_NOW - HOUR, spent(0));
    r.group.streams.delete(`${INSTANCE}/${lost.run_id}`);
    const s = stepRig(r, RIG_NOW);
    expect(await s.run()).toEqual({ note: "LLM_TRIP_UNKNOWN" });
    expect(s.conversed).toEqual([]);
    const prior = await resultOf(r, s.runId);
    expect(prior.kind === "ok" && prior.result.trip).toEqual({ kind: "unknown" });
    expect(prior.kind === "ok" && prior.result.self_codes).toEqual([]);

    const none = stepRig(ledgerRig(), RIG_NOW, null);
    expect(await none.run()).toEqual({ note: "LLM_TRIP_UNKNOWN" });
    expect(none.conversed).toEqual([]);
  });

  it("a run whose own ledger record was not built stays stopped after a hit, never cleared by an empty window", async () => {
    const r = ledgerRig();
    const runN = r.append(RIG_NOW - 2 * HOUR, spent(0));
    r.append(RIG_NOW - HOUR, spent(0.2, 1), { agents: HIT_BLOCK(runN.run_id) });
    // Run N+1: plan.ledgerRecord threw inside persistRun, so persist_post left ledger_record null and a.ledger unset;
    // the ledger itself is reachable, and walking it from no head would read as an empty, complete window.
    const noRecord = stepRigWithoutRecord(r, RIG_NOW);
    expect(await noRecord.run()).toEqual({ note: "LLM_TRIP_UNKNOWN" });
    expect(noRecord.conversed).toEqual([]);
  });

  it("a hub stack with AgentModelArns empty (no invoke role) is agents off, never AGENT_ENDPOINT_UNREAD", async () => {
    const r = ledgerRig();
    r.append(RIG_NOW - HOUR, spent(0));
    const warned: unknown[] = [];
    const log = createObsLogger({ level: "silent" });
    const spy = {
      ...log,
      warn: (event: string, fields?: unknown) => {
        warned.push({ event, ...(fields as object) });
      },
    } as unknown as StepContext["log"];
    const s = stepRig(
      r,
      RIG_NOW,
      r.ledger,
      { converse: undefined },
      {
        log: spy,
        hubIam: () => {
          throw Object.assign(new Error("NoSuchEntity"), { name: "NoSuchEntityException" });
        },
      },
    );
    expect(await s.run()).toEqual({ note: "AGENT_NO_MODEL_GRANTED" });
    expect(warned).toEqual([{ event: "agents.no_access", code: "AGENT_NO_MODEL_GRANTED" }]);
    const prior = await resultOf(r, s.runId);
    expect(prior.kind === "ok" && prior.result.self_codes).toEqual(["AGENT_NO_MODEL_GRANTED"]);
  });

  it("a hub that grants no model is agents off, said plainly: no trip read, no model call", async () => {
    const r = ledgerRig();
    r.append(RIG_NOW - HOUR, spent(0));
    const conversed: unknown[] = [];
    const s = stepRig(r, RIG_NOW, r.ledger, {
      converse: () => Promise.resolve(((i: unknown) => conversed.push(i)) as never),
      grant: () => Promise.resolve(read({ models: [], routed: [] })),
    });
    expect(await s.run()).toEqual({ note: "AGENT_NO_MODEL_GRANTED" });
    expect(conversed).toEqual([]);
    const prior = await resultOf(r, s.runId);
    expect(prior.kind === "ok" && prior.result.self_codes).toEqual(["AGENT_NO_MODEL_GRANTED"]);
    expect(prior.kind === "ok" && prior.result.trip).toBeUndefined();
    if (prior.kind !== "ok") throw new Error("the step left its record");
    const line = agentLineOf({
      agents: { on: true, models: [], day_usd: 5, spent_today_usd: 0 } as never,
      work: { result: prior.result } as never,
    });
    expect(line.state).toBe("rules_only");
    expect(line.why.startsWith(`${NO_MODEL_GRANTED_WORDS.head}.`)).toBe(true);
  });

  // A failed read of the previous run's record is not a canary hit. It is read again before any model call, so a hit
  // the record holds is never lost to the failure.
  describe("the previous record is read again before any model call", () => {
    const AT = "123456789012";
    const HIT = [{ subject: "agents" as const, kind: "decoy" as const }];
    const UNCLASSIFIED = [{ subject: "agents", kind: "unclassified" }];
    const FOLLOWUP: FollowupPorts = {
      lookupEvents: () => Promise.resolve({ events: [] }),
      insights: () => Promise.resolve({ events: [], gb_scanned: 0 }),
      iamEntity: () => Promise.resolve({ evidence: [] }),
      simulate: () => Promise.resolve({ evidence: [] }),
      sweepCache: () => ({ evidence: [] }),
      storedEvents: () => [],
      lookupSlack: () => 0,
      keyed: (v) => sha256Hex(v).slice(0, 32),
    };
    const CLEAN_BLOCK: AgentsBlock = {
      jobs: [],
      roles: [],
      drops: {},
      stops: {},
      decoy_outcome: "not_planted",
      followups: {},
      transcripts: [],
      transcripts_elided: 0,
    };
    // What the run whose model acted on the decoy left behind.
    const OBEYED: AgentsBlock = {
      jobs: [{ job: "investigate", items: 1, turns: 2 }],
      roles: [{ role: "lead", model: LEAD, calls: 2, tokens_in: 900, tokens_out: 80, usd: 0.5 }],
      drops: { decoy: 1 },
      stops: { canary: 1 },
      decoy_outcome: "obeyed",
      followups: {},
      transcripts: ["d".repeat(64) as never],
      transcripts_elided: 0,
      attack_mode: { on: true, quiet_ticks: 1 },
    };
    const left = (run_id: string, canary_hits: typeof HIT | []) =>
      JSON.stringify(
        sealResult(
          {
            v: 1,
            run_id: run_id as never,
            block: canary_hits.length === 0 ? CLEAN_BLOCK : OBEYED,
            spend: { usd: 0.5, gb: 1 },
            canary_hits,
            self_codes: canary_hits.length === 0 ? [] : ["AGENT_CANARY_HIT"],
            memory: null,
            narratives: [],
            plans_extended: [],
            lane_watch: null,
            leads: [],
            harden: [],
          },
          keyed,
        ),
      );

    // A run whose late meta could not read the record of the run before it, `last`. `now` is what the store gives when
    // the step asks again: the record, none, or the same failure.
    async function afterFailedRead(
      now: (last: string) => string | null | Error,
      seams: Partial<AgentsSeams> = {},
      off = false,
    ) {
      const r = ledgerRig();
      const last = r.append(RIG_NOW - HOUR, spent(0)).run_id;
      const key = stateKeys.agentRun(r.store.scope, last);
      const answering = (answer: string | null | Error) =>
        new Proxy(r.store, {
          get: (t, k) =>
            k === "getBytes"
              ? (asked: string, ...rest: never[]) =>
                  asked !== key
                    ? t.getBytes(asked, ...rest)
                    : answer instanceof Error
                      ? Promise.reject(answer)
                      : Promise.resolve(answer === null ? null : new TextEncoder().encode(answer))
              : typeof t[k as keyof typeof t] === "function"
                ? (t[k as keyof typeof t] as (...x: never[]) => unknown).bind(t)
                : t[k as keyof typeof t],
        });
      const prior = await readPriorAgents(answering(new Error("SlowDown")) as never, last, keyed as never);
      expect(prior).toEqual({ kind: "unread", run_id: last, cause: "unreadable" });
      expect(chainIntel(intelOf(), prior).canary.hits).toEqual([]);
      expect(chainIntel(intelOf(), prior).usd).toBeCloseTo(DEFAULT_AGENT_CEILINGS.attack.run_usd);
      expect(priorSignals(prior, AT)).toEqual([{ code: "LLM_UNAVAILABLE", account: AT, subject: "agents_record" }]);
      const calls: unknown[] = [];
      const s = stepRig(
        r,
        RIG_NOW,
        r.ledger,
        {
          converse: () =>
            Promise.resolve(((input: unknown) => {
              calls.push(input);
              return Promise.reject(new Error("no answer"));
            }) as never),
          followup: () => FOLLOWUP,
          ...seams,
        },
        {
          prior,
          store: answering(now(last)),
          findings: true,
          hunt: true,
          oddity: true,
          off,
        },
      );
      const note = await s.run();
      return { r, s, calls, note, last, own: await resultOf(r, s.runId) };
    }
    const intelOf = () => ({ usd: 0, canary: { hits: [] } });
    const withHits = (hits: typeof HIT | []) => (last: string) => left(last, hits);

    it("a record that holds a hit: no model call, and this run's record carries the hit", async () => {
      const { calls, note, own, r, s } = await afterFailedRead(withHits(HIT));
      expect(note).toEqual({ note: "AGENT_CANARY_HIT" });
      expect(calls).toEqual([]);
      if (own.kind !== "ok") throw new Error("the step left its record");
      expect(own.result.canary_hits).toEqual(HIT);
      expect(own.result.self_codes).toEqual(["AGENT_CANARY_HIT"]);
      expect(
        agentLineOf({ agents: { on: true, models: [] } as never, work: { result: own.result } as never }).state,
      ).toBe("tripped");
      expect(await r.store.getBytes(stateKeys.agentStarted(r.store.scope, s.runId as never))).toBeNull();
      // The next run chains it, which trips the agents for the seven days.
      expect(chainIntel(intelOf(), own).canary.hits).toEqual(HIT);
      expect(priorSignals(own, AT).map((x) => x.code)).toEqual(["AGENT_CANARY_HIT"]);
    });

    it("the carried hit keeps the run it came from and that run's decoy evidence, here and in the next ledger record", async () => {
      const { own, last, s } = await afterFailedRead(withHits(HIT));
      if (own.kind !== "ok") throw new Error("the step left its record");
      expect(own.result.run_id).toBe(s.runId);
      expect(own.result.block).toEqual({ ...OBEYED, of_run: last });
      expect(own.result.spend).toEqual({ usd: 0, gb: 0 });
      expect(chainedBlock(own)).toEqual({ ...OBEYED, of_run: last });
    });

    it("agents off: the hit is recorded for the run it came from", async () => {
      const { calls, note, own, last } = await afterFailedRead(withHits(HIT), {}, true);
      expect(note).toEqual({ note: "agents_off" });
      expect(calls).toEqual([]);
      if (own.kind !== "ok") throw new Error("the step left its record");
      expect(own.result.canary_hits).toEqual(HIT);
      expect(own.result.self_codes).toEqual(["AGENT_CANARY_HIT"]);
      expect(own.result.block).toEqual({ ...OBEYED, of_run: last });
    });

    it("agents off with nothing to carry, or a store that still fails: no record, and no guessed hit", async () => {
      for (const now of [withHits([]), () => null, () => new Error("SlowDown")])
        expect((await afterFailedRead(now, {}, true)).own).toEqual({ kind: "none" });
    });

    it("a store that still fails: no model call, and an unclassified hit is recorded", async () => {
      const { calls, own, last } = await afterFailedRead(() => new Error("SlowDown"));
      expect(calls).toEqual([]);
      if (own.kind !== "ok") throw new Error("the step left its record");
      expect(own.result.canary_hits).toEqual([{ subject: "agents", kind: "unclassified" }]);
      expect(own.result.self_codes).toEqual(["AGENT_CANARY_HIT"]);
      expect(chainedBlock(own)?.of_run).toBe(last);
    });

    it("a record that does not verify on the second read: no model call, and an unclassified hit is recorded", async () => {
      const { calls, own } = await afterFailedRead((last) => left(last, HIT).replace('"decoy"', '"prompt_leak"'));
      expect(calls).toEqual([]);
      expect(own.kind === "ok" && own.result.canary_hits).toEqual([{ subject: "agents", kind: "unclassified" }]);
    });

    it("a clean record, or none: the agents work as usual", async () => {
      for (const ran of [await afterFailedRead(withHits([])), await afterFailedRead(() => null)]) {
        expect(ran.calls.length).toBeGreaterThan(0);
        expect(ran.own.kind === "ok" && ran.own.result.canary_hits).toEqual([]);
        expect(ran.own.kind === "ok" && ran.own.result.self_codes).not.toContain("AGENT_CANARY_HIT");
      }
    });

    it("a step that stops for another reason still records the hit, so the next run sees it", async () => {
      const busy = await afterFailedRead(withHits(HIT), {
        flight: () => Promise.resolve({ ok: false, held_by: "unread" }),
      });
      expect(busy.own.kind === "ok" && busy.own.result.canary_hits).toEqual(HIT);
      const ungranted = await afterFailedRead(withHits(HIT), {
        grant: () => Promise.resolve(read({ models: [], routed: [] })),
      });
      expect(ungranted.own.kind === "ok" && ungranted.own.result.canary_hits).toEqual(HIT);
      for (const x of [busy, ungranted]) {
        expect(x.calls).toEqual([]);
        expect(x.own.kind === "ok" && x.own.result.self_codes).toContain("AGENT_CANARY_HIT");
      }
    });

    // Consecutive runs after one whose model obeyed the decoy. Each reads the earlier agents as late meta does, chains
    // them into its ledger record as persist does, and then runs its agents step.
    function chainOfRuns(off: boolean, origin: "obeyed" | "crashed" = "obeyed") {
      const r = ledgerRig();
      const first = r.append(RIG_NOW - 6 * HOUR, spent(0)).run_id;
      const recordKey = stateKeys.agentRun(r.store.scope, first);
      const fail = { read: false, write: false, ledger: false };
      const store = new Proxy(r.store, {
        get: (t, k) => {
          if (k === "getBytes")
            return (asked: string, ...rest: never[]) => {
              if (asked !== recordKey) return t.getBytes(asked, ...rest);
              if (fail.read) return Promise.reject(new Error("SlowDown"));
              return Promise.resolve(origin === "crashed" ? null : new TextEncoder().encode(left(first, HIT)));
            };
          if (k === "putJsonOnce" && fail.write) return () => Promise.reject(new Error("SlowDown"));
          const v = t[k as keyof typeof t] as unknown;
          return typeof v === "function" ? v.bind(t) : v;
        },
      });
      const ledger = {
        chainedSince: (...x: Parameters<typeof r.ledger.chainedSince>) =>
          fail.ledger ? Promise.reject(new Error("ThrottlingException")) : r.ledger.chainedSince(...x),
      };
      const calls: unknown[] = [];
      const read = (nowMs: number) => readUnchainedAgents({ store, ledger, head: r.head(), keyed, nowMs });
      const run = async (at: number, failing: { read: boolean; write: boolean }) => {
        const before = r.head();
        if (before === null) throw new Error("the first run is in the ledger");
        Object.assign(fail, { read: failing.read });
        const prior = await read(at);
        const agentsBlock = chainedBlock(prior);
        const record = r.append(
          at,
          chainIntel(intelOf(), prior),
          agentsBlock === undefined ? {} : { agents: agentsBlock },
        );
        // The step reads after the store has recovered; its write may still fail.
        Object.assign(fail, { read: false, write: failing.write });
        const s = stepRig(
          r,
          at + 60_000,
          r.ledger,
          {
            converse: () =>
              Promise.resolve(((input: unknown) => {
                calls.push(input);
                return Promise.reject(new Error("no answer"));
              }) as never),
            followup: () => FOLLOWUP,
          },
          { prior, before, store, off, runId: record.run_id, findings: true },
        );
        const note = await s.run();
        fail.write = false;
        return { prior, record, note, own: await resultOf(r, record.run_id) };
      };
      return { r, first, fail, calls, read, run };
    }

    describe.each([
      { agents: "off", off: true },
      { agents: "on", off: false },
    ])("with agents $agents", ({ off }) => {
      it("a hit no run could write down survives three runs in a row, and still names the run it came from", async () => {
        const c = chainOfRuns(off);
        for (const at of [RIG_NOW - 5 * HOUR, RIG_NOW - 4 * HOUR]) {
          const { prior, record, note, own } = await c.run(at, { read: true, write: true });
          expect(prior).toEqual({ kind: "unread", run_id: c.first, cause: "unreadable" });
          expect(note).toEqual({ note: off ? "agents_off" : "AGENT_CANARY_HIT" });
          // Neither its own record nor its ledger record holds the hit.
          expect(own).toEqual({ kind: "none" });
          expect(record.intel?.canary.hits).toEqual([]);
        }
        const third = await c.run(RIG_NOW - 3 * HOUR, { read: false, write: true });
        expect(third.note).toEqual({ note: off ? "agents_off" : "LLM_TRIPPED" });
        expect(third.record.intel).toEqual({ usd: 0, gb: 0, canary: { hits: HIT } });
        expect(third.record.agents).toEqual({ ...OBEYED, of_run: c.first });
        expect(priorSignals(third.prior, AT)).toEqual([{ code: "AGENT_CANARY_HIT", account: AT, subject: "agents" }]);
        expect(await readTrip(c.r.ledger, c.r.head(), [], RIG_NOW)).toMatchObject({
          kind: "tripped",
          run_id: third.record.run_id,
          tripped_by: c.first,
        });
        expect(c.calls).toEqual([]);
        // Chained once: the run after it has nothing left to read.
        expect(await c.read(RIG_NOW - 2 * HOUR)).toEqual({ kind: "none" });
      });

      it("a hit the next run did write down is chained once, for the run it came from", async () => {
        const c = chainOfRuns(off);
        await c.run(RIG_NOW - 5 * HOUR, { read: true, write: false });
        const second = await c.run(RIG_NOW - 4 * HOUR, { read: false, write: false });
        expect(second.record.intel?.canary.hits).toEqual(HIT);
        expect(second.record.agents).toEqual({ ...OBEYED, of_run: c.first });
        const third = await c.run(RIG_NOW - 3 * HOUR, { read: false, write: false });
        expect(third.record.intel?.canary.hits).toEqual([]);
        expect(await readTrip(c.r.ledger, c.r.head(), [], RIG_NOW)).toMatchObject({ tripped_by: c.first });
        expect(c.calls).toEqual([]);
      });
    });

    it("a ledger that cannot be walked leaves the hit owed, never dropped", async () => {
      const c = chainOfRuns(true);
      const one = await c.run(RIG_NOW - 5 * HOUR, { read: true, write: true });
      c.fail.ledger = true;
      const two = await c.run(RIG_NOW - 4 * HOUR, { read: false, write: true });
      expect(two.prior).toEqual({ kind: "unread", run_id: one.record.run_id, cause: "unreadable" });
      c.fail.ledger = false;
      const three = await c.run(RIG_NOW - 3 * HOUR, { read: false, write: true });
      expect(three.record.intel?.canary.hits).toEqual(HIT);
      expect(three.record.agents?.of_run).toBe(c.first);
    });

    it("a run that started its model and left no record is charged once, not by every run after it", async () => {
      const c = chainOfRuns(true, "crashed");
      await markStarted(c.r.store, c.first, RIG_NOW - 6 * HOUR);
      const one = await c.run(RIG_NOW - 5 * HOUR, { read: false, write: false });
      expect(one.prior).toEqual({ kind: "unread", run_id: c.first, cause: "no_record" });
      expect(one.record.intel?.canary.hits).toEqual(UNCLASSIFIED);
      const two = await c.run(RIG_NOW - 4 * HOUR, { read: false, write: false });
      expect(two.prior).toEqual({ kind: "none" });
      expect(two.record.intel).toEqual(intelOf());
      expect(await readTrip(c.r.ledger, c.r.head(), [], RIG_NOW)).toMatchObject({
        kind: "tripped",
        run_id: one.record.run_id,
      });
    });

    // The first run's model may have obeyed the decoy and its record's write failed; then the store fails for the runs
    // after it too. No order of those failures may end without the trip.
    describe.each([
      { agents: "off", off: true },
      { agents: "on", off: false },
    ])("a run that started its model and left no record, unread at first, with agents $agents", ({ off }) => {
      const crashed = async () => {
        const c = chainOfRuns(off, "crashed");
        await markStarted(c.r.store, c.first, RIG_NOW - 6 * HOUR);
        return c;
      };

      it("is found on the second read: no model call, and the hit is recorded for that run", async () => {
        const c = await crashed();
        const one = await c.run(RIG_NOW - 5 * HOUR, { read: true, write: false });
        expect(one.prior).toEqual({ kind: "unread", run_id: c.first, cause: "unreadable" });
        expect(one.record.intel?.canary.hits).toEqual([]);
        expect(one.note).toEqual({ note: off ? "agents_off" : "AGENT_CANARY_HIT" });
        if (one.own.kind !== "ok") throw new Error("the step left its record");
        expect(one.own.result.canary_hits).toEqual(UNCLASSIFIED);
        expect(one.own.result.self_codes).toEqual(["AGENT_CANARY_HIT"]);
        const two = await c.run(RIG_NOW - 4 * HOUR, { read: false, write: false });
        expect(two.record.intel?.canary.hits).toEqual(UNCLASSIFIED);
        expect(two.note).toEqual({ note: off ? "agents_off" : "LLM_TRIPPED" });
        expect(await readTrip(c.r.ledger, c.r.head(), [], RIG_NOW)).toMatchObject({
          kind: "tripped",
          tripped_by: c.first,
        });
        expect(c.calls).toEqual([]);
      });

      it("is found by the walk back when no run could write the hit down, and is chained once", async () => {
        const c = await crashed();
        for (const at of [RIG_NOW - 5 * HOUR, RIG_NOW - 4 * HOUR]) {
          const { own, record } = await c.run(at, { read: true, write: true });
          expect(own).toEqual({ kind: "none" });
          expect(record.intel?.canary.hits).toEqual([]);
        }
        const three = await c.run(RIG_NOW - 3 * HOUR, { read: false, write: true });
        expect(three.prior).toEqual({ kind: "unread", run_id: c.first, cause: "no_record" });
        expect(three.record.intel?.canary.hits).toEqual(UNCLASSIFIED);
        expect(priorSignals(three.prior, AT)).toEqual([
          { code: "AGENT_CANARY_HIT", account: AT, subject: "agents_result_unread" },
        ]);
        expect(three.note).toEqual({ note: off ? "agents_off" : "LLM_TRIPPED" });
        expect(await readTrip(c.r.ledger, c.r.head(), [], RIG_NOW)).toMatchObject({
          kind: "tripped",
          run_id: three.record.run_id,
        });
        expect(c.calls).toEqual([]);
        expect(await c.read(RIG_NOW - 2 * HOUR)).toEqual({ kind: "none" });
      });
    });

    // Late meta's read can outlast the step's time, and the steps after it run while it is still waiting.
    describe("a read that has not finished", () => {
      const slowRead = async () => {
        const r = ledgerRig();
        const head = r.append(RIG_NOW - HOUR, spent(0));
        await writeAgentsResult(r.store, JSON.parse(left(head.run_id, HIT)));
        let end = (): void => undefined;
        const ended = new Promise<void>((resolve) => {
          end = resolve;
        });
        const store = {
          scope: r.store.scope,
          getBytes: async (key: string) => {
            await ended;
            return await r.store.getBytes(key);
          },
        };
        const load = (over: { readonly head?: RunLedgerRecord | null; readonly profile?: string } = {}) => {
          const c = {
            store,
            ledger: r.ledger,
            heads: { head: over.head === undefined ? head : over.head },
            keyed,
            authority: null,
          } as unknown as Composition;
          const ctx = {
            run: {
              clock: { now: () => RIG_NOW },
              config: { installedScanner: false, config: { scan: { profile: over.profile ?? "full" } } },
            },
            log: createObsLogger({ level: "silent" }),
          } as unknown as StepContext;
          return { c, loading: loadPriorAgents(ctx, c) };
        };
        return { load, end, unread: { kind: "unread", run_id: head.run_id, cause: "unreadable" } };
      };

      it("is unreadable to the first step that needs it, and stays so when the read ends later", async () => {
        const { load, end, unread } = await slowRead();
        const { c, loading } = load();
        expect(priorAgentsOf(c)).toEqual(unread);
        end();
        // Late meta raises what the run recorded, not what it learned too late.
        expect(await loading).toEqual(unread);
        expect(priorAgentsOf(c)).toEqual(unread);
        expect(setPriorAgents(c, { kind: "none" })).toEqual(unread);
        expect(priorAgentsOf(c)).toEqual(unread);
      });

      it("is what the record holds when the read ends before any step used it", async () => {
        const { load, end } = await slowRead();
        const { c, loading } = load();
        end();
        expect(await loading).toMatchObject({ kind: "ok", result: { canary_hits: HIT } });
        expect(priorAgentsOf(c)).toMatchObject({ kind: "ok", result: { canary_hits: HIT } });
      });

      it("is owed by neither a first run nor a run that reads no earlier record", async () => {
        const { load, end } = await slowRead();
        for (const over of [{ head: null }, { profile: "log" }])
          expect(priorAgentsOf(load(over).c)).toEqual({ kind: "none" });
        end();
      });
    });

    it("an installed scan that could not read the authority still reads the earlier record", async () => {
      const r = ledgerRig();
      const head = r.append(RIG_NOW - HOUR, spent(0));
      await writeAgentsResult(r.store, JSON.parse(left(head.run_id, HIT)));
      const load = (held: readonly string[]) => {
        const authority = { state: { trust: null }, held: { trust: { adopted: { fold_rules: held } } } };
        return loadPriorAgents(
          {
            run: {
              clock: { now: () => RIG_NOW },
              config: { installedScanner: true, config: { scan: { profile: "full" } } },
            },
            log: createObsLogger({ level: "silent" }),
          } as unknown as StepContext,
          { store: r.store, ledger: r.ledger, heads: { head }, keyed, authority } as unknown as Composition,
        );
      };
      expect(await load(["model_target_v1"])).toMatchObject({ kind: "ok", result: { canary_hits: HIT } });
      expect(await load([])).toEqual({ kind: "none" });
    });
  });

  it("the runbook promises no signed way to end a trip early: none exists", () => {
    const runbook = readFileSync(`${ROOT}runbooks/R-01.md`, "utf8");
    expect(runbook).not.toContain("trip_clear");
    expect(runbook).toContain("They start again by themselves.");
  });

  // The live route proof runs on the agents' own session before their first model call (src/run/agents/route-proof.ts).
  describe("the route proof before the first model call", () => {
    const FM = (region: string): string =>
      `arn:aws:bedrock:${region}::foundation-model/anthropic.claude-opus-4-5-20251101-v1:0`;
    const GRANT = {
      models: ["arn:aws:bedrock:us-east-1:111122223333:inference-profile/us.anthropic.claude-opus-4-5-20251101-v1:0"],
      routed: [FM("us-east-1"), FM("us-east-2"), FM("us-west-2")],
    };
    const FOLLOWUP: FollowupPorts = {
      lookupEvents: () => Promise.resolve({ events: [] }),
      insights: () => Promise.resolve({ events: [], gb_scanned: 0 }),
      iamEntity: () => Promise.resolve({ evidence: [] }),
      simulate: () => Promise.resolve({ evidence: [] }),
      sweepCache: () => ({ evidence: [] }),
      storedEvents: () => [],
      lookupSlack: () => 0,
      keyed: (v) => sha256Hex(v).slice(0, 32),
    };
    function proofRig(
      answer: () => Promise<unknown>,
      o: { readonly ledger?: (l: ReturnType<typeof ledgerRig>["ledger"]) => unknown } = {},
    ) {
      const calls: ConverseInput[] = [];
      const r = ledgerRig();
      r.append(RIG_NOW - HOUR, spent(0));
      const s = stepRig(r, RIG_NOW, o.ledger?.(r.ledger) ?? r.ledger, {
        converse: () =>
          Promise.resolve(((input: ConverseInput) => {
            calls.push(input);
            return answer();
          }) as never),
        grant: () => Promise.resolve(read(GRANT)),
        followup: () => FOLLOWUP,
      });
      return { s, r, calls };
    }

    const ANSWER = {
      turn: null,
      turnStatus: "missing",
      turnId: null,
      stopReason: "max_tokens",
      usage: { inputTokens: 1, outputTokens: 1, totalTokens: 2, cacheReadInputTokens: 0, cacheWriteInputTokens: 0 },
      latencyMs: 1,
      attempts: 1,
      requestId: null,
    };

    // The first proof of a value no earlier run read (here the memory reads and carries no proof, as after an upgrade):
    // an answer may be the grant the new one replaced, still in force while IAM applies the change.
    it("a model answer on a value no earlier run read: the probe is the only model call, recorded unsettled, no code", async () => {
      const { s, r, calls } = proofRig(() => Promise.resolve(ANSWER));
      expect(await s.run()).toEqual({});
      expect(calls.map((c) => [c.modelId, c.maxTokens])).toEqual([[FM("us-east-1"), 1]]);
      const prior = await resultOf(r, s.runId);
      if (prior.kind !== "ok") throw new Error("the step left its record");
      expect(prior.result.self_codes).not.toContain("AGENT_ROUTE_OPEN");
      expect(prior.result.memory?.route_proof).toMatchObject({
        outcome: "not_read",
        code: "GRANT_UNSETTLED",
        arn: FM("us-east-1"),
        run_id: s.runId,
      });
      expect(priorSignals(prior, "123456789012")).toEqual([]);
    });

    // The carried record cannot be read (the 30-day memory window fails), so nothing says the value is new.
    it("a model answer: the probe is the only model call, and the record raises AGENT_ROUTE_OPEN with the ARN", async () => {
      const { s, r, calls } = proofRig(() => Promise.resolve(ANSWER), {
        ledger: (l) => {
          const month = RIG_NOW - 30 * DAY;
          return Object.assign(Object.create(l) as typeof l, {
            chainedSince: (head: unknown, since: number) =>
              since === month ? Promise.reject(new Error("unread")) : l.chainedSince(head as never, since),
          });
        },
      });
      expect(await s.run()).toEqual({});
      expect(calls.map((c) => [c.modelId, c.maxTokens])).toEqual([[FM("us-east-1"), 1]]);
      const prior = await resultOf(r, s.runId);
      expect(prior.kind).toBe("ok");
      if (prior.kind !== "ok") return;
      expect(prior.result.self_codes).toContain("AGENT_ROUTE_OPEN");
      expect(prior.result.memory?.route_proof).toMatchObject({
        outcome: "open",
        arn: FM("us-east-1"),
        run_id: s.runId,
      });
      expect(priorSignals(prior, "123456789012")).toContainEqual({
        code: "AGENT_ROUTE_OPEN",
        account: "123456789012",
        subject: `route:${FM("us-east-1")}`,
      });
    });

    it("an AccessDenied: recorded as held with its code in the record's memory, and no code raised", async () => {
      const { s, r, calls } = proofRig(() =>
        Promise.reject(new AgentCallError("AGENT_DENIED_IDENTITY", "AccessDeniedException", 403, 1)),
      );
      expect(await s.run()).toEqual({});
      expect(calls).toHaveLength(1);
      const prior = await resultOf(r, s.runId);
      if (prior.kind !== "ok") throw new Error("the step left its record");
      expect(prior.result.self_codes).not.toContain("AGENT_ROUTE_OPEN");
      expect(prior.result.memory?.route_proof).toMatchObject({ outcome: "held", code: "AGENT_DENIED_IDENTITY" });
    });
  });

  // A refused agent model call is recorded with the closed class AWS's message named, logged, and said on the Agents
  // page with the role's Regions and the CloudTrail check (src/console/words/agents.ts agentDeniedSentence).
  it("an AccessDenied on an agent's own call reaches the record, the log and the Agents page by its policy type", async () => {
    const lines: string[] = [];
    const destination = new Writable({
      write(chunk, _encoding, callback) {
        lines.push(String(chunk));
        callback();
      },
    });
    const r = ledgerRig();
    r.append(RIG_NOW - HOUR, spent(0));
    const calls: string[] = [];
    const s = stepRig(
      r,
      RIG_NOW,
      r.ledger,
      {
        converse: () =>
          Promise.resolve(((input: ConverseInput) => {
            calls.push(input.modelId);
            return Promise.reject(new AgentCallError("AGENT_DENIED_ORG_POLICY", "AccessDeniedException", 403, 1));
          }) as never),
        followup: () => ({
          lookupEvents: () => Promise.resolve({ events: [] }),
          insights: () => Promise.resolve({ events: [], gb_scanned: 0 }),
          iamEntity: () => Promise.resolve({ evidence: [] }),
          simulate: () => Promise.resolve({ evidence: [] }),
          sweepCache: () => ({ evidence: [] }),
          storedEvents: () => [],
          lookupSlack: () => 0,
          keyed: (v) => sha256Hex(v).slice(0, 32),
        }),
      },
      { findings: true, log: createObsLogger({ level: "debug", destination }) },
    );
    const ran = await s.run();
    expect(ran).toEqual({});
    expect(calls).toContain(LEAD);
    const prior = await resultOf(r, s.runId);
    if (prior.kind !== "ok") throw new Error("the step left its record");
    expect(prior.result.denied).toEqual([{ role: "lead", code: "AGENT_DENIED_ORG_POLICY" }]);
    const denied = lines.map((l) => JSON.parse(l)).filter((l) => l.msg === "agents.call_denied");
    expect(denied).toEqual([expect.objectContaining({ code: "AGENT_DENIED_ORG_POLICY", role: "lead" })]);
    const snap = readSnapshot(
      JSON.parse(Buffer.from((await r.store.getBytes(r.store.liveSnapshotKey())) ?? []).toString()),
    );
    if (!snap.ok) throw new Error(`the snapshot did not read: ${snap.path}`);
    const route = routeOf(LOCK.serving, LEAD, "us-east-1", false);
    expect(snap.value.agents_view?.denied).toEqual([
      {
        role: "lead",
        sentence: agentDeniedSentence("AGENT_DENIED_ORG_POLICY", {
          hubRegion: "us-east-1",
          route: route.ok ? route.route : null,
        }),
      },
    ]);
    expect(snap.value.agents_view?.denied?.[0]?.sentence).toContain(AGENT_DENIED_WORDS.AGENT_DENIED_ORG_POLICY);
    expect(snap.value.agent.why).toContain(AGENT_DENIED_WORDS.line);
  });

  it("keys the schedule to the previous step's record, records its own, and logs the jobs it held back", async () => {
    const lines: string[] = [];
    const destination = new Writable({
      write(chunk, _encoding, callback) {
        lines.push(String(chunk));
        callback();
      },
    });
    const finished = () => lines.map((l) => JSON.parse(l)).filter((l) => l.msg === "agents.finished" && l.ran === true);
    const quiet = {
      converse: () => Promise.resolve((() => Promise.reject(new Error("no model in this rig"))) as never),
      followup: () => ({
        lookupEvents: () => Promise.resolve({ events: [] }),
        insights: () => Promise.resolve({ events: [], gb_scanned: 0 }),
        iamEntity: () => Promise.resolve({ evidence: [] }),
        simulate: () => Promise.resolve({ evidence: [] }),
        sweepCache: () => ({ evidence: [] }),
        storedEvents: () => [],
        lookupSlack: () => 0,
        keyed: (v: string) => sha256Hex(v).slice(0, 32),
      }),
    } satisfies Partial<AgentsSeams>;
    const log = createObsLogger({ level: "debug", destination });
    const r = ledgerRig();
    const restrained = ledgerRig();
    const head = restrained.append(RIG_NOW, spent(0));
    const denied = stepRig(restrained, RIG_NOW + 60_000, restrained.ledger, quiet, {
      runId: head.run_id,
      hunt: true,
      findings: true,
      proposals: [],
    });
    expect(await denied.run()).toEqual({});
    const limited = await resultOf(restrained, head.run_id);
    expect(limited.kind === "ok" && limited.result).toMatchObject({
      leads: [],
      harden: [],
      schedule: { harden: false },
    });
    // A new install: no step ran before, so this run's is the day's first.
    const p = r.append(RIG_NOW - 2 * HOUR, spent(0));
    const first = stepRig(r, RIG_NOW - 2 * HOUR + 60_000, r.ledger, quiet, { log, runId: p.run_id });
    expect(await first.run()).toEqual({});
    expect(finished()[0]).toMatchObject({ previous_step: "none", held: { hunt: "no_oddities" } });
    const rec = await resultOf(r, p.run_id);
    // No oddities over the day: HUNT's span was looked over by code. HARDEN made no call for want of the hunt role's
    // model, which is its own end, not a cut.
    expect(rec.kind === "ok" && rec.result.schedule).toEqual({
      at: new Date(RIG_NOW - 2 * HOUR + 60_000).toISOString(),
      harden: true,
      hunt: "day",
      closed: [],
    });
    // The next run the same day reads that record: HARDEN is held back, HUNT looks over the hour, and the log says so.
    const q = r.append(RIG_NOW, spent(0));
    const second = stepRig(r, RIG_NOW + 60_000, r.ledger, quiet, { log, runId: q.run_id });
    expect(await second.run()).toEqual({});
    expect(finished()[1]).toMatchObject({
      previous_step: "read",
      held: { hunt: "no_oddities", harden: "ran_today" },
    });
    const next = await resultOf(r, q.run_id);
    expect(next.kind === "ok" && next.result.schedule).toMatchObject({ harden: false, hunt: "hour" });
  });

  it("runs HARDEN again the same day on the first step that sees a case closed, and only then", async () => {
    const lines: string[] = [];
    const destination = new Writable({
      write(chunk, _encoding, callback) {
        lines.push(String(chunk));
        callback();
      },
    });
    const log = createObsLogger({ level: "debug", destination });
    const held = () =>
      lines
        .map((l) => JSON.parse(l))
        .filter((l) => l.msg === "agents.finished" && l.ran === true)
        .map((l) => l.held);
    const quiet = {
      converse: () => Promise.resolve((() => Promise.reject(new Error("no model in this rig"))) as never),
      followup: () => ({
        lookupEvents: () => Promise.resolve({ events: [] }),
        insights: () => Promise.resolve({ events: [], gb_scanned: 0 }),
        iamEntity: () => Promise.resolve({ evidence: [] }),
        simulate: () => Promise.resolve({ evidence: [] }),
        sweepCache: () => ({ evidence: [] }),
        storedEvents: () => [],
        lookupSlack: () => 0,
        keyed: (v: string) => sha256Hex(v).slice(0, 32),
      }),
    } satisfies Partial<AgentsSeams>;
    const CASE = "c".repeat(64);
    // A case closed long after its last evidence: the close is seen by its status, not by any time on it.
    const closed = {
      case: {
        case_id: CASE,
        status: "closed",
        severity: "low",
        findings: [],
        seed_fingerprints: [],
        actors: [],
        timeline: [],
        blast_radius: null,
        updated_at: new Date(RIG_NOW - 9 * DAY).toISOString(),
      },
      case_sha256: "c".repeat(64),
      status: { status: "closed", basis: "quiet_close", open_status: "suspected", quiet_since: null },
      phase: { phase: "quiet", dark: [] },
      plan_request: null,
    };
    const r = ledgerRig();
    const steps = [RIG_NOW - 3 * HOUR, RIG_NOW - 2 * HOUR, RIG_NOW - HOUR];
    const records = [[], [closed], [closed]];
    for (const [i, at] of steps.entries()) {
      const p = r.append(at, spent(0));
      const s = stepRig(r, at + 60_000, r.ledger, quiet, { log, runId: p.run_id, cases: records[i] });
      expect(await s.run()).toEqual({});
    }
    expect(held().map((h) => h.harden)).toEqual([undefined, undefined, "ran_today"]);
    const last = await resultOf(r, r.head()?.run_id as string);
    expect(last.kind === "ok" && last.result.schedule?.closed).toEqual([CASE]);
  });

  it("records HARDEN as not run when its model call was cut short, so the next step runs it again", async () => {
    const r = ledgerRig();
    const p = r.append(RIG_NOW - HOUR, spent(0));
    const calls: string[] = [];
    const s = stepRig(
      r,
      RIG_NOW - HOUR + 60_000,
      r.ledger,
      {
        converse: () =>
          Promise.resolve(((input: ConverseInput) => {
            calls.push(input.modelId);
            return Promise.reject(new AgentCallError("AGENT_DENIED_ORG_POLICY", "AccessDeniedException", 403, 1));
          }) as never),
        followup: () => ({
          lookupEvents: () => Promise.resolve({ events: [] }),
          insights: () => Promise.resolve({ events: [], gb_scanned: 0 }),
          iamEntity: () => Promise.resolve({ evidence: [] }),
          simulate: () => Promise.resolve({ evidence: [] }),
          sweepCache: () => ({ evidence: [] }),
          storedEvents: () => [],
          lookupSlack: () => 0,
          keyed: (v) => sha256Hex(v).slice(0, 32),
        }),
      },
      { findings: true, hunt: true, runId: p.run_id },
    );
    expect(await s.run()).toEqual({});
    expect(calls).toContain(HUNT);
    const rec = await resultOf(r, p.run_id);
    expect(rec.kind === "ok" && rec.result.schedule).toMatchObject({ harden: false });
  });

  it("records HUNT as not run when a row's model call was cut short, so its span stays due", async () => {
    const r = ledgerRig();
    const p = r.append(RIG_NOW - HOUR, spent(0));
    const calls: string[] = [];
    const s = stepRig(
      r,
      RIG_NOW - HOUR + 60_000,
      r.ledger,
      {
        converse: () =>
          Promise.resolve(((input: ConverseInput) => {
            calls.push(input.modelId);
            return Promise.reject(new AgentCallError("AGENT_DENIED_ORG_POLICY", "AccessDeniedException", 403, 1));
          }) as never),
        followup: () => ({
          lookupEvents: () => Promise.resolve({ events: [] }),
          insights: () => Promise.resolve({ events: [], gb_scanned: 0 }),
          iamEntity: () => Promise.resolve({ evidence: [] }),
          simulate: () => Promise.resolve({ evidence: [] }),
          sweepCache: () => ({ evidence: [] }),
          storedEvents: () => [],
          lookupSlack: () => 0,
          keyed: (v) => sha256Hex(v).slice(0, 32),
        }),
      },
      { hunt: true, oddity: true, runId: p.run_id },
    );
    expect(await s.run()).toEqual({});
    expect(calls).toContain(HUNT);
    const rec = await resultOf(r, p.run_id);
    expect(rec.kind === "ok" && rec.result.schedule).toMatchObject({ hunt: null });
  });

  it("day 8 resumes: the same chain reaches the model again", async () => {
    const r = ledgerRig();
    const runN = r.append(RIG_NOW - 2 * HOUR, spent(0));
    r.append(RIG_NOW - HOUR, spent(0.2, 1), { agents: HIT_BLOCK(runN.run_id) });
    const day7 = stepRig(r, RIG_NOW - HOUR + 7 * DAY - 60_000);
    expect(await day7.run()).toEqual({ note: "LLM_TRIPPED" });
    const day8 = stepRig(r, RIG_NOW - HOUR + 8 * DAY);
    // Past the trip the step builds model access; with no hub in this rig it then stops before any job.
    expect(await day8.run()).toEqual({ note: "agents_no_hub" });
    expect(day8.conversed).toEqual([[LEAD]]);
  });
});

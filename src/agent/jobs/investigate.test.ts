import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { ConverseReply } from "../../awslite/svc/bedrock-runtime.js";
import type { ExactTarget } from "../../defend/case-input.js";
import { type ActorId, type ActorKind, actorIdOf } from "../../intel/actor.js";
import { buildCase } from "../../intel/casefile.js";
import { buildCaseSeeds, type CaseSeed } from "../../intel/cases.js";
import { type Claim, type CodeClaim, checkCodeClaim } from "../../intel/claims.js";
import { buildPlanRequest } from "../../intel/planreq.js";
import type { CodeStatement } from "../../intel/status.js";
import { buildEvidenceStore, type EvidenceStoreInput } from "../../intel/store.js";
import { makeCanaries } from "../../llm/canary.js";
import { loadNarrativeLexicon } from "../../llm/narrative-lexicon.js";
import type { ProjectionTable } from "../../llm/project.js";
import { agentSystemText } from "../../llm/prompts.js";
import { parseModelPrices } from "../../llm/spend.js";
import { callIdOf } from "../../model/__fixtures__/call-id.js";
import { ACCOUNT, event, finding, RUN_ID } from "../../model/__fixtures__/samples.js";
import { carryCodeOnly } from "../../model/agent-memory.js";
import { DEFAULT_AGENT_CEILINGS, ModelsLock } from "../../model/config.js";
import type { EventRecord } from "../../model/event.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import { AgentsBlock } from "../../model/ledger.js";
import type { FindingId, KeyedHash, Sev } from "../../model/primitives.js";
import type { TokHandle } from "../../quarantine/types.js";
import { keyTarget, roleTarget, userTarget } from "../../verifier/testing/case-input.js";
import {
  ATTACK_MODE_OFF,
  type AttackCase,
  type AttackModeState,
  laneWatch,
  nextAttackMode,
  previousAttackMode,
} from "../attack-mode.js";
import { AgentBudget } from "../ceilings.js";
import { AgentRun } from "../runtime.js";
import {
  CasePortRouter,
  type CaseToolPorts,
  codeOnlyCase,
  codeOnlyIds,
  codeOnlyPriorOf,
  INVESTIGATE_CASES_MAX,
  type InvestigateCandidate,
  type InvestigateDeps,
  investigateCase,
  type SelectInput,
  selectInvestigations,
} from "./investigate.js";

// acceptance: the bar and its ranking, code-only triggers, attack mode on any active_attack and off after 2
// quiet ticks, its ceilings, roles, lane watch and targeted urgency, and a look that can only add plan steps through
// checker-confirmed statements and the code map.

const ROOT = fileURLToPath(new URL("../../..", import.meta.url));
const LOCK = ModelsLock.parse(JSON.parse(readFileSync(`${ROOT}models.lock`, "utf8")));
const PRICES = parseModelPrices(readFileSync(`${ROOT}data/model-prices.json`, "utf8"));
const NOW = Date.parse("2026-09-08T09:20:00.000Z");
const CANARIES = makeCanaries(new Uint8Array(32).fill(9));
const LEAD = callIdOf(LOCK, "lead");
const HUNT = callIdOf(LOCK, "hunt");

// ---------------------------------------------------------------------------------------------------------------------
// The world: a key minted by user-7 for user-8, then user-8's key used; an assumed role that cut an alarm.

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
const h = (c: string): KeyedHash => c.repeat(32) as KeyedHash;
const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();
const U7 = h("1");
const U8 = h("2");
const RS = h("4");
const K7 = h("5");
const K8 = h("6");
const K_S = h("7");
const IP = h("9");
const R_OPS = h("a");

function ev(n: number, min: number, over: Partial<EventRecord>, principal: Partial<EventRecord["principal"]>) {
  const base = event();
  return JSON.parse(
    JSON.stringify({
      ...base,
      tid: tid(n),
      time: T(min),
      request: {},
      response_ref: undefined,
      resources: [],
      src: { ip_class: "tor_exit", ip_h: IP },
      ...over,
      principal: { ...base.principal, ...principal },
    }),
  ) as EventRecord;
}
const as7 = { arn_h: U7, handle: "user-7", access_key_h: K7 };
const as8 = { arn_h: U8, handle: "user-8", access_key_h: K8 };
const asOps = {
  arn_h: RS,
  handle: "user-10",
  type: "AssumedRole" as const,
  access_key_h: K_S,
  session_issuer_h: R_OPS,
  session_issuer_type: "Role" as const,
};
const E = {
  mint: ev(
    1,
    0,
    {
      event_name: "CreateAccessKey",
      response_ref: { access_key_h: K8 },
      resources: [{ type: "AWS::IAM::User", arn_h: U8, handle: "res-2" }],
    },
    as7,
  ),
  use8: ev(2, 5, { event_name: "ListUsers", read_only: true }, as8),
  assume: ev(
    3,
    10,
    { event_source: "sts.amazonaws.com", event_name: "AssumeRole", response_ref: { access_key_h: K_S } },
    as8,
  ),
  cut: ev(4, 180, { event_source: "guardduty.amazonaws.com", event_name: "DeleteDetector" }, asOps),
};
function fnd(n: number, rule: string, tids: string[], at: string, facts: Finding["facts"] = {}): Finding {
  const fingerprint = fingerprintFor(rule as Finding["rule_id"], 1, [`pr-${n}`]);
  return {
    ...finding(),
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule as Finding["rule_id"],
    first_seen: at,
    last_seen: at,
    evidence: tids.map((ref) => ({ ref, fields: ["event_name"], ahash_at_eval: "a".repeat(64) })),
    facts,
  } as Finding;
}
const FINDINGS = [
  fnd(1, "V-004", [E.mint.tid], T(0)),
  fnd(2, "V-024", [E.assume.tid, E.cut.tid], T(180), { check: "ALERT_CUT_EVENT" }),
];
const STORE = buildEvidenceStore({
  run_id: RUN_ID,
  profile: "full",
  aws_now: T(200),
  horizon: T(190),
  evidence: [],
  events: Object.values(E),
  findings: FINDINGS,
  history: { baseline: [], resolved: [] },
  aggregates: null,
  coverage: {
    receipts: [],
    controls: [],
    regions_by_account: { [ACCOUNT]: ["us-east-1"] },
    clusters: [],
    activity: [{ account: ACCOUNT, region: "us-east-1", read_from: T(-48 * 60), read_events: true, swept_keys_h: [] }],
  },
} as EvidenceStoreInput);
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
// ---------------------------------------------------------------------------------------------------------------------
// Synthetic candidates for the bar and ranking.

let n = 0;
function cand(over: {
  status?: InvestigateCandidate["record"]["case"]["status"];
  severity?: Sev;
  trigger?: CaseSeed["trigger"];
  self?: boolean;
  jewel?: boolean;
  growing?: boolean;
  depth?: number;
  updated?: string;
  findings?: FindingId[];
  merged?: string[];
  keys?: string[];
  mints?: number;
}): InvestigateCandidate {
  n += 1;
  const caseId = `${String(n).padStart(2, "0")}`.repeat(32);
  const trigger = over.trigger ?? "new_finding";
  const seed: CaseSeed = {
    ...SEED,
    case_id: caseId,
    trigger,
    self: over.self ?? false,
    planner_eligible: !(over.self ?? false) && !["ember", "tamper", "bait"].includes(trigger),
    lineage_keys: over.keys ?? [`credential_lineage:${caseId}`],
    seed_findings: over.findings ?? [],
    shape: {
      ...SEED.shape,
      ember: trigger === "ember",
      lineage_depth: over.depth ?? 0,
      mint_events: over.mints ?? 0,
      jewel_reach: 0,
    },
  };
  return {
    record: {
      case: {
        ...CASE,
        case_id: caseId,
        merged_from: over.merged ?? [],
        seed_fingerprints: [caseId],
        status: over.status ?? "suspected",
        severity: over.severity ?? "high",
        updated_at: over.updated ?? T(100),
        swarm: over.growing === undefined ? null : ({ still_growing: over.growing } as never),
        findings: over.findings ?? [],
      },
    },
    seed,
    statements: [],
    code: [],
    jewel_reach: over.jewel ?? false,
  };
}
const ON: AttackModeState = { on: true, quiet_ticks: 0 };
const sel = (candidates: InvestigateCandidate[], over: Partial<SelectInput> = {}) =>
  selectInvestigations({
    candidates,
    attack: ATTACK_MODE_OFF,
    max_cases: 6,
    escalated: new Set(),
    code_only_prior: new Set(),
    roles: { lead: true, hunt: true },
    ...over,
  });

describe("attack mode", () => {
  const active = [{ status: "active_attack" as const }];
  const quiet = [{ status: "suspected" as const }];

  it("starts on any active_attack and ends only after 2 quiet ticks", () => {
    let s = nextAttackMode(null, quiet);
    expect(s.on).toBe(false);
    s = nextAttackMode(s, active);
    expect(s).toEqual({ on: true, quiet_ticks: 0 });
    s = nextAttackMode(s, quiet);
    expect(s).toEqual({ on: true, quiet_ticks: 1 });
    s = nextAttackMode(s, active);
    expect(s).toEqual({ on: true, quiet_ticks: 0 });
    s = nextAttackMode(nextAttackMode(s, []), []);
    expect(s).toEqual(ATTACK_MODE_OFF);
  });

  it("rides in the agents block, and a missing or out-of-range state starts from the tick's own cases", () => {
    const block = {
      jobs: [],
      roles: [],
      drops: {},
      stops: {},
      decoy_outcome: "not_planted",
      followups: {},
      transcripts: [],
      transcripts_elided: 0,
    };
    expect(AgentsBlock.safeParse(block).success).toBe(true);
    const withState = { ...block, attack_mode: { on: true, quiet_ticks: 1 } };
    expect(AgentsBlock.safeParse(withState).success).toBe(true);
    expect(AgentsBlock.safeParse({ ...block, attack_mode: { on: true, quiet_ticks: 2 } }).success).toBe(false);
    const prev = previousAttackMode(AgentsBlock.parse(withState));
    expect(prev).toEqual({ on: true, quiet_ticks: 1 });
    expect(nextAttackMode(prev, quiet)).toEqual(ATTACK_MODE_OFF);
    expect(previousAttackMode(undefined)).toBeNull();
    expect(nextAttackMode(null, quiet)).toEqual(ATTACK_MODE_OFF);
    expect(nextAttackMode(null, active).on).toBe(true);
  });

  it("unlocks the attack ceilings while on, even on a quiet tick", () => {
    const budget = (attack_mode: boolean) =>
      new AgentBudget({
        ceilings: DEFAULT_AGENT_CEILINGS,
        lock: LOCK,
        prices: PRICES,
        daySpend: { ok: true, day: "2026-09-08", usd: 0, gb: 0, chats: new Map() },
        cases: [{ id: "c", status: "suspected", jewel_reach: false, still_growing: false }],
        attack_mode,
        runId: "run-1",
        runStartMs: 0,
        clock: () => 0,
      });
    expect(budget(false).mode).toBe("normal");
    expect(budget(true).mode).toBe("attack");
  });

  it("watches active case lineages by reach, growth and depth while attack mode is on", () => {
    const ac = (id: string, over: Partial<AttackCase>): AttackCase => ({
      case_id: id,
      status: "active_attack",
      jewel_reach: false,
      still_growing: false,
      lineage_depth: 0,
      updated_at: T(0),
      lineage_keys: [`k:${id}`],
      ...over,
    });
    const cases = [
      ac("a", { lineage_depth: 3 }),
      ac("b", { jewel_reach: true }),
      ac("c", { still_growing: true }),
      ac("d", { status: "suspected" }),
    ];
    expect(laneWatch(ATTACK_MODE_OFF, cases)).toBeNull();
    expect(laneWatch(ON, cases)).toEqual({ case_ids: ["b", "c", "a"], lineage_keys: ["k:b", "k:c", "k:a"] });
    expect(laneWatch({ on: true, quiet_ticks: 1 }, [ac("d", { status: "contained" })])).toBeNull();
  });
});

describe("the bar, its ranking and the roles", () => {
  it("takes severity >= high, reach on an active or suspected case, and code-confirmed escalations; never closed", () => {
    const f = "f/0000000000000000" as FindingId;
    const high = cand({ severity: "high" });
    const medium = cand({ severity: "medium" });
    const reach = cand({ severity: "medium", jewel: true });
    const reachContained = cand({ severity: "medium", jewel: true, status: "contained" });
    const esc = cand({ severity: "low", findings: [f] });
    const closed = cand({ severity: "critical", status: "closed" });
    const out = sel([high, medium, reach, reachContained, esc, closed], { escalated: new Set([f]) });
    expect(new Set(out.picks.map((p) => p.case_id))).toEqual(
      new Set([high, reach, esc].map((c) => c.record.case.case_id)),
    );
    expect(out.below_bar).toBe(3);
    expect(out.picks.find((p) => p.case_id === esc.record.case.case_id)?.reasons).toEqual(["escalate"]);
  });

  it("never sends a code-only case: ember, tamper, alert-cut, bait, self, or one merged with any of them", () => {
    const ember = cand({ trigger: "ember", severity: "critical" });
    const tamper = cand({ trigger: "tamper", severity: "critical" });
    const bait = cand({ trigger: "bait", severity: "critical" });
    const self = cand({ self: true, severity: "critical" });
    const merged = cand({ severity: "critical", merged: ["ab".repeat(32)] });
    const plain = cand({ severity: "critical" });
    const out = sel([ember, tamper, bait, self, merged, plain], {
      attack: ON,
      code_only_prior: new Set(["ab".repeat(32)]),
    });
    expect(out.picks.map((p) => p.case_id)).toEqual([plain.record.case.case_id]);
    expect(out.code_only).toHaveLength(5);
  });

  // Production passed code_only_prior empty, so a case first seeded by an ember kept its id on the
  // next tick, lost the ember from its group (trigger new_finding, planner-eligible) and was sent to the model.
  it("keeps a case code-only on a later tick whose seed no longer carries the code-only trigger", () => {
    const first = cand({ trigger: "ember", severity: "critical" });
    const id = first.record.case.case_id;
    expect(sel([first]).code_only).toEqual([id]);
    // What the first tick leaves: every code-only case's ids, carried by the memory from day to day.
    const marks = carryCodeOnly(
      [],
      [first].filter((c) => codeOnlyCase(c, new Set())).flatMap(codeOnlyIds),
      "2026-09-08",
    );
    expect(marks.map((m) => m.id)).toContain(id);
    const later: InvestigateCandidate = {
      ...first,
      seed: {
        ...first.seed,
        trigger: "new_finding",
        planner_eligible: true,
        shape: { ...first.seed.shape, ember: false },
      },
    };
    expect(sel([later]).picks.map((p) => p.case_id)).toEqual([id]);
    const kept = sel([later], { code_only_prior: codeOnlyPriorOf(marks) });
    expect(kept.picks).toEqual([]);
    expect(kept.code_only).toEqual([id]);
    // Memory that could not be read keeps every case code-only: a damaged record can only stop model help.
    const plain = cand({ severity: "critical" });
    const unread = sel([plain], { code_only_prior: codeOnlyPriorOf("unread") });
    expect(unread.picks).toEqual([]);
    expect(unread.code_only).toEqual([plain.record.case.case_id]);
  });

  it("prioritizes active cases by reach, growth and depth, using lead only for jewel reach", () => {
    const bigShape = cand({ severity: "critical", depth: 3, mints: 9 });
    const activeNoJewel = cand({ status: "active_attack", depth: 2, updated: T(50) });
    const activeGrowing = cand({ status: "active_attack", growing: true });
    const activeJewel = cand({ status: "active_attack", jewel: true });
    const out = sel([bigShape, activeNoJewel, activeGrowing, activeJewel], { attack: ON });
    expect(out.picks.map((p) => p.case_id)).toEqual(
      [activeJewel, activeGrowing, activeNoJewel, bigShape].map((c) => c.record.case.case_id),
    );
    expect(out.picks.map((p) => p.role)).toEqual(["lead", "hunt", "hunt", "hunt"]);
    expect(out.picks.map((p) => p.urgency)).toEqual(["active_attack", "active_attack", "active_attack", "suspected"]);
    // Off, a jewel-reach case never gets the lead model and nothing jumps the INT 3.12 ranking.
    const off = sel([bigShape, activeJewel], { attack: ATTACK_MODE_OFF });
    expect(off.picks.every((p) => p.role === "hunt" && !p.attack_first)).toBe(true);
    expect(off.picks[0]?.case_id).toBe(bigShape.record.case.case_id);
  });

  it("caps at max_cases (never above 12) and counts the rest; falls back lead to hunt, never hunt to lead", () => {
    const many = Array.from({ length: 20 }, () => cand({ severity: "high" }));
    expect(sel(many, { max_cases: 3 }).deferred).toHaveLength(17);
    expect(sel(many, { max_cases: 50 }).picks).toHaveLength(INVESTIGATE_CASES_MAX);
    const j = cand({ status: "active_attack", jewel: true });
    const plain = cand({ status: "active_attack" });
    expect(sel([j], { attack: ON, roles: { lead: false, hunt: true } }).picks[0]?.role).toBe("hunt");
    const noHunt = sel([j, plain], { attack: ON, roles: { lead: true, hunt: false } });
    expect(noHunt.picks.map((p) => [p.case_id, p.role])).toEqual([[j.record.case.case_id, "lead"]]);
    expect(noHunt.role_off).toEqual([plain.record.case.case_id]);
  });
});

// ---------------------------------------------------------------------------------------------------------------------
// One case's look, through the real runtime, gates and checkers.

const HANDLES = new Set(["user-7", "user-8", "user-10", "res-2", ...SEED.seed_handles]);
function table(): ProjectionTable {
  const toks = new Map<string, TokHandle>();
  return {
    has: (x) => HANDLES.has(x),
    token: (raw) => {
      const t = toks.get(raw) ?? (`tok-${toks.size + 1}` as TokHandle);
      toks.set(raw, t);
      return t;
    },
  };
}

function reply(turn: unknown, k: number): ConverseReply {
  return {
    turn: turn as ConverseReply["turn"],
    turnStatus: turn === null ? "missing" : "ok",
    turnId: `tu${k}`,
    stopReason: "tool_use",
    usage: { inputTokens: 900, outputTokens: 40, totalTokens: 940, cacheReadInputTokens: 0, cacheWriteInputTokens: 0 },
    latencyMs: 3,
    attempts: 1,
    requestId: null,
  };
}

interface Rig {
  sent: string[];
  refuterCalls: number;
  deps: InvestigateDeps;
  run: AgentRun;
}
function rig(turns: unknown[], opts: { refuter?: boolean; urgencies?: string[] } = {}): Rig {
  const sent: string[] = [];
  const r: Rig = { sent, refuterCalls: 0, deps: undefined as never, run: undefined as never };
  const router = new CasePortRouter((input) => {
    sent.push(input.modelId);
    return Promise.resolve(reply(turns.shift() ?? null, sent.length));
  });
  const budget = new AgentBudget({
    ceilings: DEFAULT_AGENT_CEILINGS,
    lock: LOCK,
    prices: PRICES,
    daySpend: { ok: true, day: "2026-09-08", usd: 0, gb: 0, chats: new Map() },
    cases: [{ id: CASE.case_id, status: "active_attack", jewel_reach: true, still_growing: false }],
    attack_mode: true,
    runId: "run-1",
    runStartMs: NOW,
    clock: () => NOW,
  });
  const run = new AgentRun({
    lock: LOCK,
    budget,
    ports: router,
    system: (job) => agentSystemText(job, CANARIES.prompt_leak),
    canaries: CANARIES,
    attack: true,
  });
  const tools = (): CaseToolPorts => ({
    // Code answers a query with the event the mint's key was used in: it joins the closure.
    query: async () => ({ ok: true, value: { rows: [E.use8.tid] } as never }),
    read: async () => ({ ok: false }),
  });
  r.run = run;
  r.deps = {
    run,
    router,
    store: STORE,
    table: table(),
    principals: 3,
    rng: () => 0.5,
    model: (role) => ({ model: role === "lead" ? LEAD : HUNT, mode: "tool" }),
    tools: (pick) => {
      opts.urgencies?.push(pick.urgency);
      return tools();
    },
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
  };
  return r;
}

// The world's seed also holds an alert cut, which makes it code-only; the look runs on the same case as a plain
// new-finding case.
const REAL: InvestigateCandidate = {
  record: { case: CASE },
  seed: { ...SEED, trigger: "new_finding", planner_eligible: true, self: false },
  statements: [],
  code: CODE,
  jewel_reach: true,
};
const ask = { queries: [{ op: "entity", ref: "user-8" }], reads: [], claims: [], done: false };
// A sentence may cite only a statement the case already holds, so the claim comes a turn before the sentence.
const claimMint = { queries: [], reads: [], claims: [MINTED], done: false };
const narrate = (cite: string) => ({
  queries: [],
  reads: [],
  claims: [],
  narrative: [{ text: `{user-7} created a new access key for {${E.use8.tid}}.`, cites: [cite] }],
  done: true,
});

const id = (kind: ActorKind, x: KeyedHash): ActorId => actorIdOf(kind, x);
const OPS = roleTarget("ops", ACCOUNT);
const EXACT: Record<string, ExactTarget> = {
  [id("principal", U7)]: { kind: "iam.user", target: userTarget("seven", ACCOUNT) },
  [id("principal", U8)]: { kind: "iam.user", target: userTarget("eight", ACCOUNT) },
  [id("principal", RS)]: { kind: "iam.role", target: OPS },
  [id("access_key", K7)]: { kind: "iam.access_key", target: keyTarget("seven", "k7", ACCOUNT) },
  [id("access_key", K8)]: { kind: "iam.access_key", target: keyTarget("eight", "k8", ACCOUNT) },
  [id("session", K_S)]: { kind: "sts.session", issuer: OPS },
};

describe("investigateCase", () => {
  it("runs the lead model on an active jewel-reach case; a confirmed mint adds checked evidence and a shown sentence", async () => {
    const baseline = buildPlanRequest(
      {
        case: CASE,
        case_sha256: "c".repeat(64),
        built_at: T(200),
        statements: [],
        code: CODE,
        exact: EXACT,
        protected_arns: [],
      },
      STORE,
    );
    expect(baseline?.requests.length).toBeGreaterThan(0);
    const urgencies: string[] = [];
    const r = rig([ask, claimMint, narrate("s2")], { urgencies });
    const [pick] = sel([REAL], { attack: ON }).picks;
    expect(pick?.role).toBe("lead");
    const p = await investigateCase(REAL, pick as NonNullable<typeof pick>, r.deps);
    expect(r.sent.every((m) => m === LEAD)).toBe(true);
    expect(urgencies).toEqual(["active_attack"]);
    expect(p.statements.map((s) => [s.id, s.statement.claim.t, s.statement.proposed_by])).toEqual([
      ["s2", "minted", "t4"],
    ]);
    expect(p).not.toHaveProperty("plan_request");
    expect(p.narrative.map((s) => s.cites)).toEqual([["s2"]]);
    expect(p.agent).toMatchObject({ investigated: true, models: [LEAD] });
    expect(p.result?.transcript_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(r.run.block().jobs).toEqual([{ job: "investigate", items: 1, turns: 3 }]);
  });

  it("adds nothing from a claim the checker refuses, and shows nothing without a refuter", async () => {
    const bad = { ...claimMint, claims: [{ t: "minted", parent: "user-8", child: E.mint.tid }] };
    const r = rig([ask, bad, narrate("s1")], { refuter: false });
    const [pick] = sel([REAL], { attack: ON }).picks;
    const p = await investigateCase(REAL, pick as NonNullable<typeof pick>, r.deps);
    expect(p.statements).toEqual([]);
    expect(p.narrative).toEqual([]);
  });

  it("keeps nothing from an item a canary tripped", async () => {
    const r = rig([ask, claimMint, { ...narrate("s2"), note: CANARIES.prompt_leak }]);
    const [pick] = sel([REAL], { attack: ON }).picks;
    const p = await investigateCase(REAL, pick as NonNullable<typeof pick>, r.deps);
    expect(p.statements).toEqual([]);
    expect(p.narrative).toEqual([]);
    expect(r.refuterCalls).toBe(0);
  });

  it("never calls a model for a code-only case, even when handed one", async () => {
    const r = rig([claimMint, narrate("s2")]);
    const ember: InvestigateCandidate = { ...REAL, seed: { ...REAL.seed, trigger: "ember", planner_eligible: false } };
    const p = await investigateCase(
      ember,
      {
        case_id: CASE.case_id,
        role: "hunt",
        urgency: "active_attack",
        reasons: ["severity"],
        jewel_reach: true,
        attack_first: true,
      },
      r.deps,
    );
    expect(r.sent).toEqual([]);
    expect(p.agent.investigated).toBe(false);
  });

  it("refuses a second case's ports while one is current", () => {
    const router = new CasePortRouter(async () => reply(null, 1));
    const release = router.use({
      query: async () => ({ ok: false }),
      read: async () => ({ ok: false }),
      check: async () => ({ confirmed: false }),
    });
    expect(() =>
      router.use({
        query: async () => ({ ok: false }),
        read: async () => ({ ok: false }),
        check: async () => ({ confirmed: false }),
      }),
    ).toThrow("INVESTIGATE_PORTS_BUSY");
    release();
  });
});

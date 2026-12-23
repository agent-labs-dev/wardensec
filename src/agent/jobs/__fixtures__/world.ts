import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { ConverseReply } from "../../../awslite/svc/bedrock-runtime.js";
import { buildEvidenceStore, type EvidenceStoreInput } from "../../../intel/store.js";
import { makeCanaries } from "../../../llm/canary.js";
import type { ProjectionTable } from "../../../llm/project.js";
import { agentSystemText } from "../../../llm/prompts.js";
import { parseModelPrices } from "../../../llm/spend.js";
import { ACCOUNT, event, finding, RUN_ID } from "../../../model/__fixtures__/samples.js";
import { DEFAULT_AGENT_CEILINGS, ModelsLock } from "../../../model/config.js";
import type { EventRecord } from "../../../model/event.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../../model/finding.js";
import type { KeyedHash } from "../../../model/primitives.js";
import type { TokHandle } from "../../../quarantine/types.js";
import { AgentBudget } from "../../ceilings.js";
import { AgentRun } from "../../runtime.js";
import { CasePortRouter } from "../investigate.js";

// A small estate for the agents' jobs: user-7 mints a key for user-8, user-8 uses it, assumes a role, and the role cuts
// an alarm. Every statement in the tests is real checker output over it.

const ROOT = fileURLToPath(new URL("../../../..", import.meta.url));
export const LOCK = ModelsLock.parse(JSON.parse(readFileSync(`${ROOT}models.lock`, "utf8")));
export const PRICES = parseModelPrices(readFileSync(`${ROOT}data/model-prices.json`, "utf8"));
export const CANARIES = makeCanaries(new Uint8Array(32).fill(9));
export const NOW = Date.parse("2026-09-08T09:20:00.000Z");

const tid = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${String(n).padStart(12, "0")}`;
export const h = (c: string): KeyedHash => c.repeat(32) as KeyedHash;
export const T = (min: number): string => new Date(Date.parse("2026-09-08T06:00:00Z") + min * 60_000).toISOString();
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
export const E = {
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
export const STORE = buildEvidenceStore({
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

export const HANDLES = new Set(["user-7", "user-8", "user-10", "res-2"]);
export function table(): ProjectionTable {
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

export function reply(turn: unknown, k: number): ConverseReply {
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

/** A run whose model answers the scripted turns in order; `sent` records each call's model. */
export function scriptedRun(turns: unknown[], cases: { id: string; status: "active_attack" | "suspected" }[] = []) {
  const sent: string[] = [];
  const router = new CasePortRouter((input) => {
    sent.push(input.modelId);
    return Promise.resolve(reply(turns.shift() ?? null, sent.length));
  });
  const budget = new AgentBudget({
    ceilings: DEFAULT_AGENT_CEILINGS,
    lock: LOCK,
    prices: PRICES,
    daySpend: { ok: true, day: "2026-09-08", usd: 0, gb: 0, chats: new Map() },
    cases: cases.map((c) => ({ ...c, jewel_reach: false, still_growing: false })),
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
    attack: false,
  });
  return { run, router, sent, budget };
}

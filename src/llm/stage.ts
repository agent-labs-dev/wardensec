import type { ModelsLock } from "../model/config.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { Finding } from "../model/finding.js";
import type { CandidateGroup, EvidenceProjection } from "../model/group.js";
import type { LlmCall } from "../model/ledger.js";
import { type JsonValue, sha256Hex } from "../model/primitives.js";
import type { ObsLog } from "../obs/log.js";
import { untrusted } from "../obs/untrusted.js";
import { cacheEntry, cacheKey, type LlmCacheStore } from "./cache.js";
import type { CanarySet } from "./canary.js";
import { type GateResult, type GateViolation, gateT2, gateT3 } from "./gate.js";
import {
  deltaFids,
  hasActiveGroup,
  type ProjectionInput,
  ProjectionRejected,
  projectEvidence,
  projectFinding,
  projectT2,
  projectT3,
  sealProjection,
  shardT2,
  splitT2,
  type T2Payload,
  type T3Payload,
} from "./project.js";
import { tierPrompt } from "./prompts.js";
import { type Attempt, type LlmProvider, ProviderError } from "./provider.js";
import type { DetectorPackId } from "./redact.js";
import type { SpendBreaker } from "./spend.js";
import {
  completionWaitMs,
  outputBudget,
  rungCostUsd,
  type T2Output,
  TIER_NAMES,
  type TierId,
  tierBudget,
} from "./tiers.js";
import {
  applyFindingVerdicts,
  applyVerdicts,
  type BuiltClaims,
  buildClaims,
  buildFindingClaims,
  type Claim,
  type FindingCandidate,
  type FindingVerdict,
  halveFindingClaims,
  type SupportedClaim,
  type VerifyContext,
} from "./verify.js";

// Stage 6–7: T2 → gate → T3 → gate → verified analysis, then T3 once more over the run's findings one by one (finding
// claims), all behind the cache and the retry ladder (validate → one repair retry → fallback slug →
// DEGRADED(LLM_UNAVAILABLE)).

export type StageStatus =
  | "not_enabled"
  | "skipped"
  | "cached"
  | "verified"
  | "rejected"
  | "rules_only"
  | "unavailable"
  | "quarantined";

// The stage bounded itself rather than failing: the answer did not fit the tier's output ceiling after a smaller retry,
// or the run's spend ceiling was reached.
export const LLM_OUTPUT_TRUNCATED = "LLM_OUTPUT_TRUNCATED";
// Every finding-claims batch the run asked was discarded on its own — the seeded false claim marked `supported`, the
// batch's answer refused by the gate, or its evidence refused by the projector — and nothing else was asked.
export const LLM_CLAIMS_DISCARDED = "LLM_CLAIMS_DISCARDED";
export const SELF_BOUNDED: ReadonlySet<string> = new Set([LLM_OUTPUT_TRUNCATED, "LLM_SPEND_CAP"]);

function endedStatus(code: string | undefined, otherwise: StageStatus): StageStatus {
  return code !== undefined && SELF_BOUNDED.has(code) ? "rules_only" : otherwise;
}

// No model status degrades the run. An unreachable or refused model is LLM_UNAVAILABLE on the board,
// filed by late meta (run/analyse.ts lateSignalsOf), and the run keeps the estate's grade.

export interface VerifiedGroup {
  gid: string;
  hypothesis: T2Output["correlations"][number]["hypothesis"];
  claims: { text: string; ev: string[] }[];
}

// T2's severity_adjust and first_action are advisory only (row 2): no consumer writes them to Finding.severity or feeds
// them to the item partition; the renderer prints them as one `advisory:` line.
export interface AdvisoryOutput {
  severity_adjust: T2Output["severity_adjust"];
  first_action: T2Output["first_action"];
}

export interface VerifiedAnalysis {
  groups: VerifiedGroup[];
  summary?: { text: string; ev: string[] };
  verified: { supported: number; total: number };
  ranking: Map<string, number>;
  advisory: AdvisoryOutput;
  candidate_links: T2Output["candidate_links"];
}

// The finding claims' ledger: what was asked, what came back, what was left out and why.
export interface FindingClaimsSummary {
  asked: number;
  supported: number;
  contradicted: number;
  unsupported: number;
  // Cited records not in the evidence index, or a claim too large for a batch of its own.
  skipped: number;
  // Beyond the per-run cap, or beyond the calls left after T2/T3.
  over_cap: number;
  seeded_false: number;
  refuted: number;
  batches: number;
  // Batches whose output was discarded: gate failure, or a seeded false claim marked supported.
  discarded: number;
}

export interface StageResult {
  status: StageStatus;
  // Why a failed status failed; on a verified or cached status, why the narrative is missing: T2's ladder ended
  // unavailable (its code) or its output was rejected (LLM_REJECTED) and the finding claims stood on their own.
  code?: string;
  violations: GateViolation[];
  analysis?: VerifiedAnalysis;
  // One verdict per finding the verifier answered; never a suppression, always an annotation.
  verdicts?: Map<string, FindingVerdict>;
  calls: LlmCall[];
  usd_total: number;
  verifier: { seeded_false: number; refuted: number };
  canary: { seeded: number; hit: number };
  shards_skipped: number;
  finding_claims: FindingClaimsSummary;
}

export interface StageInput {
  projection: ProjectionInput;
  findings: readonly Finding[];
  lock: ModelsLock;
  enabled: boolean;
  max_calls_per_run: number;
  // The most one completion may cost (llm.max_call_usd); a rung whose estimate is over it is never sent.
  max_call_usd: number;
  canaries: CanarySet;
  handles: ReadonlySet<string>;
  regions: readonly string[];
  by_handle: ReadonlyMap<string, readonly string[]>;
  detector_packs: readonly DetectorPackId[];
  now: Date;
}

// The scanner's log, for the one thing the ledger cannot say. A rung the gate turned away is a call with accepted=false
// and its cost; which gate refused it and why lives only in the gate result, which the ladder discards when the next
// rung stands.
export type StageLog = Pick<ObsLog, "warn" | "info">;

export interface StageDeps {
  provider: LlmProvider;
  cache: LlmCacheStore;
  breaker?: SpendBreaker;
  rng?: () => number;
  log?: StageLog;
  // Milliseconds left on the model step's wall; a rung that could not finish inside it is never started.
  timeLeft?: () => number;
}

// A rung the wall has no room for: nothing was sent, nothing was paid, and no later rung can fit either.
class OutOfWall extends ProviderError {
  constructor(tier: TierId, attempt: Attempt, left: number) {
    super(
      "LLM_UNAVAILABLE",
      `no room on the model wall for a ${TIER_NAMES[tier]} ${attempt} rung (${Math.round(left / 1000)} s left)`,
    );
  }
}

class CallBudget {
  used = 0;
  constructor(readonly max: number) {}
  get remaining(): number {
    return this.max - this.used;
  }
}

interface CallOutcome {
  output: unknown;
  cached: boolean;
  call?: LlmCall;
}

async function complete(
  tier: TierId,
  payload: JsonValue,
  attempt: Attempt,
  input: StageInput,
  deps: StageDeps,
  budget: CallBudget,
  // Wall time this call must leave behind it for the rungs that have to follow: T3's wait under every T2 attempt, zero
  // under T3 itself.
  wallReserveMs = 0,
): Promise<CallOutcome> {
  const key = cacheKey(input.lock.prompt_version, input.lock.schema_version, payload);
  if (attempt === "primary") {
    const hit = await deps.cache.get(key);
    if (hit !== null) return { output: hit.output, cached: true };
  }
  if (budget.remaining <= 0) throw new ProviderError("LLM_CALL_CAP");
  // What the rung would cost at worst, before it is sent.
  const estimate = rungCostUsd(input.lock, tier, attempt === "fallback", payload);
  if (estimate > input.max_call_usd) {
    throw new ProviderError(
      "LLM_SPEND_CAP",
      `a ${TIER_NAMES[tier]} ${attempt} rung is priced at about ${usd2(estimate)} against a ${usd2(input.max_call_usd)} call ceiling`,
    );
  }
  if (deps.breaker !== undefined && !deps.breaker.affords(input.projection.run_id, TIER_NAMES[tier], estimate)) {
    throw new ProviderError(
      "LLM_SPEND_CAP",
      `a ${TIER_NAMES[tier]} ${attempt} rung is priced at about ${usd2(estimate)} and the run has ${usd2(deps.breaker?.headroom(input.projection.run_id) ?? 0)} left`,
    );
  }
  if (deps.timeLeft !== undefined) {
    const left = deps.timeLeft();
    if (left < completionWaitMs(tier) + wallReserveMs) throw new OutOfWall(tier, attempt, left);
  }
  // Sealed here, after every check above: the bytes hashed into the call record are the bytes sent.
  const user = sealProjection(payload);
  budget.used++;
  let res: Awaited<ReturnType<LlmProvider["complete"]>>;
  try {
    res = await deps.provider.complete({
      run_id: input.projection.run_id,
      tier,
      system: tierPrompt(tier),
      user,
      attempt,
    });
  } catch (e) {
    // A payload the client refused never left the scanner: nothing was spent, so nothing is charged.
    if (e instanceof ProviderError && e.code === "LLM_PAYLOAD_TOO_LARGE") budget.used--;
    throw e;
  }
  deps.breaker?.record(input.projection.run_id, res.usd);
  const call: LlmCall = {
    tier: TIER_NAMES[tier],
    model: res.model,
    provider_name: res.provider_name,
    upstream_id: res.upstream_id,
    input_sha256: user.sha256,
    output_sha256: sha256Hex(JSON.stringify(res.output)),
    tokens_in: Math.round(res.tokens_in),
    tokens_out: Math.round(res.tokens_out),
    usd: res.usd,
    cached: false,
    accepted: false,
    // The router's own word on whether the pinned provider served the call: late meta files LLM_ENDPOINT_DRIFT on it.
    endpoint_drift: res.endpoint_drift,
  };
  return { output: res.output, cached: false, call };
}

function t2Context(payload: T2Payload, input: StageInput) {
  const findings = new Map(input.findings.map((f) => [f.finding_id, f]));
  const evidence = new Map<string, EvidenceProjection>(payload.evidence.map((e) => [e.ref, e]));
  const groups = new Map<string, CandidateGroup>(payload.context.groups.map((g) => [g.gid, g]));
  return {
    delta_fids: deltaFids(payload),
    findings,
    resolved: new Set(payload.delta.resolved),
    evidence,
    groups,
    handles: input.handles,
    canaries: input.canaries,
  };
}

function usd2(n: number): string {
  return `$${n.toFixed(2)}`;
}

// The router hands back this shape when the model's content did not parse (sink/router.ts): the gate would only say the
// marker key is unknown.
const CUT_OFF = "length";
// The router's name for an answer its provider stopped, or the model stopped for safety, part way through.
const FILTERED = "content_filter";
export const LLM_CONTENT_FILTERED = "LLM_CONTENT_FILTERED";
function notJson(output: unknown): { reason: string; detail: string } | undefined {
  if (typeof output !== "object" || output === null) return undefined;
  const o = output as { invalid_json?: unknown; finish_reason?: unknown; content_chars?: unknown };
  if (o.invalid_json !== true) return undefined;
  const reason = typeof o.finish_reason === "string" ? o.finish_reason : "unknown";
  const chars = typeof o.content_chars === "number" ? o.content_chars : -1;
  return { reason, detail: `finish_reason=${reason} content_chars=${chars}` };
}

function isQuarantine(result: GateResult<unknown>): boolean {
  return !result.ok && result.violations.some((v) => v.gate === "G8");
}

// The gate's own words, never the output.
export const VIOLATION_DETAIL_LOG_MAX = 120;
function violationsForLog(violations: readonly GateViolation[]) {
  return violations.slice(0, 8).map((v) => ({
    gate: v.gate,
    code: v.code,
    detail: v.detail === undefined ? null : untrusted(v.detail.slice(0, VIOLATION_DETAIL_LOG_MAX)),
  }));
}

function costForLog(outcome: CallOutcome) {
  return {
    cached: outcome.cached,
    usd: outcome.call?.usd ?? 0,
    tokens_in: outcome.call?.tokens_in ?? 0,
    tokens_out: outcome.call?.tokens_out ?? 0,
  };
}

type Rung<T> =
  | { kind: "ok"; value: T; cached: boolean }
  | { kind: "rejected"; violations: GateViolation[] }
  // The answer did not fit the tier's output ceiling. The caller asks a smaller question; it never asks this one again,
  // because the same payload can only buy the same cut-off answer at the same price.
  | { kind: "truncated"; violations: GateViolation[] }
  | { kind: "quarantined"; violations: GateViolation[] }
  | { kind: "unavailable"; code: string; violations?: GateViolation[]; out_of_wall?: true };

// The router's abort (its name, as the sink relays it), the client's own, or an edge in front of the router that gave
// up first (a 524/504/408 is a call that ran long, not an answer): the ways a rung runs out of time.
const TIMED_OUT = /AbortError|did not answer within|router HTTP (?:524|504|408)\b/;

// The ladder for one tier: primary → repair → fallback, each gated; a hit stops the ladder.
async function ladder<T>(
  tier: TierId,
  payload: JsonValue,
  gate: (raw: unknown) => GateResult<T>,
  input: StageInput,
  deps: StageDeps,
  budget: CallBudget,
  reserve: number,
  calls: LlmCall[],
  wallReserveMs = 0,
  accept?: (value: T) => boolean,
): Promise<Rung<T>> {
  const attempts: Attempt[] = ["primary", "repair", "fallback"];
  let last: GateViolation[] = [];
  let refused = false;
  let timedOut = false;
  for (const attempt of attempts) {
    if (attempt !== "primary" && budget.remaining <= reserve) break;
    // A rung that ran out of time gets no repair rung: the same payload with a repair preface can only be slower.
    if (attempt === "repair" && timedOut) continue;
    let outcome: CallOutcome;
    try {
      outcome = await complete(tier, payload, attempt, input, deps, budget, wallReserveMs);
    } catch (e) {
      if (e instanceof ProviderError) {
        // The reason rides along: a live run stopped on spend and the ledger said only "LLM_SPEND_CAP".
        if (e.code === "LLM_CALL_CAP" || e.code === "LLM_SPEND_CAP") {
          return {
            kind: "unavailable",
            code: e.code,
            violations: [{ gate: "G1", code: e.code, detail: e.message.slice(0, 120) }],
          };
        }
        // The sink's own code and detail ride along: "LLM_UNAVAILABLE" alone hid a 413 for a whole run.
        const v: GateViolation = { gate: "G1", code: e.code, detail: e.message.slice(0, 80) };
        // A later rung the wall has no room for keeps the earlier rung's own failure beside it.
        if (e instanceof OutOfWall)
          return { kind: "unavailable", code: e.code, violations: [...last, v], out_of_wall: true };
        last = [v];
        // The same payload again would be the same size: no repair rung, no fallback slug.
        if (e.code === "LLM_PAYLOAD_TOO_LARGE") return { kind: "unavailable", code: e.code, violations: last };
        timedOut = TIMED_OUT.test(e.message);
        continue;
      }
      throw e;
    }
    const shape = notJson(outcome.output);
    const result: GateResult<T> =
      shape === undefined
        ? gate(outcome.output)
        : { ok: false, violations: [{ gate: "G1", code: "NOT_JSON", detail: shape.detail }] };
    if (outcome.call !== undefined) {
      outcome.call.accepted = result.ok;
      calls.push(outcome.call);
    }
    // A cached answer that fails the caller's check is a stale one, written before the check ran (MODEL-14): it is
    // refused like a cached answer the gate turns down, and the repair rung — which never reads the cache — asks the
    // provider, whose passing answer replaces it.
    if (result.ok && outcome.cached && accept !== undefined && !accept(result.value)) {
      last = [{ gate: "G9", code: "LLM_VERIFIER_FAIL", detail: "cached answer" }];
      refused = true;
      deps.log?.warn("model.cache.stale", { tier: TIER_NAMES[tier], attempt, outcome: "stale" });
      continue;
    }
    if (result.ok) {
      if (refused) {
        deps.log?.info("model.rung.recovered", { tier: TIER_NAMES[tier], attempt, ...costForLog(outcome) });
      }
      if (!outcome.cached && outcome.call !== undefined && (accept === undefined || accept(result.value))) {
        const key = cacheKey(input.lock.prompt_version, input.lock.schema_version, payload);
        await deps.cache.put(
          cacheEntry({
            key,
            tier: TIER_NAMES[tier],
            model: outcome.call.model,
            provider_name: outcome.call.provider_name,
            output: outcome.output as JsonValue,
            now: input.now,
          }),
        );
      }
      return { kind: "ok", value: result.value, cached: outcome.cached };
    }
    if (shape?.reason === CUT_OFF) {
      deps.log?.warn("model.answer.truncated", {
        tier: TIER_NAMES[tier],
        attempt,
        outcome: "truncated",
        detail: untrusted(shape.detail),
        ...costForLog(outcome),
      });
      return { kind: "truncated", violations: result.violations };
    }
    if (tier === "t2" && shape?.reason === FILTERED) {
      // The provider, or the model's own safety stop, ended the answer.
      deps.log?.warn("model.answer.filtered", {
        tier: TIER_NAMES[tier],
        attempt,
        outcome: "filtered",
        detail: untrusted(shape.detail),
        ...costForLog(outcome),
      });
      return { kind: "unavailable", code: LLM_CONTENT_FILTERED, violations: result.violations };
    }
    const quarantined = isQuarantine(result);
    refused = true;
    deps.log?.warn("model.rung.refused", {
      tier: TIER_NAMES[tier],
      attempt,
      outcome: quarantined ? "quarantined" : "rejected",
      violations: violationsForLog(result.violations),
      ...costForLog(outcome),
    });
    if (quarantined) return { kind: "quarantined", violations: result.violations };
    last = result.violations;
  }
  if (last.length === 1 && last[0]?.gate === "G1" && last[0].code.startsWith("LLM_"))
    return { kind: "unavailable", code: last[0].code, violations: last };
  return { kind: "rejected", violations: last };
}

function noClaims(): FindingClaimsSummary {
  return {
    asked: 0,
    supported: 0,
    contradicted: 0,
    unsupported: 0,
    skipped: 0,
    over_cap: 0,
    seeded_false: 0,
    refuted: 0,
    batches: 0,
    discarded: 0,
  };
}

function empty(status: StageStatus, calls: LlmCall[], extra: Partial<StageResult> = {}): StageResult {
  return {
    status,
    violations: [],
    calls,
    usd_total: calls.reduce((n, c) => n + c.usd, 0),
    verifier: { seeded_false: 0, refuted: 0 },
    canary: { seeded: 0, hit: 0 },
    shards_skipped: 0,
    finding_claims: noClaims(),
    ...extra,
  };
}

// A projector refusal (secret-shaped value, unknown string, canary) is the projector doing its job, and never fails the
// model step.
function projectionFailure(e: unknown): GateViolation[] | null {
  if (!(e instanceof ProjectionRejected)) return null;
  return [{ gate: "G10", code: e.reason, detail: e.detail.slice(0, 120) }];
}

// A refused finding-claims batch, said so the run record names what was lost: the projector's path, then the rule and
// finding of the claim it points at, then how many findings the batch held.
export function claimsRefusalDetail(detail: string, claims: readonly Claim[]): string {
  const at = /(?:^|\s)claims\.([0-9]+)(?:\.|\s|$)/.exec(detail);
  const claim = at === null ? undefined : claims[Number(at[1])];
  const real = claims.filter((c) => c.source.kind === "finding");
  const rules = [...new Set(real.map((c) => c.rule).filter((r) => r !== undefined))].sort();
  const who =
    claim?.source.kind === "finding"
      ? ` ${claim.rule ?? "?"} ${claim.source.fid}`
      : claim?.source.kind === "seeded"
        ? " seeded"
        : "";
  const tail = `${who}; ${real.length} findings${rules.length > 0 ? ` of ${rules.join(",")}` : ""}`;
  return `${detail.slice(0, Math.max(0, 120 - tail.length))}${tail}`.slice(0, 120);
}

type Correlation =
  | {
      kind: "ok";
      analysis: VerifiedAnalysis;
      cached: boolean;
      shards_skipped: number;
      verifier: { seeded_false: number; refuted: number };
    }
  | {
      kind: "quarantined";
      code: string;
      violations: GateViolation[];
      verifier: { seeded_false: number; refuted: number };
    }
  | { kind: "rejected"; violations: GateViolation[]; verifier: { seeded_false: number; refuted: number } }
  | { kind: "truncated"; violations: GateViolation[]; verifier: { seeded_false: number; refuted: number } }
  | {
      kind: "unavailable";
      code: string;
      violations: GateViolation[];
      verifier: { seeded_false: number; refuted: number };
    };

// Whether the wall still holds one more T2 shard and the T3 rung that has to follow it.
function roomForVerifier(deps: StageDeps): boolean {
  return deps.timeLeft === undefined || deps.timeLeft() >= completionWaitMs("t2") + completionWaitMs("t3");
}

// How many times one batch may be cut in two and asked again.
export const MAX_OUTPUT_SPLITS = 1;

// T2 over the shards, then T3 over every claim of every shard; the verifier never sees the narrative.
async function correlate(
  payload: T2Payload,
  input: StageInput,
  deps: StageDeps,
  budget: CallBudget,
  calls: LlmCall[],
): Promise<Correlation> {
  const none = { seeded_false: 0, refuted: 0 };
  const budgets = tierBudget(input.lock, "t2");
  // A stack, not a list: a shard whose answer was cut off is replaced by its two halves, which are asked next.
  const queue = shardT2(payload, budgets.max_in, outputBudget(input.lock, "t2"))
    .map((shard) => ({ shard, splits: 0 }))
    .reverse();
  const outputs: { shard: T2Payload; out: T2Output }[] = [];
  let allCached = true;
  let shardsSkipped = 0;
  while (queue.length > 0) {
    const item = queue.pop();
    if (item === undefined) break;
    const shard = item.shard;
    // Every T2 shard leaves one call for T3, and the wall for it. The call reservation alone was not enough: T2 runs
    // first, the ladder starts no rung with less than its own wait left, and a T3 that never starts returns
    // `unavailable` for the whole correlation — the shards already paid for included.
    if (outputs.length > 0 && (budget.remaining <= 1 || !roomForVerifier(deps))) {
      shardsSkipped++;
      continue;
    }
    const ctx = t2Context(shard, input);
    const r = await ladder(
      "t2",
      shard as JsonValue,
      (raw) => gateT2(raw, ctx),
      input,
      deps,
      budget,
      1,
      calls,
      completionWaitMs("t3"),
    );
    if (r.kind === "quarantined")
      return { kind: "quarantined", code: "LLM_CANARY_HIT", violations: r.violations, verifier: none };
    if (r.kind === "rejected") return { kind: "rejected", violations: r.violations, verifier: none };
    if (r.kind === "truncated") {
      const halves = item.splits < MAX_OUTPUT_SPLITS ? splitT2(shard) : null;
      if (halves === null) {
        // A shard already halved, or one group that cannot be divided: the narrative is what this run does without.
        if (outputs.length > 0) {
          shardsSkipped++;
          continue;
        }
        return { kind: "truncated", violations: r.violations, verifier: none };
      }
      deps.log?.info("model.batch.split", { tier: TIER_NAMES.t2, halves: halves.map((h) => h.context.groups.length) });
      queue.push({ shard: halves[1], splits: item.splits + 1 }, { shard: halves[0], splits: item.splits + 1 });
      continue;
    }
    if (r.kind === "unavailable") {
      // A shard the wall has no room for, after one that answered, is a shard skipped: the paid answer stands.
      if (r.out_of_wall === true && outputs.length > 0) {
        shardsSkipped++;
        continue;
      }
      return { kind: "unavailable", code: r.code, violations: r.violations ?? [], verifier: none };
    }
    allCached &&= r.cached;
    outputs.push({ shard, out: r.value });
  }
  const first = outputs[0];
  if (first === undefined) return { kind: "unavailable", code: "LLM_CALL_CAP", violations: [], verifier: none };
  const merged: T2Output = {
    ranking: outputs.flatMap((o) => o.out.ranking),
    correlations: outputs.flatMap((o) => o.out.correlations),
    candidate_links: outputs.flatMap((o) => o.out.candidate_links),
    severity_adjust: outputs.flatMap((o) => o.out.severity_adjust),
    summary: first.out.summary,
    first_action: first.out.first_action,
  };
  const evidence = new Map<string, EvidenceProjection>(payload.evidence.map((e) => [e.ref, e]));
  const vctx: VerifyContext = {
    evidence,
    by_handle: input.by_handle,
    rng: deps.rng ?? Math.random,
    regions: input.regions,
  };
  const built = buildClaims(merged, vctx);
  const verifierBase = { seeded_false: built.seeded_false, refuted: 0 };
  let t3Payload: T3Payload;
  try {
    t3Payload = projectT3(built.payload.claims, input.detector_packs);
  } catch (e) {
    const violations = projectionFailure(e);
    if (violations === null) throw e;
    return { kind: "rejected", violations, verifier: verifierBase };
  }
  const claimEvidence = new Map(built.claims.map((c) => [c.claim_id, new Set(c.evidence.map((e) => e.ref))]));
  const t3 = await ladder(
    "t3",
    t3Payload as JsonValue,
    (raw) => gateT3(raw, { claims: claimEvidence, handles: input.handles, canaries: input.canaries }),
    input,
    deps,
    budget,
    0,
    calls,
  );
  if (t3.kind === "quarantined")
    return { kind: "quarantined", code: "LLM_CANARY_HIT", violations: t3.violations, verifier: verifierBase };
  if (t3.kind === "rejected") return { kind: "rejected", violations: t3.violations, verifier: verifierBase };
  // The verifier could not fit its verdicts on the narrative's claims.
  if (t3.kind === "truncated") return { kind: "truncated", violations: t3.violations, verifier: verifierBase };
  if (t3.kind === "unavailable")
    return { kind: "unavailable", code: t3.code, violations: t3.violations ?? [], verifier: verifierBase };
  allCached &&= t3.cached;

  const cited = new Map<string, readonly string[]>();
  for (const c of built.claims) {
    if (c.source.kind === "correlation") cited.set(c.claim_id, merged.correlations[c.source.index]?.ev ?? []);
    if (c.source.kind === "summary") cited.set(c.claim_id, merged.correlations.flatMap((x) => x.ev).slice(0, 6));
  }
  const verdicts = applyVerdicts(built.claims, t3.value, cited);
  if (!verdicts.ok) {
    return {
      kind: "quarantined",
      code: verdicts.reason,
      violations: [],
      verifier: { seeded_false: verdicts.seeded_false, refuted: verdicts.refuted },
    };
  }
  const groups = new Map<string, VerifiedGroup>();
  let summary: VerifiedAnalysis["summary"];
  for (const s of verdicts.supported) {
    if (s.source.kind === "summary") {
      summary = { text: s.text, ev: s.ev };
      continue;
    }
    if (s.source.kind !== "correlation") continue;
    const c = merged.correlations[s.source.index];
    if (c === undefined) continue;
    const g = groups.get(c.gid) ?? { gid: c.gid, hypothesis: c.hypothesis, claims: [] };
    g.claims.push({ text: s.text, ev: s.ev });
    groups.set(c.gid, g);
  }
  const realTotal = built.claims.filter((c) => c.source.kind !== "seeded").length;
  const analysis: VerifiedAnalysis = {
    groups: [...groups.values()],
    verified: { supported: verdicts.supported.length, total: realTotal },
    ranking: new Map(merged.ranking.map((r) => [r.fid, r.rank])),
    advisory: { severity_adjust: merged.severity_adjust, first_action: merged.first_action },
    candidate_links: merged.candidate_links,
  };
  if (summary !== undefined) analysis.summary = summary;
  return {
    kind: "ok",
    analysis,
    cached: allCached,
    shards_skipped: shardsSkipped,
    verifier: { seeded_false: verdicts.seeded_false, refuted: verdicts.refuted },
  };
}

interface Verification {
  verdicts: Map<string, FindingVerdict>;
  summary: FindingClaimsSummary;
  cached: boolean;
  violations: GateViolation[];
  quarantined?: GateViolation[];
  unavailable?: string;
}

// The finding claims: T3 asked about each finding on its own, worst first, with the records it cites.
async function verifyFindings(
  input: StageInput,
  t2Evidence: ReadonlyMap<string, EvidenceProjection>,
  deps: StageDeps,
  budget: CallBudget,
  calls: LlmCall[],
): Promise<Verification> {
  const out: Verification = { verdicts: new Map(), summary: noClaims(), cached: true, violations: [] };
  const verify = input.projection.verify;
  if (verify === undefined || verify.findings.length === 0) return out;
  const index = new Map(t2Evidence);
  try {
    for (const e of projectEvidence(verify.evidence, input.detector_packs)) index.set(e.ref, e);
  } catch (e) {
    const violations = projectionFailure(e);
    if (violations === null) throw e;
    out.violations.push(...violations);
    return out;
  }
  const candidates: FindingCandidate[] = [];
  for (const finding of verify.findings) {
    try {
      candidates.push({ finding, projection: projectFinding(finding, input.projection.accounts) });
    } catch (e) {
      if (projectionFailure(e) === null) throw e;
      out.summary.skipped++;
    }
  }
  const records = new Map<string, EvidenceRecord>();
  for (const e of [...input.projection.evidence, ...verify.evidence]) if ("eid" in e) records.set(e.eid, e);
  const builtAll = buildFindingClaims(
    candidates,
    index,
    tierBudget(input.lock, "t3").max_in,
    input.regions,
    outputBudget(input.lock, "t3"),
    records,
  );
  out.summary.skipped += builtAll.skipped;
  out.summary.over_cap += builtAll.over_cap;
  const pending = [...builtAll.batches];
  const halveClaims = (b: BuiltClaims): [BuiltClaims, BuiltClaims] | null =>
    halveFindingClaims(b, index, input.regions);
  let splits = 0;
  while (pending.length > 0) {
    const batch = pending.shift();
    if (batch === undefined) break;
    const real = batch.claims.filter((c) => c.source.kind === "finding").length;
    if (budget.remaining <= 0 || out.unavailable !== undefined) {
      out.summary.over_cap += real;
      continue;
    }
    let payload: T3Payload;
    try {
      payload = projectT3(batch.payload.claims, input.detector_packs, batch.payload.legend);
    } catch (e) {
      const violations = projectionFailure(e);
      if (violations === null || !(e instanceof ProjectionRejected)) throw e;
      out.violations.push(...violations.map((v) => ({ ...v, detail: claimsRefusalDetail(e.detail, batch.claims) })));
      out.summary.discarded++;
      continue;
    }
    out.summary.batches++;
    out.summary.asked += real;
    const claimEvidence = new Map(batch.claims.map((c) => [c.claim_id, new Set(c.evidence.map((e) => e.ref))]));
    const r = await ladder(
      "t3",
      payload as JsonValue,
      (raw) => gateT3(raw, { claims: claimEvidence, handles: input.handles, canaries: input.canaries }),
      input,
      deps,
      budget,
      0,
      calls,
      0,
      (v) => applyFindingVerdicts(batch.claims, v).ok,
    );
    if (r.kind === "quarantined") {
      out.quarantined = r.violations;
      return out;
    }
    if (r.kind === "unavailable") {
      out.unavailable = r.code;
      out.violations.push(...(r.violations ?? []));
      out.summary.asked -= real;
      out.summary.batches--;
      out.summary.over_cap += real;
      continue;
    }
    if (r.kind === "truncated") {
      // Half the claims, asked once more; a half that is cut off too is a batch this run does without. Never the same
      // batch again: the same claims can only buy the same cut-off answer at the same price.
      const halves = splits < MAX_OUTPUT_SPLITS ? halveClaims(batch) : null;
      if (halves === null) {
        // Asked and thrown away, like any batch the gate turned down — not "over the cap", which is a batch
        // that was never asked.
        out.violations.push({ gate: "G1", code: LLM_OUTPUT_TRUNCATED, detail: `${real} finding claims` });
        out.summary.discarded++;
        continue;
      }
      // Replaced by its two halves, which count themselves.
      out.summary.asked -= real;
      out.summary.batches--;
      splits++;
      pending.unshift(...halves);
      continue;
    }
    if (r.kind === "rejected") {
      out.violations.push(...r.violations);
      out.summary.discarded++;
      continue;
    }
    const applied = applyFindingVerdicts(batch.claims, r.value);
    out.summary.seeded_false += applied.seeded_false;
    out.summary.refuted += applied.refuted;
    if (!applied.ok) {
      out.summary.discarded++;
      out.violations.push({ gate: "G9", code: applied.reason, detail: applied.accepted_false.join(",") });
      continue;
    }
    out.cached &&= r.cached;
    for (const [fid, v] of applied.verdicts) {
      // A batch with nothing seedable gave the verifier no false claim to refute, so a `supported` from it is untested:
      // a verifier that ticks everything would pass. Its refutations stand — the conservative direction — and its ticks
      // are left out: the finding counts as asked and unanswered, never as verified.
      if (applied.seeded_false === 0 && v.verdict === "supported") continue;
      out.verdicts.set(fid, v);
      out.summary[v.verdict]++;
    }
  }
  return out;
}

// A T2 code after which asking T3 would only fail the same way: the run's calls or spend are gone, or the key itself is
// dead (the key codes are the preflight's today, named here so a sink that forwards one on a completion stops the stage
// the same way).
const NO_MORE_CALLS: ReadonlySet<string> = new Set([
  "LLM_CALL_CAP",
  "LLM_SPEND_CAP",
  "LLM_KEY_INVALID",
  "LLM_KEY_EXHAUSTED",
]);

export async function runModelStage(input: StageInput, deps: StageDeps): Promise<StageResult> {
  const calls: LlmCall[] = [];
  const seeded = input.canaries.instruction.length + 2;
  if (!input.enabled) return empty("not_enabled", calls, { canary: { seeded, hit: 0 } });
  let payload: T2Payload;
  try {
    payload = projectT2(input.projection);
  } catch (e) {
    const violations = projectionFailure(e);
    if (violations === null) throw e;
    return empty("rejected", calls, { code: "LLM_REJECTED", violations, canary: { seeded, hit: 0 } });
  }
  const budget = new CallBudget(input.max_calls_per_run);

  // Correlation only when a group has a NEW/CHANGED/REOPENED member (otherwise T0, no call).
  let correlation: Correlation | undefined;
  if (hasActiveGroup(payload)) {
    correlation = await correlate(payload, input, deps, budget, calls);
    if (correlation.kind === "quarantined") {
      return empty("quarantined", calls, {
        code: correlation.code,
        violations: correlation.violations,
        canary: { seeded, hit: correlation.code === "LLM_CANARY_HIT" ? 1 : 0 },
        verifier: correlation.verifier,
      });
    }
  }
  const verifier = correlation?.verifier ?? { seeded_false: 0, refuted: 0 };

  // The finding claims, whatever T2 did — unless T2 ended on a code that says nothing more can be asked
  // (NO_MORE_CALLS); the per-batch budget check and the breaker still bound what T3 may spend.
  const evidence = new Map<string, EvidenceProjection>(payload.evidence.map((e) => [e.ref, e]));
  const verification =
    correlation?.kind === "unavailable" && NO_MORE_CALLS.has(correlation.code)
      ? undefined
      : await verifyFindings(input, evidence, deps, budget, calls);
  if (verification?.quarantined !== undefined) {
    return empty("quarantined", calls, {
      code: "LLM_CANARY_HIT",
      violations: verification.quarantined,
      canary: { seeded, hit: 1 },
      verifier,
      finding_claims: verification.summary,
    });
  }

  const analysis = correlation?.kind === "ok" ? correlation.analysis : undefined;
  const verdicts = verification !== undefined && verification.verdicts.size > 0 ? verification.verdicts : undefined;
  const violations = [
    ...(correlation?.kind === "rejected" || correlation?.kind === "truncated" || correlation?.kind === "unavailable"
      ? correlation.violations
      : []),
    ...(verification?.violations ?? []),
  ];
  const base: Partial<StageResult> = {
    verifier,
    canary: { seeded, hit: 0 },
    shards_skipped: correlation?.kind === "ok" ? correlation.shards_skipped : 0,
    finding_claims: verification?.summary ?? noClaims(),
    violations,
  };
  if (analysis === undefined && verdicts === undefined) {
    // A gate refusal of the narrative is DEGRADED(LLM_REJECTED): the model contradicting the evidence in the story the
    // digest would have told. A finding-claims batch is not the narrative: it is discarded on its own and never grades
    // the run, whichever branch below ends the stage.
    if (correlation?.kind === "rejected") return empty("rejected", calls, { ...base, code: "LLM_REJECTED" });
    // The answer did not fit, or the ceiling was reached: a rules-only digest that says which, and a run that is not
    // degraded for it (rows 6-7).
    if (correlation?.kind === "truncated") return empty("rules_only", calls, { ...base, code: LLM_OUTPUT_TRUNCATED });
    if (correlation?.kind === "unavailable")
      return empty(endedStatus(correlation.code, "unavailable"), calls, { ...base, code: correlation.code });
    if (verification?.unavailable !== undefined)
      return empty(endedStatus(verification.unavailable, "unavailable"), calls, {
        ...base,
        code: verification.unavailable,
      });
    if (violations.some((v) => v.code === LLM_OUTPUT_TRUNCATED))
      return empty("rules_only", calls, { ...base, code: LLM_OUTPUT_TRUNCATED });
    // Reached only with no correlation at all — a T0 day: "ok" carries an analysis, and "rejected", "truncated",
    // "unavailable" and "quarantined" each returned above — so every violation here is verifyFindings' own: a batch
    // whose seeded false claim came back `supported`, a batch the gate refused, or a batch whose evidence the projector
    // would not send (a secret-shaped value or an unknown string, refused before any call).
    if (violations.length > 0) return empty("rules_only", calls, { ...base, code: LLM_CLAIMS_DISCARDED });
    return empty("skipped", calls, base);
  }
  const allCached = (correlation?.kind === "ok" ? correlation.cached : true) && (verification?.cached ?? true);
  // Verified with the narrative missing: the verdicts stand, and the ledger's outcome says why there is no narrative
  // beside them — the status never reads "unavailable" over verdicts the run paid for.
  const narrativeCode =
    correlation?.kind === "unavailable"
      ? correlation.code
      : correlation?.kind === "rejected"
        ? "LLM_REJECTED"
        : correlation?.kind === "truncated"
          ? LLM_OUTPUT_TRUNCATED
          : undefined;
  return {
    ...empty(allCached ? "cached" : "verified", calls, base),
    ...(narrativeCode === undefined ? {} : { code: narrativeCode }),
    ...(analysis === undefined ? {} : { analysis }),
    ...(verdicts === undefined ? {} : { verdicts }),
  };
}

export type { SupportedClaim };

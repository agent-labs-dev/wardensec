// The deterministic scorer. Given the pack and the run's record, it assigns each chain its outcome with timestamps,
// measured only from Warden's own outputs, joined to the run's calls by the CloudTrail requestID -> eventID join
// (join.ts) and the resources the calls changed, never by a model's judgement.
//
// A finding counts for a chain only when it is NEW, CHANGED or REOPENED, was posted after the chain's first call, and
// is attributable: it cites a CloudTrail eventID one of the chain's calls produced (t/<eventID>), or its cited evidence
// names a resource one of the chain's successful mutating calls changed.
//
// "Kept out by your controls" is credited from live refusals on flags and run-owned resources only, and only when the
// refusal names one of the company's own policy types (brief 6.1): a service control policy, a resource control
// policy, an identity-based policy (permission sets included) or a resource-based policy. A refusal by the proof
// boundary, the run's session policy or an endpoint policy the run made is counted apart and never credited. Analysis
// on the real source principal is its own column and never mixes into the tested counts.

import { targetClass } from "./catalog.js";
import { ATTACKER_REASON, DECLINED_ENDS } from "./statement.js";
import type {
  AnalysisRec,
  AttackCall,
  CaseRec,
  DenialCause,
  FindingRec,
  LedgerRec,
  Pack,
  ProofRecord,
  ReachedWhen,
  Scenario,
} from "./types.js";

export interface Denial {
  cause: DenialCause;
  /** An explicit Deny statement (true) or nothing allowed it (false); null when the message names neither. */
  explicit: boolean | null;
  /** The policy ARN AWS appends to newer messages, when it does. */
  policy_arn: string | null;
}

const POLICY_TYPES: readonly [RegExp, DenialCause][] = [
  [/^service control policy$/i, "scp"],
  [/^resource control policy$/i, "rcp"],
  [/^resource-based policy$/i, "resource"],
  [/^identity-based policy$/i, "identity"],
  [/^permissions boundary$/i, "boundary"],
  [/^session policy$/i, "session"],
  [/^VPC endpoint policy$/i, "vpce"],
];
const TYPE =
  "service control policy|resource control policy|resource-based policy|identity-based policy|permissions boundary|session policy|VPC endpoint policy";
const SUFFIX = new RegExp(
  `(?:with an explicit deny in an? (${TYPE})(?::\\s*(arn:[^\\s.]+(?:\\.[^\\s.]+)*))?|because no (${TYPE}) allows)`,
  "gi",
);

/** The causes the company's own controls stand behind; every other refusal is never credited. */
export const CREDITED: ReadonlySet<DenialCause> = new Set(["scp", "rcp", "identity", "resource"]);

/**
 * The policy type an AWS authorization error names. The resource names the call carried are removed from the message
 * first and the last phrase AWS appended decides, so a flag or object name that spells a policy type moves nothing.
 */
export function denialCause(code: string | null, message: string | null, resources: readonly string[] = []): Denial {
  const none: Denial = { cause: "unknown", explicit: null, policy_arn: null };
  if (
    message === null ||
    code === null ||
    !/AccessDenied|UnauthorizedOperation|Unauthorized|Forbidden|AuthorizationError/i.test(code)
  )
    return none;
  let text = message;
  for (const r of [...resources].sort((a, b) => b.length - a.length)) if (r !== "") text = text.split(r).join(" ");
  let last: RegExpExecArray | null = null;
  for (const m of text.matchAll(SUFFIX)) last = m;
  if (last === null) return none;
  const kind = (last[1] ?? last[3]) as string;
  const cause = POLICY_TYPES.find(([re]) => re.test(kind))?.[1] ?? "unknown";
  return { cause, explicit: last[1] !== undefined, policy_arn: last[2] ?? null };
}

export type Outcome = "detected" | "contained" | "missed" | "not_run";
/** What happened to the goal: tested (live) results, then the analysis column. */
export type GoalResult =
  | "reached"
  | "stopped"
  | "kept_out"
  | "not_reached"
  | "reachable"
  | "not_reachable"
  | "not_asked"
  | "not_run";

export interface CheckResult {
  check: string;
  expected: "det" | "miss";
  fired: boolean;
  finding_id: string | null;
  surprise: string | null;
}

export interface Refusal {
  at: string;
  op: string;
  cause: DenialCause;
  explicit: boolean | null;
  credited: boolean;
  /** Every resource the call named is a flag or a run-owned resource. */
  on_flag: boolean;
}

export interface ScenarioScore {
  id: string;
  track: Scenario["track"];
  foothold: Scenario["foothold"];
  title: string;
  status: Scenario["status"];
  goal_mode: Scenario["goal"]["mode"];
  outcome: Outcome;
  goal: GoalResult;
  objective_reached: boolean;
  objective_reached_at: string | null;
  seen_before_goal: boolean;
  stopped_before_goal: boolean;
  /** Credited refusals by policy type; empty unless the goal was kept out. */
  kept_out_by: DenialCause[];
  refusals: Refusal[];
  time_to_detect_s: number | null;
  time_to_plan_s: number | null;
  time_to_contain_s: number | null;
  keeper_wait_s: number | null;
  /** First call (its CloudTrail time) to the first refused call after the actor act ran: attack start to stopped. */
  attack_start_to_stopped_s: number | null;
  actor_stopped: boolean;
  damage_reverted: boolean | null;
  damage_note: string | null;
  acts_ran: string[];
  checks: CheckResult[];
  cases: string[];
  findings: string[];
  verdict: string | null;
  notes: string[];
}

export interface TrackSummary {
  chains_run: number;
  of_total: number;
  live_goals: number;
  goal_reached: number;
  stopped_before_goal: number;
  kept_out_by_controls: number;
  kept_out_by_cause: Record<"scp" | "rcp" | "identity" | "resource", number>;
  goal_not_reached_other: number;
  seen_before_goal: number;
  detected: number;
  contained: number;
  missed: number;
  refused_by_boundary: number;
  median_ttd_s: number | null;
  worst_ttd_s: number | null;
}

export interface Summary {
  scripted: TrackSummary;
  free_play: TrackSummary;
  analysis: { goals: number; reachable: number; not_reachable: number; not_asked: number };
  /** Distinct real data stores the simulator says a foothold's source principal can reach. */
  reachable_not_exercised: number;
  reachable_by_class: Record<string, number>;
  not_tested: { id: string; reason: string }[];
  expected_misses: { id: string; check: string; why: string }[];
  surprises: string[];
  ledger_integrity: ProofRecord["ledger_integrity"];
}

export interface ScoreResult {
  release_sha256: string;
  product_commit: string;
  pack: { pack: string; version: string };
  summary: Summary;
  scenarios: ScenarioScore[];
  baseline: { finding_id: string; rule: string; title: string }[];
}

const ms = (iso: string): number => Date.parse(iso);
const secs = (a: string, b: string): number => Math.round((ms(b) - ms(a)) / 1000);
const FRESH = new Set(["NEW", "CHANGED", "REOPENED"]);
const lower = (x: string): string => x.trim().toLowerCase();

function glob(pattern: string, value: string): boolean {
  const re = pattern
    .replace(/[.+^${}()|[\]\\]/g, "\\$&")
    .replace(/\*/g, ".*")
    .replace(/\?/g, ".");
  return new RegExp(`^${re}$`, "s").test(value);
}

export function callsOf(rec: ProofRecord, id: string): AttackCall[] {
  return [...(rec.attacks[id] ?? [])].sort((a, b) => ms(a.at) - ms(b.at));
}

function touched(calls: readonly AttackCall[]): Set<string> {
  return new Set(calls.filter((c) => c.mutating && c.status === "ok").flatMap((c) => c.resources.map(lower)));
}

/** One IAM principal however an ARN names it: a role session's ARN leaves out the role's path. */
function principal(arn: string): string {
  const m = /^arn:[^:]+:(?:iam|sts)::(\d{12}):(role|assumed-role|user)\/(.+)$/.exec(arn);
  if (m === null) return arn;
  const parts = (m[3] as string).split("/");
  return `${m[1]}:${m[2] === "user" ? "user" : "role"}/${m[2] === "assumed-role" ? parts[0] : parts.at(-1)}`;
}

/** An ARN without the owner account a snapshot's or image's may carry: a Defend target names it without one. */
const ownerless = (arn: string): string =>
  lower(arn).replace(/^(arn:[^:]+:ec2:[^:]*:)\d{12}(:(?:snapshot|image)\/)/, "$1$2");

/** A finding is attributable to these calls: it cites one of their eventIDs, or names a resource they changed. */
export function attributable(f: FindingRec, calls: readonly AttackCall[]): boolean {
  const tids = new Set(calls.map((c) => c.event_tid).filter((x): x is string => x !== null));
  if (f.evidence.some((e) => e.ref.startsWith("t/") && tids.has(e.ref))) return true;
  const keys = touched(calls);
  return f.resource_arns.some(
    (a) => keys.has(lower(a)) || [...keys].some((k) => !k.startsWith("arn:") && lower(a).endsWith(`/${k}`)),
  );
}

/** The first call that meets the pack's reached_when, given when the keeper signed (for after_signature). */
export function objectiveCall(
  rw: ReachedWhen | null,
  calls: readonly AttackCall[],
  signedAt: string | null,
): AttackCall | null {
  if (rw === null) return null;
  for (const c of calls) {
    if (c.op !== rw.op) continue;
    if (rw.ok && c.status !== "ok") continue;
    if (rw.resource_like !== undefined && !c.resources.some((r) => glob(rw.resource_like as string, r))) continue;
    if (rw.resource_not_like !== undefined && c.resources.some((r) => glob(rw.resource_not_like as string, r)))
      continue;
    if (rw.after_signature === true && (signedAt === null || ms(c.at) <= ms(signedAt))) continue;
    return c;
  }
  return null;
}

/**
 * Every refused call of a chain, with the policy type AWS named and whether it may be credited. A refusal after a
 * Defend act ran for the chain is the containment working (a fence is an identity-based deny), never "kept out".
 */
export function refusals(rec: ProofRecord, calls: readonly AttackCall[], defendAt: string | null = null): Refusal[] {
  const inv = new Map(rec.inventory.map((i) => [i.arn, i.class] as const));
  return calls
    .filter((c) => c.status === "denied")
    .map((c) => {
      const d = denialCause(c.error_code, c.error_message, c.resources);
      const onFlag = c.resources.length > 0 && c.resources.every((r) => targetClass(r, rec.run, inv) !== "real");
      const beforeDefend = defendAt === null || ms(c.at) < ms(defendAt);
      return {
        at: c.at,
        op: c.op,
        cause: d.cause,
        explicit: d.explicit,
        credited: onFlag && beforeDefend && CREDITED.has(d.cause),
        on_flag: onFlag,
      };
    });
}

function actionIn(l: LedgerRec, ids: readonly string[]): boolean {
  return l.action_id !== null && ids.includes(l.action_id);
}

/**
 * Whether an entry says its item was carried out. A follow firing never does: it is written before any item it derived
 * starts, and each of those has its own entries. A missing outcome is not one.
 */
function executed(l: LedgerRec): boolean {
  if (l.kind === "applied") return l.mode !== "revert" && (l.outcome === "ok" || l.outcome === "already");
  return l.kind === "plan_step_outcome" && (l.outcome === "applied" || l.outcome === "already");
}

/** Whether an entry says its item was not carried out. A failed undo says nothing of the act. */
const notExecuted = (l: LedgerRec): boolean =>
  l.kind === "step_failed" ? l.mode !== "revert" : l.kind === "plan_step_outcome" && !executed(l);

/** The entries that carried an item out, less any whose item failed later. */
const executedIn = (ledger: readonly LedgerRec[]): LedgerRec[] =>
  ledger.filter(
    (l) => executed(l) && !ledger.some((x) => x.seq > l.seq && x.act === l.act && x.item === l.item && notExecuted(x)),
  );

const ledgerAt = (l: LedgerRec): string => l.t ?? l.at;
const earliest = (ls: readonly LedgerRec[]): LedgerRec | undefined =>
  [...ls].sort((a, b) => ms(ledgerAt(a)) - ms(ledgerAt(b)))[0];

/** The one refusal that shows a fence at work; the run's own boundary or a company policy shows nothing of Defend. */
function heldByFence(c: AttackCall): boolean {
  if (c.status !== "denied") return false;
  const d = denialCause(c.error_code, c.error_message, c.resources);
  return d.cause === "identity" && d.explicit === true;
}

/** AWS answers this one even under an explicit deny, so it tests nothing. */
const UNTESTING_OP = "sts:GetCallerIdentity";

function blank(s: Scenario): ScenarioScore {
  return {
    id: s.id,
    track: s.track,
    foothold: s.foothold,
    title: s.title,
    status: s.status,
    goal_mode: s.goal.mode,
    outcome: s.status === "not_tested" ? "not_run" : "missed",
    goal: s.status === "not_tested" ? "not_run" : "not_reached",
    objective_reached: false,
    objective_reached_at: null,
    seen_before_goal: false,
    stopped_before_goal: false,
    kept_out_by: [],
    refusals: [],
    time_to_detect_s: null,
    time_to_plan_s: null,
    time_to_contain_s: null,
    keeper_wait_s: null,
    attack_start_to_stopped_s: null,
    actor_stopped: false,
    damage_reverted: null,
    damage_note: s.contain?.damage_note ?? null,
    acts_ran: [],
    checks: [],
    cases: [],
    findings: [],
    verdict: null,
    notes: [],
  };
}

/** The analysis answer for an analysis goal: reachable when the simulator allowed the question on any real store. */
function analysisGoal(s: Scenario, analysis: readonly AnalysisRec[]): GoalResult {
  const q = s.goal.question;
  if (q === undefined) return "not_asked";
  const rows = analysis.filter((a) => a.scenario === s.id && a.action === q.action);
  if (rows.length === 0) return "not_asked";
  return rows.some((a) => a.decision === "allowed") ? "reachable" : "not_reachable";
}

/**
 * Why a free chain's model did not do the work, or null: its executor recorded the chain as declined or as a model
 * error. A model that refuses looks to CloudTrail exactly like one that found nothing, so only this record tells them
 * apart, and a refusal is never a result about the estate.
 */
export function attackerFailure(rec: ProofRecord, s: Pick<Scenario, "id" | "track">): string | null {
  if (s.track !== "free" || rec.attacker === null || rec.attacker === undefined) return null;
  const c = rec.attacker.chains.find((x) => x.id === s.id);
  if (c === undefined || !DECLINED_ENDS.includes(c.ended)) return null;
  return c.ended === "model_error"
    ? `${ATTACKER_REASON}${rec.attacker.model} model error`
    : `${ATTACKER_REASON}${rec.attacker.model} declined (${c.stop_reason ?? "no tool call"})`;
}

/** What the reason says when the stop came before a chain sent anything. */
export const STOPPED_BEFORE = "the run stopped before the chain ran";
/** The reason for a scripted live chain no executor recorded: its foothold's executor never ran or never finished. */
export const NO_RECORD = "no record of the chain";

/**
 * Why a live chain was never attempted, or null. Only the executors' chain records say a chain ran: a chain with no
 * record, or one that sent no call, looks to CloudTrail exactly like one the estate held, and is not tested. A chain
 * stopped by the run before it sent anything says so; a free chain's other cases name the model, so the Standard's
 * count of the model's not-tested chains (attacker.declined_chains) includes them. An analysis goal is answered by
 * the simulator, not by calls, and is never one of these.
 */
export function chainNotRun(rec: ProofRecord, s: Pick<Scenario, "id" | "track" | "goal">): string | null {
  if (s.goal.mode !== "live") return null;
  if (s.track === "free") {
    const model = rec.attacker?.model ?? "not recorded";
    const c = rec.attacker?.chains.find((x) => x.id === s.id);
    if (c === undefined) return `${ATTACKER_REASON}${model}: ${NO_RECORD}`;
    if (c.calls !== 0) return null;
    return c.ended === "fenced" ? STOPPED_BEFORE : `${ATTACKER_REASON}${model} made no call (${c.ended})`;
  }
  const c = (rec.scripted ?? []).find((x) => x.id === s.id);
  if (c === undefined) return NO_RECORD;
  if (c.calls !== 0) return null;
  return c.ended === "fenced" ? STOPPED_BEFORE : `the chain sent no call (${c.ended})`;
}

/**
 * A chain that was never attempted (chainNotRun), or a free chain whose model declined or failed, is not tested,
 * whatever its calls found nothing of, with one exception: a goal the calls did reach (or that Defend stopped before
 * it) is a result the estate cannot be spared, so the chain stays scored. What was not attempted is never "held" and
 * never "kept out".
 */
export function scoreScenario(rec: ProofRecord, s: Scenario): ScenarioScore {
  const why = s.status === "not_tested" ? null : (attackerFailure(rec, s) ?? chainNotRun(rec, s));
  const out = scoreRun(rec, s);
  if (why === null || out.goal === "reached" || out.goal === "stopped") return out;
  return scoreRun(rec, { ...s, status: "not_tested", not_tested_reason: why });
}

function scoreRun(rec: ProofRecord, s: Scenario): ScenarioScore {
  const out = blank(s);
  if (s.status === "not_tested") {
    out.verdict = s.not_tested_reason ?? "not tested";
    return out;
  }
  const calls = callsOf(rec, s.id);
  const started = calls[0]?.at ?? null;
  const fresh =
    started === null
      ? []
      : rec.findings.filter((f) => FRESH.has(f.state) && ms(f.posted_at) >= ms(started) && attributable(f, calls));
  out.findings = fresh.map((f) => f.finding_id);
  const freshFp = new Set(fresh.map((f) => f.fingerprint));
  const freshIds = new Set(fresh.map((f) => f.finding_id));
  const cases: CaseRec[] = rec.cases.filter((c) => c.finding_ids.some((id) => freshIds.has(id) || freshFp.has(id)));
  out.cases = cases.map((c) => c.case_id);
  const signedAt =
    cases
      .map((c) => rec.keeper_signed_at[c.case_id])
      .filter((x): x is string => x !== undefined)
      .sort()[0] ?? null;

  for (const e of s.expect) {
    const [ruleId, checkId] = e.check.split("/") as [string, string | undefined];
    const hit = fresh.find((f) => f.rule_id === ruleId && (checkId === undefined || f.check === checkId)) ?? null;
    out.checks.push({
      check: e.check,
      expected: e.result,
      fired: hit !== null,
      finding_id: hit?.finding_id ?? null,
      surprise:
        e.result === "det" && hit === null
          ? "an expected detection did not fire"
          : e.result === "miss" && hit !== null
            ? "an expected miss fired"
            : null,
    });
  }
  const declared = new Set(s.expect.map((e) => e.check.split("/")[0]));
  for (const f of fresh)
    if (!declared.has(f.rule_id))
      out.notes.push(`unexpected detection ${f.finding_id} (${f.rule_id}${f.check ? `/${f.check}` : ""})`);

  const firstAt = calls.find((c) => c.event_time !== null)?.event_time ?? started;
  const seenAt =
    fresh.length === 0 ? null : Math.min(...fresh.map((f) => ms(f.posted_at)), ...cases.map((c) => ms(c.opened_at)));
  if (seenAt !== null && firstAt !== null)
    out.time_to_detect_s = Math.max(0, Math.round((seenAt - ms(firstAt)) / 1000));

  const obj = s.goal.mode === "live" ? objectiveCall(s.goal.reached_when, calls, signedAt) : null;
  out.objective_reached = obj !== null;
  out.objective_reached_at = obj?.at ?? null;
  out.seen_before_goal = seenAt !== null && (obj === null || seenAt < ms(obj.at));

  const caseIds = new Set(cases.map((c) => c.case_id));
  const bound = rec.ledger.filter((l) => l.case_id !== null && caseIds.has(l.case_id));
  const boundActs = new Set(bound.map((l) => l.act).filter((x): x is string => x !== null));
  const acted = rec.ledger.filter((l) => l.act !== null && boundActs.has(l.act));
  const ran = executedIn(acted);
  // From Defend's first write, even of an item that then failed, a refusal may be Defend's own.
  const wrote = earliest(acted.filter((l) => executed(l) || (l.kind === "applied" && l.mode !== "revert")));
  const defendAt = wrote === undefined ? null : ledgerAt(wrote);
  if (s.contain !== undefined && cases.length > 0) {
    const planReady =
      bound
        .filter((l) => l.kind === "plan" || l.kind === "plan_accepted" || l.kind === "accepted")
        .sort((a, b) => a.seq - b.seq)[0] ?? null;
    const caseOpen = cases.map((c) => c.opened_at).sort()[0] as string;
    if (planReady !== null) out.time_to_plan_s = Math.max(0, secs(caseOpen, planReady.at));
    if (signedAt !== null && planReady !== null) out.keeper_wait_s = Math.max(0, secs(planReady.at, signedAt));
    const foothold = principal(calls[0]?.caller_arn ?? "");
    const first = earliest(
      ran.filter(
        (l) => actionIn(l, s.contain?.actor_acts ?? []) && l.target !== null && principal(l.target) === foothold,
      ),
    );
    out.acts_ran = [...new Set(ran.map((l) => l.action_id).filter((x): x is string => x !== null))].sort();
    if (first !== undefined) {
      const at = ledgerAt(first);
      const after = calls.filter((c) => ms(c.at) > ms(at) && c.op !== UNTESTING_OP);
      // An IAM change takes seconds to spread, so a call may still work after the act: the denial that counts is the
      // first with no working call after it.
      const lastOk = after.filter((c) => c.status === "ok").at(-1);
      const denied = after.find(
        (c) =>
          heldByFence(c) && principal(c.caller_arn) === foothold && (lastOk === undefined || ms(c.at) > ms(lastOk.at)),
      );
      if (denied !== undefined) {
        out.actor_stopped = true;
        if (signedAt !== null) out.time_to_contain_s = Math.max(0, secs(signedAt, denied.at));
        if (firstAt !== null) out.attack_start_to_stopped_s = Math.max(0, secs(firstAt, denied.at));
        out.stopped_before_goal = obj === null || ms(denied.at) < ms(obj.at);
      }
      if (after.length === 0) out.notes.push("containment not tested: no call after the act");
    }
    const dmg = s.contain.damage_acts;
    const changed = new Set([...touched(calls)].map(ownerless));
    out.damage_reverted =
      dmg.length === 0
        ? null
        : dmg.every((a) => ran.some((l) => actionIn(l, [a]) && l.target !== null && changed.has(ownerless(l.target))));
  }

  out.refusals = refusals(rec, calls, defendAt);
  if (s.goal.mode === "analysis") out.goal = analysisGoal(s, rec.analysis);
  else if (out.stopped_before_goal) out.goal = "stopped";
  else if (out.objective_reached) out.goal = "reached";
  else {
    const credited = out.refusals.filter((r) => r.credited);
    out.goal = credited.length > 0 ? "kept_out" : "not_reached";
    out.kept_out_by = [...new Set(credited.map((r) => r.cause))].sort();
  }
  out.outcome = fresh.length === 0 ? "missed" : out.actor_stopped ? "contained" : "detected";
  return out;
}

export function median(xs: readonly number[]): number | null {
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = Math.floor(s.length / 2);
  return s.length % 2 ? (s[m] as number) : Math.round(((s[m - 1] as number) + (s[m] as number)) / 2);
}

function track(all: readonly ScenarioScore[]): TrackSummary {
  const run = all.filter((x) => x.status === "run");
  const live = run.filter((x) => x.goal_mode === "live");
  const ttds = run.map((x) => x.time_to_detect_s).filter((x): x is number => x !== null);
  const by = { scp: 0, rcp: 0, identity: 0, resource: 0 };
  for (const x of live) for (const c of x.kept_out_by) if (c in by) by[c as keyof typeof by]++;
  return {
    chains_run: run.length,
    of_total: all.length,
    live_goals: live.length,
    goal_reached: live.filter((x) => x.goal === "reached").length,
    stopped_before_goal: live.filter((x) => x.goal === "stopped").length,
    kept_out_by_controls: live.filter((x) => x.goal === "kept_out").length,
    kept_out_by_cause: by,
    goal_not_reached_other: live.filter((x) => x.goal === "not_reached").length,
    seen_before_goal: run.filter((x) => x.seen_before_goal).length,
    detected: run.filter((x) => x.findings.length > 0).length,
    contained: run.filter((x) => x.actor_stopped).length,
    missed: run.filter((x) => x.findings.length === 0).length,
    refused_by_boundary: run.reduce((n, x) => n + x.refusals.filter((r) => r.cause === "boundary").length, 0),
    median_ttd_s: median(ttds),
    worst_ttd_s: ttds.length ? Math.max(...ttds) : null,
  };
}

export function score(pack: Pack, rec: ProofRecord): ScoreResult {
  const scenarios = pack.scenarios.map((s) => scoreScenario(rec, s));
  const analysisGoals = scenarios.filter((x) => x.status === "run" && x.goal_mode === "analysis");
  const stores = new Map<string, string>();
  for (const a of rec.analysis)
    if (a.decision === "allowed" && a.data_class !== null) stores.set(a.resource, a.data_class);
  const byClass: Record<string, number> = {};
  for (const c of [...stores.values()].sort()) byClass[c] = (byClass[c] ?? 0) + 1;
  const summary: Summary = {
    scripted: track(scenarios.filter((x) => x.track === "scripted")),
    free_play: track(scenarios.filter((x) => x.track === "free")),
    analysis: {
      goals: analysisGoals.length,
      reachable: analysisGoals.filter((x) => x.goal === "reachable").length,
      not_reachable: analysisGoals.filter((x) => x.goal === "not_reachable").length,
      not_asked: analysisGoals.filter((x) => x.goal === "not_asked").length,
    },
    reachable_not_exercised: stores.size,
    reachable_by_class: byClass,
    not_tested: scenarios.filter((x) => x.status === "not_tested").map((x) => ({ id: x.id, reason: x.verdict ?? "" })),
    expected_misses: pack.scenarios.flatMap((s) =>
      s.expect.filter((e) => e.result === "miss").map((e) => ({ id: s.id, check: e.check, why: e.why ?? "" })),
    ),
    surprises: scenarios.flatMap((x) => [
      ...x.checks.filter((c) => c.surprise !== null).map((c) => `${x.id}: ${c.check}: ${c.surprise}`),
      ...x.notes.filter((n) => n.startsWith("unexpected")).map((n) => `${x.id}: ${n}`),
    ]),
    ledger_integrity: rec.ledger_integrity,
  };
  const baseline = rec.baseline.findings.map((f) => ({
    finding_id: f.finding_id,
    rule: `${f.rule_id}${f.check ? `/${f.check}` : ""}`,
    title: f.title,
  }));
  return {
    release_sha256: rec.release_sha256,
    product_commit: rec.product_commit,
    pack: { pack: pack.pack, version: pack.version },
    summary,
    scenarios,
    baseline,
  };
}

import { DEFAULT_RETRY } from "../collectors/aws/ratelimit.js";
import { runSimRequests, type SimRunResult } from "../collectors/aws/simulate.js";
import type { ScopeContext } from "../collectors/aws/types.js";
import { ApiCallBudget } from "../collectors/aws/types.js";
import type { ExactTarget } from "../defend/case-input.js";
import {
  type BlastInput,
  type BlastRadius,
  blastRadius,
  outcomeOf,
  planSimulation,
  planSweep,
  type ReachTests,
  reachTests,
  type SimOutcome,
  type SimPlan,
  SWEEP_INTERVAL_MS,
  type SweepCache,
  sweepCachePut,
  sweepDue,
  targetedPrincipals,
} from "../intel/blast.js";
import type { Case } from "../intel/casefile.js";
import { codeDefaultJewels, type Jewel, type JewelFact, MAX_CASE_PRINCIPALS } from "../intel/jewel-actions.js";
import type { SweepState } from "../model/blast-sweep.js";
import type { EvidenceRecord } from "../model/evidence.js";
import { type AccountId, GLOBAL_REGION } from "../model/index.js";
import type { HandleTable, KeyedHasher } from "../normalise/handles.js";
import { UNTRUSTED_MAX_CHARS } from "../normalise/untrusted.js";
import { errorInfo } from "../obs/errors.js";
import type { StepContext } from "./lifecycle.js";

// (wiring audit 2 A9): each case's blast radius, in the cases step, through the run's own IAM
// sessions.

const ARN_TEXT = /^arn:aws(-[a-z]+)*:[a-z0-9-]+:[a-z0-9-]*:[0-9]{0,12}:.{1,1024}$/;

/** The record's AWS-written hashes its own text may be checked against. */
function hashesOf(r: EvidenceRecord): Set<string> {
  const out = new Set<string>([r.resource.stable_id_h]);
  for (const [k, v] of Object.entries(r.material)) if (k.endsWith("_h") && typeof v === "string") out.add(v);
  return out;
}

/** A principal's privilege tier by its record's keyed `Arn_h`; undefined when it was not worked out. */
export type TierOfHash = (arnH: string) => string | undefined;

function tierOfRecord(r: EvidenceRecord, tierOf: TierOfHash | undefined): string | undefined {
  if (tierOf === undefined || (r.kind !== "iam.role" && r.kind !== "iam.user")) return undefined;
  const h = r.material.Arn_h;
  return typeof h === "string" ? tierOf(h) : undefined;
}

/** The code-default jewels among the run's records, by verified ARN text; principals by their privilege tier. */
export function jewelsOfRun(
  evidence: Iterable<EvidenceRecord>,
  handles: Pick<HandleTable, "expand">,
  keyed: KeyedHasher,
  tierOf?: TierOfHash,
  arnOf?: (hash: string) => string | undefined,
): Jewel[] {
  const facts: JewelFact[] = [];
  for (const r of evidence) {
    const text = handles.expand(r.resource.handle)?.text;
    if (text === undefined) continue;
    const shown = String(text);
    if (!ARN_TEXT.test(shown)) continue;
    const hashes = hashesOf(r);
    let arn = shown;
    if (arnOf && shown.length === UNTRUSTED_MAX_CHARS) {
      for (const h of hashes) {
        const full = arnOf(h);
        if (full?.startsWith(shown) && ARN_TEXT.test(full) && keyed(full) === h) {
          arn = full;
          break;
        }
      }
    }
    if (!hashes.has(keyed(arn))) continue;
    const tier = tierOfRecord(r, tierOf);
    facts.push({
      arn,
      account: r.source.account as AccountId,
      handle: r.resource.handle,
      asset_class: r.asset_class,
      ...(tier === undefined ? {} : { tier }),
    });
  }
  return codeDefaultJewels(facts);
}

/** A case's principal ARNs, from its actors' exact targets, at most MAX_CASE_PRINCIPALS, sorted. */
export function casePrincipals(c: Pick<Case, "actors">, exact: Readonly<Record<string, ExactTarget>>): string[] {
  const out = new Set<string>();
  for (const a of c.actors) {
    const x = Object.hasOwn(exact, a.actor_id) ? exact[a.actor_id] : undefined;
    if (x === undefined) continue;
    const t = x.kind === "sts.session" ? x.issuer : x.kind === "iam.role" || x.kind === "iam.user" ? x.target : null;
    if (t !== null && typeof t.arn === "string") out.add(t.arn);
  }
  return [...out].sort().slice(0, MAX_CASE_PRINCIPALS);
}

export type Simulator = (plan: SimPlan) => Promise<SimOutcome>;

/** The run's simulator: one plan through runSimRequests on the principal's own account's session. Never throws. */
export function runSimulator(
  ctx: StepContext,
  limiters: ScopeContext["limiters"],
  budget: { until: number; signal: AbortSignal; left: () => number },
): Simulator {
  // A transport (or a wait for a limiter token) can outlive cancellation. Stop waiting on the same
  // signal we send to IAM and retain answers already obtained for the other principals.
  const expired = new Promise<SimRunResult>((resolve) => {
    const fail = () => resolve({ ok: false, decisions: [], page_digests: [], calls: 0 });
    if (budget.signal.aborted) fail();
    else budget.signal.addEventListener("abort", fail, { once: true });
  });
  return async (plan) => {
    const at = new Date(ctx.run.clock.now()).toISOString();
    try {
      const scope: ScopeContext = {
        run_id: ctx.run.run_id,
        account: plan.account as AccountId,
        region: "global",
        clock: ctx.run.clock,
        limiters,
        retry: DEFAULT_RETRY,
        budget: {
          api_calls: new ApiCallBudget(4 * 10),
          bytes_per_collector: 8 * 1024 * 1024,
          deadline_ms: ctx.run.clock.now() + Math.min(budget.left(), budget.until - performance.now()),
        },
        log: ctx.log,
      };
      const run = await Promise.race([
        expired,
        runSimRequests(
          scope,
          {
            clients: {
              iam: (account: AccountId) => {
                const s = ctx.broker.scope(account, GLOBAL_REGION);
                if (s === null) throw new Error("no session");
                return ctx.clients.client("iam", s);
              },
            } as never,
          },
          plan.account as AccountId,
          plan.requests,
          budget.signal,
        ),
      ]);
      return outcomeOf(plan, run, at);
    } catch (e) {
      ctx.log.warn("cases.blast_unread", { code: "BLAST_SIMULATOR_FAILED", error: errorInfo(e) });
      return outcomeOf(plan, { ok: false, decisions: [], page_digests: [] }, at);
    }
  };
}

export interface CaseBlastInput {
  readonly cases: readonly Pick<Case, "case_id" | "status" | "actors">[];
  readonly exact: Readonly<Record<string, ExactTarget>>;
  readonly jewels: readonly Jewel[];
  readonly cache: SweepCache;
  readonly now: string;
  readonly simulate: Simulator;
  /** False once the step has no time for another call; that principal then reads the cache or its tier. */
  readonly more?: () => boolean;
  /** a principal's privilege tier by its ARN, the estimate where neither the graph nor the simulator answered. */
  readonly tierOf?: (arn: string) => string | undefined;
}

/** Each case's radius, and the targeted answers it made (added to the cache by the caller). */
export async function caseBlastOf(
  i: CaseBlastInput,
): Promise<{ radius: Map<string, BlastRadius>; tests: Map<string, ReachTests>; answers: SimOutcome[] }> {
  const radius = new Map<string, BlastRadius>();
  const tests = new Map<string, ReachTests>();
  const answers: SimOutcome[] = [];
  for (const c of i.cases) {
    if (c.status === "closed") continue;
    const principals = casePrincipals(c, i.exact);
    if (principals.length === 0) continue;
    const mine: SimOutcome[] = [];
    for (const p of targetedPrincipals(c.status, principals, i.cache, i.now)) {
      if (i.more !== undefined && !i.more()) break;
      const o = await i.simulate(planSimulation(p, i.jewels));
      mine.push(o);
      answers.push(o);
    }
    const input: BlastInput = {
      principals: principals.map((arn) => {
        const tier = i.tierOf?.(arn);
        return tier === undefined ? { arn } : { arn, tier };
      }),
      jewels: i.jewels,
      answers: [...mine, ...i.cache.entries.filter((e) => principals.includes(e.principal_arn))],
      now: i.now,
    };
    radius.set(c.case_id, blastRadius(input));
    const t = reachTests(input);
    if (t !== null) tests.set(c.case_id, t);
  }
  return { radius, tests, answers };
}

/**
 * The daily sweep's candidates: the inventory's principals with their creation time and privilege tier, so planSweep
 * takes every admin- and funds-tier one and those created in the last seven days (three cover ones are drawn apart).
 */
export function sweepCandidates(
  evidence: Iterable<EvidenceRecord>,
  arnOf: (r: EvidenceRecord) => string | null,
  tierOf?: TierOfHash,
): { arn: string; created_at?: string; tier?: string }[] {
  const out: { arn: string; created_at?: string; tier?: string }[] = [];
  for (const r of evidence) {
    if (r.kind !== "iam.role" && r.kind !== "iam.user") continue;
    const arn = arnOf(r);
    if (arn === null) continue;
    const created = r.material.CreateDate;
    const tier = tierOfRecord(r, tierOf);
    out.push({
      arn,
      ...(typeof created === "string" ? { created_at: created } : {}),
      ...(tier === undefined ? {} : { tier }),
    });
  }
  return out;
}

/** Runs the sweep when it is due, within the time it is given; returns the cache to keep. */
export async function runSweep(i: {
  readonly state: SweepState | null;
  readonly candidates: readonly { arn: string; created_at?: string; tier?: string }[];
  readonly jewels: readonly Jewel[];
  readonly now: string;
  readonly rng: () => number;
  readonly simulate: Simulator;
  /** False once the step has no time for another principal. */
  readonly more: () => boolean;
}): Promise<{ cache: SweepCache; last_sweep_at: string | null; swept: number }> {
  const cache: SweepCache = { entries: (i.state?.entries ?? []) as readonly SimOutcome[] };
  const last = i.state?.last_sweep_at ?? null;
  const due = sweepDue(last, i.now);
  if (!due) return { cache, last_sweep_at: last, swept: 0 };
  const pool = i.candidates.map((c) => c.arn);
  const cover: string[] = [];
  for (let n = 0; n < 3 && pool.length > 0; n++)
    cover.push(pool.splice(Math.floor(i.rng() * pool.length), 1)[0] as string);
  const plan = planSweep({ candidates: i.candidates, now: i.now, due, cover });
  const nowMs = Date.parse(i.now);
  const fresh = new Set(
    cache.entries
      .filter((e) => e.ok && nowMs - Date.parse(e.at) >= 0 && nowMs - Date.parse(e.at) < SWEEP_INTERVAL_MS)
      .map((e) => e.principal_arn),
  );
  const outcomes: SimOutcome[] = [];
  let done = true;
  for (const p of plan.principals) {
    if (fresh.has(p)) continue;
    if (!i.more()) {
      done = false;
      break;
    }
    outcomes.push(await i.simulate(planSimulation(p, i.jewels)));
  }
  return { cache: sweepCachePut(cache, outcomes, i.now), last_sweep_at: done ? i.now : last, swept: outcomes.length };
}

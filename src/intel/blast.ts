// Blast radius.

import { sha256Hex } from "../model/primitives.js";
import type { CaseStatus } from "./casefile.js";
import {
  JEWEL_ACTIONS,
  type Jewel,
  type JewelClass,
  type JewelKind,
  kindOfAction,
  kindOfArn,
  MAX_CASE_PRINCIPALS,
  MAX_SIM_ACTIONS,
  MAX_SIM_RESOURCES,
  simResources,
} from "./jewel-actions.js";

export type BlastBasis = "graph" | "simulator" | "tier_only";
export type SimRef = `sim/${string}`;
export type PathId = `path/${string}`;

/** Closed gap codes; each is a sentence the page renders, never estate text. */
export const BLAST_GAPS = [
  "resource_policies_not_evaluated",
  "cross_account_jewels",
  "too_many_jewels",
  "too_many_principals",
  "principal_not_simulable",
  "simulator_unavailable",
  "not_in_sweep_yet",
  "missing_context",
] as const;
export type BlastGap = (typeof BLAST_GAPS)[number];

/** At most this many calls per principal (so at most 40 jewel resources). */
export const MAX_CALLS_PER_PRINCIPAL = 4;
/** The sweep runs once a day; a sweep answer older than two days is no answer. */
export const SWEEP_INTERVAL_MS = 24 * 3_600_000;
export const SWEEP_STALE_MS = 48 * 3_600_000;
/** A principal created within this window is "new" and rides the daily sweep. */
export const SWEEP_NEW_MS = 7 * 24 * 3_600_000;
export const MAX_SWEEP_PRINCIPALS = 300;
/** In attack mode a cached answer younger than this is used instead of another call. */
export const TARGETED_FRESH_MS = 3_600_000;

const PRINCIPAL_KINDS: ReadonlySet<JewelKind> = new Set(["role", "user"]);

/** One SimulatePrincipalPolicy request: exactly what is sent. */
export interface SimRequest {
  readonly principal_arn: string;
  readonly actions: readonly string[];
  readonly resource_arns: readonly string[];
}

export interface SimPlan {
  readonly principal_arn: string;
  readonly account: string;
  readonly requests: readonly SimRequest[];
  // The jewels the requests ask about, by ARN.
  readonly checked: readonly string[];
  readonly gaps: readonly BlastGap[];
}

const accountOf = (arn: string): string => arn.split(":")[4] ?? "";

/** A role or user ARN the simulator accepts as its policy source; anything else is never sent. */
export function simulablePrincipal(arn: string): boolean {
  const k = kindOfArn(arn);
  return k !== null && PRINCIPAL_KINDS.has(k);
}

/**
 * The requests for one principal: every code-default jewel in its own account, in the jewels' fixed order, at most ten
 * resources and only the actions that apply to them per call, at most four calls.
 */
export function planSimulation(principalArn: string, jewels: readonly Jewel[]): SimPlan {
  const account = accountOf(principalArn);
  if (!simulablePrincipal(principalArn))
    return { principal_arn: principalArn, account, requests: [], checked: [], gaps: ["principal_not_simulable"] };
  const gaps = new Set<BlastGap>(["resource_policies_not_evaluated"]);
  const mine = jewels.filter((j) => {
    if (j.account === account) return true;
    gaps.add("cross_account_jewels");
    return false;
  });
  const requests: SimRequest[] = [];
  const checked: string[] = [];
  let chunk: Jewel[] = [];
  let size = 0;
  const flush = (): void => {
    if (chunk.length === 0) return;
    const kinds = new Set<JewelKind>(chunk.flatMap((j) => simResources(j).map((r) => kindOfArn(r) as JewelKind)));
    const actions = JEWEL_ACTIONS.filter((a) => kinds.has(a.on)).map((a) => a.action);
    requests.push(
      Object.freeze({
        principal_arn: principalArn,
        actions: Object.freeze(actions.slice(0, MAX_SIM_ACTIONS)),
        resource_arns: Object.freeze(chunk.flatMap(simResources)),
      }),
    );
    checked.push(...chunk.map((j) => j.arn));
    chunk = [];
    size = 0;
  };
  for (const j of mine) {
    const n = simResources(j).length;
    if (size + n > MAX_SIM_RESOURCES) flush();
    if (requests.length >= MAX_CALLS_PER_PRINCIPAL) {
      gaps.add("too_many_jewels");
      break;
    }
    chunk.push(j);
    size += n;
  }
  flush();
  return { principal_arn: principalArn, account, requests, checked, gaps: [...gaps].sort() };
}

// ---- answers ----

export type SimDecision = "allowed" | "possible";

/** One (action, resource) pair the simulator allowed, or could not decide (`possible`), of matching kinds. */
export interface SimPair {
  readonly action: string;
  readonly resource: string;
  readonly decision: SimDecision;
}

/** What the simulator answered for one principal: from a targeted call or the sweep. */
export interface SimOutcome {
  readonly principal_arn: string;
  readonly at: string;
  // False when the simulator gave no usable answer (denied, throttled, out of budget, malformed).
  readonly ok: boolean;
  readonly sim_ref: SimRef | null;
  readonly pairs: readonly SimPair[];
  readonly checked: readonly string[];
  readonly gaps: readonly BlastGap[];
}

/** The decision of one evaluated pair as AWS returns it. */
export interface RawPairDecision {
  readonly action: string;
  readonly resource: string;
  readonly decision: string;
  readonly missing_context: boolean;
}

/**
 * Reads the simulator's per-pair decisions: only pairs whose action and resource are of the same jewel kind, only
 * resources this plan asked about, never the principal itself.
 */
export function readPairs(
  plan: SimPlan,
  decisions: readonly RawPairDecision[],
): { pairs: SimPair[]; checked: string[]; missing_context: boolean } {
  const asked = new Set(
    plan.requests.flatMap((r) =>
      r.resource_arns.flatMap((resource) => r.actions.map((action) => `${action}\0${resource}`)),
    ),
  );
  const checked = new Set<string>();
  const seen = new Map<string, SimPair>();
  let missing = false;
  for (const d of decisions) {
    if (!asked.has(`${d.action}\0${d.resource}`)) continue;
    const ak = kindOfAction(d.action);
    if (ak === undefined || ak !== kindOfArn(d.resource)) continue;
    if (d.resource === plan.principal_arn) continue;
    if (!["allowed", "implicitDeny", "explicitDeny"].includes(d.decision)) continue;
    checked.add(stripObjects(d.resource));
    // An implicit denial with context missing may be an Allow whose condition could not be judged: undecided, never a
    // denial. An explicit denial stands whatever was missing.
    if (d.decision !== "allowed" && !(d.decision === "implicitDeny" && d.missing_context)) continue;
    if (d.missing_context) missing = true;
    const decision: SimDecision = d.missing_context ? "possible" : "allowed";
    const key = `${d.action}\0${d.resource}`;
    const prev = seen.get(key);
    if (prev === undefined || (prev.decision === "possible" && decision === "allowed"))
      seen.set(key, Object.freeze({ action: d.action, resource: d.resource, decision }));
  }
  const pairs = [...seen.values()].sort((a, b) =>
    a.resource === b.resource ? cmp(a.action, b.action) : cmp(a.resource, b.resource),
  );
  return { pairs, checked: [...checked], missing_context: missing };
}

function cmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

// ---- the daily uniform sweep ----

export interface SweepCandidate {
  readonly arn: string;
  readonly tier?: string;
  readonly created_at?: string;
}

export function sweepDue(lastSweepAt: string | null, now: string): boolean {
  if (lastSweepAt === null) return true;
  const last = Date.parse(lastSweepAt);
  const t = Date.parse(now);
  return !(last <= t) || t - last >= SWEEP_INTERVAL_MS;
}

/**
 * This tick's sweep: when due, every admin- or funds-tier principal and every principal created in the last seven days
 * (at most 300, those tiers first); always the cover principals handed in.
 */
export function planSweep(input: {
  readonly candidates: readonly SweepCandidate[];
  readonly now: string;
  readonly due: boolean;
  readonly cover: readonly string[];
}): { principals: string[]; left_out: number } {
  const now = Date.parse(input.now);
  const picked: string[] = [];
  let leftOut = 0;
  if (input.due) {
    const rank = (c: SweepCandidate): number => (c.tier === "admin" ? 0 : c.tier === "funds" ? 1 : 2);
    const isNew = (c: SweepCandidate): boolean => {
      const at = c.created_at === undefined ? Number.NaN : Date.parse(c.created_at);
      return at <= now && now - at <= SWEEP_NEW_MS;
    };
    const wanted = [
      ...new Map(
        input.candidates
          .filter((c) => simulablePrincipal(c.arn) && (rank(c) < 2 || isNew(c)))
          .map((c) => [c.arn, c] as const),
      ).values(),
    ].sort((a, b) => rank(a) - rank(b) || cmp(a.arn, b.arn));
    picked.push(...wanted.slice(0, MAX_SWEEP_PRINCIPALS).map((c) => c.arn));
    leftOut = Math.max(0, wanted.length - MAX_SWEEP_PRINCIPALS);
  }
  for (const c of input.cover) if (simulablePrincipal(c)) picked.push(c);
  return { principals: [...new Set(picked)].sort(), left_out: leftOut };
}

/** The sweep's answers, one per principal: plain data, so the run keeps it between ticks as it is. */
export interface SweepCache {
  readonly entries: readonly SimOutcome[];
}

export const EMPTY_SWEEP_CACHE: SweepCache = Object.freeze({ entries: Object.freeze([]) });

/** The most principals the sweep's cache keeps: the newest answers win, so stale and deleted principals fall out. */
export const SWEEP_CACHE_MAX = 2_000;

/**
 * Adds answers at `now`, keeping the newest one per principal. A failed answer never replaces a usable good one, but
 * does replace one gone stale, so the gap reads `simulator_unavailable`.
 */
export function sweepCachePut(cache: SweepCache, outcomes: readonly SimOutcome[], now: string): SweepCache {
  const nowMs = Date.parse(now);
  const fresh = (e: SimOutcome): boolean => {
    const age = nowMs - Date.parse(e.at);
    return age >= 0 && age <= SWEEP_STALE_MS;
  };
  const by = new Map(cache.entries.filter(fresh).map((e) => [e.principal_arn, e] as const));
  for (const o of outcomes) {
    if (!fresh(o)) continue;
    const prev = by.get(o.principal_arn);
    if (prev?.ok && !o.ok) continue;
    if (prev !== undefined && prev.ok === o.ok && Date.parse(prev.at) > Date.parse(o.at)) continue;
    by.set(o.principal_arn, o);
  }
  const kept = [...by.values()]
    .sort((a, b) => Date.parse(b.at) - Date.parse(a.at) || cmp(a.principal_arn, b.principal_arn))
    .slice(0, SWEEP_CACHE_MAX);
  return Object.freeze({
    entries: Object.freeze(kept.sort((a, b) => cmp(a.principal_arn, b.principal_arn))),
  });
}

/** A usable answer for this principal no older than two days, or undefined. */
export function sweepCacheGet(cache: SweepCache, arn: string, now: string): SimOutcome | undefined {
  return usable(
    cache.entries.filter((e) => e.principal_arn === arn),
    now,
  );
}

function usable(answers: readonly SimOutcome[], now: string): SimOutcome | undefined {
  let best: SimOutcome | undefined;
  for (const e of answers) {
    if (!e.ok) continue;
    const age = Date.parse(now) - Date.parse(e.at);
    if (!(age >= 0 && age <= SWEEP_STALE_MS)) continue;
    if (best === undefined || Date.parse(e.at) > Date.parse(best.at)) best = e;
  }
  return best;
}

/**
 * The principals a case may simulate now: only an `active_attack` case, at most six, and only those without a fresh
 * answer.
 */
export function targetedPrincipals(
  status: CaseStatus,
  principals: readonly string[],
  cache: SweepCache,
  now: string,
): string[] {
  if (status !== "active_attack") return [];
  return [...new Set(principals)]
    .filter(simulablePrincipal)
    .slice(0, MAX_CASE_PRINCIPALS)
    .filter((p) => {
      const c = sweepCacheGet(cache, p, now);
      return c === undefined || Date.parse(now) - Date.parse(c.at) > TARGETED_FRESH_MS;
    });
}

/** What the collector got back for one plan (src/collectors/aws/simulate.ts `runSimRequests`). */
export interface SimRun {
  readonly ok: boolean;
  readonly decisions: readonly RawPairDecision[];
  // One digest per response page, in order.
  readonly page_digests: readonly string[];
}

/** One principal's answer from its plan and the collector's run: the pairs read by kind, and its `sim/` reference. */
export function outcomeOf(plan: SimPlan, run: SimRun, at: string): SimOutcome {
  if (plan.gaps.includes("principal_not_simulable") || !run.ok)
    return Object.freeze({
      principal_arn: plan.principal_arn,
      at,
      ok: false,
      sim_ref: null,
      pairs: [],
      checked: [],
      gaps: [
        ...new Set<BlastGap>([
          ...plan.gaps,
          plan.gaps.includes("principal_not_simulable") ? "principal_not_simulable" : "simulator_unavailable",
        ]),
      ].sort(),
    });
  const read = readPairs(plan, run.decisions);
  const gaps = new Set<BlastGap>(plan.gaps);
  if (read.missing_context) gaps.add("missing_context");
  const ref: SimRef = `sim/${sha256Hex(JSON.stringify([plan.principal_arn, plan.requests, run.page_digests])).slice(0, 16)}`;
  return Object.freeze({
    principal_arn: plan.principal_arn,
    at,
    ok: true,
    sim_ref: ref,
    pairs: read.pairs,
    checked: read.checked,
    gaps: [...gaps].sort(),
  });
}

// ---- the radius ----

export type JewelHow =
  | { readonly sim: SimRef }
  | { readonly path: PathId }
  | { readonly tier: "admin" | "funds" | "privesc" };

export interface BlastJewel {
  readonly jewel: string;
  readonly class: JewelClass;
  readonly how: JewelHow;
  readonly certainty: SimDecision;
  // JEWEL_ACTIONS members only; empty for a graph path or a tier estimate.
  readonly actions: readonly string[];
}

export interface BlastRadius {
  readonly basis: BlastBasis;
  readonly jewels: readonly BlastJewel[];
  // Admin and funds principals the actors could become or act as.
  readonly principals_reachable: number;
  readonly complete: boolean;
  readonly missing: readonly BlastGap[];
}

/** The graph's answer for one principal: its proven paths to jewels, by jewel ARN. */
export interface GraphReach {
  readonly complete: boolean;
  readonly paths: readonly { readonly jewel_arn: string; readonly path: PathId }[];
}

export interface BlastPrincipal {
  readonly arn: string;
  readonly tier?: string;
}

export interface BlastInput {
  readonly principals: readonly BlastPrincipal[];
  readonly jewels: readonly Jewel[];
  // Targeted answers (active_attack only) and the sweep cache's entries; per principal the newest usable one counts.
  readonly answers: readonly SimOutcome[];
  readonly now: string;
  // The graph's answers by principal ARN, once a path index exists; absent until then.
  readonly graph?: Readonly<Record<string, GraphReach>> | undefined;
}

const BASIS_RANK: Readonly<Record<BlastBasis, number>> = { tier_only: 0, simulator: 1, graph: 2 };
const CERTAINTY_RANK: Readonly<Record<SimDecision, number>> = { possible: 0, allowed: 1 };

/** A principal's reach when only its privilege tier is known: never more than `possible`. */
function tierReach(tier: string | undefined, j: Jewel): boolean {
  if (tier === "admin") return true;
  if (tier === "funds") return j.class === "funds" || j.class === "signing_key";
  if (tier === "privesc") return j.class === "admin_principal";
  return false;
}

export function blastRadius(input: BlastInput): BlastRadius {
  const gaps = new Set<BlastGap>();
  const byArn = new Map(input.jewels.map((j) => [j.arn, j] as const));
  const principals = [...new Map(input.principals.map((p) => [p.arn, p] as const)).values()];
  if (principals.length > MAX_CASE_PRINCIPALS) gaps.add("too_many_principals");
  const reach = new Map<string, { j: Jewel; how: JewelHow; certainty: SimDecision; actions: Set<string> }>();
  const add = (j: Jewel, how: JewelHow, certainty: SimDecision, actions: readonly string[]): void => {
    const prev = reach.get(j.arn);
    if (prev === undefined) {
      reach.set(j.arn, { j, how, certainty, actions: new Set(actions) });
      return;
    }
    for (const a of actions) prev.actions.add(a);
    if (CERTAINTY_RANK[certainty] > CERTAINTY_RANK[prev.certainty]) {
      prev.certainty = certainty;
      prev.how = how;
    }
  };
  let basis: BlastBasis = "graph";
  let complete = true;
  const lower = (b: BlastBasis): void => {
    if (BASIS_RANK[b] < BASIS_RANK[basis]) basis = b;
  };
  for (const p of principals.slice(0, MAX_CASE_PRINCIPALS)) {
    const g = input.graph !== undefined && Object.hasOwn(input.graph, p.arn) ? input.graph[p.arn] : undefined;
    if (g !== undefined) {
      if (!g.complete) complete = false;
      for (const path of g.paths) {
        const j = byArn.get(path.jewel_arn);
        if (j !== undefined && path.jewel_arn !== p.arn) add(j, { path: path.path }, "allowed", []);
      }
      continue;
    }
    const mine = input.answers.filter((a) => a.principal_arn === p.arn);
    const o = usable(mine, input.now);
    if (o?.ok && o.sim_ref !== null) {
      lower("simulator");
      for (const gap of o.gaps) gaps.add(gap);
      const how: JewelHow = { sim: o.sim_ref };
      for (const pair of o.pairs) {
        const j = byArn.get(stripObjects(pair.resource));
        if (j !== undefined && j.arn !== p.arn) add(j, how, pair.decision, [pair.action]);
      }
      continue;
    }
    // Neither the graph nor the simulator answered: the tier is the estimate.
    lower("tier_only");
    gaps.add(
      !simulablePrincipal(p.arn)
        ? "principal_not_simulable"
        : mine.some((a) => !a.ok)
          ? "simulator_unavailable"
          : "not_in_sweep_yet",
    );
    const tier = p.tier === "admin" || p.tier === "funds" || p.tier === "privesc" ? p.tier : undefined;
    if (tier === undefined) continue;
    for (const j of input.jewels) if (j.arn !== p.arn && tierReach(tier, j)) add(j, { tier }, "possible", []);
  }
  if (principals.length === 0) lower("tier_only");
  if (basis !== "graph") complete = false;
  const jewels = [...reach.values()]
    .sort(
      (a, b) =>
        CERTAINTY_RANK[b.certainty] - CERTAINTY_RANK[a.certainty] ||
        CLASS_ORDER.indexOf(a.j.class) - CLASS_ORDER.indexOf(b.j.class) ||
        cmp(a.j.arn, b.j.arn),
    )
    .map((r) =>
      Object.freeze({
        jewel: r.j.handle,
        class: r.j.class,
        how: r.how,
        certainty: r.certainty,
        actions: Object.freeze([...r.actions].sort()),
      }),
    );
  const principalsReachable = [...reach.values()].filter(
    (r) => (r.j.kind === "role" || r.j.kind === "user") && r.certainty === "allowed",
  ).length;
  return Object.freeze({
    basis,
    jewels: Object.freeze(jewels),
    principals_reachable: principalsReachable,
    complete: complete && gaps.size === 0,
    missing: Object.freeze([...gaps].sort()),
  });
}

const CLASS_ORDER: readonly JewelClass[] = ["funds", "signing_key", "admin_principal", "audit_log", "data", "secret"];

/** A bucket's objects (`arn:…:::b/*`) count as the bucket jewel. */
function stripObjects(resource: string): string {
  return kindOfArn(resource) === "s3_object" ? resource.slice(0, -2) : resource;
}

/** The access tests behind a radius: the jewels the simulator was asked about, and how many it denied outright. */
export interface ReachTests {
  readonly evaluations: Record<string, boolean>;
  readonly tested: number;
  readonly denied: number;
}

/** Counts distinct resources per simulated principal, using the same simulator answers as the radius. */
export function reachTests(input: BlastInput): ReachTests | null {
  let tested = 0;
  let denied = 0;
  const evaluations: Record<string, boolean> = {};
  const principals = [...new Set(input.principals.map((p) => p.arn))].slice(0, MAX_CASE_PRINCIPALS);
  for (const arn of principals) {
    const g = input.graph !== undefined && Object.hasOwn(input.graph, arn) ? input.graph[arn] : undefined;
    if (g !== undefined) continue;
    const o = usable(
      input.answers.filter((a) => a.principal_arn === arn),
      input.now,
    );
    if (!o?.ok || o.sim_ref === null) continue;
    const reached = new Set(o.pairs.map((pair) => stripObjects(pair.resource)));
    for (const j of new Set(o.checked)) {
      if (j === arn) continue;
      evaluations[sha256Hex(JSON.stringify([arn, j]))] = reached.has(j);
      tested += 1;
      if (!reached.has(j)) denied += 1;
    }
  }
  if (!tested) return null;
  return Object.freeze({ tested, denied, evaluations });
}

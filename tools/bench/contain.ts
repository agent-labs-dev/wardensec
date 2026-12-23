// The contain benchmark: the Defend plan scenarios and the agent scenarios, replayed on the fake estate with a virtual
// clock, every AWS call costing a modelled latency, throttling and a failure injected from a seed.

import { pathToFileURL } from "node:url";
import type { CaseForDefend, DefendActor } from "../../src/defend/case-input.js";
import { canonicalJson, type Json } from "../../src/release/canon.js";
import {
  type AgentScenario,
  build,
  decide,
  loadScenarios,
  timeToPlanMin,
} from "../../src/replay/__fixtures__/agents-world.js";
import { ASSUMED_LATENCIES, draw, type LatencyModel, seconds } from "../../src/replay/clock.js";
import { ACCOUNT, ActWorld, JUDGED_MS, stepOutcomes } from "../../src/replay/defend-plan.js";
import { signAndJudge, swarmCase } from "../../src/replay/scenarios/defend-plan-swarm.js";
import { caseSeedOf, Rand } from "../../src/testing/rng.js";
import { DEFAULT_LIMITS, type Limits } from "../../src/verifier/judge/limits.js";
import type { DefendEntry } from "../../src/verifier/ledger.js";
import { executeTranche, type TrancheReport } from "../../src/verifier/plan/execute.js";
import type { ResponsePlan } from "../../src/verifier/plan/records.js";
import {
  type ContainTimeline,
  containTimeline,
  type DetectedBy,
  FIGURES,
  type Figure,
} from "../../src/verifier/plan/timeline.js";
import type { Hands } from "../../src/verifier/reconcile.js";
import {
  actor,
  caseOf,
  eventId,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  PLAIN_USER,
  roleTarget,
  userTarget,
} from "../../src/verifier/testing/case-input.js";

import { type BenchProvenance, type BenchSource, benchProvenance, replayArgs } from "./provenance.js";

export const BENCH_FILE = "contain-bench.json";
export const BENCH_SEED = 20261020;
export const BENCH_REPS = 12;

/** The promises the amendment makes and the bench holds the release to. */
export const PROMISES = Object.freeze([
  {
    id: "detect_to_plan_p95",
    figure: "detect_to_plan",
    limit_s: 90,
    about: "Warden detect-to-plan, from the lane's delivery to the plan, p95 at most 90 s",
    steps: [0, 1000],
  },
  {
    id: "sign_to_now_tranche_p95",
    figure: "sign_to_now_tranche",
    limit_s: 90,
    about: "sign-to-now-tranche for a now tranche of up to 10 steps, throttle wait apart, p95 at most 90 s",
    steps: [1, 10],
  },
  {
    id: "sign_to_now_tranche_p95_25",
    figure: "sign_to_now_tranche",
    limit_s: 210,
    about: "sign-to-now-tranche for a now tranche of 11 to 25 steps, about 3 minutes, p95 at most 210 s",
    steps: [11, 25],
  },
] as const);

// ---- the scenarios --------------------------------------------------------------------------------------------------

interface Prepared {
  readonly id: string;
  readonly kind: "defend" | "agent";
  readonly detected_by: DetectedBy;
  readonly plan: ResponsePlan;
  readonly hash: string;
  readonly now_steps: readonly number[];
  readonly held_steps: readonly number[];
  readonly apply_ms: number;
  readonly limits: Limits;
  readonly actors: number;
  readonly expected_incomplete?: "approval" | "refusal";
  /** step number to the op AWS refuses (the failure injected), if any. */
  readonly refuse?: ReadonlyMap<number, string>;
  /** The tick path's detection lag, in ms from the first call to the case (minutes to the plan request). */
  readonly lag_ms?: number;
}

const WIDE: Limits = { ...DEFAULT_LIMITS, live_items: 100, live_items_per_account: 40, plan_follow_targets: 60 };

async function prepareSwarm(
  id: string,
  kind: "defend" | "agent",
  detected_by: DetectedBy,
  users: number,
  roles: number,
  extra: Pick<Prepared, "lag_ms"> & { limits?: Limits } = {},
): Promise<Prepared> {
  const { c, inv } = swarmCase(users, roles);
  const limits = extra.limits ?? DEFAULT_LIMITS;
  const { plan, hash, decision } = await signAndJudge(c, inv, limits);
  return {
    id,
    kind,
    detected_by,
    plan,
    hash,
    now_steps: decision.now_steps,
    held_steps: decision.held_steps,
    apply_ms: decision.apply_ms,
    limits,
    actors: c.actors.length,
    ...extra,
  };
}

const cite = (n: number): Pick<DefendActor, "because"> => ({
  because: {
    statement_ids: [`s/b${n}` as DefendActor["because"]["statement_ids"][number]],
    events: [{ account: ACCOUNT, region: "us-east-1", event_id: eventId(900 + n) }],
  },
});
const CREATED = { facts: { created_by: "a/k0" as never, created_at: "2026-10-20T10:05:00Z" } };

/** The origin key, two users it made, a role it took over, and the cluster's node role: a fence there is held. */
async function prepareNodeHeld(id: string, refuse: boolean): Promise<Prepared> {
  const node = roleTarget("eks-nodes");
  const c: CaseForDefend = caseOf([
    actor(
      "k0",
      "access_key",
      { kind: "iam.access_key", target: keyTarget("mallory", "k0") },
      { role_in_case: "origin", ...cite(1) },
    ),
    actor("ua", "principal", { kind: "iam.user", target: userTarget("ua") }, { ...CREATED, ...cite(2) }),
    actor("ub", "principal", { kind: "iam.user", target: userTarget("ub") }, { ...CREATED, ...cite(3) }),
    actor("ops", "principal", { kind: "iam.role", target: roleTarget("ops") }, cite(4)),
    actor("nodes", "principal", { kind: "iam.role", target: node }, cite(5)),
  ]);
  const inv = inventory({
    users: Object.fromEntries(["mallory", "ua", "ub"].map((u) => [String(userTarget(u).unique_id), PLAIN_USER])),
    roles: {
      [String(roleTarget("ops").unique_id)]: NO_CONSUMERS,
      [String(node.unique_id)]: { consumers: ["instance_profile"], refresh_h: 6, outside_use: null },
    },
  });
  const { plan, hash, decision } = await signAndJudge(c, inv);
  const refused = new Map<number, string>();
  if (refuse) {
    // AWS refuses the second user's quarantine: the plan has a step that failed, so it has no T8.
    const ub = plan.steps.find((s) => s.actor_ids.includes("a/ub"));
    if (ub !== undefined) {
      const op = String((ub.binding.forward[0] as { op: string }).op);
      refused.set(ub.n, op);
    }
  }
  return {
    id,
    kind: "defend",
    detected_by: "lane",
    plan,
    hash,
    now_steps: decision.now_steps,
    held_steps: decision.held_steps,
    apply_ms: decision.apply_ms,
    limits: DEFAULT_LIMITS,
    actors: c.actors.length,
    expected_incomplete: refuse ? "refusal" : "approval",
    refuse: refused,
  };
}

/** The scenario as a Defend case of its own size: its lineage principals, found by the tick (5.1: no T1 or T2). */
function prepareAgent(s: AgentScenario): Promise<Prepared> {
  const b = build(s);
  const d = decide(b, b.end + 10 * 60_000);
  const rec = d.result.cases.reduce((best, r) =>
    r.case.actors.filter((a) => a.entry === "lineage").length >
    best.case.actors.filter((a) => a.entry === "lineage").length
      ? r
      : best,
  );
  const users = Math.max(
    1,
    Math.min(12, rec.case.actors.filter((a) => a.kind === "principal" && a.entry === "lineage").length),
  );
  const minutes = timeToPlanMin(b) ?? 0;
  return prepareSwarm(`agent-${s.id}`, "agent", "tick", users - 1 >= 0 ? users - 1 : 0, 0, {
    lag_ms: minutes * 60_000,
  });
}

export async function prepareScenarios(): Promise<Prepared[]> {
  const out: Prepared[] = [
    await prepareSwarm("defend-swarm-12", "defend", "lane", 5, 6),
    await prepareSwarm("defend-swarm-25", "defend", "lane", 23, 0, { limits: WIDE }),
    await prepareNodeHeld("defend-node-held", false),
    await prepareNodeHeld("defend-partial", true),
  ];
  for (const s of loadScenarios()) out.push(await prepareAgent(s));
  // Append the paired default case so the original scenarios retain their random seeds.
  out.push(await prepareSwarm("defend-swarm-25-default", "defend", "lane", 23, 0));
  return out;
}

// ---- one replay -----------------------------------------------------------------------------------------------------

/**
 * The fake estate with modelled latencies: each call takes a drawn time on the act function's clock, and AWS throttles
 * a seeded few, which wait out a backoff recorded against the step.
 */
class BenchWorld extends ActWorld {
  readonly throttleMs = new Map<number, number>();
  sequential = 0;
  constructor(
    private readonly rand: Rand,
    private readonly model: LatencyModel,
    refuse: ReadonlyMap<number, string>,
  ) {
    super(0);
    for (const [step, op] of refuse) this.errors.set(`${step}/${op}`, "AccessDenied");
  }

  override hands(): Hands {
    const h = super.hands();
    const tick =
      <A extends unknown[], R>(f: (...a: A) => R) =>
      (...a: A): R => {
        this.sequential += 1;
        return f(...a);
      };
    return {
      ...h,
      session: tick(h.session),
      observe: tick(h.observe),
      trail: tick(h.trail),
      call: (hh, c) => {
        this.sequential += 1;
        let ms = draw(this.rand, this.model.step);
        if (this.rand.chance(this.model.throttle.p)) {
          const wait = draw(this.rand, this.model.throttle.wait);
          const step = Number(c.item);
          this.throttleMs.set(step, (this.throttleMs.get(step) ?? 0) + wait);
          ms += wait;
        }
        this.t += ms;
        return h.call(hh, c);
      },
    };
  }

  async run(p: Prepared, tranche: "now" | "held", steps: readonly number[]): Promise<TrancheReport | null> {
    const ledger = await this.ledger();
    return executeTranche(
      this.context(ledger, p.limits),
      { plan: p.plan, plan_hash: p.hash, tranche, steps, apply_ms: p.apply_ms },
      this.entries(),
    );
  }
}

export interface Run {
  readonly capacity_held_steps: number;
  readonly timeline: ContainTimeline;
  readonly sequential_calls: number;
  readonly throttle_s: number;
  readonly now_steps: number;
}

async function replay(p: Prepared, model: LatencyModel, rand: Rand): Promise<Run> {
  const world = new BenchWorld(rand, model, p.refuse ?? new Map());
  // Walk the marks back from the signature, which the harness pins at JUDGED_MS: the act function's clock starts there.
  const t6 = JUDGED_MS;
  const t5 = t6 - draw(rand, model.keeper_sign);
  const t4 = t5 - draw(rand, model.notice);
  const t3 = t4 - seconds(draw(rand, model.plan_build) + model.plan_build.per_actor * p.actors);
  const lane = p.detected_by === "lane";
  const t2 = lane ? t3 - draw(rand, model.case_build) : null;
  const t1 = t2 === null ? null : t2 - draw(rand, model.lane_wake);
  const t0 = t1 !== null ? t1 - draw(rand, model.aws_delivery) : t3 - (p.lag_ms ?? 0);

  world.t = t6;
  await world.run(p, "now", p.now_steps);
  if (p.held_steps.length > 0) {
    // A second keeper confirms the held tranche; it runs on the same clock.
    world.t += draw(rand, model.keeper_confirm);
    await world.run(p, "held", p.held_steps);
  }
  const entries = world.entries();
  const at = new Map<number, number>(entries.map((e: DefendEntry) => [e.seq, Date.parse(String(e.at))]));
  const last = Math.max(t6, ...entries.map((e) => Date.parse(String(e.at))));
  const iso = (ms: number): string => new Date(ms).toISOString();
  const timeline = containTimeline(p.plan, p.hash, entries, {
    detected_by: p.detected_by,
    cited_calls: [iso(t0)],
    call_to_plan:
      t1 === null
        ? null
        : {
            v: 1,
            case_id: p.plan.case_id,
            cycle_id: "bench",
            event: { account: ACCOUNT, event_id: "bench", event_time: iso(t0) },
            sent_ms: t1,
            events_key: null,
            request_key: "bench",
          },
    written: {
      events: t2,
      case: t3,
      plan: t4,
      notice: t5,
      signature: t6,
      confirmation: last + draw(rand, model.confirmation),
    },
    entryWritten: (seq) => at.get(seq) ?? null,
    throttle_ms: Object.fromEntries(world.throttleMs),
  });
  const throttle = [...world.throttleMs.values()].reduce((a, b) => a + b, 0) / 1000;
  const capacityHeld = [...stepOutcomes(entries).values()].filter((s) => s.outcome === "held_cap").length;
  return {
    timeline,
    sequential_calls: world.sequential,
    throttle_s: throttle,
    now_steps: p.now_steps.length,
    capacity_held_steps: capacityHeld,
  };
}

// ---- the statistics -------------------------------------------------------------------------------------------------

export interface Stat {
  readonly n: number;
  readonly p50: number;
  readonly p95: number;
}

/** Nearest-rank percentile of a sorted list. */
function pct(sorted: readonly number[], q: number): number {
  return sorted[Math.max(0, Math.ceil(q * sorted.length) - 1)] as number;
}
const r3 = (x: number): number => Math.round(x * 1000) / 1000;

export function stat(xs: readonly number[]): Stat | null {
  if (xs.length === 0) return null;
  const s = [...xs].sort((a, b) => a - b);
  return { n: s.length, p50: r3(pct(s, 0.5)), p95: r3(pct(s, 0.95)) };
}

export interface ScenarioResult {
  readonly limits: Pick<Limits, "live_items" | "live_items_per_account" | "plan_follow_targets">;
  /** Step executions held at capacity, summed over the reported runs. */
  readonly capacity_held_step_runs: number;
  readonly id: string;
  readonly kind: "defend" | "agent";
  readonly detected_by: DetectedBy;
  readonly runs: number;
  readonly steps: number;
  readonly now_steps: number;
  readonly held_steps: number;
  readonly expected_incomplete?: Prepared["expected_incomplete"];
  readonly contained: number;
  readonly figures_s: Readonly<Record<Figure, Stat | null>>;
  readonly sequential_aws_calls: Stat | null;
  readonly throttle_wait_s: Stat | null;
}

export interface ContainBench extends BenchProvenance {
  readonly v: 1;
  readonly basis: "assumed";
  readonly words: string;
  readonly seed: number;
  readonly reps: number;
  readonly latency_ms: LatencyModel;
  readonly scenarios: readonly ScenarioResult[];
  /** Every run pooled, by figure; a figure a path does not have is absent from its runs, never estimated. */
  readonly figures_s: Readonly<Record<Figure, Stat | null>>;
  /** AWS calls in sequence from the signature to the last step, pooled. */
  readonly sequential_aws_calls: Stat | null;
  /** Time spent waiting out throttling per run, apart from every figure above. */
  readonly throttle_wait_s: Stat | null;
  /** Plans contained in full over plans run (a plan with a failed step is not). */
  readonly contained_share: number;
  readonly promises: readonly {
    readonly id: string;
    readonly figure: Figure;
    readonly limit_s: number;
    readonly p95_s: number | null;
    readonly scope: { readonly limits: ScenarioResult["limits"]; readonly now_steps: readonly [number, number] };
    readonly scenarios: readonly string[];
    /** Scoped runs and the subset with a timing sample for this promise. */
    readonly n: number;
    readonly timed_n: number;
    readonly held: boolean;
  }[];
}

const figuresOf = (runs: readonly Run[], only?: (r: Run) => boolean): Record<Figure, Stat | null> =>
  Object.fromEntries(
    FIGURES.map((f) => [
      f,
      stat(
        runs
          .filter((r) => only === undefined || only(r))
          .map((r) => r.timeline.figures_s[f])
          .filter((x): x is number => x !== null),
      ),
    ]),
  ) as Record<Figure, Stat | null>;

export async function runContainBench(
  o: { seed?: number; reps?: number; model?: LatencyModel; scenarios?: readonly Prepared[]; source?: BenchSource } = {},
): Promise<ContainBench> {
  const seed = o.seed ?? BENCH_SEED;
  const reps = o.reps ?? BENCH_REPS;
  const model = o.model ?? ASSUMED_LATENCIES;
  const prepared = o.scenarios ?? (await prepareScenarios());
  const all: Run[] = [];
  const scenarios: ScenarioResult[] = [];
  const runsByScenario = new Map<string, readonly Run[]>();
  for (const [i, p] of prepared.entries()) {
    const runs: Run[] = [];
    for (let k = 0; k < reps; k++) runs.push(await replay(p, model, new Rand(caseSeedOf(seed, i * 1000 + k))));
    all.push(...runs);
    runsByScenario.set(p.id, runs);
    scenarios.push({
      id: p.id,
      kind: p.kind,
      detected_by: p.detected_by,
      runs: runs.length,
      limits: {
        live_items: p.limits.live_items,
        live_items_per_account: p.limits.live_items_per_account,
        plan_follow_targets: p.limits.plan_follow_targets,
      },
      capacity_held_step_runs: runs.reduce((sum, run) => sum + run.capacity_held_steps, 0),
      steps: p.plan.steps.length,
      now_steps: p.now_steps.length,
      held_steps: p.held_steps.length,
      ...(p.expected_incomplete === undefined ? {} : { expected_incomplete: p.expected_incomplete }),
      contained: runs.filter((r) => r.timeline.contained.state === "contained").length,
      figures_s: figuresOf(runs),
      sequential_aws_calls: stat(runs.map((r) => r.sequential_calls)),
      throttle_wait_s: stat(runs.map((r) => r.throttle_s)),
    });
  }
  const limits = {
    live_items: DEFAULT_LIMITS.live_items,
    live_items_per_account: DEFAULT_LIMITS.live_items_per_account,
    plan_follow_targets: DEFAULT_LIMITS.plan_follow_targets,
  };
  const promises = PROMISES.map(({ id, figure, limit_s, steps }) => {
    const applicable = scenarios.filter(
      (s) =>
        s.now_steps >= steps[0] &&
        s.now_steps <= steps[1] &&
        (figure !== "detect_to_plan" || s.detected_by === "lane") &&
        s.limits.live_items === limits.live_items &&
        s.limits.live_items_per_account === limits.live_items_per_account &&
        s.limits.plan_follow_targets === limits.plan_follow_targets,
    );
    const runs = applicable.flatMap((s) => runsByScenario.get(s.id) ?? []);
    const timing = figuresOf(runs)[figure];
    return {
      id,
      figure,
      limit_s,
      scope: { limits, now_steps: steps },
      scenarios: applicable.map((s) => s.id),
      n: runs.length,
      timed_n: timing?.n ?? 0,
      p95_s: timing?.p95 ?? null,
      held:
        timing !== null &&
        timing.p95 <= limit_s &&
        applicable.every((s) => {
          const measured = s.figures_s[figure];
          // An injected refusal may prevent the now tranche from producing a completion timestamp.
          if (s.expected_incomplete === "refusal" && figure === "sign_to_now_tranche")
            return measured === null || measured.p95 <= limit_s;
          return (
            measured?.n === s.runs &&
            measured.p95 <= limit_s &&
            (s.expected_incomplete !== undefined || s.contained === s.runs)
          );
        }),
    };
  });
  return {
    ...benchProvenance(new URL(import.meta.url), JUDGED_MS, o.source),
    v: 1,
    basis: "assumed",
    words:
      "Simulated containment on a virtual clock. The latency model describes inputs only. No live install was measured.",
    seed,
    reps,
    latency_ms: model,
    scenarios,
    figures_s: figuresOf(all),
    sequential_aws_calls: stat(all.map((r) => r.sequential_calls)),
    throttle_wait_s: stat(all.map((r) => r.throttle_s)),
    contained_share: r3(all.filter((r) => r.timeline.contained.state === "contained").length / all.length),
    promises,
  };
}

/** The release file's bytes: RFC 8785, so two builds give the same bytes. */
export function containBenchBytes(b: ContainBench): Buffer {
  return Buffer.from(`${canonicalJson(JSON.parse(JSON.stringify(b)) as Json)}\n`, "utf8");
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const bytes = containBenchBytes(await runContainBench(replayArgs(process.argv.slice(3))));
  const out = process.argv[2];
  if (out === undefined) process.stdout.write(bytes);
  else (await import("node:fs")).writeFileSync(out, bytes);
}

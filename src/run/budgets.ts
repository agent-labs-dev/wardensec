import { type Clock, systemClock } from "../aws/ratelimit.js";
import type { ScanLimits } from "../collectors/budget.js";
import { PHASE_A_LIMITS } from "../intel/playbook.js";
import { AGENTS_STEP_WALL_MS } from "../model/config.js";
import type { Token } from "../model/primitives.js";

// run lifecycle: the steps below, each with a wall budget and a documented breach effect.

export const STEP_NAMES = [
  "boot",
  "selfcheck",
  "scope",
  "collect_aws",
  "collect_k8s",
  // the scanner sweep's vulnerability chain, after collection and before the rules (src/run/steps/vulns.ts).
  "vulns",
  "normalise",
  "diff",
  "graph",
  "rules",
  "investigate",
  "late_meta",
  "learn",
  "cases",
  "render",
  "persist_post",
  "agents",
  "exit",
] as const;
export type StepName = (typeof STEP_NAMES)[number];

// Step names a run does not have, kept as label values (retired `model`).
export const RETIRED_STEP_NAMES = ["model"] as const;
export const STEP_LABELS = [
  "boot",
  "selfcheck",
  "scope",
  "collect_aws",
  "collect_k8s",
  "vulns",
  "normalise",
  "diff",
  "graph",
  "rules",
  "model",
  "investigate",
  "late_meta",
  "learn",
  "cases",
  "render",
  "persist_post",
  "agents",
  "exit",
] as const satisfies readonly (StepName | (typeof RETIRED_STEP_NAMES)[number])[];

// exit: 64/65 before any network call | continue: record, go on | fail: FAILED at this step | partial: PARTIAL, caps
// are receipts | degraded: DEGRADED | note: a late return only notes | failed_post: FAILED_POST (push_status != 200).
export type OnBreach = "exit" | "continue" | "fail" | "partial" | "degraded" | "note" | "failed_post" | "none";

export interface StepLimits {
  api_calls_per_account?: number;
  region_concurrency?: number;
  bytes_per_collector?: number;
  sink_calls?: number;
  usd?: number;
  payload_bytes?: number;
  payloads?: number;
}

export interface StepBudget {
  step: number;
  name: StepName;
  wall_ms: number | null;
  on_breach: OnBreach;
  limits: StepLimits;
}

const SECOND = 1000;
const MINUTE = 60 * SECOND;

// The post step writes the run's artefacts and then sends: run mail and notices through the notice topic, and each
// signed webhook at up to WEBHOOK_TIMEOUT_MS. The send allowance keeps the step's wall where it stood when the step
// also held a sink call open; it is not yet measured against the sends.
export const POST_ARTEFACTS_MS = 12 * 1000;
export const POST_SENDS_MS = 56 * 1000;
// The step's timer starts before the artefact writes, so the budget covers both in sequence.
export const POST_WALL_MS = POST_ARTEFACTS_MS + POST_SENDS_MS;
export const DIGEST_PAYLOAD_BYTES = 32 * 1024;
export const DIGEST_PAYLOADS = 2;

// The operation budgets: the closed BudgetId enum and each budget's per-run limit, image constants.
export const OP_BUDGETS = {
  graph_ops: 50_000_000,
  glob_ops: 20_000_000,
  phase_a_rows: PHASE_A_LIMITS.row_visits,
  phase_b_rows: 1_000_000,
  // nameform.ops_per_run, equal to NAMEFORM_OPS_PER_RUN (budgets.test.ts holds them equal; this file stays free of the
  // detector's imports).
  nameform_ops: 2_000_000,
} as const satisfies Record<string, number>;

// How graph_ops is divided, so no phase of the graph step can spend another's. The Kubernetes edges are drawn first and
// spend at most their share; the search's share is held back from the AWS edges, which may spend all the rest. What the
// edges leave goes to the search.
export const GRAPH_OP_SHARES = { k8s_edges: 0.1, search: 0.2 } as const;

export const OP_BUDGET_IDS = [
  "graph_ops",
  "glob_ops",
  "phase_a_rows",
  "phase_b_rows",
  "nameform_ops",
] as const satisfies readonly (keyof typeof OP_BUDGETS)[];

// Software and image read limits for the full scan (run/vuln-sources.ts); ECR calls scale with running images.
export const SOFTWARE_READ = {
  calls: 200,
  calls_per_running_image: 4,
  calls_max: 5_000,
  regions_at_once: 32,
  waiting_ms: 4_000,
  inspector_window_pages: 10_000,
} as const;

export function imageReadCalls(running: number): number {
  return Math.min(SOFTWARE_READ.calls_max, SOFTWARE_READ.calls + SOFTWARE_READ.calls_per_running_image * running);
}

// Each step's wall, once. The step budgets below and the steps registry (run/steps/registry.ts) both read it, so a wall
// is never written twice.
export const STEP_WALL_MS = {
  boot: 2 * SECOND,
  // The sink preflight (its Slack pin) and the egress probe. The model probe completions went with the router.
  selfcheck: 20 * SECOND,
  // Sequential state, ledger and authority reads; a breach fails the run, so a slow store gets room.
  scope: 120 * SECOND,
  // A live estate of a few accounts across every region reads in about five minutes, and a slow day is PARTIAL with its
  // receipts, not a lost stage.
  collect_aws: 10 * MINUTE,
  collect_k8s: 45 * SECOND,
  // the advisory store streams the identities' shards (under its 384 MiB view budget) and the matcher reads the
  // inventory against them; 2 million rows match in about 7 s, so most of this wall is the shards' read.
  vulns: 150 * SECOND,
  normalise: 15 * SECOND,
  diff: 5 * SECOND,
  // Glob resolution under glob_ops, then the graph's own work under graph_ops.
  graph: 30 * SECOND,
  // A measure: the rules never read the abort signal. An hourly check under attack took 15.8 s.
  rules: 20 * SECOND,
  // The investigation after the freeze seal: phase A's code playbooks under their own 180 s, held inside by the
  // playbook's clock.
  investigate: PHASE_A_LIMITS.wall_ms,
  // V-025 again, over the late signals only.
  late_meta: 5 * SECOND,
  // the behaviour baseline rolled after the seal, minus what the run accused, and its two small writes.
  learn: 30 * SECOND,
  // the code cases, their status, phase and plan requests, before render and before any model.
  cases: 30 * SECOND,
  // The render is synchronous and whole when it returns; a late return cannot change a digest already composed, so the
  // breach is the step record's, not the run's. 2 s was breached by a full scan of 11,025 evidence items.
  render: 20 * SECOND,
  persist_post: POST_WALL_MS,
  // the agents run after the run is persisted and posted, on the retired model step's 405 s wall; nothing
  // before them waits on them, and in attack mode HUNT and HARDEN are dropped to fit.
  agents: AGENTS_STEP_WALL_MS,
  exit: null,
} as const satisfies Readonly<Record<StepName, number | null>>;

// Daily full scan reads a 25-hour window per region; start-delay.ts trims five minutes to keep the same deadline.
export const FULL_SCAN_COLLECT_WALL_MS = 15 * MINUTE;

// The scan's limits are the run's, read from its fold (collectors/budget.ts scanLimits), never from config.yaml.
export function stepBudgets(
  limits: Pick<ScanLimits, "api_calls_per_account" | "region_concurrency" | "bytes_per_collector">,
  profile: "full" | "log" = "log",
): readonly StepBudget[] {
  // A change check skips vulnerability matching. Give cases 20 seconds of that allowance, scope 100 and learn 20,
  // and keep publication inside 20 minutes. Full scans keep their entire matching and collection budgets.
  const w = {
    ...STEP_WALL_MS,
    ...(profile === "full" ? { collect_aws: FULL_SCAN_COLLECT_WALL_MS } : { vulns: STEP_WALL_MS.vulns - 140 * SECOND }),
  };
  return [
    { step: 0, name: "boot", wall_ms: w.boot, on_breach: "exit", limits: {} },
    { step: 1, name: "selfcheck", wall_ms: w.selfcheck, on_breach: "continue", limits: {} },
    { step: 2, name: "scope", wall_ms: w.scope, on_breach: "fail", limits: {} },
    {
      step: 3,
      name: "collect_aws",
      wall_ms: w.collect_aws,
      on_breach: "partial",
      limits: {
        api_calls_per_account: limits.api_calls_per_account,
        region_concurrency: limits.region_concurrency,
        bytes_per_collector: limits.bytes_per_collector,
      },
    },
    { step: 4, name: "collect_k8s", wall_ms: w.collect_k8s, on_breach: "partial", limits: {} },
    // a breach never degrades the run: the knowledge record says `unread` and the matches are not taken.
    { step: 5, name: "vulns", wall_ms: w.vulns, on_breach: "continue", limits: {} },
    { step: 6, name: "normalise", wall_ms: w.normalise, on_breach: "degraded", limits: {} },
    { step: 7, name: "diff", wall_ms: w.diff, on_breach: "degraded", limits: {} },
    // A graph breach never degrades the run: what it did not finish is incomplete, said per jewel.
    { step: 8, name: "graph", wall_ms: w.graph, on_breach: "continue", limits: {} },
    { step: 9, name: "rules", wall_ms: w.rules, on_breach: "note", limits: {} },
    // intel_partial in the design: a breach never degrades the run; what phase A left is named (INTEL_CASES_SKIPPED).
    { step: 10, name: "investigate", wall_ms: w.investigate, on_breach: "continue", limits: {} },
    { step: 11, name: "late_meta", wall_ms: w.late_meta, on_breach: "continue", limits: {} },
    { step: 12, name: "learn", wall_ms: w.learn, on_breach: "degraded", limits: {} },
    // a breach never degrades the run; the digest renders with what the step finished.
    { step: 13, name: "cases", wall_ms: w.cases, on_breach: "continue", limits: {} },
    {
      step: 14,
      name: "render",
      wall_ms: w.render,
      on_breach: "continue",
      limits: { payload_bytes: DIGEST_PAYLOAD_BYTES, payloads: DIGEST_PAYLOADS },
    },
    { step: 15, name: "persist_post", wall_ms: w.persist_post, on_breach: "failed_post", limits: {} },
    // a breach never touches the run: its record is already chained; what the agents did not finish is not shown.
    { step: 16, name: "agents", wall_ms: w.agents, on_breach: "continue", limits: {} },
    { step: 17, name: "exit", wall_ms: w.exit, on_breach: "none", limits: {} },
  ];
}

// The notes a step leaves when it overran a wall whose effect is PARTIAL or DEGRADED, the name upper-cased with every
// non-alphanumeric character as "_".
export function breachNote(step: StepName): Token {
  return `STEP_${stepToken(step)}_BREACHED`;
}

export function overrunNote(step: StepName): Token {
  return `STEP_${stepToken(step)}_OVERRAN`;
}

function stepToken(step: StepName): string {
  return step.toUpperCase().replace(/[^A-Za-z0-9]/g, "_");
}

export function totalWallMs(budgets: readonly StepBudget[]): number {
  return budgets.reduce((sum, b) => sum + (b.wall_ms ?? 0), 0);
}

export class DeadlineExceeded extends Error {
  readonly code = "DeadlineExceeded";
  constructor(
    readonly step: StepName,
    readonly wall_ms: number,
  ) {
    super(`step ${step} exceeded its ${wall_ms} ms budget`);
    this.name = "DeadlineExceeded";
  }
}

// A step's wall budget as an AbortSignal plus a clock-based remaining() for stages that pace themselves.
export class Deadline {
  readonly startedAt: number;
  private readonly controller = new AbortController();
  private timer: NodeJS.Timeout | null = null;
  private fired = false;
  private readonly parent: AbortSignal | undefined;
  private readonly onParentAbort: (() => void) | undefined;

  constructor(
    readonly step: StepName,
    readonly wall_ms: number | null,
    private readonly clock: Clock = systemClock,
    parent?: AbortSignal,
  ) {
    this.startedAt = clock.now();
    if (wall_ms !== null) {
      this.timer = setTimeout(() => {
        this.fired = true;
        this.controller.abort(new DeadlineExceeded(step, wall_ms));
      }, wall_ms);
      // Referenced on purpose: an armed deadline is a reason to stay alive.
    }
    if (parent !== undefined) {
      this.parent = parent;
      if (parent.aborted) this.controller.abort(parent.reason);
      else {
        this.onParentAbort = () => this.controller.abort(parent.reason);
        parent.addEventListener("abort", this.onParentAbort, { once: true });
      }
    }
  }

  get signal(): AbortSignal {
    return this.controller.signal;
  }

  get breached(): boolean {
    return this.fired || (this.wall_ms !== null && this.elapsed() > this.wall_ms);
  }

  elapsed(): number {
    return this.clock.now() - this.startedAt;
  }

  remaining(): number {
    return this.wall_ms === null ? Number.POSITIVE_INFINITY : Math.max(0, this.wall_ms - this.elapsed());
  }

  dispose(): void {
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = null;
    if (this.parent !== undefined && this.onParentAbort !== undefined) {
      this.parent.removeEventListener("abort", this.onParentAbort);
    }
  }
}

export const DEFAULT_GRACE_MS = 5 * SECOND;

// Runs a stage under its deadline.
export async function underDeadline<T>(
  deadline: Deadline,
  stage: (signal: AbortSignal) => Promise<T>,
  graceMs = DEFAULT_GRACE_MS,
  settleBeforeCutoff?: () => Promise<void> | null | undefined,
  hardSignal?: AbortSignal,
): Promise<{ value: T; breached: boolean }> {
  let graceTimer: NodeJS.Timeout | null = null;
  let run: Promise<T> | undefined;
  let onHardAbort: (() => void) | undefined;
  try {
    run = stage(deadline.signal);
    if (deadline.wall_ms === null) return { value: await run, breached: false };
    const cutoff = new Promise<never>((_, reject) => {
      const fail = (): void => reject(new DeadlineExceeded(deadline.step, deadline.wall_ms ?? 0));
      const fire = (): void => {
        if (hardSignal?.aborted) {
          deadline.dispose();
          fail();
          return;
        }
        const settle = settleBeforeCutoff?.();
        if (settle == null) {
          fail();
          return;
        }
        void settle.then(fail, fail);
      };
      if (hardSignal !== undefined) {
        onHardAbort = () => {
          if (graceTimer !== null) {
            clearTimeout(graceTimer);
            graceTimer = null;
          }
          deadline.dispose();
          fail();
        };
        if (hardSignal.aborted) {
          onHardAbort();
          return;
        }
        hardSignal.addEventListener("abort", onHardAbort, { once: true });
      }
      const onAbort = (): void => {
        // Referenced for the same reason as the deadline timer: the grace period must be able to end the wait.
        graceTimer = setTimeout(fire, graceMs);
      };
      if (deadline.signal.aborted) onAbort();
      else deadline.signal.addEventListener("abort", onAbort, { once: true });
    });
    const value = await Promise.race([run, cutoff]);
    return { value, breached: deadline.breached };
  } finally {
    if (graceTimer !== null) clearTimeout(graceTimer);
    if (hardSignal !== undefined && onHardAbort !== undefined) {
      hardSignal.removeEventListener("abort", onHardAbort);
    }
    // A stage that outlives the grace period must not surface as an unhandled rejection.
    run?.catch(() => undefined);
    deadline.dispose();
  }
}

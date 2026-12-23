import type { Case, LiveSnapshot } from "../model/cases.js";
import { dateTimeWords } from "./when.js";

// When the blocks a response plan holds end by themselves, said one way on Now, the case and Defend. Each step
// holds for its own time box from the moment it took effect, so the blocks do not all lift together: the words name
// the first to lift, how many lift then, and when the last one ends.

/** The ends of the blocks a case's signed contain plan holds, epoch ms; counts of 0 when only one end is known. */
export interface BlockEnds {
  readonly first_ms: number;
  /** The steps that end at the first end (within a minute of it). */
  readonly first: number;
  readonly last_ms: number;
  readonly total: number;
}

const MINUTE_MS = 60_000;
const DAY_MS = 86_400_000;

/**
 * When each step a signed plan holds ends: the time it took effect (finished, else started) plus its time box. The
 * same contain record the case's clock reads; a case with no such steps falls back to its own first hold end.
 */
export function blockEnds(
  s: Pick<LiveSnapshot, "plans">,
  c: Pick<Case, "response" | "holds_expire_at">,
): BlockEnds | null {
  const plan = s.plans.find((p) => p.plan_id === c.response.contain_plan_id);
  const ends: number[] = [];
  if (plan !== undefined && plan.execution.signed_at !== null) {
    for (const run of plan.execution.steps) {
      if (run.status !== "done" && run.status !== "running") continue;
      const from = Date.parse(run.finished_at ?? run.started_at ?? "");
      const step = plan.plan.steps.find((x) => x.n === run.n);
      if (!Number.isFinite(from) || step === undefined) continue;
      ends.push(from + step.time_box_s * 1000);
    }
  }
  return blockEndsOf(ends, c.holds_expire_at);
}

export function blockEndsOf(ends: readonly number[], fallback: string | null = null): BlockEnds | null {
  if (ends.length === 0) {
    const t = fallback === null ? Number.NaN : Date.parse(fallback);
    return Number.isFinite(t) ? { first_ms: t, first: 0, last_ms: t, total: 0 } : null;
  }
  const first = Math.min(...ends);
  return {
    first_ms: first,
    first: ends.filter((e) => e - first < MINUTE_MS).length,
    last_ms: Math.max(...ends),
    total: ends.length,
  };
}

/** "11:01 UTC", "22:01 UTC tomorrow", "14 Sep 2026, 06:00 UTC": a time of day, with the day only when it is not today. */
export function clockDayWords(ms: number, nowMs: number): string {
  const d = new Date(ms).toISOString();
  const hm = `${d.slice(11, 16)} UTC`;
  const day = Math.floor(ms / DAY_MS) - Math.floor(nowMs / DAY_MS);
  if (day === 0) return hm;
  if (day === 1) return `${hm} tomorrow`;
  return dateTimeWords(ms);
}

export const liftTogether = (e: BlockEnds): boolean => e.total === 0 || e.first === e.total;

/** Said after the sentence: a plan's blocks have no renew control, so the line points at the reasons instead. */
const LIMITS_WHERE = "The plan gives each time limit's reason.";

export const BLOCKS_WORDS = Object.freeze({
  /** "The blocks lift by themselves at 11:01 UTC." or the first, how many, and the last; then where the reasons are. */
  sentence: (e: BlockEnds, nowMs: number): string =>
    liftTogether(e)
      ? `The blocks lift by themselves at ${clockDayWords(e.first_ms, nowMs)}. ${LIMITS_WHERE}`
      : `The first blocks (${e.first} of ${e.total}) lift by themselves at ${clockDayWords(e.first_ms, nowMs)}; the last holds until ${clockDayWords(e.last_ms, nowMs)}. ${LIMITS_WHERE}`,
  bar: (e: BlockEnds, nowMs: number): string =>
    liftTogether(e)
      ? `Blocks lift by themselves at ${clockDayWords(e.first_ms, nowMs)}`
      : `First blocks (${e.first} of ${e.total}) lift by themselves at ${clockDayWords(e.first_ms, nowMs)}; the last at ${clockDayWords(e.last_ms, nowMs)}`,
  /** Now's lead, around its live countdown ("in 59 min"): "the first blocks (2 of 8) lift". */
  lead: (e: BlockEnds): string =>
    liftTogether(e) ? "the blocks lift" : `the first blocks (${e.first} of ${e.total}) lift`,
  /** What follows the countdown on Now: ", at 11:01 UTC; the last holds until 22:01 UTC tomorrow". */
  tail: (e: BlockEnds, nowMs: number): string =>
    liftTogether(e)
      ? `, at ${clockDayWords(e.first_ms, nowMs)}`
      : `, at ${clockDayWords(e.first_ms, nowMs)}; the last holds until ${clockDayWords(e.last_ms, nowMs)}`,
  /** Defend's plan row: the steps end by themselves, the first and the last. */
  steps_end: (e: BlockEnds, left: string, nowMs: number): string =>
    liftTogether(e)
      ? `Ends by itself in ${left}, at ${clockDayWords(e.first_ms, nowMs)}`
      : `The first ${e.first === 1 ? "step ends" : `${e.first} steps end`} by ${e.first === 1 ? "itself" : "themselves"} in ${left}, at ${clockDayWords(e.first_ms, nowMs)}; the last at ${clockDayWords(e.last_ms, nowMs)}`,
} as const);

/**
 * Why each kind of block holds for as long as it does: one reason per action, said after its time limit ("Lasts 1 h,
 * so a mistaken isolation cannot break production for long"). Display only: the limit itself is the plan's signed time box.
 */
export const BOX_WHY = Object.freeze({
  "aws.iam.role.quarantine": "because workloads run as a role, and a mistaken block on one should end soon",
  "aws.iam.user.quarantine":
    "long enough to reset the user's credentials, short enough not to lock a person out for days",
  "aws.iam.access_key.deactivate": "because a leaked key should stay off until a new one replaces it",
  "aws.ecs.task.isolate": "to limit how long the task loses network access",
  "aws.ec2.instance.isolate": "so a mistaken isolation cannot break production for long",
  "aws.s3.bucket.block_public": "a day to find out who, if anyone, needed the bucket public",
  "aws.eks.access_entry.suspend":
    "because your team runs the cluster through access entries, so a mistaken suspension ends soon",
  "k8s.pod.isolate": "so a mistaken isolation cannot break a service for long",
  "k8s.node.cordon": "because a cordon only stops new pods landing on the node",
  "k8s.cronjob.suspend": "so a suspended job misses at most a day of runs",
  "aws.iam.role.fence": "long enough that every session of the role issued before it has run out",
  "aws.iam.user.fence": "long enough to outlast the longest session the user could have minted",
  "aws.iam.role.perimeter": "a day to check who calls the role from outside your network",
  "aws.wafv2.ipset.block": "because addresses change hands, so a block should not outlive the attacker's use of one",
  "aws.ec2.snapshot.unshare": "and its end does not share it again; that stays your call",
  "aws.ec2.image.unshare": "and its end does not share it again; that stays your call",
  "aws.elbv2.listener.set_tls_policy":
    "to check client traffic with the new setting before the original policy returns",
  other: "the limit Defend sets for this kind of block",
} as const);

/** The reason for one step's time limit, by its action. */
export function boxWhy(act: string): string {
  return (BOX_WHY as Readonly<Record<string, string>>)[act] ?? BOX_WHY.other;
}

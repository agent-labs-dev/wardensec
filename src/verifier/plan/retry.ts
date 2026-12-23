// The apply-time retry policy.
//
// - **Transient, closed.** Throttling (AWS's `throttled` kind), a server error (`server`), and a just-created identity
//   that is not yet visible (IAM's `NoSuchEntity`, EC2's `InvalidInstanceID.NotFound`, only for a target the plan says
//   was created recently) are retried. Anything else is the answer it is: a refusal is never retried.
// - **Jittered backoff, one budget per step.** Full jitter, `random() × min(cap, base × 2^attempt)`, cut to what is
//   left of the step's 60 seconds. The budget is shared by every read and write of the step, before and during its
//   run. Once it is spent, a transient throw becomes an answered error with AWS's own code, so the step ends `failed`
//   and is compensated (all or back): retrying does not leave a write that may have landed in place.
// - **Throttle wait.** The milliseconds the step slept are its throttle wait, recorded on its `plan_step_outcome`
//   (`throttle_ms`), which the contain timeline shows apart.
//
// The clock, the sleep and the random source are handed in, so a test can run sixty seconds in none.

import type { Json } from "../../authority/kernel/strictjson.js";
import type { CallAnswer, Hands } from "../reconcile.js";

type Obj = { readonly [key: string]: Json };

/** How long one step may spend retrying transient errors, from its first read. */
export const STEP_RETRY_MS = 60_000;
export const BACKOFF_BASE_MS = 250;
export const BACKOFF_CAP_MS = 8_000;
/** A target an actor created this recently may not be visible yet to every AWS endpoint. */
export const RECENT_CREATE_MS = 10 * 60_000;
/** Answers that mean "not visible yet" for a just-created identity. */
export const NOT_VISIBLE_CODES: ReadonlySet<string> = new Set(["NoSuchEntity", "InvalidInstanceID.NotFound"]);

const CODE = /^[A-Za-z][A-Za-z0-9.]{1,63}$/;

export interface RetryClock {
  /** Epoch milliseconds. */
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
  /** Uniform in [0, 1). */
  readonly random: () => number;
}

export type Transient = "throttled" | "server";

/** Whether a throw is a transient AWS error (the awslite `AwsError` kinds); null for anything else. */
export function transientOf(e: unknown): Transient | null {
  const kind = (e as { kind?: unknown } | null)?.kind;
  return kind === "throttled" || kind === "server" ? kind : null;
}

/** The answered code a spent transient error ends as: AWS's own when it has the shape of one. */
export function spentCode(e: unknown): string {
  const code = (e as { code?: unknown } | null)?.code;
  if (typeof code === "string" && CODE.test(code) && code !== "Unrecognised") return code;
  return transientOf(e) === "throttled" ? "Throttling" : "ServiceUnavailable";
}

/** One backoff, full jitter: uniform below `min(cap, base × 2^attempt)`. */
export function backoffMs(attempt: number, random: () => number): number {
  const ceiling = Math.min(BACKOFF_CAP_MS, BACKOFF_BASE_MS * 2 ** Math.min(attempt, 16));
  const r = random();
  return Math.floor((Number.isFinite(r) ? Math.min(Math.max(r, 0), 1) : 1) * ceiling);
}

/** One step's retry budget and the wait it has spent. */
export class StepRetry {
  readonly #clock: RetryClock;
  readonly #budget: number;
  readonly #start: number;
  #waited = 0;

  constructor(clock: RetryClock, budget_ms: number = STEP_RETRY_MS) {
    this.#clock = clock;
    this.#budget = budget_ms;
    this.#start = clock.now();
  }

  /** Milliseconds slept so far: the step's throttle wait. */
  get waited_ms(): number {
    return this.#waited;
  }

  /** What is left of the budget, by the clock and by the sleeps (whichever has used more). */
  get left_ms(): number {
    return this.#budget - Math.max(this.#clock.now() - this.#start, this.#waited);
  }

  /** Sleeps one backoff within the budget; false (and no sleep) once it is spent. */
  async pause(attempt: number): Promise<boolean> {
    const left = this.left_ms;
    if (left <= 0) return false;
    const d = Math.max(1, Math.min(left, backoffMs(attempt, this.#clock.random)));
    await this.#clock.sleep(d);
    this.#waited += d;
    return true;
  }

  /** Runs a read, retrying transient throws within the budget; the last throw once it is spent. */
  async read<T>(fn: () => Promise<T>): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      try {
        return await fn();
      } catch (e) {
        if (transientOf(e) === null || !(await this.pause(attempt))) throw e;
      }
    }
  }
}

/**
 * The hands as one step uses them: every read retried within the step's budget, and every call retried on a
 * transient throw (and, for a target created recently, on a not-visible answer). A spent budget turns a transient
 * throw into the answered code, so the step fails and is compensated.
 */
export function retryingHands(hands: Hands, retry: StepRetry, recentlyCreated: boolean): Hands {
  const call = async (act_hash: string, c: Obj): Promise<CallAnswer> => {
    for (let attempt = 0; ; attempt++) {
      let answer: CallAnswer;
      try {
        answer = await hands.call(act_hash, c);
      } catch (e) {
        if (transientOf(e) === null) throw e;
        if (await retry.pause(attempt)) continue;
        return { outcome: spentCode(e) };
      }
      if (recentlyCreated && NOT_VISIBLE_CODES.has(answer.outcome) && (await retry.pause(attempt))) continue;
      return answer;
    }
  };
  const out: Hands = {
    session: (h, d, mode) => retry.read(() => hands.session(h, d, mode)),
    call,
    observe: (h, c) => retry.read(() => hands.observe(h, c)),
    trail: (h, c) => retry.read(() => hands.trail(h, c)),
    prior: (h, d) => retry.read(() => hands.prior(h, d)),
    inverse: (h, f) => hands.inverse(h, f),
  };
  const readBack = hands.readBack;
  if (readBack !== undefined) {
    return { ...out, readBack: (h, f) => retry.read(() => readBack.call(hands, h, f)) };
  }
  return out;
}

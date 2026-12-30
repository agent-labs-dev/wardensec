// The apply-time retry policy.
//
// - **Transient, closed.** Throttling (AWS's `throttled` kind), a server error (`server`), and a just-created identity
//   that is not yet visible (IAM's `NoSuchEntity`, EC2's `InvalidInstanceID.NotFound`, only for a target the plan says
//   was created recently) are retried. Anything else is the answer it is: a refusal is never retried.
// - **Jittered backoff, one budget per step.** Full jitter, `random() × min(cap, base × 2^attempt)`, cut to what is
//   left of the step's 60 seconds. The budget is shared by every read and write of the step, before and during its
//   run. A call throttled until it is spent never ran: it becomes an answered error with AWS's own code, so the step
//   ends `failed` and is compensated (all or back).
// - **A 5xx is not an answer.** AWS may have made the change before it failed, whatever code the 5xx carries (S3 and
//   others throttle with a 503), so after one only `ok` or `already` settles the call. Any other end, a later refusal
//   included, throws that error: the intent stays open and reconciliation reads what is in place. A lost answer is no
//   transient error and throws at once, to the same end. A throttle under 500 never ran.
// - **Never past the box.** A forward call is not sent once the step's box has ended, however much budget is left. The box
//   is measured from its start by the wall clock, a monotonic clock and the step's own sleeps, and the longest counts: a
//   wall clock set back gives a write no more time. The hands ask for the deadline again before each write, so a clock
//   set back while they read counts too.
// - **Throttle wait.** The milliseconds the step slept are its throttle wait, recorded on its `plan_step_outcome`
//   (`throttle_ms`), which the contain timeline shows apart.
//
// The clock, the sleep and the random source are handed in, so a test can run sixty seconds in none.

import type { Json } from "../../authority/kernel/strictjson.js";
import type { CallAnswer, ForwardUntil, Hands } from "../reconcile.js";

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
  /** Milliseconds on a clock nothing sets back; absent, only the wall clock and the sleeps are measured. */
  readonly monotonic?: (() => number) | undefined;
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

/** The answered code a spent throttle ends as: AWS's own when it has the shape of one. */
export function spentCode(e: unknown): string {
  const code = (e as { code?: unknown } | null)?.code;
  if (typeof code === "string" && CODE.test(code) && code !== "Unrecognised") return code;
  return "Throttling";
}

/** One backoff, full jitter: uniform below `min(cap, base × 2^attempt)`. */
export function backoffMs(attempt: number, random: () => number): number {
  const ceiling = Math.min(BACKOFF_CAP_MS, BACKOFF_BASE_MS * 2 ** Math.min(attempt, 16));
  const r = random();
  return Math.floor((Number.isFinite(r) ? Math.min(Math.max(r, 0), 1) : 1) * ceiling);
}

/** What each clock read at one instant. */
interface Mark {
  readonly at: number;
  readonly mono: number;
  readonly waited: number;
}

/** One step's retry budget and the wait it has spent. */
export class StepRetry {
  readonly #clock: RetryClock;
  readonly #budget: number;
  readonly #start: Mark;
  #box: Mark;
  #waited = 0;

  constructor(clock: RetryClock, budget_ms: number = STEP_RETRY_MS) {
    this.#clock = clock;
    this.#budget = budget_ms;
    this.#start = this.#box = this.#mark();
  }

  #mark(at = this.#clock.now()): Mark {
    return { at, mono: this.#clock.monotonic?.() ?? 0, waited: this.#waited };
  }

  /** Milliseconds from a mark to the wall clock's `at`, by whichever measure shows the most. */
  #since(m: Mark, at?: number): number {
    const n = this.#mark(at);
    return Math.max(n.at - m.at, Math.round(n.mono - m.mono), n.waited - m.waited);
  }

  /** Milliseconds slept so far: the step's throttle wait. */
  get waited_ms(): number {
    return this.#waited;
  }

  /** What is left of the budget, by the measure that has used the most. */
  get left_ms(): number {
    return this.#budget - this.#since(this.#start);
  }

  /** Starts the step's box now, and says when that is by the wall clock. */
  startBox(): number {
    this.#box = this.#mark();
    return this.#box.at;
  }

  /** The time in the box: its start by the wall clock, and the most any measure shows since. */
  boxNow(): number {
    return this.#box.at + this.#since(this.#box);
  }

  /** A forward deadline by the wall clock as it reads `at`: sooner by as much as that clock was set back in the box. */
  deadline(until: ForwardUntil, at = this.#clock.now()): number {
    const end = typeof until === "function" ? until(at) : until;
    return end - (this.#since(this.#box, at) - (at - this.#box.at));
  }

  /** Whether a forward call's deadline has passed, by one reading of the wall clock. */
  ended(until: (at: number) => number): boolean {
    const at = this.#clock.now();
    return at >= until(at);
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
 * transient throw (and, for a target created recently, on a not-visible answer). A spent budget turns a throttle into
 * the answered code, so the step fails and is compensated; a call that met a 5xx stays unanswered instead.
 */
export function retryingHands(hands: Hands, retry: StepRetry, recentlyCreated: boolean): Hands {
  const call = async (act_hash: string, c: Obj, forwardUntil?: ForwardUntil): Promise<CallAnswer> => {
    const until = forwardUntil === undefined ? undefined : (at?: number) => retry.deadline(forwardUntil, at);
    let unanswered: unknown = null;
    for (let attempt = 0; ; attempt++) {
      let answer: CallAnswer;
      try {
        const closed = until !== undefined && retry.ended(until);
        answer = closed ? { outcome: "ForwardWindowClosed" } : await hands.call(act_hash, c, until);
      } catch (e) {
        const kind = transientOf(e);
        if (kind === null) throw e;
        if (kind === "server" || Number((e as { status?: unknown }).status) >= 500) unanswered ??= e;
        if (await retry.pause(attempt)) continue;
        if (unanswered !== null) throw unanswered;
        return { outcome: spentCode(e) };
      }
      if (recentlyCreated && NOT_VISIBLE_CODES.has(answer.outcome) && (await retry.pause(attempt))) continue;
      if (unanswered !== null && answer.outcome !== "ok" && answer.outcome !== "already") throw unanswered;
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

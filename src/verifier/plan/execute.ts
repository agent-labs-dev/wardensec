// Plan execution: one signed tranche of a response plan, run step by step through the hands, with the ledger as the
// only memory.
//
// - **Order.** Steps start in `n` order; at most four are in flight, never two on one target (the binding's target
//   identity). A step that cannot start yet holds back every later one, so every `contain` step starts before any
//   `secure` step (the record already orders them so).
// - **Write-ahead.** Before a step starts, `plan_cursor` records it with its bound calls and its box end; from that
//   entry the step is live item `plan12.n` (ledger.ts `fold`) and reconciliation (reconcile.ts) sees it exactly as it
//   sees an act's item: its calls are intents, its failure is compensated (all or back per step), a crash is
//   reconciled per step, and the revert engine ends its box.
// - **Across steps, independent.** A failed step never undoes another; each step's outcome is one `plan_step_outcome`
//   from a closed list, and the tranche ends in one `plan_done`: `complete`, `partial`, `failed` or
//   `expired_unexecuted`.
// - **Stops.** A pause, ledger tamper, policy or isolation-group tamper or enclave health failure turns every step not
//   yet started into `not_started` (started steps stand, their boxes run). A live-item cap turns the step and the rest
//   into `held_cap`, retried each sweep until `expires_at`, then `expired`.
// - **Apply time (item 2).** Immediately before a step's first write, precheck.ts decides it:
//   `target_gone`, `target_changed`, `protected_now` (refused), `class_rose` (moved to the held tranche: it runs only
//   with that tranche's confirmation) or `already` (the hand's exact read shows the effect in place). None of these
//   writes a cursor, so the undo ledger holds nothing to undo for them. `target_gone` counts as contained only when no
//   paired step (one serving the same actor) failed. Transient errors are retried with jittered backoff within one
//   60-second budget per step (retry.ts); the wait is recorded on the outcome as `throttle_ms`. A step left in flight
//   has no outcome yet, so its wait goes on a `trail_throttled` entry (`params.throttle_ms`), which decides nothing and
//   which recovery copies to the outcome. When the wait ended before the step had a session, that entry's call is the
//   step's first and its session is `noSession`. A run that crashed mid-retry leaves none.
// - **Attacker churn.** What a case actor changed after T0, or nobody can attribute yet, never stops a step:
//   it runs, its outcome carries the churn codes (`churn`), and `attackerChurn` raises PLAN_ATTACKER_CHURN before the
//   step's first write. A step settled by crash recovery carries no codes; the finding was raised before it started.
// - **Crash.** Recovery (sweep step 4, after reconciliation) settles every started step reconciliation brought to rest
//   and resumes the steps after the cursor.
// - **Undo and renew.** "Undo this plan" reverts every live step now (critical, the 30-minute solo hold); "Renew this
//   plan" renews every live step at the class of the highest one. Both are act requests whose `act_ref` is the plan
//   hash; the judge decides them, this file says what they cover and carries them out.
//
// Nothing here reads a model's or an actor's text: every value written is a closed code, a number or a hash.

import { formatUtcSeconds } from "../../authority/kernel/clock.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import type { Limits } from "../judge/limits.js";
import { type LiveItemCap, type LiveItemView, liveItemsHit } from "../judge/plan-caps.js";
import {
  type ActiveItem,
  type DefendEntry,
  type Ledger,
  type LedgerState,
  liveTargetHash,
  openTranches,
  planUndoAccepted,
  type Tranche,
} from "../ledger.js";
import {
  CHURN_OUTCOMES,
  type DefendClass,
  MAX_ACTIVE,
  MAX_PEOPLE_ACTIVE,
  MAX_THROTTLE_MS,
  type PlanState,
  type PlanStepOutcome,
  type PlanStepWhy,
  type PlanStop,
} from "../parse.js";
import { type CallDraft, itemViews, type ReconcileContext, runItem } from "../reconcile.js";
import { type RevertContext, revertNow } from "../revert.js";
import type { SweepContext, Step as SweepStep } from "../sweep.js";
import { planHashOf } from "./challenge.js";
import { type ChurnChange, churnCodes } from "./churn.js";
import { CONTAINED, containedSteps, lastOutcomes } from "./outcomes.js";
import { createdRecently, type Precheck, type PrecheckPorts, precheck } from "./precheck.js";

export { openTranches, type Tranche } from "../ledger.js";
export { CONTAINED, containedSteps, lastOutcomes, UNCONTAINED } from "./outcomes.js";

import type { ResponsePlan, Step } from "./records.js";
import { retryingHands, StepRetry } from "./retry.js";

type Obj = { readonly [key: string]: Json };

/** At most this many steps in flight at once. */
export const MAX_IN_FLIGHT = 4;
/** "Undo this plan" is critical and waits the solo hold of AM 4.2 for a bulk revert: 30 minutes. */
export const UNDO_PLAN_HOLD_S = 30 * 60;
export interface PlanPorts extends PrecheckPorts {
  /** The retry policy's sleep, jitter source and monotonic clock (retry.ts); the wall clock is the context's `now`. */
  sleep(ms: number): Promise<void>;
  random(): number;
  monotonic?(): number;
  /** A stop beyond the ledger's own pause: tamper, and "paused" while Defend is paused (a keeper's pause, the recovery
   * pause, a signed removal in force) or not on; null to go on. */
  stop(): PlanStop | null;
  /** The estate's live items as the fold holds them now, this plan's started steps included; asked before each step. */
  live(): readonly LiveItemView[];
  readonly limits: Limits;
  /**
   * The plan has reached its terminal state, every step (now and held) at a final outcome. The verifier assembles and
   * writes the contain timeline here (timeline.ts) from AWS's own times. Absent, nothing is written; a throw is
   * swallowed, because the plan's outcome stands either way.
   */
  terminal?(plan: ResponsePlan, plan_hash: string, entries: readonly DefendEntry[]): Promise<void>;
  /**
   * Raises PLAN_ATTACKER_CHURN (high) for a step that runs over attacker churn (churn.ts `churnPage`). A throw is
   * swallowed: the step runs as signed either way, and its outcome still carries the churn codes.
   */
  attackerChurn?(plan_hash: string, step: Step, changes: readonly ChurnChange[]): Promise<void>;
}

export interface PlanContext extends ReconcileContext {
  readonly ports: PlanPorts;
}

/** A tranche the judge accepted: the steps one signature (now) or the quorum (held) executes, in order. */
export interface TrancheInput {
  readonly plan_hash: string;
  readonly plan: ResponsePlan;
  readonly tranche: Tranche;
  readonly steps: readonly number[];
  /** The start instant recorded on `plan_accepted`. */
  readonly apply_ms: number;
  /**
   * The last instant a step may start, when not the plan's `expires_at`: a solo keeper's held tranche, judged from its
   * hold record, starts within one sweep window of its hold's end (quorum.ts `heldRanOut`). Recorded as the tranche's
   * `plan_accepted` `expires_at`, which recovery reads back.
   */
  readonly until_ms?: number;
}

export interface TrancheReport {
  /** The tranche's state once every step is at rest; `running` while any is in flight, held or not yet started. */
  readonly state: PlanState | "running";
  readonly outcomes: Readonly<Record<number, PlanStepOutcome>>;
  readonly in_flight: number;
  readonly started: number;
  /** The ledger refused a write and stopped: nothing more happens until the next sweep's load. */
  readonly stopped: boolean;
}

const plan12 = (h: string): string => h.slice(0, 12);
const wholeSecond = (ms: number): number => Math.floor(ms / 1000) * 1000;

const targetSha = (step: Step): string => liveTargetHash(step.target as unknown as Json);

/** The step as the cap check counts it: its account (the first bound call's) and its target, keyed as the fold keys
 *  live items (`target_sha256`), so a step and a live item on one target meet. */
function itemOf(step: Step): LiveItemView {
  const first = step.binding.forward[0] as Obj | undefined;
  return { account: String(first?.account ?? ""), targets: [targetSha(step)] };
}

// ---- The ledger's view of one tranche.

interface TrancheView {
  accepted: DefendEntry | null;
  done: boolean;
  /** Step number → the cursor entry that started it. */
  readonly started: Map<number, DefendEntry>;
  /** Step number → its latest outcome. */
  readonly outcomes: Map<number, PlanStepOutcome>;
}

function trancheOf(entries: readonly DefendEntry[], plan_hash: string, tranche: Tranche): TrancheView {
  const v: TrancheView = { accepted: null, done: false, started: new Map(), outcomes: new Map() };
  // `class_rose` is the now tranche's last word on a step: every later outcome of that step is the held tranche's
  // (plan_step_outcome names no tranche; a risen step runs only in the held tranche).
  const riseAt = new Map<number, number>();
  entries.forEach((e, k) => {
    if (e.kind !== "plan_step_outcome" || e.act_hash !== plan_hash) return;
    const s = e.step as Obj;
    if (s.outcome === "class_rose" && !riseAt.has(s.n as number)) riseAt.set(s.n as number, k);
  });
  let mine = false;
  let k = -1;
  for (const e of entries) {
    k++;
    if (e.act_hash !== plan_hash) continue;
    if (e.kind === "plan_accepted") {
      mine = (e.plan as Obj).tranche === tranche;
      if (mine && v.accepted === null) v.accepted = e;
      continue;
    }
    if (v.accepted === null) continue;
    if (e.kind === "plan_cursor" && (e.cursor as Obj).tranche === tranche) {
      v.started.set((e.cursor as Obj).n as number, e);
    } else if (e.kind === "plan_step_outcome") {
      const s = e.step as Obj;
      const n = s.n as number;
      const rose = riseAt.get(n);
      const nows = rose === undefined || k <= rose;
      if (nows !== (tranche === "now") && rose !== undefined) continue;
      if (stepsOf(v).includes(n)) v.outcomes.set(n, s.outcome as PlanStepOutcome);
    } else if (e.kind === "plan_done" && (e.done as Obj).tranche === tranche) {
      v.done = true;
    }
  }
  return v;
}

const stepsOf = (v: TrancheView): readonly number[] =>
  v.accepted === null ? [] : ((v.accepted.plan as Obj).steps as readonly number[]);

/** The now tranche's steps whose class rose at apply time: the held tranche runs them with its confirmation. */
export function roseSteps(entries: readonly DefendEntry[], plan_hash: string): number[] {
  const out = new Set<number>();
  for (const e of entries) {
    if (e.kind !== "plan_step_outcome" || e.act_hash !== plan_hash) continue;
    const s = e.step as Obj;
    if (s.outcome === "class_rose") out.add(s.n as number);
  }
  return [...out].sort((a, b) => a - b);
}

/** Each step's recorded throttle wait, milliseconds (the contain timeline's `throttle_ms`). */
export function throttleWaits(entries: readonly DefendEntry[], plan_hash: string): Record<number, number> {
  const out: Record<number, number> = {};
  for (const e of entries) {
    if (e.kind !== "plan_step_outcome" || e.act_hash !== plan_hash) continue;
    const s = e.step as Obj;
    if (typeof s.throttle_ms === "number") out[s.n as number] = (out[s.n as number] ?? 0) + s.throttle_ms;
  }
  return out;
}

/**
 * The session of a call that never got one. An entry's call must carry a session, so this one says it is none: a zero
 * key AWS never issues, already expired, in a mode that writes nothing. No intent carries it, so it vouches for no call.
 */
function noSession(plan_hash: string, account: string, now: number): Obj {
  return {
    role_arn: `arn:aws:iam::${account}:role/none`,
    session_name: `wd-o-${plan_hash.slice(0, 32)}`,
    source_identity: `wd-defend-${plan_hash.slice(0, 32)}`,
    access_key_id: `ASIA${"0".repeat(16)}`,
    mode: "observe",
    expires: formatUtcSeconds(wholeSecond(now)),
  };
}

/** The throttle wait a step's own run left when it ended in flight, milliseconds; 0 when it left none. */
function waitLeft(entries: readonly DefendEntry[], plan_hash: string, n: number): number {
  for (const e of entries) {
    const call = e.call as Obj | undefined;
    if (e.kind !== "trail_throttled" || e.act_hash !== plan_hash || call?.item !== n) continue;
    const ms = (call.params as Obj).throttle_ms;
    if (typeof ms === "number") return ms;
  }
  return 0;
}

// ---- Execution.

class Run {
  readonly #ctx: PlanContext;
  readonly #x: TrancheInput;
  readonly #v: TrancheView;
  readonly #log: DefendEntry[];
  readonly #flying = new Map<number, { target: string; done: Promise<void> }>();
  /** The churn codes each step that ran over attacker churn carries on its outcome. */
  readonly #churn = new Map<number, readonly string[]>();

  constructor(ctx: PlanContext, x: TrancheInput, entries: readonly DefendEntry[]) {
    this.#ctx = ctx;
    this.#x = x;
    this.#log = [...entries];
    this.#v = trancheOf(this.#log, x.plan_hash, x.tranche);
  }

  get view(): TrancheView {
    return this.#v;
  }

  async #append(draft: Parameters<Ledger["append"]>[0]): Promise<DefendEntry | null> {
    const r = await this.#ctx.ledger.append(draft);
    if (!r.ok) return null;
    this.#log.push(r.entry);
    return r.entry;
  }

  async accept(): Promise<boolean> {
    if (this.#v.accepted !== null) return true;
    const { plan, plan_hash, tranche, steps, apply_ms } = this.#x;
    const e = await this.#append({
      kind: "plan_accepted",
      act_hash: plan_hash,
      drill: plan.drill,
      expires_at: this.#x.until_ms === undefined ? plan.expires_at : formatUtcSeconds(wholeSecond(this.#x.until_ms)),
      plan: {
        plan_id: plan.plan_id,
        case_id: plan.case_id,
        tranche,
        steps: [...steps],
        apply_at: formatUtcSeconds(wholeSecond(apply_ms)),
      },
    });
    if (e === null) return false;
    this.#v.accepted = e;
    return true;
  }

  async #outcome(
    n: number,
    outcome: PlanStepOutcome,
    why?: PlanStepWhy,
    code?: string | null,
    throttle_ms = 0,
  ): Promise<boolean> {
    const wait = Math.min(Math.round(throttle_ms), MAX_THROTTLE_MS);
    const churn = CHURN_OUTCOMES.includes(outcome) ? this.#churn.get(n) : undefined;
    const e = await this.#append({
      kind: "plan_step_outcome",
      act_hash: this.#x.plan_hash,
      drill: this.#x.plan.drill,
      step: {
        n,
        outcome,
        ...(why === undefined ? {} : { why }),
        ...(code === undefined || code === null ? {} : { code }),
        ...(wait > 0 ? { throttle_ms: wait } : {}),
        ...(churn === undefined || churn.length === 0 ? {} : { churn: [...churn] }),
      },
    });
    if (e === null) return false;
    this.#v.outcomes.set(n, outcome);
    return true;
  }

  /** The settled outcome of a started step that has come to rest, or null while it is still in flight. */
  #settled(n: number, view: ReturnType<typeof itemViews>[number] | undefined): PlanStepOutcome | null {
    if (view?.readBack) return view.verified ? "applied" : "not_confirmed";
    if (view?.failed) return "failed";
    // Its undo was given up on: what is left in place is a person's, and the plan does not wait for it.
    if (view?.cleanupFailed) return "not_confirmed";
    const live = this.#ctx.ledger.state.active.has(`${plan12(this.#x.plan_hash)}.${n}`);
    if (!live && view?.fwd.size === 0) return "not_started"; // ended before its first call
    return live ? null : "not_confirmed";
  }

  /** Recovery: writes the outcome of every started step reconciliation has brought to rest. */
  async settleStarted(): Promise<void> {
    const active = new Set([...this.#v.started.keys()].map((n) => `${plan12(this.#x.plan_hash)}.${n}`));
    const views = new Map(
      itemViews(this.#log, active)
        .filter((w) => w.act_hash === this.#x.plan_hash)
        .map((w) => [w.item, w]),
    );
    for (const n of this.#v.started.keys()) {
      if (this.#v.outcomes.has(n) && this.#v.outcomes.get(n) !== "held_cap") continue;
      const s = this.#settled(n, views.get(n));
      if (s === null) continue;
      const code = s === "failed" ? views.get(n)?.error : null;
      const undone = planUndoAccepted(this.#log, this.#x.plan_hash) ? "undo_approved" : null;
      const why = s === "not_started" ? (undone ?? this.#stop() ?? "not_allowed") : undefined;
      if (!(await this.#outcome(n, s, why, code, waitLeft(this.#log, this.#x.plan_hash, n)))) return;
    }
  }

  #pending(): number[] {
    return stepsOf(this.#v).filter((n) => {
      if (this.#v.started.has(n)) return false;
      const o = this.#v.outcomes.get(n);
      return o === undefined || o === "held_cap";
    });
  }

  async #slot(target: string): Promise<void> {
    for (;;) {
      const busy = [...this.#flying.values()];
      if (busy.length < MAX_IN_FLIGHT && !busy.some((f) => f.target === target)) return;
      await Promise.race(busy.map((f) => f.done));
    }
  }

  #stop(): PlanStop | null {
    if (this.#ctx.ledger.state.paused !== null) return "paused";
    return this.#ctx.ports.stop();
  }

  #capHit(step: Step): LiveItemCap | null {
    const people = this.#ctx.ports.live().length >= MAX_PEOPLE_ACTIVE;
    if (people || this.#ctx.ledger.state.active.size >= MAX_ACTIVE) return "live_items";
    return liveItemsHit(this.#ctx.ports.live(), [itemOf(step)], this.#ctx.ports.limits);
  }

  /** Starts the pending steps in order, at most four at once, then waits for the ones it started. */
  async advance(): Promise<void> {
    const steps = new Map(this.#x.plan.steps.map((s) => [s.n, s]));
    const pending = this.#pending();
    if (planUndoAccepted(this.#log, this.#x.plan_hash)) {
      const other = this.#x.tranche === "now" ? "held" : "now";
      if (!trancheOf(this.#log, this.#x.plan_hash, other).accepted) {
        const last = lastOutcomes(this.#log, this.#x.plan_hash);
        for (const s of steps.values()) if (s.tranche === other && !last.has(s.n)) pending.push(s.n);
      }
      for (const n of pending) if (!(await this.#outcome(n, "not_started", "undo_approved"))) return;
      return;
    }
    const expires = this.#x.until_ms ?? Date.parse(this.#x.plan.expires_at);
    let i = 0;
    try {
      for (; i < pending.length; i++) {
        const n = pending[i] as number;
        const step = steps.get(n);
        if (step === undefined) {
          if (!(await this.#outcome(n, "failed", "not_allowed"))) return;
          continue;
        }
        await this.#slot(step.binding.target_identity);
        if (this.#ctx.ledger.stopped) return;
        if (this.#ctx.now() >= expires) {
          for (const m of pending.slice(i)) if (!(await this.#outcome(m, "expired"))) return;
          return;
        }
        const stop = this.#stop();
        if (stop !== null) {
          for (const m of pending.slice(i)) if (!(await this.#outcome(m, "not_started", stop))) return;
          return;
        }
        if (!this.#ctx.mayStartEffect()) return; // the gate shut: the rest wait for the next sweep
        const monotonic = () => this.#ctx.ports.monotonic?.() ?? 0;
        const retry = new StepRetry({ now: this.#ctx.now, monotonic, sleep: this.#sleep, random: this.#random });
        const hands = retryingHands(this.#ctx.hands, retry, createdRecently(step, this.#ctx.now()));
        const check: Precheck = await precheck({
          plan_hash: this.#x.plan_hash,
          step,
          tranche: this.#x.tranche,
          ports: this.#ctx.ports,
          hands,
          retry,
          now: this.#ctx.now,
        }).catch((): Precheck => ({ go: false, outcome: null }));
        if ("churn" in check && check.churn.length > 0) await this.#raiseChurn(step, check.churn);
        if (!check.go) {
          if (check.outcome === null) return; // a read failed: decide nothing from it; a later sweep reads again
          const why = "why" in check ? check.why : undefined;
          const cutoffGone = check.outcome === "target_gone" && step.act.endsWith(".fence");
          if (
            !(await this.#outcome(
              n,
              cutoffGone ? "failed" : check.outcome,
              why,
              cutoffGone ? "TargetIdentityMissing" : null,
              retry.waited_ms,
            ))
          )
            return;
          continue;
        }
        if (this.#ctx.now() >= expires) {
          // The check's retries ran past the plan's expiry: nothing more starts.
          for (const m of pending.slice(i)) if (!(await this.#outcome(m, "expired"))) return;
          return;
        }
        const cap = this.#capHit(step);
        if (cap !== null) {
          for (const m of pending.slice(i)) {
            if (this.#v.outcomes.get(m) === "held_cap") continue;
            if (!(await this.#outcome(m, "held_cap", cap))) return;
          }
          return;
        }
        if (!(await this.#start(step, hands, retry))) return;
      }
    } finally {
      await Promise.all([...this.#flying.values()].map((f) => f.done));
    }
  }

  async #raiseChurn(step: Step, changes: readonly ChurnChange[]): Promise<void> {
    this.#churn.set(step.n, churnCodes(changes));
    try {
      await this.#ctx.ports.attackerChurn?.(this.#x.plan_hash, step, changes);
    } catch {
      // The finding could not be raised now; the step runs as signed and its outcome carries the codes.
    }
  }

  readonly #sleep = (ms: number): Promise<void> => this.#ctx.ports.sleep(ms);
  readonly #random = (): number => this.#ctx.ports.random();

  async #start(step: Step, hands: PlanContext["hands"], retry: StepRetry): Promise<boolean> {
    const at = retry.startBox();
    const cursor = await this.#ctx.ledger.append({
      kind: "plan_cursor",
      act_hash: this.#x.plan_hash,
      drill: this.#x.plan.drill,
      // The box end to the whole second below: a clock read between seconds (after a retry's sleep) is not one.
      expires_at: formatUtcSeconds(wholeSecond(at + step.time_box_s * 1000)),
      cursor: {
        tranche: this.#x.tranche,
        n: step.n,
        act: step.act,
        target_sha256: targetSha(step),
        class: step.class,
        forward: step.binding.forward as readonly Json[] as Json[],
      },
    });
    if (!cursor.ok) {
      if (cursor.reason !== "invalid") return false;
      // The ledger will not take the step (an op this build does not hold): refused before anything ran.
      return this.#outcome(step.n, "failed", "not_allowed");
    }
    this.#log.push(cursor.entry);
    this.#v.started.set(step.n, cursor.entry);
    const key = `${plan12(this.#x.plan_hash)}.${step.n}`;
    const view = itemViews([cursor.entry], new Set([key]))[0];
    const done = (async (): Promise<void> => {
      if (view === undefined) return;
      // The step's clock is its box's: a wall clock set back opens no session and writes no intent after the box.
      const r = await runItem({ ...this.#ctx, hands, now: () => retry.boxNow() }, view).catch(() => "stop" as const);
      const s = r === "go" ? this.#settled(step.n, view) : null;
      const why = s === "not_started" ? (this.#stop() ?? "not_allowed") : undefined;
      if (s !== null) await this.#outcome(step.n, s, why, s === "failed" ? view.error : null, retry.waited_ms);
      // In flight: reconciliation continues it, and recovery settles it with the wait left here.
      else if (retry.waited_ms > 0) {
        const params = { throttle_ms: Math.round(retry.waited_ms) };
        const first = view.forward[0] as CallDraft;
        const call = view.last ?? { ...first, session: noSession(this.#x.plan_hash, first.account, this.#ctx.now()) };
        await this.#append({
          kind: "trail_throttled",
          act_hash: this.#x.plan_hash,
          call: { ...call, params },
        });
      }
    })().finally(() => this.#flying.delete(step.n));
    this.#flying.set(step.n, { target: step.binding.target_identity, done });
    return true;
  }

  /** Writes `plan_done` when every step has a final outcome. */
  async finish(): Promise<TrancheReport> {
    const steps = stepsOf(this.#v);
    const outcomes = Object.fromEntries(this.#v.outcomes) as Record<number, PlanStepOutcome>;
    const terminal = steps.every((n) => {
      const o = this.#v.outcomes.get(n);
      return o !== undefined && o !== "held_cap";
    });
    const inFlight = [...this.#v.started.keys()].filter((n) => !this.#v.outcomes.has(n)).length;
    const report = (state: PlanState | "running"): TrancheReport =>
      Object.freeze({
        state,
        outcomes: Object.freeze(outcomes),
        in_flight: inFlight,
        started: this.#v.started.size,
        stopped: this.#ctx.ledger.stopped,
      });
    if (!terminal || steps.length === 0) return report("running");
    // Pairing is plan-wide: a step of the other tranche that failed for the same actor un-counts a target_gone here.
    const last = lastOutcomes(this.#log, this.#x.plan_hash);
    for (const [n, o] of this.#v.outcomes) last.set(n, o);
    const held = containedSteps(this.#x.plan, last);
    const contained = steps.filter((n) => held.has(n)).length;
    const state = trancheState(
      steps.map((n) => this.#v.outcomes.get(n) as PlanStepOutcome),
      this.#v.started.size,
      contained,
    );
    if (!this.#v.done) {
      const e = await this.#append({
        kind: "plan_done",
        act_hash: this.#x.plan_hash,
        drill: this.#x.plan.drill,
        done: {
          tranche: this.#x.tranche,
          state,
          contained,
          steps: steps.length,
        },
      });
      if (e === null) return report("running");
      this.#v.done = true;
      const terminal = this.#ctx.ports.terminal;
      if (terminal !== undefined && planTerminal(this.#x.plan, this.#x.plan_hash, this.#log)) {
        await terminal.call(this.#ctx.ports, this.#x.plan, this.#x.plan_hash, this.#log).catch(() => undefined);
      }
    }
    return report(state);
  }
}

/**
 * Whether every step of the plan, now and held, has a final outcome in the ledger (`held_cap` is not final): the
 * terminal state at which the contain timeline is assembled.
 */
export function planTerminal(plan: ResponsePlan, plan_hash: string, entries: readonly DefendEntry[]): boolean {
  const last = lastOutcomes(entries, plan_hash);
  return (
    plan.steps.length > 0 &&
    plan.steps.every((s) => {
      const o = last.get(s.n);
      return o !== undefined && o !== "held_cap";
    })
  );
}

/** The tranche's state from its steps' final outcomes ("Never silent"). */
export function trancheState(
  outcomes: readonly PlanStepOutcome[],
  started: number,
  contained: number = outcomes.filter((o) => CONTAINED.includes(o)).length,
): PlanState {
  if (contained === outcomes.length) return "complete";
  if (contained > 0) return "partial";
  if (started === 0 && outcomes.every((o) => o === "expired")) return "expired_unexecuted";
  return "failed";
}

/**
 * Whether a plan body is the one its hash names: the canonical body hashed again, here, at use. The judge checked the
 * signature over `plan_hash` in an earlier sweep; whatever store a body is loaded from can be rewritten in between,
 * and a swapped body carries no signature. A mismatch starts nothing.
 */
export function planIsHash(plan: ResponsePlan, plan_hash: string): boolean {
  return /^[0-9a-f]{64}$/.test(plan_hash) && planHashOf(plan) === plan_hash;
}

/**
 * Takes an accepted tranche and runs it: `plan_accepted` (once), then the steps. A drill plan is never executed here.
 * `entries` are the ledger's entries oldest first, as loaded this sweep.
 */
export async function executeTranche(
  ctx: PlanContext,
  x: TrancheInput,
  entries: readonly DefendEntry[],
): Promise<TrancheReport | null> {
  if (x.plan.drill || planUndoAccepted(entries, x.plan_hash)) return null;
  // Refused, closed: a body that is not the hash's starts no step and writes nothing.
  if (!planIsHash(x.plan, x.plan_hash)) return null;
  // The held tranche runs the steps whose class rose in the now tranche too: its confirmation is theirs.
  const input: TrancheInput =
    x.tranche === "held"
      ? { ...x, steps: [...new Set([...x.steps, ...roseSteps(entries, x.plan_hash)])].sort((a, b) => a - b) }
      : x;
  const run = new Run(ctx, input, entries);
  if (run.view.done) return run.finish();
  if (!(await run.accept())) return null;
  await run.advance();
  return run.finish();
}

/**
 * The plan side of recovery (sweep step 4, after `reconcile`): for each open tranche, settles the started steps that
 * have come to rest and resumes the steps after the cursor. `load` returns the signed plan by its hash (null when it
 * cannot be read now: the tranche waits for a later sweep). The body is hashed again here: one that is not the hash's
 * is refused like an unread one, and no step of it starts.
 */
export async function recoverPlans(
  ctx: PlanContext,
  entries: readonly DefendEntry[],
  load: (plan_hash: string) => Promise<ResponsePlan | null>,
): Promise<TrancheReport[]> {
  const out: TrancheReport[] = [];
  for (const { plan_hash, tranche } of openTranches(entries)) {
    if (planUndoAccepted(entries, plan_hash) && liveSteps(ctx.ledger.state, plan_hash).length) continue;
    const plan = await load(plan_hash).catch(() => null);
    if (plan === null || !planIsHash(plan, plan_hash)) continue;
    const accepted = trancheOf(entries, plan_hash, tranche).accepted as DefendEntry;
    const a = accepted.plan as Obj;
    const run = new Run(
      ctx,
      {
        plan_hash,
        plan,
        tranche,
        steps:
          tranche === "held"
            ? [...new Set([...(a.steps as readonly number[]), ...roseSteps(entries, plan_hash)])].sort((x, y) => x - y)
            : (a.steps as readonly number[]),
        apply_ms: Date.parse(String(a.apply_at)),
        // The tranche's own start bound, as its `plan_accepted` recorded it.
        until_ms: Date.parse(String(accepted.expires_at)),
      },
      entries,
    );
    await run.settleStarted();
    await run.advance();
    out.push(await run.finish());
    if (ctx.ledger.stopped) break;
  }
  return out;
}

// ---- Undo this plan, renew this plan (the envelope acts).

/** The plan's live steps in the fold. */
export function liveSteps(state: LedgerState, plan_hash: string): ActiveItem[] {
  return [...state.active.values()].filter((a) => a.act12 === plan12(plan_hash));
}

export interface Envelope {
  readonly class: DefendClass;
  /** The solo hold the judge applies with one keeper, seconds; null for the class's own rule. */
  readonly hold_s: number | null;
  readonly items: readonly number[];
}

/**
 * What an envelope act covers and at what class: "Undo this plan" (intent `revert`) is critical with the 30-minute
 * hold; "Renew this plan" (intent `renew`) is the class of its highest live step. Null when no step is live.
 */
export function planEnvelope(state: LedgerState, plan_hash: string, intent: "revert" | "renew"): Envelope | null {
  const live = liveSteps(state, plan_hash);
  if (live.length === 0) return null;
  const items = Object.freeze(live.map((a) => a.item).sort((a, b) => a - b));
  if (intent === "revert") return Object.freeze({ class: "critical", hold_s: UNDO_PLAN_HOLD_S, items });
  const cls: DefendClass = live.some((a) => a.class === "critical") ? "critical" : "standard";
  return Object.freeze({ class: cls, hold_s: null, items });
}

/**
 * "Undo this plan", once judged: reverts every live step now. True when every one is reverted. It is a keeper's signed
 * critical early revert, so it also re-shares what an unshare removed (revert.ts `signed`).
 */
export function undoPlan(ctx: RevertContext, entries: readonly DefendEntry[], plan_hash: string): Promise<boolean> {
  return revertNow(ctx, entries, plan_hash, { signed: true });
}

/** "Renew this plan", once judged: one `renewed` entry moves every live step's box end to `expires_at`. */
export async function renewPlan(ledger: Ledger, plan_hash: string, expires_at: string): Promise<boolean> {
  if (liveSteps(ledger.state, plan_hash).length === 0) return false;
  return (await ledger.append({ kind: "renewed", act_hash: plan_hash, expires_at })).ok;
}

// ---- The sweep's plan parts (composed with `chainSteps` by the entry that has the ports:).

export interface PlanSweepDeps {
  /** This sweep's ledger, hands and ports, gated by the step's own effect gate; null when they cannot be had. */
  open(sctx: SweepContext): Promise<{ readonly ctx: PlanContext; readonly entries: readonly DefendEntry[] } | null>;
  /** The signed plan by its hash. Untrusted at use: recovery and execution hash the body again and refuse a
   *  mismatch (planIsHash), so a store rewritten after the judge's check cannot start a step. */
  load(plan_hash: string): Promise<ResponsePlan | null>;
  /** The tranches the plan judge accepted in this sweep, oldest first. */
  accepted(sctx: SweepContext): Promise<readonly TrancheInput[]>;
}

const outcomeOf = (ctx: PlanContext): "ok" | "failed" => (ctx.ledger.stopped ? "failed" : "ok");

/** The plan side of `recover` (sweep step 4), after reconciliation. */
export function planRecoverStep(deps: PlanSweepDeps): SweepStep {
  return async (sctx) => {
    const o = await deps.open(sctx);
    if (o === null) return "failed";
    await recoverPlans(o.ctx, o.entries, deps.load);
    return outcomeOf(o.ctx);
  };
}

/** Executes the tranches the judge accepted (inside `act_requests`, sweep step 10, an effecting step). */
export function planExecuteStep(deps: PlanSweepDeps): SweepStep {
  return async (sctx) => {
    const o = await deps.open(sctx);
    if (o === null) return "failed";
    for (const x of await deps.accepted(sctx)) {
      // Each tranche reads the ledger as it is now: a held tranche taken in the sweep its now tranche ran sees those
      // outcomes (the steps whose class rose, and the plan's terminal state).
      const cur = (await deps.open(sctx)) ?? o;
      await executeTranche(cur.ctx, x, cur.entries);
      if (o.ctx.ledger.stopped) break;
    }
    return outcomeOf(o.ctx);
  };
}

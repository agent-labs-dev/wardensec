import { z } from "zod";
import { AbortedError, type Clock } from "../aws/ratelimit.js";
import { parseUnknown } from "../json/parse.js";
import { SCAN_TICK_LATE_MS, SCAN_TICK_PERIOD_MS, SCAN_TICK_WALL_MS, tickMarkAtOrBefore } from "../model/grid.js";
import type { AccountId, RegionOrGlobal } from "../model/index.js";
import type { SelfSignal } from "../rules/types.js";
import { scanRead } from "./scan-read.js";

// The cadence (as amended by finding).

export const TICK_PERIOD_MS = SCAN_TICK_PERIOD_MS;
/** A customer-only wake uses the existing durable change-check mark to cap routine bursts. */
export const CUSTOM_WAKE_PERIOD_MS = 3 * TICK_PERIOD_MS;
export const TICK_LATE_LIMIT_MS = SCAN_TICK_LATE_MS;
// The sweep's period when the caller names none: hourly. The deployed caller passes the effective interval.
export const SWEEP_PERIOD_MS = 3_600_000;
// budgets. The tick's hard wall bounds one tick; the sweep's bounds the pod (the Job's activeDeadlineSeconds).
export const TICK_WALL = Object.freeze({ p95_ms: 90_000, hard_ms: SCAN_TICK_WALL_MS });
export const SWEEP_WALL = Object.freeze({ p95_ms: 12 * 60_000, hard_ms: 45 * 60_000 });
export const OVERRUN_HIGH_STREAK = 3;
// Marks reported one by one after an outage; past this the rest are a count, so a week-long outage is not 672 signals.
export const SKIPPED_REPORT_CAP = 8;
// A pod takes a tick's trigger while it is younger than this, and at most this many times: past either the pod ends
// and the next CronJob pod's first tick asks again, so a noisy estate never holds one pod past its deadline.
export const TRIGGER_POD_WINDOW_MS = 30 * 60_000;
export const TRIGGERED_RUNS_PER_POD = 6;

export const DUE_ITEMS = Object.freeze(["tick", "full", "log"] as const);
export type DueItem = (typeof DUE_ITEMS)[number];
export type RunItem = Exclude<DueItem, "tick">;

export const markAtOrBefore = tickMarkAtOrBefore;

export interface DueInput {
  mark: number;
  // The log profile is on (config.yaml digest.companion_profiles names it; LOG_PROFILE in the values).
  log_profile: boolean;
}

// The due list of one pod. The sweep is always asked: the gate (scan.* and the console's requests) answers whether it
// is due, and a "not due" answer costs one read.
export function dueList(i: DueInput): DueItem[] {
  const out: DueItem[] = ["tick", "full"];
  if (i.log_profile) out.push("log");
  return out;
}

// ---- state ----

export interface CadenceState {
  v: 1;
  // The last mark a tick answered, ms since the epoch; null before the first.
  last_tick_mark: number | null;
  // Sweeps in a row that ran past their next start.
  overrun_streak: number;
  // By how many seconds the latest of them did; absent when the last sweep did not, and in a record written before it.
  overrun_s?: number;
  // The mark of the tick whose trigger the last triggered log run answered; absent before the first.
  last_triggered_mark?: number;
}

const Mark = z
  .number()
  .int()
  .nonnegative()
  .refine((n) => n % TICK_PERIOD_MS === 0);
export const CadenceStateShape = z
  .object({
    v: z.literal(1),
    last_tick_mark: Mark.nullable(),
    overrun_streak: z.number().int().min(0).max(1_000_000),
    overrun_s: z.number().int().min(0).max(1_000_000_000).optional(),
    last_triggered_mark: Mark.optional(),
  })
  .strict();

export function parseCadenceState(text: string): CadenceState | null {
  let raw: unknown;
  try {
    raw = parseUnknown(text);
  } catch {
    return null;
  }
  const r = CadenceStateShape.safeParse(raw);
  return r.success ? r.data : null;
}

export function serialiseCadenceState(s: CadenceState): string {
  return JSON.stringify(CadenceStateShape.parse(s));
}

export interface CadenceStore {
  read(signal?: AbortSignal): Promise<CadenceState | null>;
  write(s: CadenceState, signal?: AbortSignal): Promise<void>;
}

export function memoryCadenceStore(initial: CadenceState | null): CadenceStore & { current(): CadenceState | null } {
  let s = initial;
  return {
    read: () => Promise.resolve(s),
    write: (next) => {
      s = { ...next };
      return Promise.resolve();
    },
    current: () => s,
  };
}

// ---- signals ----

// Closed reasons: a mark no pod started for; a tick that started more than five minutes after its mark (a late pod, or
// a loop held by synchronous work); a mark that passed wholly while the pod could not tick, folded into the next; a
// stored last mark later than this pod's own mark (a clock running ahead, or a damaged record), which would otherwise
// answer every mark until then with no tick at all.
export const TICK_SKIP_REASONS = Object.freeze(["no_tick", "late_start", "passed", "future_mark"] as const);
export type TickSkipReason = (typeof TICK_SKIP_REASONS)[number];

export interface TickSkipped {
  code: "TICK_SKIPPED";
  severity: "medium";
  mark: string;
  late_seconds: number;
  reason: TickSkipReason;
}

export interface SweepOverrun {
  code: "SWEEP_OVERRUN";
  severity: "medium" | "high";
  due_at: string;
  over_seconds: number;
  streak: number;
}

export type CadenceSignal = TickSkipped | SweepOverrun;

/** The overrun the stored state says the last sweep left, as the signal it raised; null when it left none. */
export function carriedOverrun(prior: CadenceState | null, dueAt: number): SweepOverrun | null {
  if (prior === null || prior.overrun_streak === 0) return null;
  return {
    code: "SWEEP_OVERRUN",
    severity: prior.overrun_streak >= OVERRUN_HIGH_STREAK ? "high" : "medium",
    due_at: new Date(dueAt).toISOString(),
    over_seconds: prior.overrun_s ?? 0,
    streak: prior.overrun_streak,
  };
}

/** The cadence's signal as a self signal of the hub, so the sweep that follows files it with its own. */
export function cadenceSelfSignal(s: CadenceSignal, hub: { account: AccountId; region: RegionOrGlobal }): SelfSignal {
  if (s.code === "TICK_SKIPPED") {
    return {
      code: "TICK_SKIPPED",
      ...hub,
      subject: s.reason,
      facts: { late_seconds: s.late_seconds, reason: s.reason },
    };
  }
  return {
    code: "SWEEP_OVERRUN",
    ...hub,
    subject: "overrun",
    facts: { over_seconds: s.over_seconds, streak: s.streak },
  };
}

// ---- the engine ----

export interface TickCall {
  mark: number;
  /** The cadence store was read and was empty before this mark. */
  firstTick?: true;
  // [from, to): the tick reads what the lane wrote for this span.
  window: { from: number; to: number };
  // false for the pod's own first tick, true for one run inside a longer pod.
  in_process: boolean;
  signal: AbortSignal;
}

export const TICK_OUTCOMES = Object.freeze(["ok", "partial", "failed"] as const);
export type TickOutcome = (typeof TICK_OUTCOMES)[number];
export const ITEM_OUTCOMES = Object.freeze(["ran", "not_due", "unread", "failed"] as const);
export type ItemOutcome = (typeof ITEM_OUTCOMES)[number];

/** A tick's ask for a log run: its rules found what neither the held board nor the newest change check holds. */
export interface TickTrigger {
  mark: number;
  window: { from: number; to: number };
  // How many of the tick's findings no board holds.
  fresh: number;
  customOnly?: true;
}

/** What the log item's gate is handed: the trigger, and the mark the last triggered run answered (the gap, schedule.ts). */
export interface TriggerCall extends TickTrigger {
  last_triggered_mark: number | null;
  ahead?: true;
}

export interface ItemAnswer {
  outcome: ItemOutcome;
  cause?: string;
  // The gate answered `tick`: this run was the trigger's.
  triggered?: boolean;
  // The grid point a sweep that ran answers for; its overrun is measured from here. Absent: from its start.
  due_ms?: number;
  // The sweep's period under the schedule its gate read from the fold. Absent: the cadence's own.
  period_ms?: number;
}

export interface CadenceDeps {
  clock: Clock;
  items: readonly DueItem[];
  tick: (call: TickCall) => Promise<TickOutcome>;
  recordTick?: (tick: TickRecord) => Promise<void>;
  // `raised` is the live list of signals so far (what the ticks before this item raised) and `prior` the stored state
  // this pod began with.
  run: (
    item: RunItem,
    signal: AbortSignal,
    raised: readonly CadenceSignal[],
    prior: CadenceState | null,
    trigger?: TriggerCall,
  ) => Promise<ItemAnswer>;
  // The newest trigger a tick raised and nobody took, taken (cleared) by the call. The log item takes it, and after the
  // due list the pod runs one more log item per trigger, inside TRIGGER_POD_WINDOW_MS and TRIGGERED_RUNS_PER_POD.
  take_trigger?: () => TickTrigger | null;
  // A trigger the log item's gate did not answer for (a scheduled or signed run took the item) handed back, so a later
  // log item reads its window; one that failed is not.
  give_back_trigger?: (t: TickTrigger) => void;
  store: CadenceStore | null;
  // The sweep's period: a sweep that ends past due + this has overrun. SWEEP_PERIOD_MS when absent.
  sweep_period_ms?: number | undefined;
  signal?: AbortSignal;
  // Command-wide shutdown deadline signal that aborts once cleanup grace expires, bounding in-flight persistence.
  hardSignal?: AbortSignal;
}

export interface TickRecord {
  mark: number;
  started: number;
  ended: number;
  late_ms: number;
  in_process: boolean;
  outcome: TickOutcome;
}

export interface ItemRecord {
  item: RunItem;
  started: number;
  ended: number;
  outcome: ItemOutcome;
  cause?: string;
  // A log item that carried a tick's trigger to its gate.
  trigger?: boolean;
  triggered?: boolean;
}

export type StoreRead = "ok" | "absent" | "failed" | "none";
export type StoreWrite = "ok" | "failed" | "none";

export interface CadenceResult {
  ticks: TickRecord[];
  items: ItemRecord[];
  signals: CadenceSignal[];
  // Skipped marks past SKIPPED_REPORT_CAP, counted and not listed.
  skipped_unreported: number;
  state: CadenceState;
  store: { read: StoreRead; write: StoreWrite };
}

const seconds = (ms: number) => Math.max(0, Math.round(ms / 1000));
const isoOf = (ms: number) => new Date(ms).toISOString();

export async function runCadence(deps: CadenceDeps): Promise<CadenceResult> {
  if (deps.items[0] !== "tick") throw new RangeError("the due list starts with the scheduled scan");
  const { clock } = deps;
  const period = deps.sweep_period_ms ?? SWEEP_PERIOD_MS;
  const outer = deps.signal;
  const hardDeadline = deps.hardSignal;
  const start = clock.now();
  const mark0 = markAtOrBefore(start);
  const signals: CadenceSignal[] = [];
  const ticks: TickRecord[] = [];
  const items: ItemRecord[] = [];
  let skippedUnreported = 0;
  const store = { read: (deps.store === null ? "none" : "ok") as StoreRead, write: "none" as StoreWrite };

  let prior: CadenceState | null = null;
  if (deps.store !== null && !outer?.aborted) {
    const cadenceStore = deps.store;
    try {
      const read = await awaitAbort(
        scanRead("cadence_store_read", () => cadenceStore.read(outer), {
          isAbsent: (value) => value === null,
        }),
        outer,
      );
      if (read.kind === "ok") prior = read.value;
      else if (read.kind === "absent") store.read = "absent";
      else store.read = "failed";
    } catch {
      store.read = "failed";
    }
  } else if (deps.store !== null && outer?.aborted) {
    store.read = "failed";
  }
  const state: CadenceState = {
    v: 1,
    last_tick_mark: prior?.last_tick_mark ?? null,
    overrun_streak: prior?.overrun_streak ?? 0,
    ...(prior?.overrun_s === undefined ? {} : { overrun_s: prior.overrun_s }),
    ...(prior?.last_triggered_mark === undefined ? {} : { last_triggered_mark: prior.last_triggered_mark }),
  };

  // A stored mark from the future answers nothing (Principle 6): say so, tick at this pod's mark, and overwrite it.
  const futureMark = state.last_tick_mark !== null && state.last_tick_mark > mark0 ? state.last_tick_mark : null;
  if (futureMark !== null) state.last_tick_mark = null;

  const skip = (mark: number, at: number, reason: TickSkipReason): void => {
    if (signals.filter((s) => s.code === "TICK_SKIPPED").length >= SKIPPED_REPORT_CAP) {
      skippedUnreported += 1;
      return;
    }
    signals.push({
      code: "TICK_SKIPPED",
      severity: "medium",
      mark: isoOf(mark),
      late_seconds: seconds(at - mark),
      reason,
    });
  };

  const persist = async (): Promise<void> => {
    // Do not start new non-essential cadence writes once shutdown has begun; bound any in-flight write to hardDeadline.
    if (deps.store === null || outer?.aborted) return;
    try {
      await awaitAbort(deps.store.write({ ...state }, hardDeadline), hardDeadline);
      if (store.write !== "failed") store.write = "ok";
    } catch {
      store.write = "failed";
    }
  };

  const tickAt = async (mark: number, inProcess: boolean): Promise<void> => {
    const started = clock.now();
    const from = state.last_tick_mark ?? mark - TICK_PERIOD_MS;
    const late = started - mark;
    if (late > TICK_LATE_LIMIT_MS) skip(mark, started, "late_start");
    const ctl = new AbortController();
    const onOuter = () => ctl.abort();
    if (outer?.aborted) ctl.abort();
    else outer?.addEventListener("abort", onOuter, { once: true });
    const hard = clock.sleep(TICK_WALL.hard_ms, ctl.signal).then(
      () => "timeout" as const,
      () => "aborted" as const,
    );
    let outcome: TickOutcome;
    try {
      const r = await Promise.race([
        deps.tick({
          mark,
          window: { from, to: mark },
          in_process: inProcess,
          signal: ctl.signal,
          ...(store.read === "absent" && ticks.length === 0 ? { firstTick: true } : {}),
        }),
        hard,
      ]);
      outcome = r === "timeout" || r === "aborted" ? "failed" : r;
    } catch {
      outcome = "failed";
    } finally {
      ctl.abort();
      outer?.removeEventListener("abort", onOuter);
    }
    const tick = { mark, started, ended: clock.now(), late_ms: Math.max(0, late), in_process: inProcess, outcome };
    ticks.push(tick);
    if (!outer?.aborted && deps.recordTick !== undefined) {
      await awaitAbort(deps.recordTick(tick), outer).catch(() => undefined);
    }
    // A failed tick still answers its mark: its window is the next tick's to retry only if the lane kept it, and the
    // lane's own receipts say whether it did.
    state.last_tick_mark = mark;
    await persist();
  };

  if (futureMark !== null) skip(futureMark, start, "future_mark");
  // Marks between the last answered tick and this pod's: no pod ticked for them.
  if (state.last_tick_mark !== null) {
    for (let m = state.last_tick_mark + TICK_PERIOD_MS; m < mark0; m += TICK_PERIOD_MS) skip(m, start, "no_tick");
  }
  const answered = state.last_tick_mark !== null && state.last_tick_mark >= mark0;
  if (!answered && !outer?.aborted) await tickAt(mark0, false);

  // The other items, one after another, in the background of the tick loop.
  let done = false;
  const wake = new AbortController();
  const logListed = deps.items.includes("log");
  let triggeredRuns = 0;
  let deferredMark: number | undefined;
  const takeTrigger = (): TriggerCall | undefined => {
    if (!logListed || deps.take_trigger === undefined) return undefined;
    const t = deps.take_trigger();
    if (t === null) return undefined;
    if (deferredMark !== undefined && (state.last_tick_mark ?? mark0) <= deferredMark) {
      deps.give_back_trigger?.(t);
      return undefined;
    }
    return { ...t, last_triggered_mark: state.last_triggered_mark ?? null };
  };
  const giveBack = (t: TriggerCall): void => {
    const { last_triggered_mark: _gap, ahead: _ahead, ...held } = t;
    deps.give_back_trigger?.(held);
  };
  const answerItem = async (
    item: RunItem,
    trigger: TriggerCall | undefined,
  ): Promise<{ answer: ItemAnswer; started: number; ended: number }> => {
    const started = clock.now();
    let answer: ItemAnswer;
    try {
      answer = await deps.run(item, outer ?? new AbortController().signal, signals, prior, trigger);
    } catch {
      answer = { outcome: "failed" };
    }
    const ended = clock.now();
    if (trigger !== undefined && answer.triggered === true && answer.outcome === "ran") {
      state.last_triggered_mark = trigger.mark;
      await persist();
    } else if (trigger !== undefined && answer.outcome !== "failed") {
      if (answer.outcome === "unread") deferredMark = state.last_tick_mark ?? mark0;
      giveBack(trigger);
    }
    items.push({
      item,
      started,
      ended,
      outcome: answer.outcome,
      ...(answer.cause === undefined ? {} : { cause: answer.cause }),
      ...(trigger === undefined ? {} : { trigger: true, triggered: answer.triggered === true }),
    });
    return { answer, started, ended };
  };
  const work = (async () => {
    const queue = deps.items.slice(1) as RunItem[];
    for (let i = 0; ; i += 1) {
      if (outer?.aborted) break;
      let item = queue[i];
      let trigger: TriggerCall | undefined;
      const after = item === undefined;
      if (item === undefined) {
        // The due list is done: one more log item per trigger a tick raised meanwhile, while the pod may take one.
        if (triggeredRuns >= TRIGGERED_RUNS_PER_POD || clock.now() - start >= TRIGGER_POD_WINDOW_MS) break;
        trigger = takeTrigger();
        if (trigger === undefined) break;
        triggeredRuns += 1;
        item = "log";
      } else if (item === "log") trigger = takeTrigger();
      // A trigger waiting at the hourly item is asked first; the hourly item follows on its own.
      if (!after && item === "log" && trigger !== undefined) {
        await answerItem("log", { ...trigger, ahead: true });
        trigger = undefined;
        if (outer?.aborted) break;
      }
      const { answer, started, ended } = await answerItem(item, trigger);
      // After the due list, a trigger the gate would not answer for (paused, or its mark already answered) waits for the
      // next pod's tick: this pod has nothing more to run.
      if (after && answer.triggered !== true && answer.outcome !== "ran") break;
      if (item === "full" && answer.outcome === "ran") {
        const due = answer.due_ms ?? started;
        const over = ended - (due + (answer.period_ms ?? period));
        if (over > 0) {
          state.overrun_streak += 1;
          state.overrun_s = seconds(over);
          signals.push({
            code: "SWEEP_OVERRUN",
            severity: state.overrun_streak >= OVERRUN_HIGH_STREAK ? "high" : "medium",
            due_at: isoOf(due),
            over_seconds: seconds(over),
            streak: state.overrun_streak,
          });
        } else {
          state.overrun_streak = 0;
          delete state.overrun_s;
        }
      }
    }
  })().finally(() => {
    done = true;
    wake.abort();
  });

  // The tick loop: while anything else is still working, keep the marks.
  while (!done && !outer?.aborted) {
    const next = (state.last_tick_mark ?? mark0) + TICK_PERIOD_MS;
    const now = clock.now();
    if (now < next) {
      try {
        await clock.sleep(next - now, anySignal(wake.signal, outer));
      } catch (e) {
        if (!(e instanceof AbortedError) && !(e instanceof Error && e.name === "AbortError")) throw e;
      }
      if (done || outer?.aborted) break;
    }
    const at = clock.now();
    const latest = markAtOrBefore(at);
    for (let m = next; m < latest; m += TICK_PERIOD_MS) skip(m, at, "passed");
    await tickAt(latest, true);
  }
  await work;
  await persist();
  return { ticks, items, signals, skipped_unreported: skippedUnreported, state: { ...state }, store };
}

function anySignal(a: AbortSignal, b: AbortSignal | undefined): AbortSignal {
  if (b === undefined) return a;
  return AbortSignal.any([a, b]);
}

function awaitAbort<T>(work: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (signal === undefined) return work;
  if (signal.aborted) {
    work.catch(() => undefined);
    return Promise.reject(signal.reason ?? new AbortedError());
  }
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason ?? new AbortedError());
    signal.addEventListener("abort", onAbort, { once: true });
    work.then(
      (value) => {
        signal.removeEventListener("abort", onAbort);
        resolve(value);
      },
      (error) => {
        signal.removeEventListener("abort", onAbort);
        reject(error);
      },
    );
  });
}

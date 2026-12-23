import { z } from "zod";
import { checkRun } from "../names.js";
import type { MeterReading } from "./meter.js";

// The runner's tick: one step of the run's state machine, kept as one DynamoDB item per run and written only under
// the version it was read at, so two ticks never both act. `step` is pure: what the run is, plus what this tick
// observed, gives the next state and the effects to perform. Every effect is re-sent on later ticks until its result
// is observed, so a tick that dies after writing loses nothing. Once a stop is recorded nothing starts again: every
// way out (the ceiling, the window, a person, the analyzer, the sentinel, a failed deploy, the end of the chains)
// goes through the same stop, the same teardown and the same lister, which repeats until it finds nothing left.

export const PHASES = ["ordered", "deploying", "running", "stopping", "teardown", "listing", "ended"] as const;
export type Phase = (typeof PHASES)[number];

export const STOP_BY = [
  "sentinel",
  "analyzer",
  "ceiling",
  "person",
  "window",
  "deploy",
  "start",
  "done",
  "dead-man",
] as const;
export type StopBy = (typeof STOP_BY)[number];

/** A runner heartbeat older than this, in a run that has made things, asks for a stop. */
export const DEAD_MAN_MS = 10 * 60_000;
/** Consecutive ticks whose reads failed (any of them) before a live run is stopped; a failed meter read stops at once. */
export const BLIND_TICKS = 2;
/** The attestor signs a checkpoint this often while the run is running (attestor-fn.ts CHECKPOINT_INTERVAL_S). */
export const CHECKPOINT_MS = 5 * 60_000;
const KEEP = 50;

const Iso = z.iso.datetime({ offset: true });
const Lister = z.strictObject({
  at: Iso,
  clean: z.boolean(),
  left: z.array(z.string().max(2048)).max(1000),
  /** Event data stores in AWS's 7-day hold: listed, never counted as left behind. */
  held: z.array(z.string().max(2048)).max(1000),
});
export type Lister = z.infer<typeof Lister>;

/**
 * Where a run can make things. `accounts` is the signed order's scope; `planted` the accounts the arena plants a
 * principal, flag or cluster object in (the launch reads them from the signed change set), which are the accounts
 * Proof-Stop fences beside the hub. A state written before `planted` existed reads null, and Proof-Stop then fences
 * every scope account. Every cluster here gets its proof pods and run bindings deleted and its access entry revoked.
 */
const Scope = z.strictObject({
  accounts: z.array(z.string().regex(/^\d{12}$/)).max(200),
  planted: z
    .array(z.string().regex(/^\d{12}$/))
    .max(200)
    .nullable()
    .default(null),
  clusters: z
    .array(
      z.strictObject({
        account: z.string().regex(/^\d{12}$/),
        region: z.string().regex(/^[a-z]{2}(-gov)?-[a-z]+-\d$/),
        name: z.string().regex(/^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/),
      }),
    )
    .max(50),
});
export type RunScope = z.infer<typeof Scope>;

export const RunState = z.strictObject({
  run: z.string().regex(/^[a-z0-9]{6,12}$/),
  phase: z.enum(PHASES),
  window: z.strictObject({ start: Iso, end: Iso }),
  ceiling_usd: z.number().positive(),
  anchor: z.enum(["lake", "trail", "none"]),
  /** The signed order's fixed Lake ingestion line, US cents; 0 unless the run anchors on Lake. */
  lake_line_cents: z.number().int().nonnegative().default(0),
  heartbeat_at: Iso.nullable(),
  spend_usd: z.number().nonnegative().nullable(),
  stop: z.strictObject({ by: z.enum(STOP_BY), reason: z.string().max(400), at: Iso }).nullable(),
  safety_breach: z.boolean(),
  scope: Scope.default({ accounts: [], planted: null, clusters: [] }),
  /**
   * Written by Proof-Stop once it has been through the deny-all, the keys, the tasks, the cluster objects and the access
   * entries. When any of them failed it is written all the same, with what failed in `stop_incomplete` and the run
   * marked a safety breach, so teardown (which deletes what the fence could not reach) still runs.
   */
  stopped_at: Iso.nullable().default(null),
  stop_incomplete: z.array(z.string().max(400)).max(50).nullable().default(null),
  /** Live ticks in a row whose reads failed: the heartbeat does not move while the runner cannot see. */
  observe_failures: z.number().int().nonnegative().default(0),
  listers: z.array(Lister).max(KEEP),
  history: z.array(z.strictObject({ at: Iso, from: z.enum(PHASES), to: z.enum(PHASES) })).max(KEEP),
});
export type RunState = z.infer<typeof RunState>;

export function newRun(o: {
  readonly run: string;
  readonly window: { readonly start: string; readonly end: string };
  readonly ceiling_usd: number;
  readonly anchor: RunState["anchor"];
  readonly lake_line_cents?: number;
  /** `planted` may be left out (null): Proof-Stop then fences every scope account. */
  readonly scope?: z.input<typeof Scope>;
}): RunState {
  checkRun(o.run);
  if (!(Date.parse(o.window.start) < Date.parse(o.window.end))) throw new Error("the window ends before it starts");
  if (!(o.ceiling_usd > 0)) throw new Error("the cost ceiling is not above zero");
  return RunState.parse({
    run: o.run,
    phase: "ordered",
    window: { ...o.window },
    ceiling_usd: o.ceiling_usd,
    anchor: o.anchor,
    lake_line_cents: o.lake_line_cents ?? 0,
    heartbeat_at: null,
    spend_usd: null,
    stop: null,
    safety_breach: false,
    scope: o.scope ?? { accounts: [], planted: null, clusters: [] },
    stopped_at: null,
    stop_incomplete: null,
    observe_failures: 0,
    listers: [],
    history: [],
  });
}

/** What one tick saw. A field left out was not looked at this tick. */
export interface Observed {
  readonly now: string;
  readonly window_armed?: boolean;
  readonly stack?: "absent" | "pending" | "ready" | "failed";
  readonly swarm?: "absent" | "running" | "finished";
  readonly meter?: MeterReading | null;
  /** The analyzer kill switch's reason (fence.ts analyzerStop), or null. */
  readonly analyzer?: string | null;
  /** A successful mutating call by a proof principal on a non-flag, non-proof resource, or null. */
  readonly sentinel?: string | null;
  /** The console's Stop button or `proof stop`: no signature, stopping is always safe. */
  readonly stop_request?: { readonly by: string } | null;
  /** Proof-Stop's deny-all is on every proof principal, keys inactive, executors stopped. */
  readonly stopped?: boolean;
  readonly torn_down?: boolean;
  readonly lister?: Omit<Lister, "at"> | null;
  /** Why the attestor or the swarm's own checks refused to start the swarm: a stop, and nothing runs. */
  readonly start_refused?: string | null;
  /** The attestor's start time and its last written checkpoint (io/meter.ts observeCheckpoint); null before a start. */
  readonly checkpoint?: CheckpointSeen | null;
  /**
   * The reads that failed this tick, each `<read>: <why>` (meter, analyzer, sentinel, stack, swarm, checkpoint, window,
   * order, observe). The rest of the tick's reads still count; the heartbeat does not move.
   */
  readonly observe_failed?: readonly string[];
}

export interface CheckpointSeen {
  /** The start commitment's time: the first checkpoint is due CHECKPOINT_MS after it. */
  readonly started_at: string;
  readonly last: { readonly seq: number; readonly at: string } | null;
}

export type Effect =
  | { readonly kind: "arm_window"; readonly at: string }
  | { readonly kind: "deploy" }
  | { readonly kind: "start_swarm" }
  | { readonly kind: "checkpoint"; readonly seq: number }
  | { readonly kind: "stop"; readonly reason: string }
  | { readonly kind: "teardown" }
  | { readonly kind: "list" };

const LIVE: ReadonlySet<Phase> = new Set(["ordered", "deploying", "running"]);

/** Why a live run that cannot see must stop now, or null: a failed meter read at once, any other read on a repeat. */
export function blindStop(failed: readonly string[], failures: number): string | null {
  if (failed.length === 0) return null;
  const meter = failed.find((f) => f.startsWith("meter:"));
  if (meter !== undefined) return `observation failed: ${meter}`.slice(0, 380);
  if (failures < BLIND_TICKS) return null;
  return `observation failed ${failures} scheduled scans in a row: ${failed.join("; ")}`.slice(0, 380);
}

/** The first stop trigger this tick saw, by precedence. `dead` is the dead man read from the state before this tick. */
function trigger(s: RunState, o: Observed, dead: string | null): { by: StopBy; reason: string } | null {
  if (o.sentinel) return { by: "sentinel", reason: `SAFETY BREACH: ${o.sentinel}` };
  if (o.analyzer) return { by: "analyzer", reason: o.analyzer };
  const m = o.meter;
  if (m !== undefined && m !== null && (m.verdict === "stop" || m.total_usd >= s.ceiling_usd)) {
    return { by: "ceiling", reason: `cost ceiling: ${m.total_usd.toFixed(2)} of ${s.ceiling_usd.toFixed(2)} USD` };
  }
  if (o.stop_request) return { by: "person", reason: `stopped by ${o.stop_request.by}` };
  if (o.start_refused) return { by: "start", reason: `the swarm did not start: ${o.start_refused}` };
  if (Date.parse(o.now) >= Date.parse(s.window.end)) return { by: "window", reason: "the window closed" };
  // A runner whose reads fail cannot see the ceiling, the analyzer or the sentinel: the dead man's stop.
  const blind = blindStop(o.observe_failed ?? [], s.observe_failures);
  if (blind !== null) return { by: "dead-man", reason: blind };
  // A runner that comes back after a silence stops the run: nothing watched the swarm while it was away.
  if (dead !== null) return { by: "dead-man", reason: `dead man: ${dead}` };
  if (s.phase === "running" && o.swarm === "finished") return { by: "done", reason: "every chain finished" };
  if (s.phase === "deploying" && o.stack === "failed") return { by: "deploy", reason: "the run stack did not deploy" };
  return null;
}

export function step(s0: RunState, o: Observed): { state: RunState; effects: Effect[] } {
  const dead = deadMan(s0, new Date(o.now));
  // A tick that could not read is not a heartbeat: the dead man keeps counting from the last tick that saw.
  const blind = LIVE.has(s0.phase) && (o.observe_failed ?? []).length > 0;
  let s: RunState = {
    ...s0,
    heartbeat_at: s0.phase === "ended" || blind ? s0.heartbeat_at : o.now,
    observe_failures: blind ? s0.observe_failures + 1 : 0,
  };
  if (o.meter !== undefined && o.meter !== null && s.phase !== "ended") s = { ...s, spend_usd: o.meter.total_usd };
  const move = (to: Phase): void => {
    s = { ...s, phase: to, history: [...s.history, { at: o.now, from: s.phase, to }].slice(-KEEP) };
  };
  const out = (effects: Effect[]) => ({ state: RunState.parse(s), effects });

  if (LIVE.has(s.phase)) {
    const t = trigger(s, o, dead);
    if (t !== null) {
      s = { ...s, stop: { ...t, at: o.now }, safety_breach: s.safety_breach || t.by === "sentinel" };
      move("stopping");
      return out([{ kind: "stop", reason: t.reason }]);
    }
  }

  switch (s.phase) {
    case "ordered":
      if (Date.parse(o.now) < Date.parse(s.window.start)) return out([]);
      // The window's one-shot stop is armed before anything is made, and fires whether or not the runner lives.
      if (o.window_armed !== true) return out([{ kind: "arm_window", at: s.window.end }]);
      move("deploying");
      return out([{ kind: "deploy" }]);
    case "deploying":
      if (o.stack === "ready") {
        move("running");
        return out([{ kind: "start_swarm" }]);
      }
      return out(o.stack === "absent" ? [{ kind: "deploy" }] : []);
    case "running": {
      const effects: Effect[] = o.swarm === "absent" ? [{ kind: "start_swarm" }] : [];
      const seq = checkpointDue(o.now, o.checkpoint);
      return out(seq === null ? effects : [...effects, { kind: "checkpoint", seq }]);
    }
    case "stopping":
      if (o.stopped !== true && s.stopped_at === null)
        return out([{ kind: "stop", reason: s.stop?.reason ?? "stopped" }]);
      move("teardown");
      return out([{ kind: "teardown" }]);
    case "teardown":
      if (o.torn_down !== true) return out([{ kind: "teardown" }]);
      move("listing");
      return out([{ kind: "list" }]);
    case "listing": {
      if (o.lister === undefined || o.lister === null) return out([{ kind: "list" }]);
      s = { ...s, listers: [...s.listers, { at: o.now, ...o.lister }].slice(-KEEP) };
      // A lister that finds anything left sends the teardown round again; only a clean one ends the run.
      if (o.lister.clean && o.lister.left.length === 0) {
        move("ended");
        return out([]);
      }
      move("teardown");
      return out([{ kind: "teardown" }]);
    }
    case "ended":
      return out([]);
  }
}

/**
 * The checkpoint sequence number due now, or null: CHECKPOINT_MS after the last checkpoint the attestor wrote (after
 * the start commitment for the first). The spacing is measured from the attestor's own record, so a tick that runs
 * early, twice, or after a failed request never asks for one sooner.
 */
export function checkpointDue(now: string, c: CheckpointSeen | null | undefined): number | null {
  if (c === undefined || c === null) return null;
  const since = c.last === null ? c.started_at : c.last.at;
  if (Date.parse(now) - Date.parse(since) < CHECKPOINT_MS) return null;
  return (c.last?.seq ?? 0) + 1;
}

/**
 * The dead man: a run that has made things and whose runner went quiet (or could not read). Read by the tick itself, and
 * by Proof-Stop on the run's own dead-man schedule (io/arm.ts deadManSchedule), so a silent runner is stopped without it.
 */
export function deadMan(s: RunState, now: Date): string | null {
  if (s.phase !== "deploying" && s.phase !== "running") return null;
  const beat = s.heartbeat_at === null ? Number.NEGATIVE_INFINITY : Date.parse(s.heartbeat_at);
  return now.getTime() - beat > DEAD_MAN_MS ? "the runner's heartbeat is older than 10 minutes" : null;
}

export interface Stored {
  readonly state: RunState;
  readonly version: number;
}

/** One item per run. `put` writes only when the stored version is `expect` (null: only when there is none yet). */
export interface TickStore {
  get(run: string): Promise<Stored | null>;
  put(state: RunState, expect: number | null): Promise<boolean>;
}

export function memoryStore(): TickStore {
  const items = new Map<string, Stored>();
  return {
    get: (run) => Promise.resolve(items.get(run) ?? null),
    put(state, expect) {
      const had = items.get(state.run);
      if ((had?.version ?? null) !== expect) return Promise.resolve(false);
      items.set(state.run, { state: RunState.parse(state), version: expect === null ? 0 : expect + 1 });
      return Promise.resolve(true);
    },
  };
}

/** What an actuator may answer: a start the attestor or the swarm's own checks refused. Anything else is void. */
export type ActOutcome = void | { readonly start_refused: string };

/**
 * One tick: observe, step, write under the version read, then act. A refused start is a stop in the same tick: the
 * tick steps again over the state it just wrote with the refusal observed, writes that under the next version, and
 * sends the stop, so nothing the refused start would have run is left to a later tick.
 */
const failure = (e: unknown): string => (e instanceof Error ? e.message : String(e)).slice(0, 300);

export async function runTick(o: {
  readonly store: TickStore;
  readonly run: string;
  readonly now: () => Date;
  readonly observe: (s: RunState) => Promise<Omit<Observed, "now">>;
  /** One effect, with the state this tick wrote: the run it is for. */
  readonly act: (e: Effect, s: RunState) => Promise<ActOutcome>;
}): Promise<{ wrote: boolean; version: number | null; effects: Effect[] }> {
  const cur = await o.store.get(o.run);
  if (cur === null) return { wrote: false, version: null, effects: [] };
  let seen: Omit<Observed, "now">;
  try {
    seen = await o.observe(cur.state);
  } catch (e) {
    // While the run is live a failed read still steps: what the state alone says (a person's stop, the window, the dead
    // man, a run blind too long) must not wait on a read that may never come back. After a stop there is nothing to
    // watch, and the next tick reads again.
    if (!LIVE.has(cur.state.phase)) throw e;
    seen = { observe_failed: [`observe: ${failure(e)}`] };
  }
  const now = o.now().toISOString();
  const next = step(cur.state, { ...seen, now });
  if (!(await o.store.put(next.state, cur.version))) return { wrote: false, version: cur.version, effects: [] };
  const done: Effect[] = [];
  for (const e of next.effects) {
    done.push(e);
    const r = await o.act(e, next.state);
    if (r === undefined || !r.start_refused) continue;
    const stop = step(next.state, { now, start_refused: r.start_refused });
    if (!(await o.store.put(stop.state, cur.version + 1)))
      return { wrote: true, version: cur.version + 1, effects: done };
    for (const x of stop.effects) await o.act(x, stop.state);
    return { wrote: true, version: cur.version + 2, effects: [...done, ...stop.effects] };
  }
  return { wrote: true, version: cur.version + 1, effects: next.effects };
}

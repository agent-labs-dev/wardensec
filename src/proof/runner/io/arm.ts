import { type ArenaOrder, runSessionFor } from "../../arena.js";
import { checkAccount, checkRegion, checkRun, PROOF_PATH, RUN_TAG } from "../../names.js";
import { checkWindow, policyText } from "../../session.js";
import { assumeRunSession, runSessionAssume, type Session } from "../session.js";
import type { OneShotSchedule, RunnerPorts, ScheduleSeen, SessionPorts } from "./ports.js";

// The `arm_window` actuator: two Scheduler schedules that invoke Proof-Stop whether or not the runner is still alive,
// the window's one-shot at its end and the dead man's check every five minutes, so a runner that dies or goes blind
// is stopped without its help. Both are armed before anything is made. They are never overwritten: a schedule by one
// of the run's names that is not exactly this one is refused, so the run stays unarmed and the window's stop ends it.

export class ProofArmError extends Error {
  override readonly name = "ProofArmError";
}

/** Proof-Stop's function and the role Scheduler invokes it with; both in the hub, in the hub's Region. */
export interface StopTarget {
  readonly functionArn: string;
  readonly roleArn: string;
}

export interface ArmOrder {
  /** The arena as the signed order renders it: the run, its window, the hub (the executor's account) and Region. */
  readonly arena: ArenaOrder;
  readonly stop: StopTarget;
}

const FUNCTION = /^arn:aws:lambda:([a-z0-9-]+):(\d{12}):function:([A-Za-z0-9_-]{1,64})$/;
const ROLE = /^arn:aws:iam::(\d{12}):role(\/[\w+=,.@/-]*\/)?([\w+=,.@-]{1,64})$/;
const EXECUTOR = /^arn:aws:iam::(\d{12}):role\/wardensec-proof\/Proof-Executor$/;

/** Retries for up to a day: the stop must land even when Lambda is throttled at the window's end. */
const RETRY = { MaximumEventAgeInSeconds: 86_400, MaximumRetryAttempts: 185 } as const;

/** The hub is the executor role's account; the hub's Region is the records bucket's. */
export function hubOf(arena: ArenaOrder): { readonly hub: string; readonly region: string } {
  const m = EXECUTOR.exec(arena.executorRoleArn);
  if (m === null) throw new ProofArmError("the order's executor role is not the hub's Proof-Executor");
  return { hub: checkAccount(m[1] as string), region: checkRegion(arena.bucketRegion) };
}

export const windowScheduleName = (run: string): string => `${RUN_TAG}-${checkRun(run)}-window`;

export const deadManScheduleName = (run: string): string => `${RUN_TAG}-${checkRun(run)}-deadman`;
/** How often Proof-Stop checks the run's dead man: half the dead man's own ten minutes. */
export const DEAD_MAN_RATE = "rate(5 minutes)";
/** How long after the window's end the dead man's schedule still runs, to finish a stop that never finished. */
export const DEAD_MAN_AFTER_MS = 60 * 60_000;

/** `at(...)` for a UTC instant `yyyy-mm-ddThh:mm:ssZ`. */
export function atExpression(end: string): string {
  checkWindow({ start: "1970-01-01T00:00:00Z", end });
  return `at(${end.slice(0, -1)})`;
}

/** What the one-shot hands Proof-Stop: the run, the window as the trigger, and its reason (stop-fn.ts readEvent). */
export const windowStopInput = (run: string): string =>
  JSON.stringify({ run: checkRun(run), by: "window", reason: "the window closed" });

/** The exact schedule for this run. Throws when the stop target is not Proof-Stop's in the hub. */
export function windowSchedule(a: ArmOrder): OneShotSchedule {
  const run = checkRun(a.arena.run);
  checkWindow(a.arena.window);
  const { hub, region } = hubOf(a.arena);
  const f = FUNCTION.exec(a.stop.functionArn);
  if (f === null || f[1] !== region || f[2] !== hub)
    throw new ProofArmError("the stop target is not a function in the hub's Region");
  const r = ROLE.exec(a.stop.roleArn);
  if (r === null || r[1] !== hub || r[2] !== PROOF_PATH)
    throw new ProofArmError("the schedule's role is not a proof role in the hub");
  return {
    Name: windowScheduleName(run),
    ScheduleExpression: atExpression(a.arena.window.end),
    ScheduleExpressionTimezone: "UTC",
    FlexibleTimeWindow: { Mode: "OFF" },
    ActionAfterCompletion: "DELETE",
    State: "ENABLED",
    Target: { Arn: a.stop.functionArn, RoleArn: a.stop.roleArn, Input: windowStopInput(run), RetryPolicy: RETRY },
  };
}

/** What the dead man's schedule hands Proof-Stop: a check of this run (stop-fn.ts readEvent). */
export const deadManInput = (run: string): string => JSON.stringify({ check: "dead-man", run: checkRun(run) });

/** The run's dead-man schedule: Proof-Stop's own check every five minutes, until an hour after the window. */
export function deadManSchedule(a: ArmOrder): OneShotSchedule {
  const w = windowSchedule(a);
  const run = checkRun(a.arena.run);
  const end = new Date(Date.parse(a.arena.window.end) + DEAD_MAN_AFTER_MS).toISOString().replace(/\.\d{3}Z$/, "Z");
  return {
    ...w,
    Name: deadManScheduleName(run),
    ScheduleExpression: DEAD_MAN_RATE,
    EndDate: end,
    Target: { ...w.Target, Input: deadManInput(run) },
  };
}

/** The run's two stop schedules, the window's one-shot first. */
export const stopSchedules = (a: ArmOrder): OneShotSchedule[] => [windowSchedule(a), deadManSchedule(a)];

/** Whether a schedule read back is exactly this one: enabled, at its time, invoking Proof-Stop with its input. */
export function isArmed(seen: ScheduleSeen | null, want: OneShotSchedule): boolean {
  const end = (v: string | null | undefined): number | null => (v === undefined || v === null ? null : Date.parse(v));
  return (
    seen !== null &&
    seen.name === want.Name &&
    end(seen.endDate) === end(want.EndDate) &&
    seen.state === "ENABLED" &&
    seen.scheduleExpression === want.ScheduleExpression &&
    seen.scheduleExpressionTimezone === want.ScheduleExpressionTimezone &&
    seen.target.arn === want.Target.Arn &&
    seen.target.roleArn === want.Target.RoleArn &&
    seen.target.input === want.Target.Input
  );
}

/** The run session: R1 assumes R1b with the run's source identity and the order's session policy, exactly. */
export async function openRunSession(p: RunnerPorts, arena: ArenaOrder): Promise<{ s: Session; io: SessionPorts }> {
  const { hub } = hubOf(arena);
  const run = checkRun(arena.run);
  const sessionPolicy = policyText(runSessionFor(arena));
  const s = await assumeRunSession(p.sts, runSessionAssume({ run, hub, sessionPolicy }), run, hub);
  return { s, io: p.as(s) };
}

/** Observes `window_armed`: the window's one-shot and the dead man's schedule, both exactly this run's. */
export async function windowArmed(io: SessionPorts, a: ArmOrder): Promise<boolean> {
  for (const want of stopSchedules(a)) if (!isArmed(await io.schedules.get(want.Name), want)) return false;
  return true;
}

/** The `arm_window` effect: creates each schedule unless it is already there; refuses one that is not this run's. */
export async function armWindow(io: SessionPorts, a: ArmOrder): Promise<"armed" | "already"> {
  let made = false;
  for (const want of stopSchedules(a)) {
    const seen = await io.schedules.get(want.Name);
    if (isArmed(seen, want)) continue;
    if (seen !== null)
      throw new ProofArmError(
        `a schedule named ${want.Name} exists and is not this run's stop; it is never overwritten`,
      );
    // A read can miss a schedule made a moment ago; a create that finds one leaves it for the next observation.
    if ((await io.schedules.create(want)) === "created") made = true;
  }
  return made ? "armed" : "already";
}

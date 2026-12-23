// The verifier's health probe and its `tick` line.
//
// A tick means "able to act". It is written once, at the end of a sweep, and is healthy only when in this sweep the
// verifier read the head by version, assumed one act role in `observe` mode (a different Defend account each sweep,
// round robin by the sweep's minute) and, in the first sweep of each hour, wrote and read back
// `defend/probe/<YYYYMMDDHH>.json`; and every step of the sweep ran and returned ok. Otherwise `healthy: false` with
// the failed checks named from a closed list.
//
// The line goes to the echo group `/wardensec/ledger-defend`, which only the verifier can write; the dead-man alarm
// counts `{ $.kind = "tick" && $.healthy IS TRUE }` there. Nothing goes to the verifier's own Lambda log group but
// obsLine's closed records: never an embedded-metric line, since that group has no write guard and anything in it could
// be forged. A sweep whose environment is refused, or that has no way to reach the echo, writes no tick at all: the
// dead-man's silence is the alarm (Principle 6).

import { canon } from "../authority/kernel/canon.js";
import { type HeartbeatPut, writeHeartbeat } from "./heartbeat.js";
import { ECHO_GROUP, ECHO_STREAM, type EchoLogs } from "./ledger.js";
import { DEFEND_PREFIX, type Read } from "./store.js";
import {
  STEP_IDS,
  type Step,
  type StepId,
  type SweepReport,
  type VerifierDeps,
  type WakeResult,
  wake,
} from "./sweep.js";

/** The closed list of checks a tick names when it is not healthy. */
export const TICK_CHECKS = Object.freeze(["head_read", "observe_assume", "probe", "steps"] as const);
export type TickCheck = (typeof TICK_CHECKS)[number];
type ProbeCheck = Exclude<TickCheck, "steps">;

export const PROBE_PREFIX = `${DEFEND_PREFIX}probe/`;
const ACCOUNT = /^\d{12}$/;

/** The hour's probe key, UTC. */
export function probeKey(ms: number): string {
  const iso = new Date(ms).toISOString();
  return `${PROBE_PREFIX}${iso.slice(0, 4)}${iso.slice(5, 7)}${iso.slice(8, 10)}${iso.slice(11, 13)}.json`;
}

/** The probe's bytes: fixed by the hour alone, so two writers in one hour write the same thing. */
function probeText(key: string): string {
  return canon({ v: 1, kind: "probe", key });
}

/** The three store calls the probe makes; DefendStore satisfies it. */
export interface HealthStore {
  readHead(): Promise<Read>;
  putOnce(rel: string, text: string): Promise<"written" | "exists">;
  read(rel: string): Promise<Read>;
}

/** What the health step and the tick need from the world. */
export interface HealthPorts {
  readonly store: HealthStore;
  /** The Defend accounts from the signed enablement (sweep step 2). */
  readonly accounts: () => readonly string[];
  /** Assumes the act role in `account` in `observe` mode; true only when credentials came back. */
  readonly assumeObserve: (account: string) => Promise<boolean>;
  readonly echo: EchoLogs;
  /** The heartbeat object the signer reads (heartbeat.ts), rewritten after every healthy sweep. */
  readonly heartbeat?: HeartbeatPut;
}

/** The hour this warm process last proved its write probe for; lost on a cold start, which only costs one read. */
export interface ProbeMemo {
  hour: string | null;
}
export function newProbeMemo(): ProbeMemo {
  return { hour: null };
}

type Checks = Record<ProbeCheck, boolean>;

async function passes(f: () => Promise<boolean>): Promise<boolean> {
  try {
    return await f();
  } catch {
    return false;
  }
}

/** Sweep step 12: the three probes. Each records its own result; the step is ok only when all three pass. */
export function healthStep(ports: HealthPorts | null, memo: ProbeMemo, checks: Checks, now: () => number): Step {
  return async () => {
    if (ports === null) return "failed";
    const at = now();
    checks.head_read = await passes(async () => (await ports.store.readHead()).state !== "tampered");
    checks.observe_assume = await passes(async () => {
      const accounts = [...ports.accounts()].sort();
      if (accounts.length === 0 || !accounts.every((a) => ACCOUNT.test(a))) return false;
      const account = accounts[Math.floor(at / 60_000) % accounts.length] as string;
      return (await ports.assumeObserve(account)) === true;
    });
    const key = probeKey(at);
    checks.probe = await passes(async () => {
      if (memo.hour === key) return true;
      const text = probeText(key);
      await ports.store.putOnce(key, text);
      const back = await ports.store.read(key);
      if (back.state !== "present" || back.text !== text) return false;
      memo.hour = key;
      return true;
    });
    return checks.head_read && checks.observe_assume && checks.probe ? "ok" : "failed";
  };
}

function utcSeconds(ms: number): string {
  return `${new Date(Math.floor(ms / 1000) * 1000).toISOString().slice(0, 19)}Z`;
}

/** The tick line: closed words, numbers and booleans only; no value here is attacker-written text. */
export function tickLine(report: SweepReport, checks: Checks, at: number, build: string): string {
  // The health step's own outcome is the three probe checks; "steps" names the other eleven.
  const others = STEP_IDS.filter((id) => id !== "health");
  const stepsOk = others.every((id) => report.outcomes[id] === "ok");
  const failed = TICK_CHECKS.filter((c) => (c === "steps" ? !stepsOk : !checks[c]));
  const firstFailed: StepId | null = others.find((id) => report.outcomes[id] === "failed") ?? null;
  return JSON.stringify({
    v: 1,
    kind: "tick",
    at: utcSeconds(at),
    verifier_build: build,
    healthy: failed.length === 0,
    failed,
    first_failed: firstFailed,
    sweep_ms: Math.max(0, Math.round(report.ms)),
    acts_seen: report.acts_seen,
    verdicts: report.verdicts,
    holds_pending: report.holds_pending,
  });
}

export interface TickedDeps extends VerifierDeps {
  /** Null until the verifier holds its own AWS client: every probe check then fails and no tick can be sent. */
  readonly health: HealthPorts | null;
  readonly memo: ProbeMemo;
}

export interface TickedResult {
  readonly result: WakeResult;
  readonly tick: "written" | "failed" | "none";
}

/** One wake with its health step and, at the end, its tick on the echo. */
export async function sweepAndTick(deps: TickedDeps): Promise<TickedResult> {
  const checks: Checks = { head_read: false, observe_assume: false, probe: false };
  const steps = Object.freeze({ ...deps.steps, health: healthStep(deps.health, deps.memo, checks, deps.now) });
  const result = await wake({ ...deps, steps });
  if (!("outcomes" in result) || deps.health === null) return Object.freeze({ result, tick: "none" });
  const at = deps.now();
  const build = deps.env().WD_RELEASE ?? "";
  // The heartbeat says "checked in" only for a sweep that ran every step and returned ok.
  if (result.healthy && deps.health.heartbeat !== undefined) await writeHeartbeat(deps.health.heartbeat, build);
  try {
    await deps.health.echo.putLogEvents(ECHO_GROUP, ECHO_STREAM, [
      { timestamp: at, message: tickLine(result, checks, at, build) },
    ]);
    return Object.freeze({ result, tick: "written" });
  } catch {
    return Object.freeze({ result, tick: "failed" });
  }
}

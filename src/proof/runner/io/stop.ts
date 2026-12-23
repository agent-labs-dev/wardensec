import { isProofPrincipal, principalMatch } from "../../principal-match.js";
import { breachTarget, runOfRecord } from "../../stop-fn.js";
import { type AnalyzerFinding, analyzerStop } from "../fence.js";
import { ProofRunnerError } from "../lambda.js";
import type { Effect, Observed, RunState, StopBy } from "../tick.js";
import { taggedSince } from "./meter.js";

// The `stop` actuator and the stop triggers the runner observes itself. Every stop, whoever asks for it, is the same
// Proof-Stop: the tick sends it again until the run state carries `stopped_at`, which Proof-Stop writes when its call
// ends, with `stop_incomplete` beside it when any part failed. Proof-Stop reads before it writes, so a second call
// changes nothing.
//
// The runner's own sentinel applies Proof-Stop's own test (stop-fn.ts breachTarget) to the run's CloudTrail records.
// It covers what the hub's rule cannot see: a member account's events and IAM's in us-east-1, which reach the run's
// Lake stores (or the trail) but not the hub's bus.

export interface StopEvent {
  readonly run: string;
  readonly by: StopBy;
  readonly reason: string;
}

export interface StopPorts {
  /** Proof-Stop, invoked by the runner's own credentials (R1 may invoke it and no other function). */
  invoke(e: StopEvent): Promise<void>;
  /** Access Analyzer's findings whose resource is owned by one of these accounts (every page). */
  findings(accounts: readonly string[]): Promise<readonly AnalyzerFinding[]>;
  /** The run's CloudTrail records so far, raw: the Lake stores' canonical query, or the trail in the fallback. */
  rows(): Promise<readonly unknown[]>;
}

/** What the stop observations need from the signed order. */
export interface StopOrder {
  readonly run: string;
  /** The signed order's scope accounts: the analyzer is read for these as well as the run state's. */
  readonly accounts: readonly string[];
  readonly partition?: string;
}

const WATCHED: ReadonlySet<RunState["phase"]> = new Set(["deploying", "running"]);
const LIVE: ReadonlySet<RunState["phase"]> = new Set(["ordered", "deploying", "running"]);

type Obj = Readonly<Record<string, unknown>>;
const obj = (v: unknown): Obj => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : {});

/** A write the record says succeeded: not marked read-only and carrying no error code. A missing field hides nothing. */
function successfulWrite(r: Obj): boolean {
  if (r.readOnly === true || r.readOnly === "true") return false;
  return r.errorCode === undefined || r.errorCode === null || r.errorCode === "";
}

/** The sentinel's verdict over the run's CloudTrail records: the first breach, or null. */
export function sentinelBreach(rows: readonly unknown[], run: string, partition = "aws"): string | null {
  const m = principalMatch(run, partition);
  for (const row of rows) {
    const r = obj(row);
    if (!successfulWrite(r) || !isProofPrincipal(r, m) || runOfRecord(r) !== run) continue;
    const target = breachTarget(r);
    if (target === null) continue;
    const who = typeof obj(r.userIdentity).arn === "string" ? (obj(r.userIdentity).arn as string) : "a proof principal";
    return `${who} wrote ${target}`.slice(0, 300);
  }
  return null;
}

/** What the run state alone says: `stopped`, and a person's stop recorded while the phase is still live. */
export function observeStopState(s: RunState): Omit<Observed, "now"> {
  const stopped = s.stopped_at !== null;
  if (!LIVE.has(s.phase)) return { stopped };
  const person = s.stop?.by === "person" ? s.stop.reason.replace(/^stopped by /, "") : null;
  return { stopped, stop_request: person === null ? null : { by: person } };
}

const why = (e: unknown): string => (e instanceof Error ? e.message : String(e)).slice(0, 300);

/**
 * The stop observations for one tick: the run state's, and while the run has made things, the analyzer's and the
 * sentinel's. The order is needed only for those two. Each read stands alone: one that fails is named in
 * `observe_failed` and the other still counts, so a throttled findings read never hides a breach in the rows.
 */
export async function observeStop(p: StopPorts, o: StopOrder, s: RunState): Promise<Omit<Observed, "now">> {
  const own = observeStopState(s);
  if (!WATCHED.has(s.phase)) return own;
  if (o.run !== s.run) throw new ProofRunnerError(`the stop's order for run ${o.run} is not run ${s.run}'s`);
  const accounts = [...new Set([...o.accounts, ...s.scope.accounts])].sort();
  const [findings, rows] = await Promise.allSettled([p.findings(accounts), p.rows()]);
  const failed: string[] = [];
  const out: { -readonly [K in keyof Observed]?: Observed[K] } = { ...own };
  if (findings.status === "fulfilled")
    out.analyzer = analyzerStop(findings.value, { accounts, since: new Date(taggedSince(s)), run: s.run });
  else failed.push(`analyzer: ${why(findings.reason)}`);
  if (rows.status === "fulfilled") out.sentinel = sentinelBreach(rows.value, s.run, o.partition);
  else failed.push(`sentinel: ${why(rows.reason)}`);
  return failed.length === 0 ? out : { ...out, observe_failed: failed };
}

/** The `stop` effect: Proof-Stop, with the trigger and reason the tick recorded on the run state. Needs no order. */
export async function actStop(p: StopPorts, e: Extract<Effect, { kind: "stop" }>, s: RunState): Promise<void> {
  if (s.stop === null) throw new ProofRunnerError(`run ${s.run} sends a stop with no stop recorded on its state`);
  await p.invoke({ run: s.run, by: s.stop.by, reason: e.reason || s.stop.reason });
}

import { createHash } from "node:crypto";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { APPLIER_ROLLBACK_REPLIES, RollbackNotContinued } from "./failure.js";
import type { JournalRecord } from "./journal.js";
import type { GateStore } from "./lease.js";
import { ATTEMPT_WRITE_FAILED, attemptKey, beginAttempt } from "./record-refusal.js";

// When the install service asks the applier to continue a rollback that CloudFormation could not finish.

const HOUR_MS = 3_600_000;
/** Reads stop here, so that the pass keeps time for its own work and its report. */
const SPARE_MS = 60_000;
/** How many stacks are read at the same time. */
const READS = 8;
type Store = Pick<GateStore, "get" | "putIfAbsent">;

/** Returns when the applier says that it continued the rollback. `reply` is null when it gave no answer. */
export function requireContinued(reply: string | null): void {
  if (reply === '{"ok":true}') return;
  if (reply === null) throw new RollbackNotContinued("APPLIER_UNAVAILABLE");
  let code: unknown;
  try {
    code = (JSON.parse(reply) as { code?: unknown } | null)?.code;
  } catch {
    code = null;
  }
  throw new RollbackNotContinued(APPLIER_ROLLBACK_REPLIES.find((known) => known === code) ?? "APPLIER_REPLY_UNREAD");
}

/** Whether this pass owns the slot. Another pass can own it. A slot that could not be written is an error. */
async function claim(store: Store, key: string, now: number, stackId?: string): Promise<boolean> {
  const issue = await beginAttempt(store, key, String(now), stackId);
  if (issue === ATTEMPT_WRITE_FAILED) throw new RollbackNotContinued("GATE_ATTEMPT_UNRECORDED");
  return issue === null;
}

/**
 * One request in 60 minutes for each stack, whatever approval names it: a rollback that cannot finish must not keep
 * the deploy window open. The key holds the clock hour, so the record of the hour before is read too.
 */
export async function claimRollbackRequest(store: Store, stackId: string, now: number): Promise<boolean> {
  const stack = createHash("sha256").update(stackId).digest("hex");
  const hour = Math.floor(now / HOUR_MS);
  const slot = (of: number) => attemptKey(stack, `rollback-${of}`);
  const last = await store.get(slot(hour - 1));
  if (last !== null && !(now - Number(JSON.parse(Buffer.from(last).toString()).token) >= HOUR_MS)) return false;
  return claim(store, slot(hour), now, stackId);
}

/**
 * A refused adoption sends nothing more, but the update that failed can still need its rollback continued. The refusal
 * names that stack, so a pass reads only that one. A refusal that names no failed update gives one read of all stacks
 * an hour.
 */
export async function continueRefusedAdoption(
  ports: {
    readonly store: Store;
    readonly now: () => number;
    readonly timeLeftMs: () => number;
    /** Reads the live stack and asks only when its rollback is unfinished. Never rejects. */
    readonly continueRollback: (intent: DeploymentIntent) => Promise<void>;
    /** The hourly read could not start. No stack is named. The next pass tries again. */
    readonly notRead: (error: unknown) => void;
  },
  refused: JournalRecord,
  intents: readonly DeploymentIntent[],
): Promise<void> {
  let stacks = intents.filter(
    (intent) =>
      refused.refusal === "GATE_CHANGE_SET_FAILED" && deploymentIntentSha256(intent) === refused.proving_intent,
  );
  if (stacks.length === 0) {
    const scan = attemptKey(refused.record_sha256, `rollback-scan-${Math.floor(ports.now() / HOUR_MS)}`);
    try {
      if (!(await claim(ports.store, scan, ports.now()))) return;
    } catch (error) {
      ports.notRead(error);
      return;
    }
    stacks = [...intents];
  }
  for (let from = 0; from < stacks.length && ports.timeLeftMs() > SPARE_MS; from += READS)
    await Promise.all(stacks.slice(from, from + READS).map(ports.continueRollback));
}

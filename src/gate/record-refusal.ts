import { createHash, randomBytes } from "node:crypto";
import { isAdoptionMismatch } from "./adoption-proof.js";
import { GATE_CODES, type GateCode, writerPending } from "./codes.js";
import { type JournalRecord, readJournal } from "./journal.js";
import { type GateStore, journalKey, newest, sequenceKey } from "./lease.js";
import { type VerifiedNegative, verifiesRefusal, verifiesTerminalFailure } from "./verified-outcome.js";

export const gateDecision = Symbol("Gate decision");
export type RefusalAuthority = typeof gateDecision | VerifiedNegative;
const key = (sha: string) => `gate/refusals/${sha}.json`;
type DecisionStore = Pick<GateStore, "get" | "putIfAbsent">;

const currentRefusalKey = (sha: string) => `gate/refusals/${sha}.current.json`;

export async function recordDecision(store: Pick<DecisionStore, "get">, sha: string): Promise<JournalRecord | null> {
  const bytes = await store.get(key(sha));
  if (bytes === null) return null;
  const r = parseDecision(bytes, sha);
  if (r.outcome === "refused" && (r.retry_nonce !== undefined || r.refusal === "GATE_SNS_SUBSCRIPTION_DECLINED"))
    return r;
  const current = await store.get(currentRefusalKey(sha));
  if (current === null) return r;
  const refusal = parseDecision(current, sha);
  if (refusal.outcome !== "refused") throw new Error("invalid current refusal");
  return refusal;
}

function parseDecision(bytes: Uint8Array, sha: string): JournalRecord {
  const r = JSON.parse(new TextDecoder().decode(bytes)) as JournalRecord;
  if (r.record_sha256 === sha && r.outcome === "applied" && Object.keys(r).length === 2) return r;
  if (
    r.record_sha256 !== sha ||
    r.outcome !== "refused" ||
    !GATE_CODES.includes(r.refusal as GateCode) ||
    (r.authority !== undefined && r.authority !== "gate" && r.authority !== "applier") ||
    (r.authority === "applier"
      ? typeof r.proving_intent !== "string" || !/^[0-9a-f]{64}$/.test(r.proving_intent)
      : r.proving_intent !== undefined) ||
    Object.keys(r).length !==
      3 +
        Number(r.authority !== undefined) +
        Number(r.proving_intent !== undefined) +
        Number(r.retry_nonce !== undefined) +
        Number(r.evidence !== undefined) ||
    (r.evidence !== undefined &&
      (r.refusal !== "GATE_CODE_MISMATCH" || r.retry_nonce !== undefined || !isAdoptionMismatch(r.evidence))) ||
    (r.retry_nonce !== undefined && (typeof r.retry_nonce !== "string" || !/^[A-Za-z0-9_-]{22}$/.test(r.retry_nonce)))
  )
    throw new Error("the install service could not verify a signed record's outcome");
  return r;
}

export async function refusedRecord(store: Pick<DecisionStore, "get">, sha: string): Promise<JournalRecord | null> {
  const row = await recordDecision(store, sha);
  return row?.outcome === "refused" ? row : null;
}

/** Plan, apply and the bell share one write-once finishing decision. PENDING never occupies this key. */
export async function finishRecord(
  store: DecisionStore,
  proposal: JournalRecord,
  authority?: RefusalAuthority | null,
): Promise<JournalRecord> {
  const proof = authority === gateDecision ? null : authority;
  let row = proposal;
  const sha = row.record_sha256;
  if (row.outcome === "refused" && row.refusal === "GATE_CHANGE_SET_FAILED" && !verifiesTerminalFailure(proof, sha))
    throw Error("could not verify that this deployment failed and its approval is closed");
  if (row.outcome === "refused") {
    if (row.authority !== undefined || row.proving_intent !== undefined)
      throw Error("refusal authority is derived at persistence");
    if (!proof && authority !== gateDecision) throw Error("missing refusal authority");
    if (proof && !verifiesRefusal(proof, sha, row.refusal)) throw Error("unverified refusal reason");
    row = proof ? { ...row, authority: "applier", proving_intent: proof.intent } : { ...row, authority: "gate" };
  }
  const bytes = Buffer.from(JSON.stringify(row));
  if ((await store.putIfAbsent(key(sha), bytes)) === "put") return row;
  const prior = await recordDecision(store, sha);
  if (prior === null) throw new Error("the install service could not read its recorded outcome");
  if (prior.authority === "applier" && !verifiesRefusal(proof, sha, prior.refusal, prior.proving_intent))
    throw Error("could not verify the stored refusal");
  if (prior.refusal === "GATE_SNS_SUBSCRIPTION_DECLINED") return prior;
  if (
    row.outcome === "refused" &&
    (prior.outcome === "applied" || (prior.retry_nonce === undefined && row.retry_nonce !== undefined))
  ) {
    if ((await store.putIfAbsent(currentRefusalKey(sha), bytes)) === "put") return row;
    const current = await recordDecision(store, sha);
    if (current?.outcome !== "refused") throw new Error("the install service could not read its current refusal");
    if (current.authority === "applier" && !verifiesRefusal(proof, sha, current.refusal, current.proving_intent))
      throw Error("could not verify the stored refusal");
    return current;
  }
  if (row.outcome === "refused" && prior.outcome === "refused") return prior;
  return row;
}

export function refuseRecord(
  store: DecisionStore,
  sha: string,
  refusal: GateCode,
  reapproval: boolean,
  authority: RefusalAuthority | null | undefined,
): Promise<JournalRecord> {
  const row = {
    record_sha256: sha,
    outcome: "refused" as const,
    refusal,
    ...(reapproval ? { retry_nonce: randomBytes(16).toString("base64url") } : {}),
  };
  return finishRecord(store, row, authority);
}

export interface RecordExecution {
  readonly plan: string;
  readonly token: string;
  readonly stackId: string;
}

export async function readRecordExecution(
  store: GateStore,
  sha: string,
  stack: string,
): Promise<RecordExecution | null> {
  const bytes = await store.get(attemptKey(sha, stack));
  if (bytes === null) return null;
  const row = JSON.parse(new TextDecoder().decode(bytes)) as RecordExecution;
  if (
    row === null ||
    typeof row !== "object" ||
    Object.keys(row).length !== 3 ||
    typeof row.plan !== "string" ||
    typeof row.token !== "string" ||
    typeof row.stackId !== "string" ||
    row.stackId.split("/")[1] !== stack ||
    !/^[0-9a-f]{64}$/.test(row.plan) ||
    !/^wardensec-(?:[0-9a-f]{16}|create-[0-9a-f]{32,64})$/.test(row.token) ||
    !/^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/[A-Za-z0-9-]+\/[A-Za-z0-9-]+$/.test(row.stackId)
  )
    throw new Error("the install service could not verify its execution record");
  return row;
}

export async function claimRecordExecution(
  store: GateStore,
  sha: string,
  stack: string,
  row: RecordExecution,
): Promise<boolean> {
  const result = await store.putIfAbsent(attemptKey(sha, stack), new TextEncoder().encode(JSON.stringify(row)));
  return result === "put";
}

/** A signing key may be superseded before the next bell. The pre-send claim distinguishes it
 * from a key whose write may have succeeded without a reply. Only the decision key finishes it. */
export const stageExecutionKey = (sha: string) => attemptKey(sha, "push-staged");

export const UNKNOWN_ATTEMPT = "the result of an earlier attempt could not be read";
export const ATTEMPT_WRITE_FAILED = "could not record the attempt";

/** Bind a fresh approval to the previously recorded attempt, as for a refusal receipt. */
export function executionNonce(row: RecordExecution): string {
  return createHash("sha256")
    .update(JSON.stringify([row.plan, row.token, row.stackId]))
    .digest()
    .subarray(0, 16)
    .toString("base64url");
}

export function attemptKey(sha: string, step: string): string {
  return `gate/refusals/${sha}.execution.${step}.json`;
}

export async function beginAttempt(store: DecisionStore, key: string, token: string, stackId?: string) {
  try {
    const result = await store.putIfAbsent(key, Buffer.from(JSON.stringify({ token, stackId })));
    return result === "put" ? null : UNKNOWN_ATTEMPT;
  } catch {
    return ATTEMPT_WRITE_FAILED;
  }
}

export function attemptCode(issue: typeof UNKNOWN_ATTEMPT | typeof ATTEMPT_WRITE_FAILED) {
  return issue === UNKNOWN_ATTEMPT ? "GATE_ATTEMPT_UNKNOWN" : "GATE_ATTEMPT_UNRECORDED";
}

async function latestObservation(store: GateStore, sha: string) {
  const prefix = `${attemptKey(sha, "observe")}/`;
  const last = await newest(store, prefix);
  const next = sequenceKey(prefix, (last?.k ?? 0) + 1);
  if (!last) return { next, pending: false };
  const bytes = await store.get(`${sequenceKey(prefix, last.k)}.result`);
  const result = bytes && Buffer.from(bytes).toString();
  if (result === "confirmed") return { next, pending: false };
  // An unread observation permits another evaluation only once its own journal landed.
  const seq = Number(result);
  const journal =
    Number.isSafeInteger(seq) && seq > 0 && seq < 10_000_000_000 ? readJournal(await store.get(journalKey(seq))) : null;
  // A watching release with an incomplete health read is recorded as progress, never as a verified adoption.
  const progress = journal?.outcome === "ran" ? journal.adoption_progress : undefined;
  const observed = journal?.adoption ?? (progress?.code === "GATE_ADOPT_HEALTH_UNPROVEN" ? progress : undefined);
  return { next, pending: journal?.seq !== seq || observed?.record_sha256 !== sha };
}

export async function observationPending(store: GateStore, sha: string) {
  return (await latestObservation(store, sha)).pending;
}

/** Claim before measuring. A failed refusal receipt leaves this very attempt unanswered. */
export async function observationAttempt(store: GateStore, sha: string) {
  const { next, pending } = await latestObservation(store, sha);
  if (pending) return UNKNOWN_ATTEMPT;
  const issue = await beginAttempt(store, next, sha);
  if (issue) return issue;
  return async (refusal: JournalRecord | null, unreadSeq?: number, authority?: RefusalAuthority) => {
    if (refusal) await finishRecord(store, refusal, authority);
    await store.putIfAbsent(`${next}.result`, Buffer.from(unreadSeq === undefined ? "confirmed" : String(unreadSeq)));
  };
}

export { writerPending };

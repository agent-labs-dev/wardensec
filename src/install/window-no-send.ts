import { createHash } from "node:crypto";
import { parseCanonical } from "../authority/kernel/canon.js";
import {
  inProgress,
  markerKey,
  markerRef,
  markerValue,
  type OperationRef,
  type StackRef,
  WINDOW_TAG_PREFIX,
} from "./deploy-window.js";
import { bindsStackRequest, decodeStackWrite, synchronousStackWrites } from "./journal-window-port.js";
import type { StackSendReads } from "./window-context.js";
import type { SerialRecord } from "./window-journal.js";

export type { StackSendReads } from "./window-context.js";

// A process can stop after its journal says `submitting` and before CloudFormation has the request. No event ever
// carries that request's token, so the terminal proof cannot be made. What can be proved is that the request had no
// effect and can have none later: every signed copy of it has expired, and CloudFormation holds no trace of it.

export interface SavedStackSend {
  readonly ref: OperationRef;
  readonly action: string;
  readonly input: Readonly<Record<string, unknown>>;
}

/** What CloudFormation showed that settles one request. Two reads agree only when they saw the same thing. */
export type StackOutcome =
  | "a completed operation"
  | "no change set"
  | "a finished change set"
  | "a change set never executed"
  | "a deleted stack"
  | "no operation"
  | "a finished setting";

type Claim = SerialRecord["claims"][number];

const sha256 = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest("hex");
const record = (value: unknown): value is Readonly<Record<string, unknown>> =>
  value !== null && typeof value === "object" && !Array.isArray(value);

/** The request one claim reserved, from its content-addressed evidence, only when every part of it binds the claim. */
export function savedStackSend(bytes: Uint8Array, claim: Claim): SavedStackSend | null {
  if (sha256(bytes) !== claim.request) return null;
  const parsed = parseCanonical(Buffer.from(bytes).toString("utf8"));
  if (!parsed.ok || !record(parsed.value)) return null;
  const { id, ref: saved, request } = parsed.value;
  if (id !== claim.id || typeof request !== "string" || !record(saved)) return null;
  const { region, stack, token, exact, owner } = saved;
  if (
    typeof region !== "string" ||
    typeof stack !== "string" ||
    typeof token !== "string" ||
    !region ||
    !stack ||
    !token
  )
    return null;
  let identity: { stackId: string; owner: string } | undefined;
  if (exact !== undefined) {
    if (!record(exact) || typeof exact.stackId !== "string" || typeof exact.owner !== "string") return null;
    if (!exact.stackId.includes(`:cloudformation:${region}:`) || exact.stackId.split("/")[1] !== stack) return null;
    identity = { stackId: exact.stackId, owner: exact.owner };
  }
  const ref: OperationRef = {
    region,
    stack,
    token,
    ...(typeof owner === "string" ? { owner } : {}),
    ...(identity ? { exact: identity } : {}),
  };
  const wire = Buffer.from(request, "base64");
  const decoded = decodeStackWrite(wire);
  if (
    !decoded ||
    !bindsStackRequest(ref, wire) ||
    claim.target !== sha256(JSON.stringify([region, stack])) ||
    claim.arn !== (identity ? sha256(identity.stackId) : null)
  )
    return null;
  return { ref, action: decoded.action, input: decoded.input };
}

type Tags = Readonly<Record<string, string>>;

/**
 * Whether the role's markers leave this request to the proof below. An operation's marker reaches the role before its
 * request, so it must still be there as recorded. A change-set write has no marker: where its stack carries the markers
 * of earlier operations, their ordered proof decides, and a fault in it is never excused here. `fenced` says a recovery
 * journaled this proof under its fence before it untagged the role: only then may every marker be gone, all at once.
 */
export function noSendProofApplies(
  { ref, action }: SavedStackSend,
  recorded: Tags,
  shown: Tags,
  fenced = false,
): boolean {
  const cleaned = fenced && !Object.keys(shown).some((key) => key.startsWith(WINDOW_TAG_PREFIX));
  const markers = cleaned ? recorded : shown;
  const onStack = Object.entries(recorded).filter(([key, value]) => {
    const marked = markerRef(key, value);
    return marked?.region === ref.region && marked.stack === ref.stack;
  });
  if (!onStack.every(([key, value]) => markers[key] === value)) return false;
  return synchronousStackWrites.has(action) ? onStack.length === 0 : markers[markerKey(ref)] === markerValue(ref);
}

/**
 * What CloudFormation shows when this request holds no stack operation, or null when it may: an execution, update or
 * delete that was never accepted, or a synchronous write that has ended. The caller first establishes that no signed
 * copy can still arrive (recoveryDeadline), then asks this on both sides of its own fence.
 */
export async function stackSendSettled(
  reads: StackSendReads,
  status: (ref: StackRef) => Promise<string | null>,
  sent: SavedStackSend,
): Promise<StackOutcome | null> {
  const { ref, action, input } = sent;
  const state = await status(ref);
  if (state !== null && inProgress(state)) return null;
  const name = input.ChangeSetName;
  if (synchronousStackWrites.has(action)) {
    if (action !== "CreateChangeSet" && action !== "DeleteChangeSet") return "a finished setting";
    // No stack of that name, so no change set on it.
    if (state === null && !ref.exact) return "no change set";
    if (typeof name !== "string" || !name) return null;
    const change = await reads.changeSet(ref, name);
    if (change === null) return "no change set";
    return /(?:^|_)(?:COMPLETE|FAILED)$/.test(change.status) && !/^EXECUTE_/.test(change.executionStatus ?? "")
      ? "a finished change set"
      : null;
  }
  // An accepted operation puts its token on the stack's events, on whichever page they have reached.
  if (state === null || (await reads.tokens(ref)).includes(ref.token)) return null;
  if (action !== "ExecuteChangeSet") return "no operation";
  // A deleted stack's ARN is never used again, and its change sets went with it.
  if (state === "DELETE_COMPLETE" && ref.exact) return "a deleted stack";
  if (typeof name !== "string" || !name) return null;
  // Executing consumes a change set: one still available was never executed.
  return (await reads.changeSet(ref, name))?.executionStatus === "AVAILABLE" ? "a change set never executed" : null;
}

import { createHash } from "node:crypto";
import { canon } from "../authority/kernel/canon.js";
import { AwsError } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import { StackDoesNotExist } from "../awslite/query.js";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { readMemberState } from "../install/member-deployment-state.js";
import { holdsState } from "../install/upgraded-stack.js";
import { memberOperationId } from "./member.js";
import { parseOutcome } from "./outcome.js";
import { readStartingState, startingStateSha256 } from "./starting-state.js";
import { WRITER_TAKEOVER_MS } from "./writer-lock.js";

export type ClaimRefusal =
  | "APPLIER_SETTING_SCOPE_MISMATCH"
  | "APPLIER_PAGER_ROUTE_REQUIRED"
  | "APPLIER_STATE_CHANGED"
  | "APPLIER_CHANGE_SET_REFUSED";
export const closureKey = (approval: string) => `claims/applied/closed/${approval}.json`;
export const closureBytes = (approval: string) =>
  Buffer.from(canon({ v: 1, approval, reason: "APPLIER_PAGER_ROUTE_REQUIRED" }));
export const submissionKey = (approval: string, hash: string) => `claims/applied/submission/${approval}/${hash}.json`;
export const refusalKey = (approval: string, hash: string) => `claims/applied/refusal/${approval}/${hash}.json`;
export function submissionToken(approval: string, intent: DeploymentIntent) {
  if (intent.target.kind === "member-instances") return memberOperationId(intent, undefined, approval);
  return stackSubmissionToken(approval, deploymentIntentSha256(intent));
}
export function stackSubmissionToken(approval: string, hash: string) {
  return `wardensec-${createHash("sha256")
    .update(canon([approval, hash]))
    .digest("hex")
    .slice(0, 16)}`;
}
export function claimBytes(approval: string, intent: DeploymentIntent, refusal?: ClaimRefusal) {
  return Buffer.from(
    canon({
      v: 2,
      approval,
      intent: deploymentIntentSha256(intent),
      token: submissionToken(approval, intent),
      reason: refusal ?? "submission",
    }),
  );
}

export function claimDisposition(bytes: Buffer, approval: string, intent: DeploymentIntent) {
  for (const refusal of [
    "APPLIER_SETTING_SCOPE_MISMATCH",
    "APPLIER_PAGER_ROUTE_REQUIRED",
    "APPLIER_STATE_CHANGED",
    "APPLIER_CHANGE_SET_REFUSED",
  ] as const)
    if (bytes.equals(claimBytes(approval, intent, refusal))) return "refused";
  if (bytes.equals(claimBytes(approval, intent))) return "submission";
  throw new Error("unread submission claim");
}

type StackCall = { operation: "ExecuteChangeSet"; stack: string; changeSet: string; token: string };
type MemberInput = Parameters<
  import("../awslite/svc/cloudformation.js").CloudFormationClient["updateStackInstances"]
>[0];
type MemberCall = { operation: "UpdateStackInstances"; input: MemberInput };
export type RecordedCall = StackCall | MemberCall;
export function recordedAttempt(evidence: Buffer, call: RecordedCall) {
  return Buffer.from(JSON.stringify({ v: 2, evidence: evidence.toString("utf8"), call }));
}
export function unpackAttempt(bytes: Buffer, approval: string, intent: DeploymentIntent) {
  const parsed = JSON.parse(bytes.toString()) as { v?: number; evidence?: string; call?: RecordedCall };
  if (parsed.v !== 2) return null;
  const call = parsed.call;
  if (!call || typeof parsed.evidence !== "string") throw new Error("invalid recorded deployment request");
  const token = submissionToken(approval, intent);
  if (intent.target.kind === "stack") {
    const stackPrefix = `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/${intent.target.name}/`;
    const changeSetPrefix = `arn:aws:cloudformation:${intent.region}:${intent.account}:changeSet/wd-applier-`;
    if (
      call.operation !== "ExecuteChangeSet" ||
      Object.keys(call).length !== 4 ||
      call.token !== token ||
      !call.stack.startsWith(stackPrefix) ||
      !call.changeSet.startsWith(changeSetPrefix)
    )
      throw new Error("unbound stack request");
  } else {
    const expected = {
      stackSet: intent.target.stackset_id,
      accounts: intent.target.accounts,
      regions: [intent.target.instance_region ?? intent.region],
      overrides: Object.entries(intent.parameters)
        .sort(([a], [b]) => a.localeCompare(b))
        .map(([key, value]) => ({ key, value })),
      operationId: token,
    };
    if (
      call.operation !== "UpdateStackInstances" ||
      Object.keys(call).length !== 2 ||
      canon(JSON.parse(JSON.stringify(call.input))) !== canon(expected)
    )
      throw new Error("unbound member request");
  }
  const evidence = Buffer.from(parsed.evidence);
  const held = parseOutcome(evidence, approval, deploymentIntentSha256(intent));
  if (
    !held ||
    held.operation !== (intent.target.kind === "stack" ? "stack" : "member") ||
    held.result !== "attempted" ||
    held.token !== token ||
    held.resource !== (call.operation === "ExecuteChangeSet" ? call.stack : call.input.stackSet) ||
    !bytes.equals(recordedAttempt(evidence, call))
  )
    throw new Error("unbound attempt evidence");
  return { call, evidence, held };
}

/** The execution identity, start state and elapsed time all belong to the recorded attempt. */
export async function retryEvidence(
  cfn: import("../awslite/svc/cloudformation.js").CloudFormationClient,
  intent: DeploymentIntent,
  attempt: NonNullable<ReturnType<typeof unpackAttempt>>,
  at: number,
  early: number,
  read: (key: string) => Promise<Uint8Array | null>,
): Promise<"redeliver" | "not-applied" | "pending"> {
  if (!Number.isSafeInteger(at) || !Number.isSafeInteger(early) || early < at + WRITER_TAKEOVER_MS) return "pending";
  const { call, held } = attempt;
  if (call.operation === "UpdateStackInstances") {
    const known = await cfn
      .describeStackSetOperation(call.input.stackSet, call.input.operationId)
      .catch((e: unknown) => {
        if (e instanceof AwsError && e.code === "OperationNotFoundException") return null;
        throw e;
      });
    if (known !== null) return "pending";
    const live = await readMemberState(cfn, intent, held.template);
    if (!live) return "pending";
    return live.before === intent.before_sha256 ? "redeliver" : "not-applied";
  }
  const change = await cfn.describeChangeSet(call.changeSet, null, call.stack).catch((e: unknown) => {
    if (e instanceof AwsError && (e.code === "ChangeSetNotFound" || e.code === "ChangeSetNotFoundException"))
      return null;
    throw e;
  });
  if (change && (change.changeSetId !== call.changeSet || change.stackId !== call.stack)) return "pending";
  if (change?.executionStatus === "EXECUTE_IN_PROGRESS" || change?.executionStatus === "EXECUTE_COMPLETE")
    return "pending";
  const stacks = await collectPages((token) => cfn.describeStacks(call.stack, token), {
    maxPages: 2,
    maxItems: 1,
  }).catch((e: unknown) => {
    if (e instanceof StackDoesNotExist) return [];
    throw e;
  });
  const live = stacks[0];
  const available = change?.status === "CREATE_COMPLETE" && change.executionStatus === "AVAILABLE";
  const vacant =
    startingStateSha256({
      stack_id: null,
      account: intent.account,
      region: intent.region,
      name: intent.target.name,
    }) === intent.before_sha256;
  if (!live) return vacant && !change ? "not-applied" : "pending";
  if (live.stackId !== call.stack) return "pending";
  if (live.stackStatus === "REVIEW_IN_PROGRESS" && vacant && available) return "redeliver";
  if (live.stackStatus.endsWith("_IN_PROGRESS")) return "pending";
  if (!available) {
    let cursor: string | null = null;
    let covered = false;
    const seen = new Set<string>();
    do {
      const page = await cfn.describeStackEvents(call.stack, cursor);
      for (const row of page.items) {
        if (row.stackId !== call.stack || !row.timestamp) return "pending";
        if (row.clientRequestToken === call.token) return "pending";
        if (row.timestamp.getTime() < at) covered = true;
      }
      cursor = page.next;
      if (cursor !== null && (seen.has(cursor) || seen.size >= 100)) return "pending";
      if (cursor) seen.add(cursor);
    } while (cursor !== null && !covered);
    if (!covered) return "pending";
    return "not-applied";
  }
  const before = await readStartingState(cfn, intent, intent.install_id);
  return before && (await holdsState(before, intent.release_sha256, intent.before_sha256, read))
    ? "redeliver"
    : before
      ? "not-applied"
      : "pending";
}

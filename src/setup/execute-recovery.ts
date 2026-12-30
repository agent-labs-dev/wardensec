import { AwsCallError } from "../install/aws-call.js";
import { guardedCloudFormationSend } from "../install/cfn-guarded-send.js";
import {
  CloudFormationOutcomeUnknown,
  cloudFormationPreEffectRefusal,
  readCloudFormationOutcome,
} from "../install/cfn-reconciliation.js";
import { readWindowHold } from "../install/deploy-window.js";
import { CLOSE_SIGNED_HORIZON_MS } from "../install/window-close.js";
import { parseAwsDate } from "../time/trusted.js";
import { ChangeSetOut } from "./changeset.js";
import type { ExecuteActDeps, Prepared } from "./execute.js";
import type { LocalStackOps } from "./gate-client.js";
import { formatSetupRefusal, raiseSetupRefusal } from "./refusal.js";
import { watchStack } from "./watch.js";

/** Whether AWS itself refused this execute. A refusal of any other call says nothing about it. */
export function executeRefused(error: unknown): boolean {
  return (
    error instanceof AwsCallError &&
    error.service === "cloudformation" &&
    error.action === "ExecuteChangeSet" &&
    cloudFormationPreEffectRefusal(error)
  );
}

function heldRequestLine(expired: number, awsNow: number | null): string {
  if (!Number.isFinite(expired))
    return "AWS has not started this step. An earlier request may still reach it, and the journal's time for that request cannot be read. Nothing was sent.";
  const clock =
    awsNow === null
      ? "AWS's answer did not include its time, which setup needs to confirm that."
      : `AWS's time is ${new Date(awsNow).toISOString()}.`;
  return `AWS has not started this step. An earlier request may still reach it until ${new Date(expired).toISOString()}. ${clock} Run the same command after that.`;
}

/** Read the exact recorded stack operation before the act engine considers another dispatch. */
export async function readPreparedExecution(deps: ExecuteActDeps, prepared: Prepared, budgetMs: number) {
  const act = prepared.act;
  const stack = act.stack;
  if (!stack) return null;
  const closed = new Map<string, number>();
  // An execute AWS put back has ended. The next attempt sends a change set of its own.
  const putBack = new Set<string | undefined>();
  const receipt = [...deps.journal.lines()].reverse().find((line) => {
    if (line.act_id !== act.id) return false;
    if (line.event === "failed" && line.status === "rolled_back") putBack.add(line.stack_id);
    if (line.event !== "stack_event") return false;
    if (line.status === "ExecuteChangeSet prepared" && putBack.delete(line.stack_id)) return false;
    if (line.plan_sha256 !== prepared.planSha256) return false;
    const identity = JSON.stringify([line.stack_id, line.change_set_id, line.client_token]);
    const closings = closed.get(identity) ?? 0;
    if (line.status === "ExecuteChangeSet not sent") closed.set(identity, closings + 1);
    if (line.status !== "ExecuteChangeSet prepared") return false;
    if (closings === 0) return true;
    closed.set(identity, closings - 1);
    return false;
  });
  if (!receipt) return null;
  const { stack_id: stackId, change_set_id: changeSetId, client_token: token } = receipt;
  const partition = /^arn:(aws(?:-[a-z]+)*):/.exec(stackId ?? "")?.[1];
  const prefix = `arn:${partition}:cloudformation:${stack.region}:${receipt.account}:`;
  if (
    !partition ||
    !stackId?.startsWith(`${prefix}stack/${stack.name}/`) ||
    !changeSetId?.startsWith(`${prefix}changeSet/${prepared.changeSetName}/`) ||
    !token ||
    (prepared.stackId !== null && prepared.stackId !== stackId)
  )
    throw raiseSetupRefusal(
      "CFN_OUTCOME_UNKNOWN",
      "APPROVED",
      new CloudFormationOutcomeUnknown("ExecuteChangeSet", stack.name),
    );

  const ref = { region: stack.region, stack: stack.name, exact: { stackId, owner: receipt.install_id } };
  const observed = () => deps.stackOps.window.stackOperation(ref);
  // CloudFormation changes a change set's execution status when it accepts the execute. The change set is read before
  // the stack's marker, because the first event of a new stack can carry the token its change set was created under.
  let awsNow: number | null = null;
  const stillOffered = async () => {
    awsNow = null;
    const held = await deps.aws.call(
      "cloudformation",
      "DescribeChangeSet",
      { StackName: stackId, ChangeSetName: changeSetId },
      ChangeSetOut,
      {
        responseDate: (date) => {
          awsNow = parseAwsDate(date);
        },
      },
    );
    return held.ChangeSetId === changeSetId && held.StackId === stackId && held.ExecutionStatus === "AVAILABLE";
  };
  let offered = false;
  try {
    await readCloudFormationOutcome({
      operation: "ExecuteChangeSet",
      target: stackId,
      sleep: deps.sleep,
      async read() {
        offered = false;
        let unread: unknown;
        offered = await stillOffered().catch((error: unknown) => {
          unread = error;
          return false;
        });
        if (offered) return { notPresent: true as const };
        if ((await observed()) === token) return { accepted: undefined };
        if (unread !== undefined) throw unread;
        return null;
      },
    });
  } catch (error) {
    if (!offered || !(error instanceof CloudFormationOutcomeUnknown)) throw error;
    // A request that was sent and not seen can still arrive while its signature is valid. Until then this stays unknown.
    // It is signed when it is sent, which can be long after it was prepared.
    const sent = deps.journal
      .lines()
      .filter(
        (line) =>
          line.status === "ExecuteChangeSet sending" &&
          line.act_id === act.id &&
          line.stack_id === stackId &&
          line.change_set_id === changeSetId &&
          line.client_token === token,
      )
      .map((line) => Date.parse(line.ts));
    const expired = Math.max(Date.parse(receipt.ts), ...sent) + CLOSE_SIGNED_HORIZON_MS;
    // This computer's clock can be wrong, or corrected between two runs. The wait is over only when AWS's own time says
    // so too, and a time that cannot be read never ends it.
    const nowMs = Math.min(deps.now().getTime(), awsNow ?? Number.NaN);
    if (!Number.isFinite(nowMs) || !Number.isFinite(expired) || !(nowMs > expired)) {
      deps.out(heldRequestLine(expired, awsNow));
      throw error;
    }
    deps.journal.append(
      {
        act_id: act.id,
        event: "stack_event",
        plan_sha256: prepared.planSha256,
        stack_id: stackId,
        change_set_id: changeSetId,
        client_token: token,
        status: "ExecuteChangeSet not sent",
      },
      deps.now(),
    );
    return null;
  }
  const watched = await watchStack(deps, {
    stack: stackId,
    since: new Date(receipt.ts),
    budgetMs,
  });
  if (
    watched.end !== "terminal" ||
    (await observed()) !== token ||
    (await readWindowHold(deps.stackOps.window)) !== null
  )
    throw raiseSetupRefusal(
      "CFN_OUTCOME_UNKNOWN",
      "APPROVED",
      new CloudFormationOutcomeUnknown("ExecuteChangeSet", stackId),
    );
  return { stackId, changeSetId, watched };
}

/**
 * The act's change set created through its stack ops: a lost reply is read back by its exact name on its stack.
 * The send itself stays at the act engine's call site, inside the window it opened; only its reconciliation lives here.
 */
export function createPreparedChangeSet(
  deps: ExecuteActDeps,
  prepared: Prepared,
  sleep: (ms: number) => Promise<void>,
  send: () => ReturnType<LocalStackOps["createChangeSet"]>,
) {
  const stack = prepared.act.stack;
  if (stack === undefined) throw new Error("no stack to act on");
  return guardedCloudFormationSend<Awaited<ReturnType<LocalStackOps["createChangeSet"]>>>({
    operation: "CreateChangeSet",
    target: prepared.stackId ?? stack.name,
    send,
    read: async () => {
      try {
        const described = await deps.aws.call(
          "cloudformation",
          "DescribeChangeSet",
          { StackName: prepared.stackId ?? stack.name, ChangeSetName: prepared.changeSetName },
          ChangeSetOut,
        );
        return described.ChangeSetName === prepared.changeSetName &&
          described.ChangeSetId !== undefined &&
          (prepared.stackId === null || described.StackId === prepared.stackId)
          ? { accepted: { id: described.ChangeSetId, stackId: described.StackId ?? null } }
          : null;
      } catch (e) {
        if (e instanceof AwsCallError && (e.code === "ChangeSetNotFound" || e.code === "ChangeSetNotFoundException"))
          return { notPresent: true as const };
        throw e;
      }
    },
    sleep,
  });
}

/**
 * The change set of an act that will not execute is deleted, and the sentence says so. A delete that fails is said as
 * plainly: the change set is then still on the stack, named, and the person may delete it.
 */
export async function dropPreparedChangeSet(
  deps: ExecuteActDeps,
  at: { changeSetId: string; stackId: string; region: string },
): Promise<string> {
  try {
    await guardedCloudFormationSend({
      operation: "DeleteChangeSet",
      target: at.changeSetId,
      send: () => deps.stackOps.deleteChangeSet(at),
      read: async () => {
        try {
          await deps.aws.call("cloudformation", "DescribeChangeSet", { ChangeSetName: at.changeSetId }, ChangeSetOut);
          return null;
        } catch (e) {
          if (e instanceof AwsCallError && (e.code === "ChangeSetNotFound" || e.code === "ChangeSetNotFoundException"))
            return { accepted: undefined };
          throw e;
        }
      },
      sleep: deps.sleep,
    });
    return `Change set ${at.changeSetId} was deleted.`;
  } catch (e) {
    if (e instanceof CloudFormationOutcomeUnknown)
      return formatSetupRefusal(
        "CFN_OUTCOME_UNKNOWN",
        "APPROVED",
        `Change set ${at.changeSetId} could not be verified deleted and was not sent again; run the step again to read it.`,
      );
    const why = e instanceof AwsCallError ? e.code : "an error";
    return `Change set ${at.changeSetId} could not be deleted (${why}) and stays on the stack, unexecuted.`;
  }
}

import { AwsError } from "../../awslite/http.js";
import { CloudFormationOutcomeUnknown, startObservedStackOperation } from "../../install/cfn-reconciliation.js";
import {
  closeWindow,
  inProgress,
  type OperationRef,
  openWindow,
  operationToken,
  renewIfDue,
  renewLease,
  SETTLE_RETRY_WITHIN_MS,
  type StackRef,
  soleDispatchLease,
  verifiedWindowCall,
  WINDOW_SETTLE_MS,
  type WindowLease,
  type WindowPort,
  type WindowReport,
  WindowSettling,
} from "../../install/deploy-window.js";
import { withWindowDispatch } from "../../install/window-dispatch.js";
import { obsLine } from "../../obs/line.js";
import type { GateIssue } from "../api.js";
import { RecoveryStepFailed } from "../recovery-failed.js";
import type { ApplyWindow } from "./apply.js";
import type { CfnPlanResult } from "./cfn-plan.js";

// The gate's openers of the deploy window (src/install/deploy-window.ts), lease opener `gate`:
// - a plan leases the window for its change set and any stuck-rollback recovery; an access refusal in the window's
//   first minute is retried once after one more settle, then refused GATE_DEPLOY_NOT_SETTLED;
// - an apply leases after the signature, marks the stack with a fresh token, executes with it as ClientRequestToken and
//   holds the lease until the stack reads in progress under that token; the marker then holds the window for that
//   operation alone until the bell closes it;
// - the bell and the sweep close what openers left, with no lease of their own.

const HOLD_POLL_MS = 2_000;
/** Leave room for the serial inventory reads, grant removal and the writer's final minute of authority. */
const HOLD_SPARE_MS = 210_000;
const ARN_REGION = /^arn:aws[a-z-]*:cloudformation:([a-z0-9-]+):/;

export interface GateWindow {
  readonly port: WindowPort;
  /** The invocation's time left: no hold outlives it. */
  readonly timeLeftMs: () => number;
}

async function closeQuietly(w: GateWindow, lease: WindowLease, settled: boolean): Promise<void> {
  try {
    if (!lease.verificationFailure) await closeWindow(w.port, lease, { settled });
  } catch {
    // The lease expires within its TTL and the bell's next ring closes the window.
  }
}

/**
 * Runs one plan's change-set creation inside its own lease. `run` is handed `mark`, which writes a stack's marker with
 * the lease before a call that starts a stack operation (the recovery's ContinueUpdateRollback) and answers the token
 * that call must carry as its ClientRequestToken.
 */
export async function planInWindow(
  w: GateWindow,
  region: string,
  run: (mark: (stackName: string) => Promise<string>) => Promise<CfnPlanResult>,
  refused: (issue: GateIssue) => CfnPlanResult,
): Promise<CfnPlanResult> {
  const opened = await openWindow(w.port, "gate");
  if (!opened.ok) return refused({ code: opened.code, detail: opened.detail });
  const lease = opened.lease;
  const mark = async (stack: string): Promise<string> => {
    const token = operationToken(w.port);
    await renewLease(w.port, lease, { region, stack, token });
    return token;
  };
  let out: CfnPlanResult | null = null;
  try {
    out = await run(mark);
    if (out.denied === true && w.port.now() - lease.openedMs < SETTLE_RETRY_WITHIN_MS) {
      // The grant may not have reached CloudFormation yet: one more settle, then the one retry.
      await w.port.sleep(WINDOW_SETTLE_MS);
      out = await run(mark);
      if (out.denied === true) {
        const detail = "CloudFormation refused the change set for access twice in the window's first minute";
        out = { ...out, refusals: [{ code: "GATE_DEPLOY_NOT_SETTLED", detail }] };
      }
    }
    return out;
  } finally {
    // A recovery that outlived the plan's wait stays held by its marker.
    await closeQuietly(w, lease, out?.recovered === undefined || !inProgress(out.recovered));
  }
}

/** `updated`: when CloudFormation last updated the stack (epoch ms, null when never). */
export interface StackState {
  readonly status: string;
  readonly updated: number | null;
}

/** The CloudFormation an apply's window drives: the execute by ARN, and a stack read by name in its Region. */
export interface ApplyCfn {
  /** A serial rollback dispatches by stack ARN and needs its own journal marker. */
  readonly rollbackOwner?: string;
  readonly canDispatch?: () => Promise<boolean>;
  observeExecute?(ref: OperationRef): Promise<string | null>;
  /** ExecuteChangeSet with `token` as its ClientRequestToken. */
  execute(arn: string, token: string, stackId?: string): Promise<void>;
  /** Null when the stack does not exist. */
  read(ref: StackRef): Promise<StackState | null>;
  regionOf(stackName: string): string;
  readonly submissionToken?: string | undefined;
  preserveExecuteMarker?(error: unknown): boolean;
}

/** At most this many reads while holding: a stack that never moves is left to its marker. */
const HOLD_MAX_POLLS = 450;

/** apply.ts ApplyDeps.window. */
export function applyWindowOf(w: GateWindow, cfn: ApplyCfn, held?: WindowLease): () => Promise<ApplyWindow> {
  return async () => {
    const opened = held ? { ok: true as const, lease: held } : await openWindow(w.port, "gate");
    if (!opened.ok) return { ok: false, issue: { code: opened.code, detail: opened.detail } };
    const lease = opened.lease;
    return {
      ok: true,
      async execute(arn, stackName, original, beforeSend) {
        const region = ARN_REGION.exec(arn)?.[1];
        if (region === undefined) throw new Error("the change set's ARN names no Region");
        const rollback = cfn.rollbackOwner;
        if (
          rollback !== undefined &&
          (held || original || !arn.includes(":stack/") || !lease.journalPort?.serialWindow)
        )
          throw new Error("The rollback needs its own serial window and exact stack ARN.");
        const exact = rollback === undefined ? original : { owner: rollback, stackId: arn };
        const ref: OperationRef = {
          region,
          stack: stackName,
          token: original?.token ?? cfn.submissionToken ?? operationToken(w.port),
          ...(exact === undefined ? {} : { exact: { owner: exact.owner, stackId: exact.stackId } }),
        };
        const before = await cfn.read(ref).catch(() => null);
        await renewLease(w.port, lease, ref);
        try {
          let replay = false;
          const start = () =>
            startObservedStackOperation(
              () =>
                verifiedWindowCall(
                  w.port,
                  lease,
                  async () => {
                    if (!replay) await beforeSend?.(ref.token);
                    if (original === undefined) await cfn.execute(arn, ref.token);
                    else await cfn.execute(arn, ref.token, original.stackId);
                  },
                  (e) =>
                    e instanceof AwsError &&
                    ["ExecuteChangeSet", "ContinueUpdateRollback"].includes(e.operation) &&
                    e.status === 403,
                  !replay,
                  async () => {
                    if (replay && !(await soleDispatchLease(w.port, lease, ref)))
                      throw new Error("The deployment lease changed before replay.");
                    if (cfn.canDispatch && !(await cfn.canDispatch()))
                      throw new Error("The deployment approval changed before dispatch.");
                  },
                ),
              {
                stackOperation: () => cfn.observeExecute?.(ref) ?? w.port.stackOperation(ref),
                sleep: (ms) => w.port.sleep(ms),
              },
              ref,
              original === undefined || cfn.canDispatch === undefined
                ? { operation: arn.includes(":stack/") ? "ContinueUpdateRollback" : "ExecuteChangeSet" }
                : {
                    operation: "ExecuteChangeSet",
                    authorize() {
                      replay = true;
                      return soleDispatchLease(w.port, lease, ref);
                    },
                  },
            );
          if (rollback === undefined) await start();
          else
            await withWindowDispatch(w.port, lease, start, async () => {
              if (!cfn.canDispatch || !(await cfn.canDispatch())) throw new Error("rollback authority changed");
            });
        } catch (e) {
          // A lost response on a migration may hide an accepted operation. Its token must keep the grant alive.
          const uncertainOriginal =
            original !== undefined &&
            (!(e instanceof AwsError) || e.status >= 500 || e.status < 400 || e.code === "TokenAlreadyExists");
          if (e instanceof CloudFormationOutcomeUnknown) lease.verificationFailure = e.message;
          else if (!uncertainOriginal && !cfn.preserveExecuteMarker?.(e)) lease.markerRefused = true;
          throw e;
        }
        await holdUntilMoving(w, lease, ref, before, cfn);
      },
      async remove(stackName, del) {
        const ref: OperationRef = { region: cfn.regionOf(stackName), stack: stackName, token: operationToken(w.port) };
        await renewLease(w.port, lease, ref);
        try {
          await startObservedStackOperation(
            () =>
              verifiedWindowCall(
                w.port,
                lease,
                () => del(ref.token),
                (e) => e instanceof AwsError && e.operation === "DeleteStack" && e.kind === "denied",
                true,
                async () => {
                  if (cfn.canDispatch && !(await cfn.canDispatch()))
                    throw new Error("The deployment approval changed before deletion.");
                },
              ),
            w.port,
            ref,
          );
        } catch (e) {
          if (e instanceof CloudFormationOutcomeUnknown) lease.verificationFailure = e.message;
          else lease.markerRefused = true;
          throw e;
        }
        // The create that follows needs the name free: the delete is awaited, and a delete that does not complete is
        // the recovery's own refusal, never a plan that goes on to a change set.
        const end = await holdUntilGone(w, lease, ref, cfn);
        if (end !== "gone") {
          throw new RecoveryStepFailed(
            "DeleteStack",
            stackName,
            end === "failed"
              ? `the stack ended DELETE_FAILED instead of DELETE_COMPLETE`
              : `the stack had not reached DELETE_COMPLETE when the wait ended (last read: ${end.last})`,
          );
        }
      },
      async close() {
        if (held) return;
        if (cfn.rollbackOwner === undefined) return closeQuietly(w, lease, false);
        if (lease.verificationFailure) return;
        try {
          if (lease.marker) {
            const status = await w.port.stackStatus(lease.marker);
            if (status === null || inProgress(status)) return;
          }
          await closeWindow(w.port, lease, { settled: true });
        } catch (error) {
          // A close cannot change the send's outcome. The journal retains the marker for maintenance.
          if (!(error instanceof WindowSettling))
            obsLine({ component: "gate" }).warn("install_gate.deploy_window_stale", {
              fn: "applier",
              op: "continue-rollback",
              cause: "close_unverified",
            });
        }
      },
    };
  };
}

/**
 * Holds the lease until the stack reads in progress under the apply's token, or settled otherwise than before the
 * execute, or the lease, the invocation or the poll budget runs out. An unread stack is still held.
 */
async function holdUntilMoving(
  w: GateWindow,
  lease: WindowLease,
  ref: OperationRef,
  before: StackState | null,
  cfn: ApplyCfn,
): Promise<void> {
  const port = lease.journalPort ?? w.port;
  const serial = port.serialWindow !== undefined;
  for (let poll = 0; poll < HOLD_MAX_POLLS; poll++) {
    const now = await cfn.read(ref).then(
      (s) => s,
      () => undefined,
    );
    if (now !== undefined && now !== null) {
      if (inProgress(now.status)) {
        if (!serial && (await port.stackOperation(ref).catch(() => undefined)) === ref.token) return;
      } else if (before === null || now.status !== before.status || now.updated !== before.updated) {
        if (!serial || (await port.stackOperation(ref).catch(() => undefined)) === ref.token) return;
      }
    }
    if (port.now() + HOLD_POLL_MS >= lease.expires * 1000) return;
    if (w.timeLeftMs() < HOLD_SPARE_MS + HOLD_POLL_MS) return;
    if (serial) await renewIfDue(port, lease);
    await port.sleep(HOLD_POLL_MS);
  }
}

/** How a delete ended: the stack is gone (DELETE_COMPLETE), it ended DELETE_FAILED, or the wait ran out. */
type DeleteEnd = "gone" | "failed" | { readonly last: string };

async function holdUntilGone(w: GateWindow, lease: WindowLease, ref: OperationRef, cfn: ApplyCfn): Promise<DeleteEnd> {
  let last = "unread";
  for (let poll = 0; poll < HOLD_MAX_POLLS; poll++) {
    const now = await cfn.read(ref).then(
      (s) => s,
      () => undefined,
    );
    if (now === null || now?.status === "DELETE_COMPLETE") return "gone";
    if (now?.status === "DELETE_FAILED") return "failed";
    if (now !== undefined) last = now.status;
    if (w.port.now() + HOLD_POLL_MS >= lease.expires * 1000) return { last };
    if (w.timeLeftMs() < HOLD_SPARE_MS + HOLD_POLL_MS) return { last };
    await w.port.sleep(HOLD_POLL_MS);
  }
  return { last };
}

/** The bell's and the sweep's close: no lease of their own. Null when the window's state could not be read. */
export async function closeLeftWindow(
  w: GateWindow,
  reportOrphan?: (policies: readonly string[]) => Promise<void>,
): Promise<WindowReport | null> {
  try {
    return await closeWindow(w.port, null, reportOrphan ? { reportOrphan } : {});
  } catch {
    return null;
  }
}

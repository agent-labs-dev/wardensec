import { join } from "node:path";
import { z } from "zod";
import { strandedCertificates } from "../../footprint/stranded-certificate.js";
import { AwsCallError, type AwsCaller, callAllListed, callAllPages } from "../../install/aws-call.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import {
  inProgress,
  MAX_WINDOW_TAGS,
  type MarkedStack,
  type OperationRef,
  openWindow,
  RenewalRefused,
  renewLease,
  settleLeftWindow,
  verifyWindowClose,
  WINDOW_CLOSURE_SETTLEMENT_MS,
  WINDOW_TAG_PREFIX,
  WindowJournalHold,
  type WindowLease,
  type WindowPort,
  windowDeployRoleName,
} from "../../install/deploy-window.js";
import {
  type HeldWait,
  type InWindow,
  inOperationWindow,
  requireSetupStackBudget,
  SETUP_PROPOSAL_ESTIMATE_MS,
  SetupWindowSessionEnded,
  WINDOW_CLOSE_BUDGET_MS,
  WindowCleanupError,
  windowSleep,
} from "../../install/deploy-window-caller.js";
import { interfacesGone } from "../../install/ecs-teardown.js";
import { leftWindowWords } from "../../install/left-window-words.js";
import { memberAuditRegion } from "../../install/regional-audit.js";
import { changedStackResource, deployRoleArn, type StackEvidence } from "../../install/removal-evidence.js";
import { pollRemoval } from "../../install/removal-reconcile.js";
import {
  type RemovalScope,
  removalArn,
  removalOwned,
  removalRegion,
  removalToken,
  retainCertificateRemovalToken,
} from "../../install/removal-target.js";
import type { RetainedOps } from "../../install/retained.js";
import { codeOf, signedClientOf } from "../../install/retained.js";
import {
  absentFailedNamespaces,
  checkFoundationPolicies,
  EdgeProtectionRoleError,
  readRemovalStack,
  readStackEvidence,
  removalCompleted,
  removalResources,
  stackEventAttributed,
} from "../../install/stack-removal.js";
import { withWindowDispatch } from "../../install/window-dispatch.js";
import { GLOBAL_REGION } from "../../model/primitives.js";
import { type Described, firstFailure, STACK_POLLS } from "../a02.js";
import { ApplierShellChangeSet, ApplierShellChangeSets, applierShellInstall } from "../applier-shell.js";
import { JOURNAL_NDJSON, verifyJournal } from "../journal.js";
import {
  awsAnswered,
  checkingProtection,
  EMPTY_ROLLBACK,
  networkInterfaces,
  PARTIAL_ROLLBACK,
  protectionChecked,
  removalOutlastsSession,
  stillWaiting,
  waitingForDelete,
  waitSubject,
} from "../uninstall-words.js";
import {
  answered,
  type CertificateJournalEntry,
  type CertificateReport,
  type CertificatesJournal,
  type KeptCertificate,
  readEdgeCertificate,
  settleCertificate,
} from "./console-certificate.js";
import { type FirewallOwner, verifyEdgeRemoval } from "./edge-firewall.js";
import { unprotectEdgeForRemoval } from "./edge-load-balancer.js";
import { type Protected, params, REMOVAL_ORDER, type Removable } from "./kept.js";
import { withReminder } from "./live.js";
import { stoppedApproval } from "./local-approval.js";
import { retryRemovalIo } from "./names.js";
import { removeRows } from "./retained-rows.js";
import { auditReviewDeletion, ReviewLeft, ReviewPopulated, reviewDeletionChecks } from "./review-removal.js";
import { SLOW_STACKS } from "./session-end.js";
import type { StoppedDeps } from "./stopped.js";
import { leftInPlaceReport, reviewRecords, transientReviewRead } from "./stopped-exceptions.js";
import type { targetsJournal } from "./targets.js";
import { detachSerialFuseForBaseDeletion, serialBase, serialRemovalOrder } from "./window-freeze.js";

// One stack of an install that stopped before genesis, removed with what it kept: protection off, the stack deleted (in
// its deploy window where it runs as that role), then each retained resource no lock holds. A bucket policy that denies
// every delete goes with its stack, so the buckets are emptied after it.

export const shown = (status: string): string => (/^[A-Z_]{1,40}$/.test(status) ? status : "in an unknown status");

/** The caller for a stack's Region: the global watchers live in GLOBAL_REGION, member-audit stacks in their own Region, everything else in the install's. */
export function callerFor(d: StoppedDeps, stack: string): AwsCaller | null {
  const target = removalRegion(stack, d.region);
  if (target === d.region) return d.aws;
  if (stack === STACK_NAMES.hubGlobal) return d.globalAws ?? null;
  return d.regionalAws(target);
}

export interface RemovalFault {
  readonly awsError?: AwsCallError;
  readonly detail: string;
  readonly gone: boolean;
  readonly leftInPlace?: true;
  /** What the deploy window still held when its close could not be verified: for the local record, not the screen. */
  readonly windowHeld?: string;
}

export interface StackRows {
  readonly protect: readonly Protected[];
  readonly removable: readonly Removable[];
}

const orderOf = (r: Removable): number => {
  const i = REMOVAL_ORDER.findIndex((k) => k.endsWith(`/${r.logical}`));
  return i < 0 ? REMOVAL_ORDER.length : i;
};

/**
 * When deleting the console endpoint stack lands in DELETE_FAILED on its untagged certificate alone, CloudFormation
 * accepts RetainResources for Certificate so the stack deletes cleanly. The ARN is the physical id of the stack's own
 * logical id Certificate, read from its resources before that DeleteStack.
 */
async function strandedCertificateOnly(aws: AwsCaller, scope: RemovalScope, id: string): Promise<string | null> {
  const rows = (await removalResources(aws, scope, id)).StackResourceSummaries ?? [];
  const failed = rows.filter((r) => r.ResourceStatus === "DELETE_FAILED");
  if (failed.length !== 1 || failed[0]?.LogicalResourceId !== "Certificate") return null;
  const [cert] = strandedCertificates([
    { type: failed[0].ResourceType, physicalId: failed[0].PhysicalResourceId, status: "DELETE_FAILED" },
  ]);
  return cert ?? null;
}

export async function removeStack(
  d: StoppedDeps,
  ops: RetainedOps,
  last: () => string | null,
  stack: string,
  s: Described,
  rows: StackRows,
  done: Removable[],
  absent: Set<Removable>,
  scope: RemovalScope,
  record: (name: string, id: string) => void,
  approved: StackEvidence | undefined,
  deferred: Removable[],
  authorize?: () => Promise<void>,
  base?: FirewallOwner,
  journal?: ReturnType<typeof targetsJournal>,
  beforeDelete?: () => Promise<void>,
  emptyShell = false,
  retainMissing?: (id: string) => Promise<string[]>,
  certJournal?: CertificatesJournal | null,
  onKeptCertificate?: (arn: string, note: KeptCertificate) => void,
  onClearedCertificate?: (arn: string, removed: boolean) => void,
  inProgressToken?: string,
  batch?: StoppedDeletes,
): Promise<RemovalFault | null> {
  const caller = callerFor(d, stack);
  if (caller === null || s.StackId === undefined)
    return { detail: "the approved stack identity was not read", gone: false };
  const id = s.StackId;
  if (!approved) return { detail: "the approved stack resources could not be read", gone: false };
  const verify = () => verifyStackChildren(caller, scope, stack, id, approved);
  let exactStatus: string;
  try {
    const exact = await readRemovalStack(caller, scope, stack, s.StackId, emptyShell);
    if (exact === null || exact.RoleARN !== s.RoleARN)
      return { detail: "the approved stack role changed", gone: false };
    exactStatus = exact.StackStatus;
    if (exact.StackStatus !== "DELETE_IN_PROGRESS" && exact.StackStatus !== "DELETE_COMPLETE") await verify();
  } catch (error) {
    if (error instanceof ChangedChild || error instanceof EdgeProtectionRoleError)
      return { detail: error.message, gone: false };
    return { detail: "the approved stack identity was not read", gone: false };
  }
  for (const p of rows.protect.filter((r) => r.stack === stack && s.StackStatus !== "DELETE_IN_PROGRESS")) {
    d.print([checkingProtection(p.name)]);
    const off =
      p.kind === "Alb"
        ? await unprotectEdgeForRemoval({
            aws: caller,
            window: d.window,
            scope,
            stackId: id,
            alb: p.name,
            base,
            evidence: approved,
            verify,
            sleep: d.sleep,
          })
        : await ops.protectionOff(p.kind, p.name, d.region);
    if (typeof off === "object") {
      const cause =
        off.failed === "GATE_DEPLOY_WINDOW_REFUSED"
          ? `the deploy window did not open (${off.failed})`
          : (off.detail ?? last() ?? off.failed);
      return {
        gone: false,
        detail: `${p.name}'s deletion protection could not be turned off (${cause})`,
        ...(off.awsError === undefined ? {} : { awsError: off.awsError }),
      };
    }
    d.print([protectionChecked(p.name)]);
  }
  const review: NonNullable<DeleteOptions["review"]> = {};
  const own: DeleteOptions = { batch, journal, beforeDelete, emptyShell, retainMissing, inProgressToken, review };
  const retainCertificate = {
    retainResources: ["Certificate"],
    token: retainCertificateRemovalToken(id, scope.install),
    beforeSubmit: async () => {
      const read = await readEdgeCertificate(caller, scope, id, approved);
      if (!read.ok) throw new Error(read.why);
      if (!certJournal) throw new Error("missing certificate journal");
      certJournal.markPending(read.arn, id);
      retained = read.arn;
    },
  };
  let stuck: string | null;
  // The certificate CloudFormation kept: deleted once the stack is gone, by the checks of deleteRetainedCertificate.
  let retained: string | null = null;
  let retainedByToken = false;
  // A failed read of the stack's failed resources is said, never taken as "nothing to retain".
  const stranded = async (): Promise<{ arn: string | null; why?: string }> => {
    try {
      return { arn: await strandedCertificateOnly(caller, scope, id) };
    } catch (e) {
      return { arn: null, why: answered(e) };
    }
  };
  const first =
    stack === STACK_NAMES.edge && (s.StackStatus === "DELETE_FAILED" || exactStatus === "DELETE_FAILED")
      ? await stranded()
      : { arn: null };
  if (first.why !== undefined)
    d.print([`${stack}'s failed resources could not be read (${first.why}); it is deleted without retaining any.`]);
  if (first.arn !== null) {
    stuck = await deleteStack(d, stack, s, scope, verify, authorize, { ...own, retain: retainCertificate });
    if (stuck === null && retained === null) retainedByToken = true;
  } else {
    stuck = await deleteStack(d, stack, s, scope, verify, authorize, {
      ...own,
      onRetainedCertificate: () => {
        retainedByToken = true;
      },
    });
    if (stuck?.startsWith(`${id} is DELETE_FAILED`) && stack === STACK_NAMES.edge) {
      const again = await stranded();
      if (again.arn !== null) {
        stuck = await deleteStack(d, stack, s, scope, verify, authorize, { ...own, retain: retainCertificate });
        if (stuck === null && retained === null) retainedByToken = true;
      } else if (again.why !== undefined) stuck = `${stuck}; its failed resources could not be read (${again.why})`;
    }
  }
  if (
    stuck?.startsWith(`${id} is DELETE_FAILED`) &&
    s.StackStatus === "ROLLBACK_FAILED" &&
    stack !== STACK_NAMES.edge
  ) {
    // CloudFormation accepts an explicit retained-resource list only after a standard delete has failed.
    stuck = await deleteStack(d, stack, s, scope, verify, authorize, own);
  }
  if (stuck?.startsWith(`${id} is DELETE_FAILED`) && stack === STACK_NAMES.runtime) {
    // Fargate's network interfaces can outlive their tasks and hold the VPC: wait for them (up to 20 minutes), then
    // delete the same approved stack once more before the failure counts.
    d.print([stillWaiting(networkInterfaces(stack))]);
    const left = await withReminder(
      d.print,
      () => networkInterfaces(stack),
      () => interfacesGone({ admin: caller, sleep: d.sleep, now: d.now ?? Date.now }, id, d.region),
    );
    if (left === "gone") stuck = await deleteStack(d, stack, s, scope, verify, authorize, own);
    else
      stuck = `${stuck}; ${left === "remain" ? "network interfaces still stood in its VPC after 20 minutes" : "its VPC's network interfaces could not be read"}`;
  }
  if (stuck !== null)
    return {
      detail: stuck,
      gone: review.gone ?? false,
      leftInPlace: review.left,
      ...(review.awsError === undefined ? {} : { awsError: review.awsError }),
      ...(review.windowHeld === undefined ? {} : { windowHeld: review.windowHeld }),
    };
  if (stack === STACK_NAMES.edge) {
    // Every certificate the journal holds for this stack is settled before the stack counts as removed, whichever
    // DeleteStack ran: CloudFormation may have deleted it, or kept it.
    let owed: Pick<CertificateJournalEntry, "arn" | "stackId" | "deleteSent">[] =
      retained !== null ? [{ arn: retained, stackId: id }] : [];
    const settled = new Set<string>();
    const report: CertificateReport = {
      print: d.print,
      kept: (arn, note) => {
        settled.add(arn);
        onKeptCertificate?.(arn, note);
      },
      cleared: (arn, removed) => {
        settled.add(arn);
        onClearedCertificate?.(arn, removed);
      },
    };
    try {
      const journaled = (certJournal?.read() ?? []).filter((c) => c.stackId === id);
      if (journaled.length > 0) owed = journaled;
      if (owed.length === 0 && retainedByToken) {
        const read = await readEdgeCertificate(caller, scope, id, approved);
        if (!read.ok) {
          onKeptCertificate?.(`${STACK_NAMES.edge}/Certificate`, { why: read.why, unknownArn: scope.region });
          return {
            detail: `the retained Certificate of ${STACK_NAMES.edge} could not be read (${read.why})`,
            gone: false,
          };
        }
        owed = [{ arn: read.arn, stackId: id }];
        certJournal?.markPending(read.arn, id);
      }
      for (const c of owed) await settleCertificate(caller, scope, certJournal, c, report);
    } catch {
      for (const c of owed.filter((c) => !settled.has(c.arn)))
        onKeptCertificate?.(c.arn, { why: "its deletion has not run yet", pending: true });
      return {
        detail: `${id}: deletion completed but its certificate journal could not be read or written`,
        gone: true,
      };
    }
  }
  try {
    if (stack === STACK_NAMES.edge || stack === SIGN_IN_STACK || stack === STACK_NAMES.base) {
      if (!approved) throw new Error("EdgeRemovalIdentity");
      await verifyEdgeRemoval(caller, scope, stack, { id, evidence: approved }, base);
    }
    record(stack, s.StackId);
  } catch {
    return { detail: `${s.StackId}: deletion completed but its receipt could not be written`, gone: true };
  }
  const owed = rows.removable.filter((r) => (r.after ?? r.stack) === stack);
  const failure = await removeRows(
    d,
    ops,
    last,
    owed.sort((a, b) => orderOf(a) - orderOf(b)),
    done,
    absent,
    scope.install,
    deferred,
    stack,
  );
  return failure === null ? null : { gone: true, detail: failure };
}

export class ChangedChild extends Error {}

export async function verifyStackChildren(
  caller: AwsCaller,
  scope: RemovalScope,
  stack: string,
  id: string,
  approved: StackEvidence | undefined,
) {
  if (!approved) throw new Error(`The approved resources of ${stack} could not be read.`);
  const changed = changedStackResource(approved, await readStackEvidence(caller, scope, stack, id));
  if (changed !== undefined) throw new ChangedChild(`Resource ${changed} changed since approval.`);
}

/** Window markers must bind an approved stack identity to this removal and one of its deletion tokens. */
function ownMarker(scope: RemovalScope, journal: DeleteOptions["journal"]): (m: MarkedStack) => boolean {
  return (m) => {
    if (m.exact === undefined || m.exact.owner !== scope.install || m.token === null) return false;
    const id = m.exact.stackId;
    if (journal?.read()?.[m.stack] !== id) return false;
    return (
      m.token === removalToken(id, scope.install) ||
      (m.stack === STACK_NAMES.edge && m.token === retainCertificateRemovalToken(id, scope.install)) ||
      (/^wardensec-remove-[0-9a-f]{24}$/.test(m.token) && journal.submitted(m.stack, id, m.token))
    );
  };
}

/** The stopped-removal administrator reads proposals by the exact approved stack ARN. */
export async function listReviewProposals(
  aws: AwsCaller,
  stack: string,
  id: string,
  region: string,
  sleep: StoppedDeps["sleep"],
) {
  try {
    const answer = await retryRemovalIo(
      sleep,
      () =>
        callAllListed(
          aws,
          "cloudformation",
          "ListChangeSets",
          { StackName: id },
          z.object({
            Summaries: z
              .array(
                z.object({
                  ChangeSetId: z.string(),
                  StackId: z.literal(id),
                  ExecutionStatus: z.string(),
                }),
              )
              .optional(),
          }),
          "Summaries",
          { region, singleAttempt: true },
        ),
      transientReviewRead,
    );
    return answer.Summaries ?? [];
  } catch (cause) {
    throw new ReviewLeft(`${stack} in ${region}: ListChangeSets could not be read (${codeOf(cause)}).`);
  }
}

/** A bare regional record can only borrow ownership from a complete set of its own, unexecuted proposals. */
export async function regionalProposalIds(aws: AwsCaller, scope: RemovalScope, stack: string, id: string) {
  const region = memberAuditRegion(stack);
  if (!region || !removalArn(id, stack, scope)) throw new Error("The regional record identity changed.");
  const rows = await callAllPages(
    aws,
    "cloudformation",
    "ListChangeSets",
    { StackName: id },
    z.object({
      Summaries: z.array(z.object({ StackId: z.literal(id), ChangeSetId: z.string(), ExecutionStatus: z.string() })),
    }),
    { region },
  );
  const proved = new Set<string>();
  const prefix = `arn:${scope.partition}:cloudformation:${region}:${scope.account}:changeSet/`;
  const unexecuted = (status: string) => status === "AVAILABLE" || status === "UNAVAILABLE";
  for (const { Summaries } of rows)
    for (const row of Summaries) {
      const arn = row.ChangeSetId;
      if (
        !arn.startsWith(prefix) ||
        !/^[A-Za-z][A-Za-z0-9-]*\/[A-Za-z0-9-]+$/.test(arn.slice(prefix.length)) ||
        !unexecuted(row.ExecutionStatus) ||
        proved.has(arn)
      )
        return null;
      const pages = await callAllPages(
        aws,
        "cloudformation",
        "DescribeChangeSet",
        { ChangeSetName: arn },
        z.object({
          StackId: z.literal(id),
          ChangeSetId: z.literal(arn),
          ExecutionStatus: z.string(),
          Tags: z.array(z.object({ Key: z.string(), Value: z.string() })).optional(),
          Parameters: z.array(z.object({ ParameterKey: z.string(), ParameterValue: z.string().optional() })).optional(),
        }),
        { region },
      );
      for (const page of pages) {
        const tags = page.Tags?.filter((t) => t.Key === "wardensec:install").map((t) => t.Value) ?? [];
        const params =
          page.Parameters?.filter((p) => p.ParameterKey === "InstallId").map((p) => p.ParameterValue ?? "") ?? [];
        if (!unexecuted(page.ExecutionStatus) || tags.length !== 1 || !removalOwned(scope, params, tags)) return null;
      }
      proved.add(arn);
    }
  return proved;
}

/** The preview alone can use proposal evidence. A later delete must establish its own authority. */
export async function previewStack(aws: AwsCaller, scope: RemovalScope, name: string, pinned?: string) {
  const region = memberAuditRegion(name);
  if (!region) return readRemovalStack(aws, scope, name, pinned);
  let answer: { Stacks: { StackId: string; StackStatus: string }[] };
  try {
    answer = await aws.call(
      "cloudformation",
      "DescribeStacks",
      { StackName: pinned ?? name },
      z.object({
        Stacks: z
          .array(z.object({ StackId: z.string(), StackName: z.literal(name), StackStatus: z.string() }))
          .length(1),
        NextToken: z.never().optional(),
      }),
      { region },
    );
  } catch (error) {
    if (
      !pinned &&
      error instanceof AwsCallError &&
      error.code === "ValidationError" &&
      error.detail === "Stack does not exist"
    )
      return null;
    throw error;
  }
  const row = answer.Stacks[0];
  if (!row || !removalArn(row.StackId, name, scope) || (pinned && pinned !== row.StackId))
    throw new Error("The regional stack identity changed.");
  const id = row.StackId;
  if (row.StackStatus !== "REVIEW_IN_PROGRESS") return readRemovalStack(aws, scope, name, id);
  const exact = await readRemovalStack(aws, scope, name, id, true);
  if (!exact || exact.StackStatus !== row.StackStatus) throw new Error("The regional stack left review.");
  if (
    !exact.Tags?.some((t) => t.Key === "wardensec:install") &&
    !exact.Parameters?.some((p) => p.ParameterKey === "InstallId") &&
    !(await regionalProposalIds(aws, scope, name, id))?.size
  )
    throw new Error("The regional proposals do not prove ownership.");
  await callAllPages(
    aws,
    "cloudformation",
    "ListStackResources",
    { StackName: id },
    z.object({ StackResourceSummaries: z.array(z.unknown()).length(0) }),
    { region },
  );
  const last = await readRemovalStack(aws, scope, name, id, true);
  if (last?.StackStatus !== row.StackStatus || last.RoleARN !== exact.RoleARN)
    throw new Error("The regional stack is no longer an empty review record.");
  return last;
}

/** A stopped run can hand off only a settled operation. Keep the administrator's verified close and never
 * replay an ambiguous delete. A running or unconfirmed operation keeps its exact marker for recovery. */
export class StoppedDeletes {
  private lease: WindowLease | null = null;
  private parked = false;
  // Only between a confirmed gate deletion and the store update. The administrator deletes the applier
  // without any deploy grants attached. The same verified execution alone can reopen this lease.
  async park(): Promise<void> {
    const lease = this.lease;
    const serial = lease?.journalPort?.serialWindow;
    if (!lease || !serial || this.parked) throw new Error("The release handoff requires a live serial window.");
    await renewLease(this.port, lease);
    await serial.park(lease);
    this.parked = true;
  }
  private async requireBudget(operationMs?: number): Promise<void> {
    try {
      requireSetupStackBudget(WINDOW_CLOSE_BUDGET_MS, operationMs);
    } catch (error) {
      if (!(error instanceof SetupWindowSessionEnded) || !this.lease) throw error;
      const failure = await this.finish();
      if (failure) throw new WindowCleanupError(failure, windowDeployRoleName(this.port), error);
      throw new SetupWindowSessionEnded(error.neededMs, "The deploy window is closed.");
    }
  }
  async proposal<T>(create: () => Promise<T>): Promise<InWindow<T>> {
    await this.requireBudget(SETUP_PROPOSAL_ESTIMATE_MS);
    if (this.parked) {
      const lease = this.lease;
      const serial = lease?.journalPort?.serialWindow;
      if (!lease || !serial) throw new Error("The parked deployment window is unreadable.");
      await serial.reopen(lease);
      this.parked = false;
    }
    if (!this.lease) {
      const opened = await openWindow(this.port, "admin", null, true, true);
      if (!opened.ok) return opened;
      this.lease = opened.lease;
      this.lease.held = true;
    }
    return { ok: true, value: await withWindowDispatch(this.port, this.lease, create) };
  }
  constructor(private readonly port: WindowPort) {}
  async finish(): Promise<string | null> {
    const lease = this.lease;
    this.lease = null;
    this.parked = false;
    if (!lease) return null;
    return await verifyWindowClose(this.port, lease, true).catch(
      () => "The deploy window close could not be verified.",
    );
  }
  async run<T>(
    ref: OperationRef,
    start: () => Promise<void>,
    wait: HeldWait<T>,
    sleep: StoppedDeps["sleep"],
  ): Promise<InWindow<T>> {
    await this.requireBudget();
    if (this.lease) {
      const port = this.lease.journalPort ?? this.port;
      const tags = await port.roleTags();
      try {
        if (Object.keys(tags).filter((k) => k.startsWith(WINDOW_TAG_PREFIX)).length >= MAX_WINDOW_TAGS)
          throw new RenewalRefused("cap", "The deploy window has no space for another operation marker.");
        await renewLease(this.port, this.lease, ref);
      } catch (error) {
        // Only the handoff limit ends a settled segment. Lost ownership or expiry must still stop the run.
        if (!(error instanceof RenewalRefused) || error.reason !== "cap") throw error;
        const failure = await this.finish();
        if (failure) throw new WindowCleanupError(failure, windowDeployRoleName(this.port));
        await this.requireBudget();
      }
    }
    if (!this.lease) {
      const result = await openWindow(this.port, "admin", ref, true);
      if (!result.ok) return result;
      this.lease = result.lease;
      this.lease.held = true;
    }
    for (let attempt = 0; ; attempt++) {
      const lease = this.lease;
      if (!lease) throw new Error("The held deploy window was lost before its operation could run.");
      let settled = false;
      let started = false;
      try {
        const out = await withWindowDispatch(this.port, lease, async () => {
          await start();
          started = true;
          return wait(windowSleep(this.port, lease, sleep));
        });
        settled = out.settled;
        if (!settled) throw new Error("The stack operation is unconfirmed.");
        await (lease.journalPort ?? this.port).serialWindow?.terminal();
        // A retry would replace the latest root event the close needs for this marker.
        if (out.value === "DELETE_FAILED") {
          const failure = await this.finish();
          if (failure) throw new WindowCleanupError(failure, windowDeployRoleName(this.port));
        }
        return { ok: true, value: out.value };
      } catch (error) {
        // A hold that refused this operation before its stack write was dispatched (the remaining window
        // cannot fit it, or its marker does not bind) ends this window segment, not the operation: close
        // the window, open a fresh one, and submit the operation once more there. Retry needs affirmative
        // pre-dispatch evidence, never just the callback's failure: the stack must show no operation at
        // all (no operation token read back) and nothing in progress. A previous operation's token is
        // not that evidence: after a dispatch's acknowledgement its token can still read as the older
        // one, so assuming a pre-transport refusal there would send the delete a second time.
        let neverDispatched = false;
        if (!started && attempt === 0) {
          try {
            const raw = lease.journalPort ?? this.port;
            const [status, operation] = await Promise.all([raw.stackStatus(ref), raw.stackOperation(ref)]);
            neverDispatched = !(status !== null && inProgress(status)) && operation === null;
          } catch {
            neverDispatched = false;
          }
        }
        if (
          attempt === 0 &&
          neverDispatched &&
          (error instanceof WindowJournalHold || (error instanceof RenewalRefused && error.reason === "cap"))
        ) {
          const failure = await this.finish();
          if (failure) throw new WindowCleanupError(failure, windowDeployRoleName(this.port));
          await this.requireBudget();
          const reopened = await openWindow(this.port, "admin", ref, true);
          if (!reopened.ok) return reopened;
          this.lease = reopened.lease;
          this.lease.held = true;
          continue;
        }
        if (
          !settled &&
          !(
            !started &&
            error instanceof AwsCallError &&
            error.attempts === 1 &&
            (error.httpStatus === 403 ||
              error.deniedAction !== null ||
              error.deniedBy !== null ||
              /AccessDenied|Unauthorized/.test(error.code))
          )
        ) {
          this.lease = null;
          if (error instanceof SetupWindowSessionEnded) throw error;
          throw new WindowCleanupError(
            "the operation may still be running, so its lease and marker were retained",
            windowDeployRoleName(this.port),
            error,
          );
        }
        throw error;
      }
    }
  }
}

interface DeleteOptions {
  readonly batch?: StoppedDeletes;
  readonly journal?: ReturnType<typeof targetsJournal> | undefined;
  readonly beforeDelete?: (() => Promise<void>) | undefined;
  readonly emptyShell?: boolean;
  readonly review?: { left?: true; gone?: true; awsError?: AwsCallError; windowHeld?: string };
  readonly inProgressToken?: string | undefined;
  readonly retainMissing?: ((id: string) => Promise<string[]>) | undefined;
  readonly retain?: {
    readonly retainResources: readonly string[];
    readonly token: string;
    readonly beforeSubmit?: () => Promise<void>;
  };
  readonly onRetainedCertificate?: () => void;
}

async function deleteStack(
  d: StoppedDeps,
  stack: string,
  s: Described,
  scope: RemovalScope,
  verify: () => Promise<void>,
  authorize?: () => Promise<void>,
  opts: DeleteOptions = {},
): Promise<string | null> {
  const aws = callerFor(d, stack);
  const id = s.StackId;
  if (aws === null || id === undefined) return "the approved stack identity was not read";
  const { journal, beforeDelete, emptyShell = false, retainMissing, retain, onRetainedCertificate } = opts;
  let token = retain?.token ?? journal?.activeAttempt(stack, id) ?? removalToken(id, scope.install);
  const region = removalRegion(stack, scope.region);
  let status = "";
  let retryingFailure = false;
  let reviewSubmitted = false;
  const reviewOutcome = async () => {
    if (!reviewSubmitted) return null;
    reviewSubmitted = false;
    const fault = await auditReviewDeletion(aws, scope, stack, id, token, d.sleep, d.recoveringSession);
    if (fault === null) return null;
    if (opts.review && status === "DELETE_COMPLETE") opts.review.gone = true;
    try {
      journal?.recordReviewAudit(stack, id, fault);
      return fault.detail;
    } catch {
      return `${fault.detail} The deletion outcome could not be recorded.`;
    }
  };
  const wait = (sleep: (ms: number) => Promise<void>) =>
    withReminder(
      d.print,
      () => waitSubject(stack, shown(status)),
      async () => {
        for (let poll = 0; poll < STACK_POLLS; poll++) {
          const exact = await readRemovalStack(aws, scope, stack, id, emptyShell);
          status = exact?.StackStatus ?? "";
          if (stack === RELEASE_STACK && inProgress(status) && exact?.RoleARN !== deployRoleArn(scope))
            throw new ChangedChild("The release stack does not use the exact Wardensec-Deploy role.");
          // Acknowledgement can precede the first event. Never close on the previous
          // delete's failure or issue a second request while this one is unaccounted for.
          if (
            retryingFailure &&
            status === "DELETE_FAILED" &&
            !(await stackEventAttributed(aws, scope, stack, id, token, status, undefined, undefined, { latest: true }))
          ) {
            if (poll >= 4) {
              status = "REMOVAL_UNATTRIBUTED";
              break;
            }
          } else if (!inProgress(status)) break;
          await sleep(d.pollMs ?? 5000);
        }
        if (status === "DELETE_COMPLETE" && !(await removalCompleted(aws, scope, stack, id, token))) {
          if (
            retain === undefined &&
            stack === STACK_NAMES.edge &&
            (await removalCompleted(aws, scope, stack, id, retainCertificateRemovalToken(id, scope.install)))
          )
            onRetainedCertificate?.();
          else status = "REMOVAL_UNATTRIBUTED";
        }
        return { value: status, settled: status === "DELETE_COMPLETE" || status === "DELETE_FAILED" };
      },
    );
  try {
    const pollMs = d.pollMs ?? 5000;
    const current = await pollRemoval({
      now: d.now ?? Date.now,
      sleep: d.sleep,
      waitMs: STACK_POLLS * pollMs,
      intervalMs: pollMs,
      observe: async () => {
        const live = await readRemovalStack(aws, scope, stack, id, emptyShell);
        if (
          live &&
          live.RoleARN === s.RoleARN &&
          inProgress(live.StackStatus) &&
          live.StackStatus !== "DELETE_IN_PROGRESS"
        )
          return undefined;
        return live;
      },
    });
    if (current === undefined) return `${id}: another operation is still in progress`;
    if (current === null || current.RoleARN !== s.RoleARN) return "the approved stack role changed";
    if (emptyShell && s.StackStatus === "REVIEW_IN_PROGRESS" && current.StackStatus !== s.StackStatus)
      return "the approved empty stack record changed";
    if (emptyShell && ["DELETE_COMPLETE", "DELETE_IN_PROGRESS", "DELETE_FAILED"].includes(current.StackStatus))
      reviewSubmitted = true;
    if (emptyShell && current.StackStatus === "DELETE_FAILED")
      return (await reviewOutcome()) ?? "the approved empty stack record failed deletion and is no longer in review";
    if (
      stack === RELEASE_STACK &&
      current.RoleARN !== deployRoleArn(scope) &&
      !(emptyShell && current.RoleARN === undefined)
    )
      return "the release stack does not use the exact Wardensec-Deploy role";
    retryingFailure = current.StackStatus === "DELETE_FAILED";
    if (retryingFailure && journal) {
      // A retaining delete has a distinct first token. After its own terminal failure
      // remember each successor before sending, so a lost reply reuses the same attempt.
      if (retain && journal.submitted(stack, id, removalToken(id, scope.install, token)))
        token = journal.activeAttempt(stack, id);
      if (
        await stackEventAttributed(aws, scope, stack, id, token, "DELETE_FAILED", undefined, undefined, {
          latest: true,
        })
      )
        token = journal.activeAttempt(stack, id, removalToken(id, scope.install, token));
    }
    const pending = current.StackStatus === "DELETE_IN_PROGRESS";
    const start = async () => {
      // A resumed delete only needs its marker and wait. Never submit it a second time.
      if (pending) return;
      const exact = await readRemovalStack(aws, scope, stack, id, emptyShell);
      if (exact === null || exact.RoleARN !== s.RoleARN || exact.StackStatus !== current.StackStatus)
        throw new Error("the approved stack changed");
      await authorize?.();
      if (exact.EnableTerminationProtection === true) {
        await aws.call(
          "cloudformation",
          "UpdateTerminationProtection",
          { StackName: id, EnableTerminationProtection: false },
          z.object({ StackId: z.literal(id) }),
          { region },
        );
      }
      await authorize?.();
      await verify();
      if (stack === BOUNDARIES_STACK)
        await checkFoundationPolicies(
          aws,
          signedClientOf({ credentials: d.credentials, ...(d.transport ? { transport: d.transport } : {}) }),
          scope,
          id,
        );
      const retained =
        exact.StackStatus === "DELETE_FAILED"
          ? await absentFailedNamespaces(aws, scope, id, signedClientOf(d)).catch((error: unknown) => {
              throw new ChangedChild(
                error instanceof Error ? error.message : "The failed namespace could not be verified.",
              );
            })
          : [];
      if (exact.StackStatus === "DELETE_FAILED" && retainMissing) retained.push(...(await retainMissing(id)));
      for (const r of retain?.retainResources ?? []) if (!retained.includes(r)) retained.push(r);
      await beforeDelete?.();
      await retain?.beforeSubmit?.();
      if (emptyShell && exact.StackStatus === "REVIEW_IN_PROGRESS") {
        journal?.submit(stack, id, token);
        const checks = reviewDeletionChecks(aws, scope, stack, id, exact.RoleARN, d.sleep, () =>
          listReviewProposals(aws, stack, id, region, d.sleep),
        );
        // Repeat proposal-based ownership at the last safe point before deleting a change set.
        let proved: ReadonlySet<string> | null = null;
        if (stack === APPLIER_STACK) proved = await applierProposalsNow(aws, stack, region, id, scope.install);
        else if (
          memberAuditRegion(stack) &&
          !exact.Tags?.some((t) => t.Key === "wardensec:install") &&
          !exact.Parameters?.some((p) => p.ParameterKey === "InstallId")
        ) {
          proved = await regionalProposalIds(aws, scope, stack, id).catch(() => null);
          if (proved === null)
            throw new ReviewLeft(`${stack} in ${region}: ownership of its proposals could not be verified.`);
        }
        const current = await checks.proposals();
        if (proved !== null && current.some((proposal) => !proved.has(proposal)))
          throw new ReviewLeft(`${stack} in ${region}: a proposal on it is not proved this install's.`);
        for (const proposal of current) {
          try {
            await aws.call(
              "cloudformation",
              "DeleteChangeSet",
              { ChangeSetName: proposal, StackName: id },
              z.unknown(),
              { region, singleAttempt: true },
            );
          } catch (cause) {
            const code = codeOf(cause);
            if (code === "ChangeSetNotFound" || code === "ChangeSetNotFoundException") continue;
            if (!["AccessDenied", "AccessDeniedException", "UnauthorizedOperation"].includes(code))
              await checks.proposals();
            throw new ReviewLeft(`${stack} in ${region}: DeleteChangeSet did not remove ${proposal} (${code}).`);
          }
        }
        await checks.assertEmpty();
        reviewSubmitted = true;
      }
      if (stack === STACK_NAMES.base) {
        const baseParameters = Object.fromEntries(
          (exact.Parameters ?? []).map(({ ParameterKey, ParameterValue }) => [
            ParameterKey ?? "",
            ParameterValue ?? "",
          ]),
        );
        if (baseParameters.DeployJournalVersion) {
          const targets = journal?.read();
          const version =
            d.names && targets
              ? stoppedApproval(d.names.files, d.names.dir, scope, targets).read()?.frozen_version
              : undefined;
          if (!d.names || !version)
            throw new ChangedChild("The serial deploy role's original removal freeze could not be verified.");
          await detachSerialFuseForBaseDeletion({
            aws,
            scope,
            stackId: id,
            baseParameters,
            local: d.names,
            run: "stopped",
            frozenVersion: version,
          });
        }
      }
      await aws.call(
        "cloudformation",
        "DeleteStack",
        {
          StackName: id,
          ClientRequestToken: token,
          ...(stack === RELEASE_STACK ? { RoleARN: deployRoleArn(scope) } : {}),
          ...(retained.length ? { RetainResources: retained } : {}),
        },
        z.unknown(),
        { region, singleAttempt: true },
      );
    };
    d.print([waitingForDelete(stack)]);
    if (
      current.StackStatus === "DELETE_COMPLETE" ||
      (current.StackStatus === "DELETE_IN_PROGRESS" && current.RoleARN === undefined && stack !== RELEASE_STACK)
    ) {
      status = (await wait(d.sleep)).value;
    } else if (current.RoleARN !== undefined || stack === RELEASE_STACK) {
      const ref = {
        region,
        stack,
        token: pending ? (opts.inProgressToken ?? token) : token,
        exact: { stackId: id, owner: scope.install },
      };
      const open = () =>
        opts.batch
          ? opts.batch.run(ref, start, wait, d.sleep)
          : inOperationWindow(d.window, ref, start, wait, d.sleep, "verify-cleanup", { reconcile: false });
      let ran = await open();
      if (!ran.ok && ran.code === "GATE_DEPLOY_WINDOW_BUSY") {
        // A window an earlier step of this same removal left open (its close failed or its run ended inside it) is
        // closed, then the window is asked for once more; anything that is not provably this removal's stays.
        const own = ownMarker(scope, journal);
        let left = await settleLeftWindow(d.window, own, false).catch(() => null);
        if (left?.state === "own" && left.stacks.length > 0 && left.stacks.every(own))
          left = await settleLeftWindow(d.window, own, true, false, { requireMarker: true }).catch(() => null);
        if (left?.state === "settled" || left?.state === "clear") ran = await open();
        else if (left !== null && left.state !== "own") {
          const words = leftWindowWords(left, "earlier", windowDeployRoleName(d.window));
          if (words !== null) return `the deploy window did not open (${ran.code}): ${words}`;
        }
      }
      if (!ran.ok) return `the deploy window did not open (${ran.code})`;
      status = ran.value;
    } else {
      await start();
      status = (await wait(d.sleep)).value;
    }
    const fault = await reviewOutcome();
    if (fault !== null || status === "DELETE_COMPLETE") return fault;
    const first = await firstFailure(aws, id, token);
    return `${id} is ${shown(status)}${first === null ? "" : `; the first failure: ${first}`}`;
  } catch (e) {
    if (e instanceof SetupWindowSessionEnded) throw e;
    const unclosed = e instanceof WindowCleanupError;
    if (unclosed && e.value === "DELETE_COMPLETE") {
      // The window hands back what wait() returned, and wait() says DELETE_COMPLETE only for this delete's own
      // completion event: the stack is gone whatever became of the close, and the fault says so.
      status = "DELETE_COMPLETE";
      if (opts.review) opts.review.gone = true;
    }
    // What the window still held is carried beside the reason, never in it. The removal's stop puts it in the local
    // record and adds the one sentence the screen says about it, whichever reason is returned below.
    if (unclosed && opts.review) opts.review.windowHeld = e.cleanup;
    // What stopped the operation itself. A close that failed is the WindowCleanupError, and it carries the operation's
    // own error as its cause, so the close's failed call is never taken for the operation's.
    const reason = unclosed ? e.cause : e;
    // A call AWS refused keeps its service, call and code for the screen whatever else is found: the check of an empty
    // record's events is said beside it, never in its place.
    if (reason instanceof AwsCallError && opts.review) opts.review.awsError = reason;
    const fault = await reviewOutcome();
    if (fault !== null) return fault;
    if (e instanceof ReviewLeft) {
      if (opts.review) opts.review.left = true;
      return e.message;
    }
    // A last review that stopped inside the window says why the record stayed.
    if (reason instanceof ReviewPopulated || reason instanceof ReviewLeft) return reason.message;
    if (reason instanceof ChangedChild) return reason.message;
    if (reason instanceof AwsCallError) return `${id}: ${awsAnswered(reason)}`;
    if (unclosed) return e.value === "DELETE_COMPLETE" ? `${stack} was deleted.` : "";
    return `${id}: the approved stack or its deletion evidence could not be verified`;
  }
}

/**
 * An empty applier record's proposals, read in the removal session (every page of each read): `empty` when the whole
 * listing names none, `proved` with the install every one of them names (../applier-shell.ts) and their ids, or
 * `unproved`. A failed read throws.
 */
export async function removalApplierProposals(
  aws: AwsCaller,
  stackId: string,
): Promise<{ state: "empty" | "unproved" } | { state: "proved"; install: string; ids: ReadonlySet<string> }> {
  const listed = (
    await callAllPages(aws, "cloudformation", "ListChangeSets", { StackName: stackId }, ApplierShellChangeSets)
  ).flatMap((page) => page.Summaries ?? []);
  if (listed.length === 0) return { state: "empty" };
  const described = new Map<string, z.infer<typeof ApplierShellChangeSet>[]>();
  for (const { ChangeSetId } of listed) {
    if (ChangeSetId === undefined) return { state: "unproved" };
    const pages = await callAllPages(
      aws,
      "cloudformation",
      "DescribeChangeSet",
      { ChangeSetName: ChangeSetId },
      ApplierShellChangeSet,
    );
    described.set(ChangeSetId, pages);
  }
  const install = applierShellInstall(stackId, listed, described);
  return install === null ? { state: "unproved" } : { state: "proved", install, ids: new Set(described.keys()) };
}

/** The applier record's current proposals, each proved this install's; none when a complete listing is empty. */
async function applierProposalsNow(
  aws: AwsCaller,
  stack: string,
  region: string,
  stackId: string,
  install: string,
): Promise<ReadonlySet<string>> {
  let read: Awaited<ReturnType<typeof removalApplierProposals>>;
  try {
    read = await removalApplierProposals(aws, stackId);
  } catch (cause) {
    throw new ReviewLeft(`${stack} in ${region}: its proposals could not be read (${codeOf(cause)}).`);
  }
  if (read.state === "empty") return new Set();
  if (read.state === "proved" && read.install === install) return read.ids;
  throw new ReviewLeft(`${stack} in ${region}: a proposal on it is not proved this install's.`);
}

export function stoppedReviews(
  d: StoppedDeps,
  scope: RemovalScope | null,
  found: ReadonlyMap<string, Described>,
  identities: Map<string, string | null>,
  named: (name: string) => string,
) {
  // One global stack per account: when it is not this install's the person removes it, and the words say where it is.
  const leftGlobal = (left: readonly string[]): string[] =>
    left.includes(STACK_NAMES.hubGlobal)
      ? [
          `${STACK_NAMES.hubGlobal} in ${GLOBAL_REGION} was left for review because its ownership did not match this install.`,
        ]
      : [];
  const reviewShells = new Set<string>();
  const unownedShells = new Map<string, string>();
  const left = leftInPlaceReport(d.names);
  const shellNotes: string[] = [];
  const shellNote = (id: string) =>
    `${id} was left because its empty record or ownership could not be verified. After verifying it, remove the record with aws cloudformation delete-stack --stack-name ${id} --region ${id.split(":")[3]}.`;
  if (!scope) {
    for (const [name, row] of found) {
      if (
        row.StackStatus === "REVIEW_IN_PROGRESS" &&
        removalArn(row.StackId, name, {
          install: "",
          account: d.account,
          region: d.region,
          partition: d.partition ?? "aws",
        })
      )
        shellNotes.push(shellNote(row.StackId));
    }
  }
  const creationJournal =
    scope && d.names ? verifyJournal(d.names.files.read(join(d.names.dir, JOURNAL_NDJSON)) ?? "") : null;
  const reviewRecord = reviewRecords(d, scope, creationJournal);
  const checkReviewRecord = async (name: string, row: Described, scope: RemovalScope) => {
    const caller = callerFor(d, name);
    let result = await reviewRecord(name, row, scope, named(name), caller);
    if (
      result.state === "foreign" &&
      caller &&
      memberAuditRegion(name) &&
      row.StackStatus === "REVIEW_IN_PROGRESS" &&
      !row.Tags?.some((t) => t.Key === "wardensec:install") &&
      !row.Parameters?.some((p) => p.ParameterKey === "InstallId") &&
      (row.RoleARN === undefined || row.RoleARN === deployRoleArn(scope))
    ) {
      const ids = await regionalProposalIds(caller, scope, name, result.id).catch(() => null);
      if (ids?.size) result = { state: "owned", id: result.id };
    }
    if (result.state === "fault") return result.detail;
    if (result.state === "foreign") {
      unownedShells.set(name, result.id);
      left.remember({ category: "stack", stack: name, id: result.id });
    } else if (result.state === "owned") {
      reviewShells.add(result.id);
      if (row.StackStatus === "REVIEW_IN_PROGRESS") identities.set(`review-shell:${result.id}`, scope.install);
    }
    return null;
  };
  return { leftGlobal, reviewShells, unownedShells, left, shellNotes, checkReviewRecord };
}

// Disclose the same segments we execute. The update must close before delete: the close verifies the
// latest event token for each stack. A parked lease keeps its markers but no grants during applier removal.
export function stoppedWindows(
  found: ReadonlyMap<string, Described>,
  scope: RemovalScope,
  review: ReadonlySet<string>,
  deleting: ReadonlyMap<string, string>,
  protect: readonly Protected[],
) {
  const sequence = [...serialRemovalOrder(found)];
  const eligible = (entry: (typeof sequence)[number] | undefined) => {
    if (!entry) return false;
    const [name, row] = entry;
    return (
      row.RoleARN === deployRoleArn(scope) &&
      !review.has(row.StackId ?? "") &&
      !deleting.has(name) &&
      name !== RELEASE_STACK &&
      row.StackStatus !== "DELETE_FAILED"
    );
  };
  const store = found.get(RELEASE_STACK);
  const index = sequence.findIndex(([name]) => name === RELEASE_STACK);
  const park =
    scope.deployRoleSuffix === "V2" &&
    found.has(RELEASE_FOUNDATION_STACK) &&
    sequence[index - 1]?.[0] === APPLIER_STACK &&
    sequence[index - 1]?.[1].RoleARN === undefined &&
    sequence[index - 2]?.[0] === STACK_NAMES.gate &&
    eligible(sequence[index - 2]) &&
    store?.StackStatus === "CREATE_COMPLETE" &&
    store.RoleARN === deployRoleArn(scope) &&
    params(store).Retiring === "no";
  return sequence.map(([stack, described], i) => {
    const together = eligible(sequence[i]);
    const next = sequence[i + 1];
    const handoff =
      park && i === index - 2
        ? "park"
        : park && i === index - 1
          ? "parked"
          : together && eligible(next) && !protect.some((p) => p.stack === next?.[0] && p.kind === "Alb")
            ? "continue"
            : "close";
    return { stack, described, together, handoff };
  });
}
export const stoppedEstimate = (
  found: ReadonlyMap<string, Described>,
  scope: RemovalScope,
  steps: ReturnType<typeof stoppedWindows>,
): string => stoppedEstimateOf(found, scope, steps).line;
/**
 * The last lines before the approval question: the Estimate, and one sentence more when the session ends before the
 * estimate does. It refuses nothing.
 */
export function stoppedEstimateLines(
  found: ReadonlyMap<string, Described>,
  scope: RemovalScope,
  steps: ReturnType<typeof stoppedWindows>,
  now: number,
  sessionEnds: number | undefined,
  continuing: boolean,
): string[] {
  const { minutes, line } = stoppedEstimateOf(found, scope, steps);
  const usualMs = minutes * 60_000;
  const leftMs = sessionEnds === undefined ? 0 : sessionEnds - now;
  if (sessionEnds === undefined || leftMs <= 0 || leftMs >= usualMs) return [line];
  return [
    line,
    removalOutlastsSession({ usualMs, leftMs, endsAt: sessionEnds, defend: false, continuing, signed: false }),
  ];
}
function stoppedEstimateOf(
  found: ReadonlyMap<string, Described>,
  scope: RemovalScope,
  steps: ReturnType<typeof stoppedWindows>,
): { readonly minutes: number; readonly line: string } {
  // Sum before rounding. Ordinary stack deletes took about 40 seconds each in the removal replay.
  const duration = [...found.keys()].reduce((total, name) => {
    const network = name === STACK_NAMES.edge || name === STACK_NAMES.runtime;
    return total + (SLOW_STACKS[name] ?? (network ? 4 * 60_000 : 40_000));
  }, 60_000);
  if (scope.deployRoleSuffix === "V2") {
    let windows = 0;
    for (const { stack, described, handoff } of steps) {
      if (stack === RELEASE_STACK) {
        if (params(described).Retiring !== "yes" && described.StackStatus !== "DELETE_IN_PROGRESS") windows++;
        windows++;
      } else if (described.RoleARN === deployRoleArn(scope) && handoff === "close") windows++;
    }
    const settlement = (windows * WINDOW_CLOSURE_SETTLEMENT_MS) / 60000;
    const drain = found.has(STACK_NAMES.gate) ? 15 : 0;
    const minutes = Math.ceil(duration / 60000) + settlement + drain + windows * 2;
    return {
      minutes,
      line: `Estimate: about ${minutes} minutes, including ${settlement} ${settlement === 1 ? "minute" : "minutes"} for deploy window settlement${drain ? " and up to 15 minutes for running functions to finish" : ""}. Actual deletion times vary. This excludes DNS cache waits and recovery of an earlier deploy window.`,
    };
  }
  const minutes = Math.ceil(duration / 60_000);
  return {
    minutes,
    line: `Estimate: about ${minutes} minutes based on the stack types. Actual deletion times vary. This excludes DNS cache waits and recovery of an earlier deploy window.`,
  };
}
export function stoppedStackLines(
  found: ReadonlyMap<string, Described>,
  scope: RemovalScope,
  named: (name: string) => string,
  reviewShells: ReadonlySet<string>,
  emptyRollbacks: ReadonlySet<string>,
) {
  return [...serialRemovalOrder(found)].flatMap(([stack, target]) => {
    const window =
      target.RoleARN === deployRoleArn(scope)
        ? ", through a short deploy window that is opened and closed for you"
        : stack === BASE_DEPLOY_STACK && serialBase(found)
          ? `, after ${named(STACK_NAMES.base)}: it holds the deploy fuse, which stays on the deploy role until that role is deleted`
          : "";
    const state = reviewShells.has(target.StackId ?? "")
      ? "an empty stack record and its unexecuted proposals"
      : shown(target.StackStatus ?? "");
    const line = `  ${named(stack)} (${state})${window}`;
    return target.StackStatus === "ROLLBACK_COMPLETE" || target.StackStatus === "ROLLBACK_FAILED"
      ? [line, `    ${emptyRollbacks.has(stack) ? EMPTY_ROLLBACK : PARTIAL_ROLLBACK}`]
      : [line];
  });
}

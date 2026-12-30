import { randomBytes } from "node:crypto";
import { z } from "zod";
import { collectPages } from "../awslite/protocol.js";
import { consistentPage } from "../awslite/shape.js";
import { ownStderr } from "../obs/stdio-guard.js";
import {
  closeBudgetMs,
  proposalBudgetMs,
  remainingMarginForStep,
  SETUP_PROPOSAL_ESTIMATE_MS,
  WINDOW_CLOSE_BUDGET_MS,
  WINDOW_CLOSE_IO_MS,
} from "../setup/session-budget.js";
import { isStackAbsent } from "./aws.js";
import { AwsCallError, type AwsCaller, callAllListed } from "./aws-call.js";
import { CloudFormationOutcomeUnknown, startObservedStackOperation } from "./cfn-reconciliation.js";
import { readStack } from "./context.js";
import { STACK_NAMES } from "./contract.js";
import {
  closeWindow,
  deployPolicyArns,
  FuseDefaultChangedError,
  type FuseDriftNotice,
  fusePolicyArn,
  isFusePolicy,
  MAX_WINDOW_TAGS,
  markerKey,
  nonFuseAttachments,
  type OperationRef,
  openWindow,
  RenewalRefused,
  renewIfDue,
  renewLease,
  type StackRef,
  soleDispatchLease,
  verifiedSuccessor,
  verifyWindowClose,
  WINDOW_TAG_PREFIX,
  WindowDiagnostic,
  type WindowHosting,
  WindowJournalHold,
  type WindowLease,
  type WindowOpener,
  type WindowPort,
  type WindowRefusal,
  WindowSettling,
  windowDeployRoleName,
} from "./deploy-window.js";
import { idleGhost } from "./journal-window-port.js";
import { removalArn } from "./removal-target.js";
import { iamReservation, serialStackRequest } from "./window-context.js";
import { withWindowDispatch } from "./window-dispatch.js";
import { readSerialRoleDigest } from "./window-journal-caller.js";
import { type SetupWindowSession, setupWindowSession } from "./window-settling.js";

// The deploy window's port over an administrator's SDK caller: the administrator's door, the front door's switch, the
// bootstrap tree and the uninstall each open the window with the session they run as (lease opener `admin`), through
// a caller whose allow-list holds WINDOW_ACTIONS.

const MAX_PAGES = 10;
/** IAM takes at most 50 keys per UntagRole. */
const UNTAG_BATCH = 50;

const Paging = z.object({ IsTruncated: z.boolean(), Marker: z.string().optional(), NextToken: z.never().optional() });
const nextPage = (page: z.infer<typeof Paging>) => {
  const next = page.Marker ?? null;
  if (!consistentPage(page.IsTruncated, next))
    throw new WindowDiagnostic("IAM returned conflicting pagination evidence.");
  return next;
};
const Tags = Paging.extend({
  Tags: z.array(z.object({ Key: z.string(), Value: z.string() })),
});
const Attached = Paging.extend({
  AttachedPolicies: z.array(
    z.object({ PolicyArn: z.string().regex(/^arn:aws(?:-[a-z0-9-]+)?:iam::(?:aws|[0-9]{12}):policy\/[!-~]+$/) }),
  ),
});
const Inline = Paging.extend({
  PolicyNames: z.array(z.string()),
});
const Events = z.object({
  NextToken: z.string().min(1).optional(),
  StackEvents: z
    .array(z.object({ StackId: z.string().optional(), ClientRequestToken: z.string().optional() }))
    .optional(),
});
const Stacks = z.object({
  Stacks: z.array(z.object({ StackId: z.string().optional(), StackStatus: z.string().optional() })).optional(),
  NextToken: z.string().optional(),
});
const HostingStacks = Stacks.extend({
  Stacks: z
    .array(
      z.object({
        StackId: z.string(),
        Parameters: z.array(z.object({ ParameterKey: z.string(), ParameterValue: z.string().optional() })).optional(),
      }),
    )
    .optional(),
});
/** The states CloudFormation gives a stack. Any other value, or none, is an incomplete answer. */
const STACK_STATUS =
  /^(?:REVIEW|(?:CREATE|ROLLBACK|DELETE|UPDATE|UPDATE_ROLLBACK|IMPORT|IMPORT_ROLLBACK)(?:_COMPLETE_CLEANUP)?)_(?:IN_PROGRESS|COMPLETE|FAILED)$/;
const Ignored = z.unknown();
const FusePolicy = z.object({
  Policy: z.object({ DefaultVersionId: z.string().min(1), PolicyId: z.string().min(1).optional() }),
});
const FuseCreatedVersion = z.object({
  PolicyVersion: z.object({
    VersionId: z.string().min(1),
  }),
});
const FuseVersionDoc = z.object({
  PolicyVersion: z.object({
    VersionId: z.string().min(1),
    Document: z.string().min(1),
    IsDefaultVersion: z.boolean().optional(),
  }),
});
const FuseVersions = Paging.extend({
  Versions: z.array(
    z.object({
      VersionId: z.string().min(1),
      IsDefaultVersion: z.boolean(),
      CreateDate: z.union([z.date(), z.string()]).optional(),
    }),
  ),
});
/** CloudFormation's change-set states (API ChangeSetSummary). Any other value fails the page. */
export const CHANGE_SET_STATUSES = [
  "CREATE_PENDING",
  "CREATE_IN_PROGRESS",
  "CREATE_COMPLETE",
  "DELETE_PENDING",
  "DELETE_IN_PROGRESS",
  "DELETE_COMPLETE",
  "DELETE_FAILED",
  "FAILED",
] as const;
export const CHANGE_SET_EXECUTIONS = [
  "UNAVAILABLE",
  "AVAILABLE",
  "EXECUTE_IN_PROGRESS",
  "EXECUTE_COMPLETE",
  "EXECUTE_FAILED",
  "OBSOLETE",
] as const;
const ChangeSetState = z.object({
  Status: z.enum(CHANGE_SET_STATUSES),
  ExecutionStatus: z.enum(CHANGE_SET_EXECUTIONS).optional(),
});
const ChangeSets = z.object({
  Summaries: z.array(
    z.object({
      ChangeSetName: z.string().min(1),
      Status: z.enum(CHANGE_SET_STATUSES),
      ExecutionStatus: z.enum(CHANGE_SET_EXECUTIONS),
    }),
  ),
  NextToken: z.string().optional(),
});

export interface ListedChangeSet {
  readonly name: string;
  readonly status: (typeof CHANGE_SET_STATUSES)[number];
  readonly execution: (typeof CHANGE_SET_EXECUTIONS)[number];
}

/**
 * Every change set CloudFormation lists on one stack, read with the administrator's own session for the deploy
 * window's status. Every page must name each change set with a known status and execution status; a failed or
 * incomplete read throws, never an empty list.
 */
export async function stackChangeSets(aws: AwsCaller, ref: StackRef): Promise<readonly ListedChangeSet[]> {
  const out = await callAllListed(
    aws,
    "cloudformation",
    "ListChangeSets",
    { StackName: ref.stack },
    ChangeSets,
    "Summaries",
    { region: ref.region },
  );
  return out.Summaries.map((row) => ({ name: row.ChangeSetName, status: row.Status, execution: row.ExecutionStatus }));
}

/**
 * A Warden stack's status by name through the conclusive reader: null only when CloudFormation says the stack does
 * not exist. Any other refusal, or an answer that is not exactly this one stack with a status, throws.
 */
export async function conclusiveStackStatus(aws: AwsCaller, ref: StackRef): Promise<string | null> {
  const stack = await readStack(aws, ref.stack, ref.region, { conclusive: true });
  return stack?.status ?? null;
}

export interface CallerWindowDeps {
  readonly installationHosting?: () => Promise<WindowHosting | null>;
  readonly settling?: (until: number) => void;
  readonly recordWrite?: NonNullable<WindowPort["recordWrite"]>;
  readonly reportFuseDrift?: (notice: FuseDriftNotice) => void;
  /** Only a caller that has verified the v2 foundation supplies its role generation. */
  readonly roleGeneration?: "2";
  readonly aws: AwsCaller;
  readonly partition: string;
  readonly account: string;
  readonly now?: () => number;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly random?: (n: number) => Uint8Array;
}

export function callerWindowPort(d: CallerWindowDeps): WindowPort {
  const role = {
    RoleName: windowDeployRoleName(d),
  };
  const sendDetach = (arn: string) =>
    d.aws.call("iam", "DetachRolePolicy", { ...role, PolicyArn: arn }, Ignored, { singleAttempt: true });
  const requireReservation = () => {
    if (d.roleGeneration === "2" && !iamReservation.getStore())
      throw new WindowDiagnostic("The serial deploy role requires a current journal reservation.");
  };
  const fuseVersions = new Map<string, { policyId: string; versionId: string; text: string }>();
  // Every page of a stack's events, newest first. Only a name CloudFormation says does not exist reads as none.
  const stackEvents = (ref: StackRef) =>
    collectPages(
      async (token) => {
        try {
          const out = await d.aws.call(
            "cloudformation",
            "DescribeStackEvents",
            { StackName: ref.exact?.stackId ?? ref.stack, ...(token === null ? {} : { NextToken: token }) },
            Events,
            { region: ref.region },
          );
          return { items: out.StackEvents ?? [], next: out.NextToken ?? null };
        } catch (e) {
          if (token === null && ref.exact === undefined && isStackAbsent(e, ref.stack))
            return { items: [], next: null };
          throw e;
        }
      },
      { maxPages: 100, maxItems: 10000 },
    );
  return {
    ...(d.roleGeneration === "2"
      ? {
          roleGeneration: d.roleGeneration,
          async detachFuseForRemoval(this: WindowPort, { roleDigest, install, hosting, verifyRemoval }) {
            const fuse = fusePolicyArn(this.policyArns, hosting);
            const inventory = async () => {
              await verifyRemoval();
              const [identity, tags, managed, inline] = await Promise.all([
                readSerialRoleDigest(d.aws, d.account, d.partition),
                this.roleTags(),
                this.attachedPolicies(),
                this.inlinePolicies(),
              ]);
              if (
                identity !== roleDigest ||
                tags.product !== "wardensec" ||
                tags["wardensec:install"] !== install ||
                (await nonFuseAttachments(this, managed, tags, { hosting })).length !== 0 ||
                inline.length !== 0
              )
                throw new WindowJournalHold("The frozen deploy role has a changed identity, window tag or grant.");
              await verifyRemoval();
              return {
                fuseAttached: managed.includes(fuse),
                window: Object.entries(tags)
                  .filter(([key]) => key.startsWith(WINDOW_TAG_PREFIX))
                  .sort(),
              };
            };
            const first = await inventory();
            if (first.window.length) {
              if (!first.fuseAttached || first.window.some(([key]) => !idleGhost(key)))
                throw new WindowJournalHold(
                  "The frozen deploy role retains a stack marker or an unrecognized window tag.",
                );
              const unchanged = async () => {
                const seen = await inventory();
                if (!seen.fuseAttached || JSON.stringify(first.window) !== JSON.stringify(seen.window))
                  throw new WindowJournalHold("The frozen deploy role's ghost lease inventory changed before cleanup.");
              };
              await unchanged();
              await iamReservation.run(unchanged, () => this.untagRole(first.window.map(([key]) => key)));
            }
            const check = async () => {
              const seen = await inventory();
              if (seen.window.length)
                throw new WindowJournalHold("The frozen deploy role still contains window tags after cleanup.");
              return seen.fuseAttached;
            };
            if (!(await check())) return;
            await iamReservation.run(
              async () => {
                await check();
              },
              async () => {
                try {
                  await sendDetach(fuse);
                } catch (error) {
                  if (!(error instanceof AwsCallError) || (await check())) throw error;
                }
              },
            );
            if (await check())
              throw new WindowDiagnostic(
                "The deploy fuse remains attached. The role-deleting stack was left in place.",
              );
          },
        }
      : {}),
    // The SDK returns a policy version's document URL-encoded; the window's one parser decodes it.
    fuse: {
      async document(arn) {
        const { Policy: before } = await d.aws.call("iam", "GetPolicy", { PolicyArn: arn }, FusePolicy);
        // A version's document never changes, and a policy made again has a new PolicyId. So the policy's own answer,
        // read fresh every time, is enough once this exact version's document has been read.
        const held = before.PolicyId === undefined ? undefined : fuseVersions.get(arn);
        if (held && held.policyId === before.PolicyId && held.versionId === before.DefaultVersionId)
          return { text: held.text, versionId: held.versionId };
        const { PolicyVersion: v } = await d.aws.call(
          "iam",
          "GetPolicyVersion",
          { PolicyArn: arn, VersionId: before.DefaultVersionId },
          FuseVersionDoc,
        );
        if (v.IsDefaultVersion === false || v.VersionId !== before.DefaultVersionId)
          throw new FuseDefaultChangedError();
        const { Policy: after } = await d.aws.call("iam", "GetPolicy", { PolicyArn: arn }, FusePolicy);
        if (after.DefaultVersionId !== before.DefaultVersionId || after.PolicyId !== before.PolicyId)
          throw new FuseDefaultChangedError();
        if (before.PolicyId !== undefined)
          fuseVersions.set(arn, { policyId: before.PolicyId, versionId: v.VersionId, text: v.Document });
        return { text: v.Document, versionId: v.VersionId };
      },
      async setDocument(arn, text, beforeSend) {
        let preSendError: unknown;
        const guard = beforeSend
          ? () => {
              try {
                beforeSend();
              } catch (err) {
                preSendError = err;
                throw err;
              }
            }
          : undefined;
        try {
          const created = await d.aws.call(
            "iam",
            "CreatePolicyVersion",
            { PolicyArn: arn, PolicyDocument: text, SetAsDefault: true },
            FuseCreatedVersion,
            { singleAttempt: true, ...(guard ? { beforeSend: guard } : {}) },
          );
          return created.PolicyVersion.VersionId;
        } catch (err) {
          if (preSendError !== undefined) throw preSendError;
          throw err;
        }
      },
      async versions(arn) {
        const out: {
          id: string;
          isDefault: boolean;
          createDate: number | null;
        }[] = [];
        let marker: string | undefined;
        for (let page = 0; page < MAX_PAGES; page++) {
          const p = await d.aws.call(
            "iam",
            "ListPolicyVersions",
            { PolicyArn: arn, ...(marker === undefined ? {} : { Marker: marker }) },
            FuseVersions,
          );
          for (const v of p.Versions ?? []) {
            const parsedDate =
              v.CreateDate instanceof Date
                ? v.CreateDate.getTime()
                : typeof v.CreateDate === "string"
                  ? Date.parse(v.CreateDate)
                  : Number.NaN;
            out.push({
              id: v.VersionId,
              isDefault: v.IsDefaultVersion,
              createDate: Number.isFinite(parsedDate) ? parsedDate : null,
            });
          }
          const next = nextPage(p);
          if (next === null) return out;
          marker = next;
        }
        throw new WindowDiagnostic("the window fuse lists more versions than IAM holds for a policy");
      },
      async deleteVersion(arn, id, beforeSend) {
        let preSendError: unknown;
        const guard = beforeSend
          ? () => {
              try {
                beforeSend();
              } catch (err) {
                preSendError = err;
                throw err;
              }
            }
          : undefined;
        try {
          await d.aws.call("iam", "DeletePolicyVersion", { PolicyArn: arn, VersionId: id }, Ignored, {
            singleAttempt: true,
            ...(guard ? { beforeSend: guard } : {}),
          });
        } catch (err) {
          if (preSendError !== undefined) throw preSendError;
          throw err;
        }
      },
    },
    reportFuseDrift:
      d.reportFuseDrift ??
      ((notice) => {
        ownStderr(
          `Warden lowered deploy-window fuse ${notice.fuseArn.slice(notice.fuseArn.lastIndexOf("/") + 1)} from ${new Date(notice.previousDeadlineS * 1000).toISOString()} to ${new Date(notice.deadlineS * 1000).toISOString()}.\n`,
        );
      }),
    ...(d.settling ? { settling: d.settling } : {}),
    ...(d.recordWrite ? { recordWrite: d.recordWrite } : {}),
    policyArns: deployPolicyArns(d.partition, d.account),
    installationHosting:
      d.installationHosting ??
      (async () => {
        try {
          const stacks = await collectPages(
            async (token) => {
              const page = await d.aws.call(
                "cloudformation",
                "DescribeStacks",
                { StackName: STACK_NAMES.base, ...(token === null ? {} : { NextToken: token }) },
                HostingStacks,
                { windowHostingEvidence: true },
              );
              return { items: page.Stacks ?? [], next: page.NextToken ?? null };
            },
            { maxPages: 2, maxItems: 2 },
          );
          const stack = stacks[0];
          if (!stack || stacks.length !== 1) return null;
          const values = stack.Parameters?.filter(({ ParameterKey }) => ParameterKey === "Hosting") ?? [];
          const hosting = values[0]?.ParameterValue;
          if (values.length === 1 && (hosting === "eks" || hosting === "ecs")) return { hosting };
          // The administrator window door cannot read the original template. Absence is not EKS evidence.
          return null;
        } catch {
          return null;
        }
      }),
    async roleTags() {
      const out: Record<string, string> = {};
      let marker: string | undefined;
      for (let page = 0; page < MAX_PAGES; page++) {
        const p = await d.aws.call(
          "iam",
          "ListRoleTags",
          { ...role, ...(marker === undefined ? {} : { Marker: marker }) },
          Tags,
        );
        for (const t of p.Tags ?? []) {
          if (d.roleGeneration === "2" && Object.hasOwn(out, t.Key))
            throw new WindowDiagnostic("The deploy role returned a duplicate tag during its complete read.");
          out[t.Key] = t.Value;
        }
        const next = nextPage(p);
        if (next === null) return out;
        marker = next;
      }
      throw new WindowDiagnostic(`role/${role.RoleName} lists more tags than IAM holds for a role`);
    },
    async tagRole(tags, prepare) {
      requireReservation();
      await prepare?.();
      const Tags = Object.entries(tags).map(([Key, Value]) => ({ Key, Value }));
      await d.aws.call("iam", "TagRole", { ...role, Tags }, Ignored, { singleAttempt: true });
    },
    async untagRole(keys) {
      requireReservation();
      for (let i = 0; i < keys.length; i += UNTAG_BATCH) {
        await d.aws.call("iam", "UntagRole", { ...role, TagKeys: keys.slice(i, i + UNTAG_BATCH) }, Ignored, {
          singleAttempt: true,
        });
      }
    },
    async attachedPolicies() {
      const out: string[] = [];
      let marker: string | undefined;
      for (let page = 0; page < MAX_PAGES; page++) {
        const p = await d.aws.call(
          "iam",
          "ListAttachedRolePolicies",
          { ...role, ...(marker === undefined ? {} : { Marker: marker }) },
          Attached,
        );
        for (const a of p.AttachedPolicies ?? []) out.push(a.PolicyArn);
        const next = nextPage(p);
        if (next === null) return out;
        marker = next;
      }
      throw new WindowDiagnostic(`role/${role.RoleName} lists more attached policies than IAM allows a role`);
    },
    async inlinePolicies() {
      const out: string[] = [];
      let marker: string | undefined;
      for (let page = 0; page < MAX_PAGES; page++) {
        const p = await d.aws.call(
          "iam",
          "ListRolePolicies",
          { ...role, ...(marker === undefined ? {} : { Marker: marker }) },
          Inline,
        );
        out.push(...(p.PolicyNames ?? []));
        const next = nextPage(p);
        if (next === null) return out;
        marker = next;
      }
      throw new WindowDiagnostic(`role/${role.RoleName} lists more inline policies than one read holds`);
    },
    async attachPolicy(arn, _owner, prepare) {
      requireReservation();
      await prepare?.();
      await d.aws.call("iam", "AttachRolePolicy", { ...role, PolicyArn: arn }, Ignored, { singleAttempt: true });
    },
    async detachPolicy(arn) {
      if (d.roleGeneration === "2" && isFusePolicy(arn))
        throw new WindowDiagnostic("Only role-deleting removal can detach the serial deploy fuse.");
      requireReservation();
      await sendDetach(arn);
    },
    async stackStatus(ref: StackRef) {
      try {
        const out = await d.aws.call(
          "cloudformation",
          "DescribeStacks",
          { StackName: ref.exact?.stackId ?? ref.stack },
          Stacks,
          {
            region: ref.region,
          },
        );
        const row = out.Stacks?.[0];
        const status = row?.StackStatus;
        // Only CloudFormation's own refusal below says a stack is absent. An answer without one whole row is unread.
        if (
          out.NextToken !== undefined ||
          out.Stacks?.length !== 1 ||
          status === undefined ||
          !STACK_STATUS.test(status) ||
          (ref.exact !== undefined && row?.StackId !== ref.exact.stackId)
        )
          throw new WindowDiagnostic("deployment window stack identity is unread");
        // An exact ARN identifies the deleted incarnation. A name alone can be reused.
        if (status === "DELETE_COMPLETE") {
          if (!ref.exact) return null;
          if (!removalArn(ref.exact.stackId, ref.stack, { ...d, region: ref.region, install: ref.exact.owner }))
            throw new WindowDiagnostic("deployment window stack identity is unread");
        }
        return status;
      } catch (e) {
        // CloudFormation answers ValidationError for a stack name that does not exist; anything else is unread.
        if (ref.exact === undefined && isStackAbsent(e, ref.stack)) return null;
        throw e;
      }
    },
    async stackOperation(ref: StackRef) {
      const event = (await stackEvents(ref))[0];
      if (ref.exact !== undefined && event?.StackId !== ref.exact.stackId)
        throw new WindowDiagnostic("deployment window event identity is unread");
      return event?.ClientRequestToken ?? null;
    },
    stackSends: {
      async tokens(ref) {
        const events = await stackEvents(ref);
        if (ref.exact !== undefined && (!events.length || events.some((e) => e.StackId !== ref.exact?.stackId)))
          throw new WindowDiagnostic("deployment window event identity is unread");
        return events.map((event) => event.ClientRequestToken ?? null);
      },
      async changeSet(ref, name) {
        try {
          const out = await d.aws.call(
            "cloudformation",
            "DescribeChangeSet",
            { ChangeSetName: name, StackName: ref.exact?.stackId ?? ref.stack },
            ChangeSetState,
            { region: ref.region },
          );
          return { status: out.Status, executionStatus: out.ExecutionStatus ?? null };
        } catch (e) {
          if (e instanceof AwsCallError && /^ChangeSetNotFound(?:Exception)?$/.test(e.code)) return null;
          throw e;
        }
      },
    },
    now: d.now ?? (() => Date.now()),
    sleep: d.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms))),
    random: d.random ?? ((n) => new Uint8Array(randomBytes(n))),
  };
}

// The administrator's openers of the deploy window (lease opener `admin`): the door's change sets (A18, A06c's
// recovery), the front door's switch and removal, the bootstrap tree's gate create and the uninstall's deletes. A
// change set's creation runs in a lease of its own, closed when the change set is created or failed; the operation runs
// in a fresh lease written with its stack's marker before the call, renewed every five minutes while the opener waits
// for the stack to settle, and closed when it does. A confirm between the two holds no window.

/**
 * A start refusal AWS certainly never accepted: one attempt, a definite client error. Anything else — a timeout,
 * no answer, a 5xx, or any failure after the caller retried (a token-bearing call is retried, and an earlier
 * attempt may have landed) — may have started the operation.
 */
export function definiteStartRefusal(e: unknown): boolean {
  if (!(e instanceof AwsCallError) || e.attempts !== 1 || e.code === "Timeout") return false;
  // The ops layers' own refusals are thrown before any AWS call is sent, with no HTTP status at all.
  if (e.httpStatus === null) return e.code.startsWith("BOOTSTRAP_") || e.code === "NotThisDoorsStack";
  return e.httpStatus < 500;
}

/** What ran inside a window, or the window's refusal (nothing ran). */
export type InWindow<T> = { readonly ok: true; readonly value: T } | WindowRefusal;

/** A stack operation's wait, handed a sleep that keeps the opener's lease renewed. */
export type HeldWait<T> = (
  sleep: (ms: number) => Promise<void>,
) => Promise<{ readonly value: T; readonly settled: boolean }>;

const HANDOFF_MARGIN_MS = 60_000;

export { announceWindowSettling } from "./window-settling.js";
export { closeBudgetMs, proposalBudgetMs, SETUP_PROPOSAL_ESTIMATE_MS, WINDOW_CLOSE_BUDGET_MS, WINDOW_CLOSE_IO_MS };

export function withSetupWindowSession<T>(session: SetupWindowSession, run: () => Promise<T>): Promise<T> {
  return setupWindowSession.run(session, run);
}

/** The approved setup walk keeps a private receipt even for administrator doors that ordinarily have none. */
function setupWindowPort(port: WindowPort): WindowPort {
  const session = setupWindowSession.getStore();
  return session === undefined
    ? port
    : {
        ...port,
        ...(port.roleGeneration !== "2" && !port.serialWindow && !port.closure && session.closure
          ? { closure: session.closure }
          : {}),
        settling: (until) => {
          port.settling?.(until);
          session.settling?.(until);
        },
      };
}

export class SetupWindowSessionEnded extends Error {
  constructor(
    readonly neededMs: number,
    message: string,
  ) {
    super(message);
  }
}

export function requireSetupStackBudget(closeMs = 0, operationMs?: number) {
  const session = setupWindowSession.getStore();
  if (!session) return;
  const margin = remainingMarginForStep(
    { workMs: operationMs ?? session.stepMs, closeMs },
    session.deadline,
    session.now(),
  );
  if (!margin.fits) throw new SetupWindowSessionEnded(margin.neededMs, "");
}

async function deferWindowClose(
  port: WindowPort,
  lease: WindowLease,
  deadline: number,
  running: boolean,
): Promise<never> {
  const when = (ms: number) => `${new Date(ms).toISOString().slice(11, 16)} UTC`;
  const operation = running ? "the stack operation is still running in AWS" : "deploy-window closure is still owed";
  const reason = `Your sign-in ends at ${when(deadline)} while ${operation}, and this deploy-window lease runs until ${when(lease.expires * 1000)}.`;
  setupWindowSession.getStore()?.owed(reason);
  if (lease.closure) {
    const proof = lease.closure;
    const exact = await port.closure?.read(proof.key, proof.roleId, "open").catch(() => null);
    const owed = `owed:${Math.floor(deadline / 1000)}:${running ? "running" : "close"}`;
    if (exact) await (lease.journalPort ?? port).tagRole({ [proof.key]: owed }).catch(() => undefined);
  }
  throw new SetupWindowSessionEnded(0, reason);
}

export function windowSleep(port: WindowPort, lease: WindowLease, sleep: (ms: number) => Promise<void>) {
  return async (ms: number) => {
    const session = setupWindowSession.getStore();
    if (session && session.deadline - session.now() <= ms + HANDOFF_MARGIN_MS)
      await deferWindowClose(port, lease, session.deadline, true);
    await sleep(ms);
    await renewIfDue(port, lease);
  };
}

/** Runs a change set's creation (and its wait) inside its own lease. */
export class WindowCleanupError extends Error {
  constructor(
    readonly cleanup: string,
    /** The deploy role whose window this is: Wardensec-DeployV2 on a fresh serial install, Wardensec-Deploy before. */
    readonly role: string,
    cause?: unknown,
    readonly value?: unknown,
    readonly eventFailure?: string,
  ) {
    super("The deploy window could not be verified closed", { cause });
  }
}

export async function inCreateWindow<T>(
  source: WindowPort,
  create: () => Promise<T>,
  verifyCleanup = false,
  checkpointMs = proposalBudgetMs(),
): Promise<InWindow<T>> {
  requireSetupStackBudget(closeBudgetMs(), checkpointMs);
  const port = setupWindowPort(source);
  const verify = verifyCleanup || (port !== source && port.closure !== undefined);
  const opened = await openWindow(port, "admin", null, verify);
  if (!opened.ok) return opened;
  return finishWindow(
    port,
    opened.lease,
    create,
    () => true,
    () => false,
    verify,
  );
}

/**
 * Runs `start` (the call that starts the operation, which must carry `ref.token` as its ClientRequestToken) inside a
 * fresh lease written with `ref`'s marker, then `wait` with a sleep that renews the lease; closes when `wait` ends, the
 * marker going with it when the stack settled. A refused `start` removes its marker: the operation never began.
 */
export async function inOperationWindow<T>(
  source: WindowPort,
  ref: OperationRef,
  start: () => Promise<void>,
  wait: HeldWait<T>,
  sleep: (ms: number) => Promise<void>,
  cleanup: boolean | "verify-cleanup" | "close-on-exit" = false,
  recovery?: {
    readonly executeStackId?: string;
    readonly reconcile?: false;
    readonly checkpointMs?: number;
  },
): Promise<InWindow<T>> {
  const port = setupWindowPort(source);
  const closeOnExit = cleanup === "close-on-exit";
  const executeStackId = recovery?.executeStackId;
  const verifyCleanup = cleanup === "verify-cleanup" || (port !== source && port.closure !== undefined);
  requireSetupStackBudget(closeBudgetMs(), recovery?.checkpointMs);
  const opened = await openWindow(port, "admin", ref, verifyCleanup || closeOnExit);
  if (!opened.ok) return opened;
  const lease = opened.lease;
  let settled = false;
  let retain = false;
  return finishWindow(
    port,
    lease,
    async () => {
      try {
        // The removal door has its own close-on-exit protocol.
        if (closeOnExit || recovery?.reconcile === false) await start();
        else
          await startObservedStackOperation(
            start,
            port,
            ref,
            executeStackId === undefined
              ? undefined
              : {
                  operation: "ExecuteChangeSet",
                  stackId: executeStackId,
                  authorize: () => soleDispatchLease(port, lease, ref),
                },
          );
      } catch (e) {
        if (
          e instanceof CloudFormationOutcomeUnknown ||
          (verifyCleanup &&
            !(
              e instanceof AwsCallError &&
              e.attempts === 1 &&
              (e.httpStatus === 403 ||
                e.deniedAction !== null ||
                e.deniedBy !== null ||
                /AccessDenied|Unauthorized/.test(e.code))
            )) ||
          (cleanup === true && e instanceof AwsCallError && !definiteStartRefusal(e))
        ) {
          // AWS may have accepted ExecuteChangeSet. The independent closer retains this lease
          // until CloudFormation has had time to publish the operation status.
          retain = true;
          throw e;
        }
        settled = true;
        throw e;
      }
      // A read or renewal failure after start leaves the operation potentially active.
      retain = verifyCleanup || closeOnExit;
      const out = await wait(windowSleep(port, lease, sleep));
      settled = out.settled;
      retain = (verifyCleanup || closeOnExit) && !settled;
      return out.value;
    },
    () => settled,
    () => retain,
    verifyCleanup || closeOnExit,
  );
}

/**
 * How one operation under a held lease ended. `settled`: its stack settled and the lease may serve the next
 * operation. `failed`: the segment ends here and the holder final-closes in full. `retained`: the run stops with
 * lease and markers kept and the window is never closed over it. `started` tells whether the operation's call was
 * sent at all — a marker write that failed beforehand never started anything — and on a retained outcome
 * `ambiguous` tells whether that sent call's answer was lost.
 */
export type HeldOutcome<T> =
  | { readonly state: "settled"; readonly value: T }
  | {
      readonly state: "failed";
      readonly error?: unknown;
      readonly value?: T;
      readonly started: boolean;
    }
  | {
      readonly state: "retained";
      readonly error: unknown;
      readonly started: boolean;
      readonly ambiguous: boolean;
    };

/** A held window opened, or the window's refusal (nothing was opened). */
export type HeldOpened = { readonly ok: true; readonly held: HeldWindow } | WindowRefusal;

/**
 * Only `released` means closed. A serial `settling` result may still owe a detach
 * once the signed IAM request can be reconciled. A `handed_off` lease has expired
 * while another lease keeps the grant. A `held` operation still needs its marker.
 */
export type HeldFinish =
  | { readonly state: "released" }
  | { readonly state: "settling"; readonly settlingUntil: number }
  | {
      readonly state: "handed_off";
      readonly key: string;
      readonly opener: WindowOpener;
      readonly expires: number;
    }
  | { readonly state: "held"; readonly own: boolean }
  | { readonly state: "failed"; readonly detail: string };

/**
 * One lease held across consecutive stack operations in one continuous run (opt-in; every other opener keeps one
 * lease per operation). Open once, run each operation under its own marker written before its call, and final-close
 * once: markers are never removed before that close, and nothing in between detaches, untags or settles. The final
 * close is the ordinary close, settle included, and respects a retained operation.
 */
export class HeldWindow {
  #currentSettled = true;
  #retain = false;
  #retainError: unknown = null;
  #retainStarted = false;
  #retainAmbiguous = false;
  #finished = false;
  #parked = false;
  #finishResult: HeldFinish | null = null;

  private constructor(
    private readonly port: WindowPort,
    readonly lease: WindowLease,
  ) {}

  /** Opens once for the run, reserving space for its operation marker. */
  static async open(source: WindowPort, verifyCleanup = false): Promise<HeldOpened> {
    requireSetupStackBudget(closeBudgetMs());
    const port = setupWindowPort(source);
    const verify = verifyCleanup || (port !== source && port.closure !== undefined);
    const opened = await openWindow(port, "admin", null, verify, true);
    if (!opened.ok) return opened;
    opened.lease.held = true;
    return { ok: true, held: new HeldWindow(port, opened.lease) };
  }

  /** Whether an operation was retained: the window stays held and `finish` closes nothing. */
  get retained(): boolean {
    return (
      this.#retain ||
      (this.lease.journalPort?.serialWindow !== undefined &&
        (!this.#currentSettled || this.lease.verificationFailure !== undefined))
    );
  }

  /**
   * Writes `ref`'s marker under the still-live lease, before its call: the handoff renewal, both caps included.
   * A handoff that would take the role past its window-tag bound ends the segment (reason `cap`) instead of
   * writing; after `finish`, or once retained, it writes nothing at all.
   */
  async mark(ref: OperationRef): Promise<void> {
    if (this.#finished) throw new WindowDiagnostic("the held window was already finished");
    if (this.#parked) throw new WindowDiagnostic("the deploy window must reopen before marking an operation");
    if (this.retained) throw new WindowDiagnostic("the held window is retained by an operation that may be running");
    const port = this.lease.journalPort ?? this.port;
    const key = markerKey(ref);
    const tags = await port.roleTags();
    if (!(key in tags)) {
      const count = Object.keys(tags).filter((k) => k.startsWith(WINDOW_TAG_PREFIX)).length;
      if (count + 1 > MAX_WINDOW_TAGS)
        throw new RenewalRefused(
          "cap",
          "The deploy role is at its window-tag limit. The window closes in full and the next operation opens fresh.",
        );
    }
    await renewLease(this.port, this.lease, ref);
  }

  /**
   * Runs one operation under the held lease: its marker first, then `start` (carrying `ref.token`), then `wait`
   * with a renewing sleep — and no close. An ambiguous start (a timeout, a 5xx, no answer) retains lease and
   * marker; a definitely refused start never began, and its marker is judged at the final close like the rest.
   */
  async operate<T>(
    ref: OperationRef,
    start: () => Promise<void>,
    wait: HeldWait<T>,
    sleep: (ms: number) => Promise<void>,
    executeStackId?: string,
    approvedRequest?: Uint8Array,
  ): Promise<HeldOutcome<T>> {
    if (this.retained)
      return {
        state: "retained",
        error: this.#retainError,
        started: this.#retainStarted,
        ambiguous: this.#retainAmbiguous,
      };
    if (this.#finished)
      return { state: "failed", error: new WindowDiagnostic("the held window was already finished"), started: false };
    requireSetupStackBudget(closeBudgetMs());
    try {
      if (this.port.serialWindow && !approvedRequest)
        throw new WindowDiagnostic("the serial window requires the exact approved stack request");
      await this.mark(ref);
      if (approvedRequest) await (this.lease.journalPort ?? this.port).serialWindow?.claim(ref, approvedRequest);
    } catch (error) {
      // A cap or a serial expiry before any renewal write leaves the previous operation
      // settled. Other renewal refusals still retain the lease and its evidence.
      if (
        error instanceof RenewalRefused &&
        (error.reason === "cap" ||
          (error.reason === "expired" && this.lease.journalPort?.serialWindow && !this.lease.verificationFailure))
      )
        return { state: "failed", error, started: false };
      if (error instanceof RenewalRefused) {
        this.#retain = true;
        this.#retainError = error;
        this.#retainStarted = false;
        this.#retainAmbiguous = false;
        return { state: "retained", error, started: false, ambiguous: false };
      }
      return { state: "failed", error, started: false };
    }
    this.#currentSettled = false;
    let ambiguous = false;
    let preSend = false;
    try {
      const operate = () =>
        withWindowDispatch(this.port, this.lease, async () => {
          try {
            await startObservedStackOperation(
              start,
              this.port,
              ref,
              executeStackId === undefined
                ? undefined
                : {
                    operation: "ExecuteChangeSet",
                    stackId: executeStackId,
                    authorize: () => soleDispatchLease(this.port, this.lease, ref),
                  },
            );
          } catch (error) {
            // A verification hold refuses before the call is sent: nothing was started, whatever it carries.
            if (error instanceof WindowDiagnostic) preSend = true;
            else if (definiteStartRefusal(error)) this.#currentSettled = true;
            else ambiguous = true;
            throw error;
          }
          const out = await wait(windowSleep(this.port, this.lease, sleep));
          // A terminal stack read alone cannot release a serial claim whose journal write failed.
          if (out.settled) await (this.lease.journalPort ?? this.port).serialWindow?.terminal();
          this.#currentSettled = out.settled;
          return out.value;
        });
      const value = await (this.port.serialWindow ? serialStackRequest.run(null, operate) : operate());
      return this.#currentSettled ? { state: "settled", value } : { state: "failed", value, started: true };
    } catch (error) {
      if (error instanceof SetupWindowSessionEnded) {
        this.#retain = true;
        throw error;
      }
      if (preSend || ambiguous || this.lease.verificationFailure !== undefined) {
        this.#retain = true;
        this.#retainError = error;
        this.#retainStarted = !preSend;
        this.#retainAmbiguous = ambiguous;
        return { state: "retained", error, started: !preSend, ambiguous };
      }
      return { state: "failed", error, started: true };
    }
  }

  /** Detach before waiting between approved operations; legacy estates only support a full close. */
  async park(): Promise<void> {
    const serial = (this.lease.journalPort ?? this.port).serialWindow;
    if (!serial || this.#parked || this.#finished || this.#retain || !this.#currentSettled)
      throw new WindowDiagnostic("the deploy window cannot park");
    await serial.park(this.lease);
    this.#parked = true;
  }

  async reopen(): Promise<void> {
    const serial = (this.lease.journalPort ?? this.port).serialWindow;
    if (!serial || !this.#parked || this.#finished)
      throw new WindowDiagnostic("the deploy window has no park to consume");
    await serial.reopen(this.lease);
    this.#parked = false;
  }

  /**
   * The segment's one close: the ordinary close, detach, read back, settle and release, answering what it found —
   * never a bare ok, and only `released` means closed. A retained operation is never closed over: lease and
   * markers stay and the answer is `held`. Only a serial IAM settlement can resume this close.
   */
  async finish(resumeSettling = false): Promise<HeldFinish> {
    if (this.#finishResult !== null) {
      const port = this.lease.journalPort;
      if (
        !resumeSettling ||
        !port?.serialWindow ||
        this.#finishResult.state !== "settling" ||
        this.port.now() < this.#finishResult.settlingUntil
      )
        return this.#finishResult;
    }
    this.#finished = true;
    const done = (result: HeldFinish): HeldFinish => (this.#finishResult = result);
    // Retained: this lease itself still holds the grant, marker or not.
    if (this.retained) return done({ state: "held", own: true });
    const session = setupWindowSession.getStore();
    if (session && session.deadline - session.now() <= closeBudgetMs())
      await deferWindowClose(this.port, this.lease, session.deadline, !this.#currentSettled);
    try {
      if (this.lease.closure || this.lease.verificationFailure !== undefined) {
        const verdict = await verifyWindowClose(this.port, this.lease, this.#currentSettled);
        return done(verdict === null ? { state: "released" } : { state: "failed", detail: verdict });
      }
      const report = await closeWindow(this.port, this.lease, { settled: this.#currentSettled });
      if (report.settlingUntil !== undefined) return done({ state: "settling", settlingUntil: report.settlingUntil });
      if (report.detachFailed)
        return done({
          state: "failed",
          detail: `iam:DetachRolePolicy failed (${report.detachError ?? "unclassified failure"})`,
        });
      if (report.unnamed || report.unrecorded || report.foreign || report.outsideScope || report.unresolved)
        return done({ state: "failed", detail: "The deploy role has an unresolved marker, owner or grant." });
      if (report.inProgress.length > 0 || report.unread.length > 0) {
        const own = (ref: (typeof report.inProgress)[number]) => {
          const expected = this.lease.ownMarkers?.get(markerKey(ref));
          return expected !== undefined && (ref.token === null || expected.endsWith(` ${ref.token}`));
        };
        return done({ state: "held", own: [...report.inProgress, ...report.unread].some(own) });
      }
      if (report.liveLeases || report.restored) {
        const successor = await verifiedSuccessor(this.port, this.lease);
        if (successor) return done({ state: "handed_off", ...successor });
      }
      if (report.liveLeases || report.attached || report.restored)
        return done({ state: "failed", detail: "The deploy grant remains without a verified successor." });
      return done({ state: "released" });
    } catch (error) {
      if (error instanceof WindowSettling && this.lease.journalPort?.serialWindow)
        return done({ state: "settling", settlingUntil: error.retryAt });
      return done({
        state: "failed",
        detail: error instanceof WindowDiagnostic ? error.message : "the close call failed",
      });
    }
  }
}

/** Opens one held window for a run of consecutive operations, or answers the window's refusal. */
export function openHeldWindow(port: WindowPort): Promise<HeldOpened> {
  return HeldWindow.open(port);
}

async function finishWindow<T>(
  port: WindowPort,
  lease: WindowLease,
  run: () => Promise<T>,
  settled: () => boolean,
  retain: () => boolean,
  verifyCleanup: boolean,
): Promise<InWindow<T>> {
  const close = async (error: unknown) => {
    const session = setupWindowSession.getStore();
    // Even after a long delete, detach settled removal grants while the session is live.
    // verifyWindowClose still reports any settlement it cannot prove.
    if (
      session &&
      session.deadline - session.now() <= closeBudgetMs() &&
      !(session.closeSettled && settled() && !retain())
    )
      await deferWindowClose(port, lease, session.deadline, false);
    if (lease.verificationFailure && !retain()) {
      return (await verifyWindowClose(port, lease, settled())) ?? lease.verificationFailure;
    }
    if (retain())
      return verifyCleanup
        ? [
            await retainedReason(port, lease, error),
            lease.closure === undefined
              ? ""
              : `closure receipt ${lease.closure.key} is unresolved for role ID ${lease.closure.roleId}`,
          ]
            .filter(Boolean)
            .join("; ")
        : null;
    if (verifyCleanup) {
      try {
        return await verifyWindowClose(port, lease, settled());
      } catch {
        return "the cleanup check failed before the exact window could be verified";
      }
    }
    await closeQuietly(port, lease, settled());
    return null;
  };
  let result: { ok: true; value: T } | { ok: false; error: unknown } = { ok: false, error: undefined };
  let cleanup: string | null;
  try {
    result = { ok: true, value: await withWindowDispatch(port, lease, run) };
  } catch (error) {
    result = { ok: false, error };
  } finally {
    cleanup =
      !result.ok && result.error instanceof SetupWindowSessionEnded
        ? null
        : await close(result.ok ? undefined : result.error);
  }
  if (cleanup !== null)
    throw new WindowCleanupError(
      cleanup,
      windowDeployRoleName(port),
      result.ok ? undefined : result.error,
      result.ok ? result.value : undefined,
    );
  if (!result.ok) throw result.error;
  return result;
}

/** Why a verified close kept its lease, naming what it kept. Retention itself never depends on the stack read. */
async function retainedReason(port: WindowPort, lease: WindowLease, error: unknown) {
  const marker = lease.marker;
  const kept = [
    `lease ${lease.key}`,
    ...(marker ? [`marker ${markerKey(marker)}`] : []),
    `until ${new Date(lease.expires * 1000).toISOString()}`,
  ].join(", ");
  if (!(error instanceof WindowDiagnostic))
    return `the operation may still be running, so its lease and marker were retained (${kept})`;
  const status = marker ? await port.stackStatus(marker).catch(() => null) : null;
  const state = status ? `${marker?.stack} reads ${status}` : "the operation may still be running";
  return `the run stopped (${error.message.replace(/\.$/, "")}); ${state}; its lease and marker were kept for recovery (${kept})`;
}

async function closeQuietly(port: WindowPort, lease: WindowLease, settled: boolean): Promise<void> {
  try {
    await closeWindow(port, lease, { settled });
  } catch {
    // The lease expires within its TTL; the gate's bell closes what it leaves.
  }
}

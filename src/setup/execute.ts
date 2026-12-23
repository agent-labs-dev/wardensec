import { z } from "zod";
import { strandedCertificateLines, strandedCertificates } from "../footprint/stranded-certificate.js";
import { FACT_PARAMETERS } from "../gate/api.js";
import { inRegion, isAccessDenied, isNotFound } from "../install/aws.js";
import { AwsCallError, type AwsCaller, failedWith } from "../install/aws-call.js";
import { CloudFormationOutcomeUnknown, CloudFormationProposalApprovalMismatch } from "../install/cfn-reconciliation.js";
import { SILENCE_COUNTS_FROM } from "../install/contract.js";
import {
  HELD_CAP_MS,
  type OperationRef,
  RenewalRefused,
  renewIfDue,
  WindowDiagnostic,
  type WindowPort,
  type WindowRefusal,
  windowDeployRoleName,
} from "../install/deploy-window.js";
import {
  type HeldFinish,
  type HeldWindow,
  inCreateWindow,
  inOperationWindow,
  openHeldWindow,
  SETUP_PROPOSAL_ESTIMATE_MS,
  WINDOW_CLOSE_BUDGET_MS,
} from "../install/deploy-window-caller.js";
import { withWindowDispatch } from "../install/window-dispatch.js";
import { type Sha256Hex, sha256Hex } from "../model/primitives.js";
import { listStackSummaries } from "./a02.js";
import { type Act, actIssues, STOCK_ROW } from "./act.js";
import { ACT } from "./act-record.js";
import { AWS_WAIT_TO_RESUME, awsFailureClass, awsFailureFacts, awsFailureLines } from "./aws-failure-words.js";
import {
  type ChangeRow,
  ChangeSetOut,
  changeRows,
  type GateResult,
  gateChanges,
  isEmptyChangeSet,
  renderChanges,
  unrepresentedChange,
} from "./changeset.js";
import { createPreparedChangeSet, dropPreparedChangeSet, readPreparedExecution } from "./execute-recovery.js";
import {
  allRefusals,
  type GateClient,
  type LocalStackOps,
  nonAsciiParams,
  nonAsciiSentence,
  planCard,
  safeStackFailureReason,
} from "./gate-client.js";
import { type ActOutcomeKind, type Journal, type JournalEvent, journalOutcome } from "./journal.js";
import {
  changeSetNameFor,
  clientTokenFor,
  divergenceLines,
  gateReview,
  HELD_PLAN,
  journalParameters,
  type Plan,
  planFor,
  planSha256,
  type Rederivation,
  sharedStackAct,
} from "./plan.js";
import { formatSetupRefusal, raiseSetupRefusal, SETUP_REFUSALS } from "./refusal.js";
import { classifyExpiry, refreshCommand } from "./session.js";
import { describeEachResource, type ResourceReader } from "./stack-reads.js";
import { creationDifferences, type TemplateResource } from "./template-intent.js";
import {
  type PreviewResult,
  parameterMoves,
  rowsOfGatePlan,
  type UpdateView,
  updateActOf,
} from "./update-declaration.js";
import { type ActRunner, rederiveFromEstate, type VerifyVerdict, verifyAct, verifySentence } from "./verify.js";
import {
  DescribeStacksOut,
  eventLine,
  failedExecution,
  firstFailure,
  inProgress,
  newStackEvents,
  type StackEvent,
  survivingResources,
  watchStack,
} from "./watch.js";
import { windowRefusalLines } from "./window.js";

// The act engine.

const CHANGE_SET_POLL_MS = 2000;
const CHANGE_SET_BUDGET_MS = 300_000;
const WATCH_BUDGET_MULTIPLIER = 3;

// A change set's rows come back a page at a time, and the declared-changes gate is only a gate if it reads all of them:
// a row on page two that the card did not predict is exactly the row this product exists to stop.
const MAX_CHANGE_SET_PAGES = 40;

// The same S3 URL shape the install side applies to a template URL (src/install/urls.ts).
const S3_URL =
  /^https:\/\/(?:[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]\.s3\.[a-z0-9-]+\.amazonaws\.com|s3\.[a-z0-9-]+\.amazonaws\.com\/[a-z0-9][a-z0-9.-]{1,61}[a-z0-9])\/[A-Za-z0-9!_.*'()/-]+(?:\?[A-Za-z0-9%&=._~-]*)?$/;

// "Your session is over", as AWS spells it. One list, in src/setup/session.ts, read through its classifier rather than
// copied here — a second copy drifted once already, and it drifted by admitting InvalidClientTokenId, which is a key
// that was deleted or never existed.
export function isExpiredSession(e: unknown): e is AwsCallError {
  return e instanceof AwsCallError && classifyExpiry(e) === "expired";
}

const TemplateSummaryOut = z.object({
  Parameters: z
    .array(
      z.object({
        ParameterKey: z.string().optional(),
        DefaultValue: z.string().optional(),
        NoEcho: z.boolean().optional(),
      }),
    )
    .optional(),
  Capabilities: z.array(z.string()).optional(),
  CapabilitiesReason: z.string().optional(),
});

// ExecuteChangeSet answers with nothing worth reading; the door still needs a schema to parse against.

export interface ExecuteDeps {
  aws: AwsCaller;
  /** The approved setup session may read a protected template for the plan. */
  templateReader?: AwsCaller;
  /** The current session's bootstrap reader, when available in the stack's region. */
  resourceReader?: ResourceReader;
  journal: Journal;
  // The install checklist row runner. Injected, because a row needs a context that setup mode is still building.
  verify: ActRunner;
  now: () => Date;
  sleep: (ms: number) => Promise<void>;
  out: (line: string) => void;
  // The AWS profile this session came from, for the refresh sentence an expiry prints. Null is the default profile.
  profile?: string | null;
  // Asked AFTER the change-set gate has passed and AWS's own change list has been printed, and never before. The card is
  // Warden's prediction; the change set is AWS's answer; those are two different pieces of information and the
  // second one arrives after the first was approved.
  confirmExecute?: (change: { act: Act; changeSetId: string; rows: readonly ChangeRow[] }) => Promise<boolean>;
  // Called once AWS has accepted ExecuteChangeSet: from then on the stack operation runs whether or not this process does.
  onExecuted?: (stackId: string) => void;
}

// What executing an act needs beyond planning it: the stack writes it runs on.
export interface ExecuteActDeps extends ExecuteDeps {
  heldSession?: import("./held-session.js").SetupHeldSession;
  heldWorkMs?: number;
  sessionEndMs?: number;
  stackOps: LocalStackOps;
  /** The verified install identity from the approved scope, for the execute marker: carried independently of
   * what this stack's template happens to declare as a parameter. */
  installId?: string;
  refusedChangeRows?: (changeSetId: string, rows: readonly unknown[]) => void;
  inventoryDifferences?: (rows: readonly ChangeRow[]) => readonly string[];
  changeListRefusal?: (line: string) => void;
}

export interface PrepareInput {
  deployWindow?: typeof HELD_PLAN;
  installId?: string;
  act: Act;
  parameters: Readonly<Record<string, string>>;
  // The release's own URL for this template, and the digest release.json records for it.
  templateUrl: string;
  templateSha256: Sha256Hex;
  watch?: NonNullable<Plan["watch"]>;
  attempt?: number;
  failedCreate?: "gate" | "stopped-install";
  creation?: () => readonly TemplateResource[];
  /**
   * Asked once the stack is found to exist and settled: the change set the install service plans for it. When given,
   * the act is an update of that stack and its declaration is that change list (update-declaration.ts); when absent,
   * or when the stack is not one an update can be read for, the template's first-install declaration stands.
   */
  preview?: (ctx: { act: Act; parameters: Readonly<Record<string, string>> }) => Promise<PreviewResult | null>;
}

export interface Prepared {
  act: Act;
  installId?: string;
  plan: Plan;
  planSha256: Sha256Hex;
  changeSetType: "CREATE" | "UPDATE";
  changeSetName: string;
  clientToken: string;
  templateUrl: string;
  attempt: number;
  noEcho: ReadonlySet<string>;
  // The parameters AWS says this template declares a DefaultValue for and this act supplied no value for.
  defaulted: ReadonlySet<string>;
  stackId: string | null;
  // What the stack already carries, read once when the plan was prepared.
  existingResources: ReadonlySet<string>;
  failedCreate?: { stackId: string; status: string };
  /**
   * Present when `act` is the update of a stack that exists: what the card says beside the act's words. `act` is then
   * the act as that update (updateActOf), the one the card shows and the gate holds AWS's change list to.
   */
  update?: UpdateView;
}

export type PrepareResult = { ok: true; prepared: Prepared } | { ok: false; lines: readonly string[] };

function refuse(...lines: string[]): PrepareResult {
  return { ok: false, lines };
}

// A stack in one of these cannot be updated and cannot take another create: CloudFormation requires it to be deleted
// first.
const NEEDS_DELETING: ReadonlySet<string> = new Set(["ROLLBACK_COMPLETE", "CREATE_FAILED", "DELETE_FAILED"]);
// The statuses of a stack an update can be planned for without the install service first mending it.
const UPDATABLE: ReadonlySet<string> = new Set([
  "CREATE_COMPLETE",
  "UPDATE_COMPLETE",
  "UPDATE_ROLLBACK_COMPLETE",
  "IMPORT_COMPLETE",
]);
const FAILED_CREATE: ReadonlySet<string> = new Set(["ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "CREATE_FAILED"]);
/**
 * What the gate removes before it creates again: a failed create, and a stack whose change set failed at creation and
 * so never executed, which waits empty in REVIEW_IN_PROGRESS. Setup makes no change set before genesis, so a stack
 * found in review when setup starts is the leftover of an earlier attempt.
 */
const RECOVERABLE: ReadonlySet<string> = new Set([...FAILED_CREATE, "REVIEW_IN_PROGRESS"]);

// CloudFormation's early validation refuses a change set that would create a resource which already exists, and its own
// sentence names neither the resource nor the reason.
export function existenceHint(act: Act, reason: string): string {
  if (!/ResourceExistenceCheck/i.test(reason)) return "";
  const kept = act.disclosure.retains.map((r) => `${r.logicalId} (${r.type})`);
  return [
    "",
    "",
    "AWS refuses a change set that would create something already there. If an earlier attempt of this step ran and",
    "rolled back, what it kept is what it can no longer create:",
    ...(kept.length === 0
      ? [
          "  this step's step summary names nothing it keeps, so look for anything an earlier attempt left in your account",
        ]
      : kept.map((k) => `  ${k}`)),
    "Read them yourself before removing any of them. Warden deletes nothing.",
  ].join("\n");
}

const StackResourcesOut = z.object({
  StackResources: z.array(z.object({ LogicalResourceId: z.string() })).optional(),
});

async function readStackStatus(
  aws: AwsCaller,
  name: string,
): Promise<{ id: string; status: string; reason: string | null; parameters: Readonly<Record<string, string>> } | null> {
  try {
    const described = await aws.call("cloudformation", "DescribeStacks", { StackName: name }, DescribeStacksOut);
    const first = (described.Stacks ?? [])[0];
    if (first === undefined) return null;
    return {
      id: first.StackId ?? name,
      status: first.StackStatus ?? "",
      reason: first.StackStatusReason ?? null,
      parameters: Object.fromEntries(
        (first.Parameters ?? []).flatMap((p) =>
          p.ParameterKey === undefined || p.ParameterKey === "" ? [] : [[p.ParameterKey, p.ParameterValue ?? ""]],
        ),
      ),
    };
  } catch (e) {
    // CloudFormation answers ValidationError for a stack that does not exist, which is the ordinary case on a first
    // install and is not a problem.
    if (isNotFound(e, "ValidationError")) return null;
    throw e;
  }
}

// Only declared ids count when the change-set gate checks whether an Add is really a Modify.
async function existingResources(
  aws: AwsCaller,
  stack: { name: string; region: string },
  stackId: string,
  logicalIds: readonly string[],
  resourceReader?: ResourceReader,
): Promise<ReadonlySet<string>> {
  const ids = [...new Set(logicalIds)];
  if (ids.length === 0) return new Set();
  const listed = await (resourceReader ? resourceReader(stack.region, stackId) : listStackSummaries(aws, stackId));
  if (listed !== null) return new Set(ids.filter((id) => listed.has(id)));
  const described = await describeEachResource(
    aws,
    ids.map((logicalId) => ({ stack: stack.name, logicalId })),
    StackResourcesOut,
  );
  return new Set(ids.filter((id, i) => described[i]?.StackResources?.some((row) => row.LogicalResourceId === id)));
}

// Everything that must be read before the operator can be shown a card: what AWS itself says this template takes, and
// whether the stack is in a state that can accept the operation at all.
export async function preparePlan(deps: ExecuteDeps, input: PrepareInput): Promise<PrepareResult> {
  // Everything below reads and submits in the act's own region, not the session's.
  const region = input.act.stack?.region;
  const scoped =
    region === undefined
      ? deps
      : {
          ...deps,
          aws: inRegion(deps.aws, region),
          ...(deps.templateReader === undefined ? {} : { templateReader: inRegion(deps.templateReader, region) }),
        };
  try {
    return await readForPlan(scoped, input);
  } catch (e) {
    if (isAccessDenied(e)) {
      return refuse(
        ...awsFailureFacts(`${input.act.id} ${input.act.title}`, e),
        `Your session may not ${e.service}:${e.action}. AWS said ${e.code}.`,
        "Nothing has been read and nothing has been changed.",
      );
    }
    if (isExpiredSession(e)) {
      return refuse(
        `Your AWS session expired during ${e.service}:${e.action}. Nothing has been changed.`,
        `To continue, ${refreshCommand(deps.profile ?? null)}. Then run the same command again.`,
      );
    }
    // An act submits the template's URL at A03's key; AWS's reason says why that object could not be read.
    if (e instanceof AwsCallError && e.action === "GetTemplateSummary") {
      return refuse(
        ...awsFailureFacts(`${input.act.id} ${input.act.title}`, e),
        `Warden cannot read the template ${input.act.id} would submit, so there is nothing to plan and nothing to`,
        `approve. AWS answered ${e.code}${e.detail === null ? "" : ` (${e.detail})`} for`,
        `  ${input.templateUrl}`,
        `That is the template by its SHA-256 (${input.templateSha256.slice(0, 12)}…), in YOUR release bucket, where step`,
        `${ACT.stock} loads every file of this release. A step submits that URL rather than bytes this image carries,`,
        "so until the object is there and your session may read it, this step cannot be planned. Nothing has been changed.",
        `${ACT.stock}'s row, ${STOCK_ROW}, says whether this release is loaded: \`warden setup plan\` reads it.`,
      );
    }
    if (e instanceof AwsCallError) {
      return refuse(
        ...awsFailureFacts(`${input.act.id} ${input.act.title}`, e),
        `${e.service}:${e.action} ${failedWith(e)}${e.detail === null ? "" : `: ${e.detail}`}.`,
        `${input.act.id} was not planned, nothing has been submitted and nothing has been changed.`,
      );
    }
    throw e;
  }
}

async function readForPlan(deps: ExecuteDeps, input: PrepareInput): Promise<PrepareResult> {
  const act = input.act;
  const issues = actIssues(act);
  if (issues.length > 0) {
    return refuse(
      `${act.id} contradicts itself and will not be run. A disclosure that disagrees with its own change list cannot`,
      "check AWS's:",
      ...issues.map((text) => `  ${text}`),
    );
  }
  const stack = act.stack;
  if (stack === undefined) return refuse(`${act.id} is a ${act.kind} step; there is no stack operation to plan.`);
  if (!S3_URL.test(input.templateUrl)) {
    return refuse(
      "The template URL this step would submit is not a release object in S3, and Warden will not hand CloudFormation",
      "a URL it cannot describe to you. Nothing has been read and nothing has been changed.",
    );
  }

  const summary = await (deps.templateReader ?? deps.aws).call(
    "cloudformation",
    "GetTemplateSummary",
    { TemplateURL: input.templateUrl },
    TemplateSummaryOut,
  );
  const declared = new Map((summary.Parameters ?? []).map((p) => [p.ParameterKey ?? "", p]));
  const unknown = Object.keys(input.parameters).filter((name) => !declared.has(name));
  if (unknown.length > 0) {
    return refuse(
      `The template this step submits does not take ${unknown.join(", ")}.`,
      "The release and the step list disagree about this stack. This step submitted nothing.",
    );
  }
  const foreign = nonAsciiParams(input.parameters);
  if (foreign.length > 0) return refuse(nonAsciiSentence(foreign));
  const unsupplied = [...declared.entries()].filter(([name]) => !Object.hasOwn(input.parameters, name));
  const blank = unsupplied.filter(([, p]) => p.DefaultValue === undefined).map(([name]) => name);
  // The other half of the same split: what AWS will fill in from the template, and therefore report back.
  const defaulted = new Set(unsupplied.filter(([, p]) => p.DefaultValue !== undefined).map(([name]) => name));
  if (blank.length > 0) {
    return refuse(
      `AWS says this template needs values for ${blank.join(", ")} and this step has none.`,
      "This step submitted nothing.",
    );
  }
  const wanted = summary.Capabilities ?? [];
  const missing = wanted.filter((c) => !stack.capabilities.includes(c as "CAPABILITY_IAM"));
  if (missing.length > 0) {
    return refuse(
      `AWS says this template needs ${missing.join(", ")}, and the step you are being shown does not acknowledge it.`,
      `AWS's reason: ${summary.CapabilitiesReason ?? "AWS gave none"}`,
      "Warden will not acknowledge a capability on your behalf that the step summary did not name. This step submitted nothing.",
    );
  }

  const existing = await readStackStatus(deps.aws, stack.name);
  if (existing !== null) {
    if (inProgress(existing.status) && existing.status !== "REVIEW_IN_PROGRESS") {
      return refuse(
        `${stack.name} is ${existing.status}: CloudFormation is working on it now.`,
        `Watch it finish, then run this again. Warden will not interrupt a stack operation. ${existing.id}`,
      );
    }
    if (
      input.failedCreate === "stopped-install" &&
      (NEEDS_DELETING.has(existing.status) || FAILED_CREATE.has(existing.status))
    ) {
      const events = await newStackEvents(inRegion(deps.aws, stack.region), existing.id, new Set(), new Date(0)).catch(
        () => [],
      );
      const cause = firstFailure(events);
      return refuse(...failedInitialStackLines(stack.name, cause?.reason || existing.reason));
    }
    const recovering = input.failedCreate === "gate" && RECOVERABLE.has(existing.status);
    if (NEEDS_DELETING.has(existing.status) && !recovering) {
      return refuse(
        `${stack.name} is ${existing.status}. CloudFormation cannot update or re-create a stack in that state:`,
        "the stack has to be deleted first, and that delete is yours to run, not Warden's.",
        `  aws cloudformation delete-stack --stack-name ${existing.id} --region ${stack.region}`,
        ...(act.disclosure.retains.length === 0
          ? ["Nothing this stack made is kept by a delete."]
          : [
              "Deleting it keeps these, which carry DeletionPolicy or UpdateReplacePolicy Retain:",
              ...act.disclosure.retains.map((r) => `  ${r.logicalId}${r.name === "" ? "" : ` (${r.name})`} — ${r.why}`),
            ]),
      );
    }
  }

  const attempt = input.attempt ?? 1;
  const failed =
    existing !== null && input.failedCreate === "gate" && RECOVERABLE.has(existing.status)
      ? { stackId: existing.id, status: existing.status }
      : undefined;
  const noEcho = new Set((summary.Parameters ?? []).filter((p) => p.NoEcho === true).map((p) => p.ParameterKey ?? ""));
  // An update of a stack that exists: its declaration is the change set the install service plans for it, read before
  // the plan is hashed so the hash covers the list the card shows.
  let update: { view: UpdateView; act: Act; fields?: Record<string, string> } | undefined;
  if (existing !== null && failed === undefined && input.preview !== undefined && UPDATABLE.has(existing.status)) {
    const previewed = await input.preview({ act, parameters: input.parameters });
    if (previewed !== null) {
      if (!previewed.ok) {
        return refuse(
          `${stack.name} already exists, so this step is an update of it, and the install service could not plan that update: ${previewed.code}.`,
          previewed.detail,
          "Nothing has been changed. The change list an update would make is read before it is shown, so there is nothing to approve yet.",
        );
      }
      update = {
        act: updateActOf(act, previewed.rows),
        ...(previewed.fields && { fields: previewed.fields }),
        view: {
          stack: stack.name,
          status: existing.status,
          rows: previewed.rows,
          moves: parameterMoves(existing.parameters, input.parameters, noEcho),
        },
      };
    }
  }
  const creating = existing === null || existing.status === "REVIEW_IN_PROGRESS";
  let creation: readonly TemplateResource[] | undefined;
  if ((creating || failed !== undefined) && input.creation !== undefined) {
    try {
      creation = input.creation();
    } catch {
      return refuse(
        `${stack.name}: could not determine the resources from the verified template and its parameters. Nothing was submitted.`,
      );
    }
  }
  const planned = {
    ...(creation === undefined ? {} : { creation }),
    ...(input.deployWindow && { deploy_window: input.deployWindow }),
    ...planFor(act, input.parameters, { url: input.templateUrl, sha256: input.templateSha256 }),
    ...(input.watch === undefined ? {} : { watch: input.watch }),
  };
  const withRecovery = failed === undefined ? planned : { ...planned, recover_stack_id: failed.stackId };
  const plan =
    update === undefined
      ? withRecovery
      : {
          ...withRecovery,
          declared: update.act.disclosure.changes,
          ...(update.fields && { gateFields: update.fields }),
        };
  const sha = planSha256(plan);
  // Every read this plan needs happens BEFORE the journal says it was planned. An update is held to the change list
  // it declares, not to the resources the stack carries.
  const carried =
    creating || update !== undefined
      ? new Set<string>()
      : await existingResources(
          deps.aws,
          stack,
          existing.id,
          act.disclosure.changes.map((c) => c.logicalId),
          deps.resourceReader,
        );
  deps.journal.append(
    {
      act_id: act.id,
      event: "planned",
      plan_sha256: sha,
      parameters: journalParameters(plan.parameters, noEcho),
      ...(existing === null ? {} : { stack_id: existing.id }),
      status: existing?.status ?? "no such stack",
    },
    deps.now(),
  );
  return {
    ok: true,
    prepared: {
      act: update?.act ?? act,
      ...(input.installId === undefined ? {} : { installId: input.installId }),
      plan,
      planSha256: sha,
      changeSetType: creating ? "CREATE" : "UPDATE",
      changeSetName: changeSetNameFor(sha, act, attempt),
      clientToken: clientTokenFor(sha, attempt),
      templateUrl: input.templateUrl,
      attempt,
      noEcho,
      defaulted,
      stackId: existing?.id ?? null,
      existingResources: carried,
      ...(failed === undefined ? {} : { failedCreate: failed }),
      ...(update === undefined ? {} : { update: update.view }),
    },
  };
}

export function failedCreateLines(f: { stackId: string; status: string }): string[] {
  if (f.status === "REVIEW_IN_PROGRESS") {
    return [
      `${f.stackId} is ${f.status}: an earlier attempt's change set failed at creation, so the stack never executed and holds no resource.`,
      "Approving this step asks the install service first to remove that empty stack, and anything an earlier rollback of the",
      "same stack kept under this install's fixed names, each only once proved empty and made by an earlier create; the",
      "gate's step summary names each one and its proof before anything is removed, and refuses, removing nothing, when any one",
      "is not. The step then creates the stack again.",
    ];
  }
  return [
    `${f.stackId} is ${f.status}: its first create failed${f.status === "ROLLBACK_FAILED" ? " and rollback did not finish" : ""}.`,
    "Approving this step asks the install service first to remove that stack and what it kept, each only once proved empty",
    "and made by this create; the install service's step summary names each one and its proof before anything is removed, and refuses,",
    "removing nothing, when any one is not. The step then creates the stack again.",
  ];
}

// ---- what an act can end as ----

export type ActOutcome =
  | { state: "done"; stackId: string; changeSetId: string; verdict: VerifyVerdict; rederivation: Rederivation }
  | { state: "already"; stackId: string; changeSetId: string; verdict: VerifyVerdict }
  // CloudFormation reported no change AND the estate does not say the act is done.
  | { state: "already_unverified"; stackId: string; changeSetId: string; verdict: VerifyVerdict }
  | { state: "not_declared"; changeSetId: string; gate: GateResult; rows: readonly ChangeRow[]; dropped: string }
  // The gate passed, AWS's own change list was printed, and the operator stopped there. Nothing was executed and
  // nothing is half-done: a change set that is never executed changes no resource.
  | { state: "not_executed"; changeSetId: string; dropped: string }
  | { state: "change_list_refused"; changeSetId: string; reason: string; dropped: string }
  | { state: "changes_unread"; changeSetId: string; pages: number }
  | { state: "replanned"; approved: string; about: string }
  | { state: "sdk_missing"; service: string; action: string; detail: string }
  | {
      state: "rolled_back";
      stackId: string;
      status: string;
      cause: StackEvent | null;
      survivors: readonly string[];
      stranded?: readonly string[];
    }
  | {
      state: "unknown";
      stackId: string | null;
      lastStatus: string | null;
      reason: string;
      awsFacts?: readonly string[];
    }
  | { state: "verify_failed"; stackId: string; verdict: VerifyVerdict; rederivation: Rederivation }
  // The stack operation completed and re-derivation agrees, and the row that verifies this act has not read an estate
  // that says so — because it is still waiting, or because it could not be run at all.
  | {
      state: "executed_unverified";
      stackId: string;
      changeSetId: string;
      verdict: VerifyVerdict;
      rederivation: Rederivation;
    }
  | { state: "diverged"; stackId: string; rederivation: Rederivation; verdict: VerifyVerdict }
  | { state: "denied"; service: string; action: string; code: string; awsLines?: readonly string[] }
  // The deploy window did not open: nothing was submitted to CloudFormation by that step.
  | { state: "window_refused"; code: WindowRefusal["code"]; lines: readonly string[] }
  | { state: "failed"; stackId: string | null; reason: string; awsLines?: readonly string[] };

export interface ExecuteOptions {
  hasFollowingAct?: boolean;
  resumeCommand?: string;
  principal?: string;
  approvedBy: "typed" | "flags";
  // The plan hash the approval carried — the one the card printed, or the one `--plan-sha` named. Required, because an
  // approval bound to nothing but an act id approves any parameter map at all.
  approvedPlanSha256: string;
  watchBudgetMs?: number;
  pollMs?: number;
}

// Everything after the approval. One act, one stack operation, one outcome.
export const OUTCOME_KIND: Readonly<Record<ActOutcome["state"], ActOutcomeKind>> = {
  done: "verified",
  already: "verified",
  already_unverified: "unknown",
  executed_unverified: "executed",
  not_declared: "refused",
  not_executed: "stopped",
  replanned: "stopped",
  change_list_refused: "failed",
  changes_unread: "failed",
  sdk_missing: "failed",
  rolled_back: "failed",
  unknown: "unknown",
  verify_failed: "failed",
  diverged: "failed",
  denied: "failed",
  window_refused: "refused",
  failed: "failed",
};

// The act engine, with one outcome line per run: started, finished, outcome, duration and the plan it ran.
export async function executeAct(
  deps: ExecuteActDeps,
  prepared: Prepared,
  options: ExecuteOptions,
): Promise<ActOutcome> {
  const started = deps.now();
  const outcome = await executeActOnce(deps, prepared, options);
  journalOutcome(deps.journal, {
    act: prepared.act.id,
    started,
    finished: new Date(Math.max(deps.now().getTime(), started.getTime())),
    outcome: OUTCOME_KIND[outcome.state],
    plan_sha256: prepared.planSha256,
  });
  return outcome;
}

function unknownAwsFacts(act: Act, unknown: unknown): { awsFacts?: readonly string[] } {
  if (!(unknown instanceof CloudFormationOutcomeUnknown)) return {};
  const error = unknown.sendFailure instanceof AwsCallError ? unknown.sendFailure : unknown.cause;
  if (!(error instanceof AwsCallError) || error.httpStatus === null) return {};
  return {
    awsFacts: [
      ...awsFailureFacts(`${act.id} ${act.title}`, error),
      ...(awsFailureClass(error) === "temporary" ? [AWS_WAIT_TO_RESUME] : []),
    ],
  };
}

async function executeActOnce(deps: ExecuteActDeps, prepared: Prepared, options: ExecuteOptions): Promise<ActOutcome> {
  const act = prepared.act;
  const stack = act.stack;
  if (stack === undefined) return finish(deps, act, { state: "failed", stackId: null, reason: "no stack to act on" });
  // The card is the consent.
  if (options.approvedPlanSha256 !== prepared.planSha256) {
    return finish(deps, act, { state: "replanned", approved: options.approvedPlanSha256, about: prepared.planSha256 });
  }
  try {
    const regional = { ...deps, aws: inRegion(deps.aws, stack.region) };
    const recovered = await readPreparedExecution(
      regional,
      prepared,
      options.watchBudgetMs ?? act.disclosure.typicalMs * WATCH_BUDGET_MULTIPLIER,
    );
    if (recovered)
      return finishExecutedStack(regional, prepared, recovered.stackId, recovered.changeSetId, recovered.watched);
    return await run(regional, prepared, options);
  } catch (e) {
    const display = (error: AwsCallError) =>
      awsFailureLines(`${act.id} ${act.title}`, error, {
        command: "setup",
        resume: options.resumeCommand ?? "`warden setup go`",
        remove: "`warden uninstall`",
        ...(options.principal === undefined ? {} : { principal: options.principal }),
        ...(act.disclosure.actions.some(([service, action]) => service === error.service && action === error.action)
          ? {
              permissionSource: `The approved plan lists ${error.service}:${error.action} under this step's AWS actions.`,
            }
          : {}),
        conflict: [
          `${act.id} failed: ${error.service}:${error.action} ${failedWith(error)}. Nothing is retried and nothing is undone.`,
        ],
      });
    if (e instanceof CloudFormationProposalApprovalMismatch)
      return finish(deps, act, {
        state: "unknown",
        stackId: prepared.stackId,
        lastStatus: null,
        reason: formatSetupRefusal("BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH", "APPROVED", `${e.message}`),
      });
    if (e instanceof CloudFormationOutcomeUnknown) {
      return finish(deps, act, {
        state: "unknown",
        stackId: prepared.stackId,
        lastStatus: null,
        reason: formatSetupRefusal("CFN_OUTCOME_UNKNOWN", "APPROVED", `${e.message}`),
        ...unknownAwsFacts(act, e),
      });
    }
    if (isAccessDenied(e)) {
      return finish(deps, act, {
        state: "denied",
        service: e.service,
        action: e.action,
        code: e.code,
        awsLines: display(e),
      });
    }
    if (isExpiredSession(e)) {
      return finish(deps, act, {
        state: "unknown",
        stackId: prepared.stackId,
        lastStatus: null,
        awsFacts: awsFailureFacts(`${act.id} ${act.title}`, e),
        reason: `your AWS session expired during ${e.service}:${e.action}. Whether that call landed is not known here — read the stack.`,
      });
    }
    // An SDK package the image does not carry is an image problem, and the sentence has to say so: the ordinary "failed
    // with SdkUnavailable" reads as an AWS problem and names no fix.
    if (e instanceof AwsCallError && e.code === "SdkUnavailable") {
      return finish(deps, act, {
        state: "sdk_missing",
        service: e.service,
        action: e.action,
        detail: e.detail ?? "the SDK package did not load",
      });
    }
    if (e instanceof AwsCallError) {
      return finish(deps, act, {
        state: "failed",
        stackId: prepared.stackId,
        // Warden's own hold on a leftover stack carries the stack, why and the scoped step on the lines after.
        reason: `${e.service}:${e.action} ${failedWith(e)}${e.code === "BOOTSTRAP_STACK_HELD" && e.detail ? `\n${e.detail}` : ""}`,
        ...(e.httpStatus === null ? {} : { awsLines: display(e) }),
      });
    }
    throw e;
  }
}

/**
 * The change set of an act that will not execute is deleted, and the sentence says so. A delete that fails is said as
 * plainly: the change set is then still on the stack, named, and the person may delete it.
 */
function dropChangeSet(
  deps: ExecuteActDeps,
  at: { changeSetId: string; stackId: string; region: string },
): Promise<string> {
  return dropPreparedChangeSet(deps, at);
}

async function refuseChangeList(
  deps: ExecuteActDeps,
  act: Act,
  at: { changeSetId: string; stackId: string; region: string },
  reason: string,
  raw: readonly unknown[],
): Promise<ActOutcome> {
  deps.refusedChangeRows?.(at.changeSetId, raw);
  const dropped = await dropChangeSet(deps, at);
  return finish(deps, act, { state: "change_list_refused", changeSetId: at.changeSetId, reason, dropped });
}

const OWN_REFUSAL = /\bfailed with ([A-Z][A-Z0-9_]*[A-Z0-9])\b/;

/**
 * A stack's first creation that did not land. CloudFormation's own reason is AWS's; a refusal code of setup's own is
 * Warden's, and then the stop names that one stack, its scoped step and the resume line, never the whole install's
 * removal.
 */
export function failedInitialStackLines(stack: string, reason: string | null, resume?: string): string[] {
  const [head = "", ...steps] = (reason ?? "").split("\n");
  const safe = safeStackFailureReason(head).replace(/\.+$/, "");
  const code = OWN_REFUSAL.exec(safe)?.[1];
  if (code !== undefined && Object.hasOwn(SETUP_REFUSALS, code))
    return [
      `${stack} stopped on Warden's own check (${code}), not on an error from AWS: ${safe}.`,
      ...steps.map((line) => safeStackFailureReason(line)).filter((line) => line !== ""),
      `Only ${stack} is affected; the steps before it stay in place.`,
      resume === undefined
        ? "Then resume the approved plan with the command that started it."
        : `Then resume the approved plan: ${resume}`,
    ];
  return [
    `${stack} failed. ${safe === "" ? "AWS did not report a failure reason." : `AWS reported ${safe}.`}`,
    "Run `warden uninstall` in the account administrator’s session.",
    "Then run `warden setup go`.",
  ];
}

async function run(deps: ExecuteActDeps, prepared: Prepared, options: ExecuteOptions): Promise<ActOutcome> {
  const act = prepared.act;
  const stack = act.stack;
  if (stack === undefined) return { state: "failed", stackId: null, reason: "no stack to act on" };
  deps.journal.append(
    { act_id: act.id, event: "approved", plan_sha256: prepared.planSha256, status: options.approvedBy },
    deps.now(),
  );

  // The workstation applies: said on every act, because nothing independent re-checks it.
  deps.out(deps.stackOps.residual);
  // Only the mode in the approved plan permits holding across the change-list comparison.
  const budgetMs = act.disclosure.typicalMs + WINDOW_CLOSE_BUDGET_MS;
  const approvedHold =
    prepared.plan.deploy_window === HELD_PLAN &&
    planSha256(prepared.plan) === prepared.planSha256 &&
    deps.confirmExecute === undefined;
  const shared =
    approvedHold &&
    deps.stackOps.window.roleGeneration === "2" &&
    deps.heldSession?.install === (deps.installId ?? prepared.installId) &&
    options.approvedBy === "flags" &&
    sharedStackAct(act.id)
      ? deps.heldSession
      : undefined;
  if (deps.heldSession && !shared) await deps.heldSession.finish();
  let held: HeldWindow | null = null;
  if (shared) {
    const workMs = deps.heldWorkMs ?? act.disclosure.typicalMs;
    const opened = await shared.acquire(deps.stackOps.window, workMs + SETUP_PROPOSAL_ESTIMATE_MS);
    if (!opened.ok) return finish(deps, act, windowRefused(act, opened, deps.stackOps.window));
    held = opened.value;
  } else if (approvedHold && deps.now().getTime() + budgetMs < (deps.sessionEndMs ?? 0) && budgetMs <= HELD_CAP_MS) {
    const opened = await openHeldWindow(deps.stackOps.window);
    if (!opened.ok) return finish(deps, act, windowRefused(act, opened, deps.stackOps.window));
    held = opened.held;
    const lease = held.lease;
    lease.dispatchDeadline = () =>
      Math.min(
        lease.openedMs + HELD_CAP_MS,
        deps.stackOps.window.now() + (deps.sessionEndMs ?? 0) - deps.now().getTime(),
      ) - budgetMs;
  } else if (approvedHold) {
    deps.out(
      "The next operation and full close do not fit the held window budget. Creation and execution will use separate windows.",
    );
    deps.journal.append(
      { act_id: act.id, event: "stack_event", status: "per-step window budget", plan_sha256: prepared.planSha256 },
      deps.now(),
    );
  }
  // The held window's one close, saying what it found when this act's own lease or marker still holds the grant.
  // Shown once, however often the close is reached (after the watch, on an empty change set, and in the finally).
  let finishShown: HeldFinish | null = null;
  const finishHeld = async (): Promise<HeldFinish | null> => {
    if (held === null || shared) return null;
    if (finishShown !== null) return finishShown;
    const result = await held.finish();
    if (result.state === "handed_off") {
      const until = new Date(result.expires * 1000).toISOString();
      const holder = `${result.opener} under lease ${result.key} until ${until}`;
      if (deps.stackOps.window.now() >= result.expires * 1000) {
        const detail = `The successor ${holder} expired before the handoff could be reported.`;
        deps.out(detail);
        finishShown = { state: "failed", detail };
        return finishShown;
      } else {
        deps.out(`The deploy window is still held by ${holder}; it closes when that holder finishes.`);
        deps.journal.append(
          {
            act_id: act.id,
            event: "handoff",
            status: "deploy window",
            plan_sha256: prepared.planSha256,
            evidence: [
              { label: "opener", value: result.opener },
              { label: "lease", value: result.key },
              { label: "until", value: until },
            ],
          },
          deps.now(),
        );
      }
    }
    finishShown = result;
    const untilMs = held.lease.expires * 1000;
    const until = untilMs > deps.now().getTime() ? ` until ${new Date(untilMs).toISOString()}` : "";
    if (result.state === "failed")
      deps.out(
        `The deploy window could not be closed: ${result.detail}. Deploy's grant stays attached under lease ${held.lease.key}${until}; the gate's bell closes it after that, and warden setup recover --window can close an expired EKS cluster installation window.`,
      );
    else if (result.state === "held" && result.own)
      deps.out(
        until === ""
          ? `The deploy window stays held by this step's stack operation under lease ${held.lease.key}; the gate's bell closes it when the operation settles, and warden setup recover --window can close an expired EKS cluster installation window.`
          : `The deploy window stays held under lease ${held.lease.key}${until}; the gate's bell closes it after that, and warden setup recover --window can close an expired EKS cluster installation window.`,
      );
    return result;
  };
  try {
    return await runInWindows({ ...deps, heldSession: shared }, prepared, options, held, finishHeld);
  } finally {
    await finishHeld();
  }
}

function incompleteClose(
  result: HeldFinish | null,
  stackId: string | null,
  hasFollowingAct = false,
): ActOutcome | null {
  if (!result || result.state === "released") return null;
  if (result.state === "handed_off") {
    if (hasFollowingAct) return null;
    return {
      state: "failed",
      stackId,
      reason: `Deploy window close incomplete. The deploy window is still held by ${result.opener} under lease ${result.key} until ${new Date(result.expires * 1000).toISOString()}; run the same command again after that.`,
    };
  }
  const detail = result.state === "failed" ? result.detail : result.state;
  return {
    state: "failed",
    stackId,
    reason: `Deploy window close incomplete (${detail}). Resume setup to reconcile it.`,
  };
}

async function runInWindows(
  deps: ExecuteActDeps,
  prepared: Prepared,
  options: ExecuteOptions,
  initialHeld: HeldWindow | null,
  finishHeld: () => Promise<HeldFinish | null>,
): Promise<ActOutcome> {
  let held = initialHeld;
  const act = prepared.act;
  const stack = act.stack;
  if (stack === undefined) return { state: "failed", stackId: null, reason: "no stack to act on" };
  const createPhase = async (pollSleep: (ms: number) => Promise<void>) => {
    const created = await createPreparedChangeSet(deps, prepared, pollSleep, () =>
      deps.stackOps.createChangeSet(
        {
          StackName: stack.name,
          TemplateURL: prepared.templateUrl,
          ChangeSetName: prepared.changeSetName,
          ChangeSetType: prepared.changeSetType,
          ClientToken: prepared.clientToken,
          Capabilities: [...stack.capabilities],
          Description: `wardensec setup ${act.id} plan ${prepared.planSha256.slice(0, 16)}`,
          Parameters: Object.keys(prepared.plan.parameters)
            .sort()
            .map((name) => ({ ParameterKey: name, ParameterValue: prepared.plan.parameters[name] ?? "" })),
        },
        stack.region,
      ),
    );
    const changeSetId = created.id ?? prepared.changeSetName;
    const clientToken = created.clientToken ?? prepared.clientToken;
    const stackId = created.stackId ?? prepared.stackId ?? stack.name;
    deps.journal.append(
      {
        act_id: act.id,
        event: "submitted",
        plan_sha256: prepared.planSha256,
        stack_id: stackId,
        change_set_id: changeSetId,
        client_token: clientToken,
        status: prepared.changeSetType,
      },
      deps.now(),
    );
    if (prepared.changeSetType === "CREATE") {
      deps.out(
        "A change set on a new stack creates the stack record now, in REVIEW_IN_PROGRESS. Nothing else exists until execute.",
      );
    }
    const pollMs = options.pollMs ?? CHANGE_SET_POLL_MS;
    const described = await awaitChangeSet(deps, changeSetId, pollMs, pollSleep);
    if (
      described.Status === "FAILED" &&
      !isEmptyChangeSet(described) &&
      deps.stackOps.retryInitialChangeSet &&
      (!held?.lease.dispatchDeadline ||
        (deps.stackOps.window.now() <= held.lease.dispatchDeadline() &&
          deps.stackOps.window.now() - creationStarted <= act.disclosure.typicalMs))
    ) {
      deps.out(
        `${stack.name} could not prepare its change set. AWS reported ${safeStackFailureReason(described.StatusReason ?? "no reason")}.`,
      );
      const retry = await deps.stackOps
        .retryInitialChangeSet({ changeSetId, stackId, region: stack.region })
        .catch((error: unknown) => {
          if (error instanceof CloudFormationOutcomeUnknown) throw error;
          return null;
        });
      if (retry !== null) {
        deps.journal.append(
          {
            act_id: act.id,
            event: "submitted",
            plan_sha256: prepared.planSha256,
            stack_id: stackId,
            change_set_id: retry.changeSetId,
            client_token: retry.clientToken,
            status: prepared.changeSetType,
          },
          deps.now(),
        );
        return { ...retry, stackId, described: await awaitChangeSet(deps, retry.changeSetId, pollMs, pollSleep) };
      }
    }
    return { changeSetId, stackId, described, clientToken };
  };
  // Held: the creation runs under the held lease, its poll renewing the lease as the watch does. Split: its own
  // lease, closed once CloudFormation has created the change set or failed it, exactly as before.
  if (!deps.heldSession && held?.lease.dispatchDeadline && deps.stackOps.window.now() > held.lease.dispatchDeadline()) {
    const closed = await finishHeld();
    if (closed?.state !== "released")
      return finish(deps, act, {
        state: "failed",
        stackId: null,
        reason: "The held lease could not be released before change-set creation.",
      });
    held = null;
  }
  const creationStarted = deps.stackOps.window.now();
  const creationLease = held?.lease;
  const creating =
    creationLease === undefined
      ? await inCreateWindow(deps.stackOps.window, () => createPhase(deps.sleep))
      : {
          ok: true as const,
          value: await withWindowDispatch(deps.stackOps.window, creationLease, () =>
            createPhase(async (ms) => {
              await deps.sleep(ms);
              await renewIfDue(deps.stackOps.window, creationLease);
            }),
          ),
        };
  if (!creating.ok) return finish(deps, act, windowRefused(act, creating, deps.stackOps.window));
  const { changeSetId, stackId, described, clientToken } = creating.value;
  const at = { changeSetId, stackId, region: stack.region };
  const inventoryRefusal = (rows: readonly ChangeRow[]) => {
    const differences = deps.inventoryDifferences?.(rows) ?? [];
    return differences.length === 0
      ? null
      : `The AWS change list differs from the approved resource list (${differences.join(", ")}).`;
  };
  if (isEmptyChangeSet(described)) {
    const mismatch = inventoryRefusal([]);
    if (mismatch !== null) return refuseChangeList(deps, act, at, mismatch, described.Changes ?? []);
    deps.out(`CloudFormation reports no change. Change set ${changeSetId} did nothing.`);
    deps.out(await dropChangeSet(deps, { changeSetId, stackId, region: stack.region }));
    if (act.id === ACT.frontDoor) await deps.heldSession?.park();
    const stop = incompleteClose(await finishHeld(), stackId, options.hasFollowingAct);
    if (stop) return finish(deps, act, stop);
    const verdict = await verifyAct(act, deps.verify);
    // "No change" is not "done".
    const settled = verdict.verdict === "verified" || verdict.verdict === "not_needed";
    const state = settled ? "already" : "already_unverified";
    return finish(deps, act, { state, stackId, changeSetId, verdict }, verdict);
  }
  if ((described.Status ?? "") !== "CREATE_COMPLETE") {
    const why = described.StatusReason ?? "AWS gave no reason";
    return finish(deps, act, {
      state: "failed",
      stackId,
      reason: `the change set is ${described.Status ?? "in no status AWS reported"}: ${why}${existenceHint(act, why)}`,
    });
  }

  // AWS row equality is a second check after this run creates the approved template and parameters.
  const raw: unknown[] = [...(described.Changes ?? [])];
  const read = await allChangeRows(deps, changeSetId, described, deps.inventoryDifferences !== undefined, raw);
  if (!read.ok) {
    if (read.unrepresented !== undefined)
      return refuseChangeList(
        deps,
        act,
        at,
        `Warden could not verify the AWS change list row for ${read.unrepresented}.`,
        raw,
      );
    return finish(deps, act, { state: "changes_unread", changeSetId, pages: read.pages });
  }
  const rows = read.rows;
  const mismatch = inventoryRefusal(rows);
  if (mismatch !== null) return refuseChangeList(deps, act, at, mismatch, raw);
  const gate = gateChanges(act, rows, { existingResources: prepared.existingResources });
  const out = gate.ok ? deps.out : (deps.changeListRefusal ?? deps.out);
  for (const line of renderChanges(act, gate, rows)) out(line);
  if (!gate.ok) {
    deps.refusedChangeRows?.(changeSetId, raw);
    const dropped = await dropChangeSet(deps, { changeSetId, stackId, region: stack.region });
    return finish(deps, act, { state: "not_declared", changeSetId, gate, rows, dropped });
  }

  // The gate passed, so what AWS says it will do is what the card said it would do.
  if (deps.confirmExecute !== undefined && !(await deps.confirmExecute({ act, changeSetId, rows }))) {
    const dropped = await dropChangeSet(deps, { changeSetId, stackId, region: stack.region });
    return finish(deps, act, { state: "not_executed", changeSetId, dropped });
  }

  // The execute: the stack's marker is written with its lease before the call, the lease is renewed through the
  // watch, and the window closes when the stack settles. Held, that lease is the creation's; split, it is a fresh
  // one, the confirm above having held none.
  const since = deps.now();
  const exactExecuteStack = stackId.startsWith("arn:") && changeSetId.startsWith("arn:") ? stackId : undefined;
  // An execute sent by stack ARN is marked by that ARN and its install: the protocol-3 journal binds the sent request
  // to its marker, and refused the live A05 execute whose marker named the stack alone.
  const installId = deps.installId ?? prepared.installId ?? prepared.plan.parameters.InstallId;
  const executeRef: OperationRef =
    exactExecuteStack !== undefined && installId !== undefined && /^[a-z2-7]{8}$/.test(installId)
      ? {
          region: stack.region,
          stack: stack.name,
          token: clientToken,
          exact: { stackId: exactExecuteStack, owner: installId },
        }
      : { region: stack.region, stack: stack.name, token: clientToken };
  const executionReceipt = {
    act_id: act.id,
    event: "stack_event" as const,
    plan_sha256: prepared.planSha256,
    stack_id: stackId,
    change_set_id: changeSetId,
    client_token: clientToken,
  };
  deps.journal.append({ ...executionReceipt, status: "ExecuteChangeSet prepared" }, since);
  let dispatchStarted = false;
  const closeUnsentExecution = () => {
    if (!dispatchStarted) deps.journal.append({ ...executionReceipt, status: "ExecuteChangeSet not sent" }, deps.now());
  };
  const startExecute = () => {
    dispatchStarted = true;
    return deps.stackOps.executeChangeSet({ changeSetId, stackId, clientToken, region: stack.region });
  };
  const watchExecuted = async (sleep: (ms: number) => Promise<void>) => {
    deps.onExecuted?.(stackId);
    deps.journal.append(
      {
        act_id: act.id,
        event: "executed",
        plan_sha256: prepared.planSha256,
        stack_id: stackId,
        change_set_id: changeSetId,
        client_token: clientToken,
      },
      deps.now(),
    );
    const ended = await watchStack(
      { aws: deps.aws, now: deps.now, sleep, out: deps.out },
      {
        stack: stackId,
        since,
        budgetMs: options.watchBudgetMs ?? act.disclosure.typicalMs * WATCH_BUDGET_MULTIPLIER,
      },
    );
    // A lost watch is still a failed observation. Only a fresh exact status and the latest
    // root event for this execution can settle its window without another setup run.
    let settled = ended.end === "terminal";
    if (!settled && executeRef.exact) {
      const status = await deps.stackOps.window.stackStatus(executeRef).catch(() => null);
      if (status) settled = await failedExecution(deps.aws, executeRef, status).catch(() => false);
    }
    return { value: ended, settled };
  };
  let watched: Awaited<ReturnType<typeof watchStack>>;
  const nowMs = deps.stackOps.window.now();
  const overran = nowMs - creationStarted > act.disclosure.typicalMs;
  const noteOverrun = () => {
    deps.out("The stack operation exceeded its estimate. Its window closes before the next operation.");
    deps.journal.append(
      {
        act_id: act.id,
        event: "stack_event",
        status: "deploy-window estimate exceeded",
        plan_sha256: prepared.planSha256,
      },
      deps.now(),
    );
  };
  if (
    held &&
    !deps.heldSession &&
    nowMs < (held.lease.expires - 300) * 1000 &&
    (overran ||
      nowMs + act.disclosure.typicalMs + WINDOW_CLOSE_BUDGET_MS >=
        Math.min(held.lease.openedMs + 60 * 60_000, nowMs + (deps.sessionEndMs ?? 0) - deps.now().getTime()))
  ) {
    if (overran) noteOverrun();
    const result = await finishHeld();
    if (result?.state !== "released") {
      closeUnsentExecution();
      return finish(deps, act, {
        state: "failed",
        stackId,
        reason: "The held window could not be released before starting a per-step window.",
      });
    }
    held = null;
  }
  if (held === null) {
    let operated: Awaited<ReturnType<typeof inOperationWindow<Awaited<ReturnType<typeof watchStack>>>>>;
    try {
      operated = await inOperationWindow(
        deps.stackOps.window,
        executeRef,
        startExecute,
        watchExecuted,
        deps.sleep,
        true,
        { executeStackId: exactExecuteStack },
      );
    } catch (error) {
      // A verification hold refused before the call was sent; anything else that is not a definite refusal may
      // have started the operation, whose lease and marker the window retains.
      if (error instanceof CloudFormationOutcomeUnknown)
        return finish(deps, act, {
          state: "unknown",
          stackId,
          lastStatus: null,
          ...unknownAwsFacts(act, error),
          reason: formatSetupRefusal(
            "CFN_OUTCOME_UNKNOWN",
            "APPROVED",
            "the execute call's answer was lost, so the stack operation may be running; the deploy window stays held under its lease and marker and was not closed over it",
          ),
        });
      throw error;
    }
    if (!operated.ok) {
      closeUnsentExecution();
      return finish(deps, act, windowRefused(act, operated, deps.stackOps.window));
    }
    watched = operated.value;
  } else {
    const workMs = deps.heldWorkMs ?? act.disclosure.typicalMs;
    const out = deps.heldSession
      ? await deps.heldSession.operate(
          deps.stackOps.window,
          workMs,
          executeRef,
          startExecute,
          watchExecuted,
          deps.sleep,
        )
      : await held.operate(executeRef, startExecute, watchExecuted, deps.sleep, exactExecuteStack);
    if (out.state === "retained") {
      if (!out.started) {
        closeUnsentExecution();
        // The marker's renewal, or the window's own check of the request before it was sent, refused, so nothing
        // was executed: the change set goes, and the window stays held for the left-window recovery on resume.
        const dropped = await dropChangeSet(deps, at);
        const reason =
          out.error instanceof RenewalRefused
            ? `the deploy-window lease could not be renewed (${
                {
                  expired: "its lease had expired",
                  changed: "its lease or complete policy record had changed",
                  uncertain: "an earlier IAM write is unconfirmed",
                  failed: "its lease could not be verified",
                  cap: "the window-tag limit was reached",
                  fuse: "the window's fuse deadline could not be kept ahead of the operation",
                }[out.error.reason]
              })`
            : `the deploy window stopped the execute before it was sent (${
                out.error instanceof WindowDiagnostic ? out.error.message.replace(/\.$/, "") : "an unclassified check"
              })`;
        return finish(deps, act, {
          state: "failed",
          stackId,
          reason: `${reason}, so nothing was executed; ${dropped} The window stays held for the recovery a resume runs first`,
        });
      }
      if (out.ambiguous && !(out.error instanceof CloudFormationOutcomeUnknown)) throw out.error;
      return finish(deps, act, {
        state: "unknown",
        stackId,
        lastStatus: null,
        ...unknownAwsFacts(act, out.error),
        reason: out.ambiguous
          ? formatSetupRefusal(
              "CFN_OUTCOME_UNKNOWN",
              "APPROVED",
              "the execute call's answer was lost, so the stack operation may be running; the deploy window stays held under its lease and marker and was not closed over it",
            )
          : "the stack operation was started and may still be running; the deploy window stays held under its lease and marker and was not closed over it",
      });
    }
    if (out.state === "failed" && out.value === undefined) {
      if (!out.started) {
        closeUnsentExecution();
        // The execute was never sent: the change set goes, the window closes in full, and the lines say exactly
        // that — the window did open, so the split path's refusal text would be false here.
        const dropped = await dropChangeSet(deps, at);
        const cap = out.error instanceof RenewalRefused && out.error.reason === "cap";
        const detail = cap
          ? out.error.message.replace(/\.$/, "")
          : `the stack's marker could not be written (${out.error instanceof AwsCallError ? `${out.error.service}:${out.error.action} ${out.error.code}` : out.error instanceof WindowDiagnostic ? out.error.message.replace(/\.$/, "") : "an error"})`;
        const closed = await finishHeld();
        const closeLine =
          closed !== null && closed.state === "settling"
            ? `The deploy window is settling until ${new Date(closed.settlingUntil).toISOString()}.`
            : closed !== null && closed.state === "released"
              ? "The deploy window was closed."
              : closed !== null && closed.state === "handed_off"
                ? "This step's lease was released; the window stays open under other sessions' leases."
                : "The deploy window could not be closed; resuming setup settles it first.";
        return finish(deps, act, {
          state: "window_refused",
          code: raiseSetupRefusal(cap ? "GATE_DEPLOY_WINDOW_BUSY" : "GATE_DEPLOY_WINDOW_REFUSED", "APPROVED"),
          lines: [`${act.id}: ${detail}, so nothing was executed.`, dropped, closeLine],
        });
      }
      throw out.error;
    }
    watched = out.value as Awaited<ReturnType<typeof watchStack>>;
    if (deps.stackOps.window.now() - nowMs > act.disclosure.typicalMs) noteOverrun();
  }
  if (watched.end === "error") {
    const e = watched.error;
    if (isAccessDenied(e)) throw e;
    const reason = isExpiredSession(e)
      ? "credential_expired_while_watching"
      : e instanceof AwsCallError
        ? `the watch lost AWS: ${e.service}:${e.action} ${e.code}`
        : "the watch stopped for a reason that was not AWS";
    return finish(deps, act, { state: "unknown", stackId, lastStatus: watched.lastStatus, reason });
  }
  if (watched.end === "timeout") {
    return finish(deps, act, {
      state: "unknown",
      stackId,
      lastStatus: watched.lastStatus,
      reason: "the watch ran out of time; CloudFormation did not",
    });
  }
  const stop = incompleteClose(await finishHeld(), stackId, options.hasFollowingAct);
  if (stop) return finish(deps, act, stop);
  return finishExecutedStack(deps, prepared, stackId, changeSetId, watched);
}

async function finishExecutedStack(
  deps: ExecuteActDeps,
  prepared: Prepared,
  stackId: string,
  changeSetId: string,
  watched: Extract<Awaited<ReturnType<typeof watchStack>>, { end: "terminal" }>,
): Promise<ActOutcome> {
  const act = prepared.act;
  const stack = act.stack;
  if (!stack) throw new Error("The approved plan names no stack.");
  // DNS is polled during verification after the edge has settled. Detach first.
  if (act.id === ACT.frontDoor) await deps.heldSession?.park();
  for (const event of watched.events) {
    if (event.status.endsWith("_FAILED")) {
      deps.journal.append(
        {
          act_id: act.id,
          event: "stack_event",
          stack_id: stackId,
          status: event.status,
          reason: `${event.logicalId} (${event.resourceType}): ${event.reason}`,
        },
        deps.now(),
      );
    }
  }
  if (watched.status !== "CREATE_COMPLETE" && watched.status !== "UPDATE_COMPLETE") {
    return finish(deps, act, {
      state: "rolled_back",
      stackId,
      status: watched.status,
      cause: firstFailure(watched.events),
      survivors: survivingResources(watched.events),
      stranded: strandedCertificates(watched.events.map((e) => ({ ...e, type: e.resourceType }))),
    });
  }

  await protectStack(deps, stackId, stack.region);
  const verdict = await verifyAct(act, deps.verify);
  const rederivation = await rederiveFromEstate(deps.aws, prepared.plan, prepared.defaulted);
  if (!rederivation.ok) return finish(deps, act, { state: "diverged", stackId, rederivation, verdict }, verdict);
  if (verdict.verdict === "verified" || verdict.verdict === "not_needed") {
    return finish(deps, act, { state: "done", stackId, changeSetId, verdict, rederivation }, verdict);
  }
  // Only a row that READ an estate and disagreed is the dangerous one.
  if (verdict.verdict === "failed") {
    return finish(deps, act, { state: "verify_failed", stackId, verdict, rederivation }, verdict);
  }
  return finish(deps, act, { state: "executed_unverified", stackId, changeSetId, verdict, rederivation }, verdict);
}

// Termination protection: one of the fences a single account gets instead of a service control policy. A change set
// cannot carry it, so every act that leaves its stack complete turns it on, and so turns it back on if somebody took it
// off.
async function protectStack(deps: ExecuteActDeps, stackId: string, region: string): Promise<void> {
  try {
    await deps.stackOps.enableTerminationProtection?.(stackId, region);
  } catch (e) {
    if (!(e instanceof AwsCallError)) throw e;
    // In an organisation the install guard refuses this call to everyone but the gate and the retire, and it refuses
    // every delete of the stack to them alike: the fence termination protection stands in for in a single account.
    if (e.deniedBy === "service control policy") {
      deps.out(
        "Termination protection was not changed: in this organization the install policy (an explicit deny in a service control policy) refuses every delete of this stack but the install service's and the uninstall function's, which is the session cutoff termination protection stands in for in a single account. Nothing more is needed.",
      );
      return;
    }
    deps.out(
      `Termination protection is not on for this stack: cloudformation:UpdateTerminationProtection answered ${e.code}. Run the step again to turn it on.`,
    );
  }
}

async function awaitChangeSet(
  deps: ExecuteDeps,
  changeSetId: string,
  pollMs: number,
  sleep: (ms: number) => Promise<void> = deps.sleep,
): Promise<ChangeSetOut> {
  const started = deps.now().getTime();
  for (;;) {
    const described = await deps.aws.call(
      "cloudformation",
      "DescribeChangeSet",
      { ChangeSetName: changeSetId },
      ChangeSetOut,
    );
    const status = described.Status ?? "";
    if (status !== "CREATE_PENDING" && status !== "CREATE_IN_PROGRESS") return described;
    if (deps.now().getTime() - started >= CHANGE_SET_BUDGET_MS) return described;
    await sleep(pollMs);
  }
}

// Every row of the change set, across every page.
async function allChangeRows(
  deps: ExecuteDeps,
  changeSetId: string,
  first: ChangeSetOut,
  strict: boolean,
  raw: unknown[],
): Promise<{ ok: true; rows: ChangeRow[] } | { ok: false; pages: number; unrepresented?: string }> {
  const logged = new Set<string>();
  const validate = (page: ChangeSetOut) =>
    strict
      ? unrepresentedChange(page, (name) => {
          if (logged.has(name)) return;
          logged.add(name);
          deps.out(`Unknown AWS change fields ${name}.`);
        })
      : null;
  const invalid = validate(first);
  if (invalid !== null) return { ok: false, pages: 1, unrepresented: invalid };
  const rows = changeRows(first);
  let token = first.NextToken;
  for (let page = 1; token !== undefined && token !== ""; page++) {
    if (page >= MAX_CHANGE_SET_PAGES) return { ok: false, pages: page };
    const next = await deps.aws.call(
      "cloudformation",
      "DescribeChangeSet",
      { ChangeSetName: changeSetId, NextToken: token },
      ChangeSetOut,
    );
    raw.push(...(next.Changes ?? []));
    const invalid = validate(next);
    if (invalid !== null) return { ok: false, pages: page + 1, unrepresented: invalid };
    rows.push(...changeRows(next));
    token = next.NextToken;
  }
  return { ok: true, rows };
}

// ---- recording and saying what happened ----

const JOURNAL_EVENT = {
  done: "verified",
  already: "verified",
  // Resolved per verdict below rather than here: a row that answered `problem` is a failure, and one still waiting,
  // waived, or unrunnable is not.
  already_unverified: "unknown",
  not_declared: "failed",
  // `shown`, because that is exactly what happened: the change set was put in front of the operator and nothing
  // followed it.
  not_executed: "shown",
  change_list_refused: "failed",
  changes_unread: "failed",
  replanned: "failed",
  sdk_missing: "failed",
  rolled_back: "failed",
  unknown: "unknown",
  verify_failed: "failed",
  executed_unverified: "unknown",
  diverged: "diverged",
  denied: "failed",
  window_refused: "failed",
  failed: "failed",
} as const;

function journalEventFor(outcome: ActOutcome): JournalEvent {
  if (outcome.state === "already_unverified") return outcome.verdict.verdict === "failed" ? "failed" : "unknown";
  return JOURNAL_EVENT[outcome.state];
}

function finish(deps: ExecuteActDeps, act: Act, outcome: ActOutcome, verdict?: VerifyVerdict): ActOutcome {
  const lines = outcomeLines(act, outcome);
  deps.journal.append(
    {
      act_id: act.id,
      event: journalEventFor(outcome),
      status: outcome.state,
      reason: "awsLines" in outcome && outcome.awsLines ? outcome.awsLines.slice(0, 4).join(" ") : lines.join(" "),
      ...("stackId" in outcome && outcome.stackId !== null ? { stack_id: outcome.stackId } : {}),
      ...("changeSetId" in outcome ? { change_set_id: outcome.changeSetId } : {}),
      ...(verdict !== undefined && verdict.verdict !== "unverifiable"
        ? { row: act.verifiedBy, evidence: verdict.result.evidence.map((e) => ({ label: e.label, value: e.value })) }
        : {}),
    },
    deps.now(),
  );
  const out =
    outcome.state === "change_list_refused" || outcome.state === "not_declared"
      ? (deps.changeListRefusal ?? deps.out)
      : deps.out;
  for (const line of lines) out(line);
  return outcome;
}

// table, in sentences.
export function outcomeLines(act: Act, outcome: ActOutcome): string[] {
  const region = act.stack?.region ?? "";
  switch (outcome.state) {
    case "done":
      return [
        `${act.id} is done and ${act.verifiedBy} agrees, read from the environment rather than from AWS's answer.`,
      ];
    case "already":
      return [`${act.id} was already as you asked. Nothing was executed; ${act.verifiedBy} verified the environment.`];
    case "already_unverified":
      return [
        `${act.id} is NOT verified. CloudFormation reported no change, so nothing was executed — and ${act.verifiedBy}`,
        "did not then read an environment that says this step is done. Those are two separate readings and only one of them",
        "happened.",
        verifySentence(act, outcome.verdict),
        "Nothing was executed, nothing is undone and nothing is retried. Run this again once the reason above is",
        "settled: it re-reads the environment.",
      ];
    case "not_executed":
      return [
        `${act.id} was NOT executed. CloudFormation's own change list was read and you stopped there, which is the`,
        "whole reason it is shown.",
        `${outcome.dropped} Nothing in your account was created or modified by this step.`,
      ];
    case "not_declared":
      return [
        `${act.id} STOPPED: CloudFormation reported ${outcome.gate.findings.length} change(s) this step did not declare.`,
        `Nothing was executed. ${outcome.dropped}`,
      ];
    case "change_list_refused":
      return [
        `${act.id} stopped. ${outcome.reason} Nothing was executed.`,
        outcome.dropped,
        "Run `warden setup plan` to review what remains. Share the resource name and run log with support.",
      ];
    case "changes_unread":
      return [
        `${act.id} STOPPED: CloudFormation's change list runs past ${outcome.pages} pages and Warden did not read all`,
        "of it. A change list read in part cannot gate the words on the step summary, so nothing was executed.",
        `Change set ${outcome.changeSetId} exists and has executed nothing. Read it in the CloudFormation console.`,
      ];
    case "replanned":
      return [
        `${act.id} STOPPED: the plan changed between the step summary you read and this call, so your approval does not cover`,
        "what was about to run. Nothing was executed.",
        `approved      ${outcome.approved}`,
        `about to run  ${outcome.about}`,
        "Read the step again and approve the plan in front of you.",
      ];
    case "sdk_missing":
      return [
        `${act.id} could not start: ${outcome.service}:${outcome.action} needs an AWS SDK package this image does not`,
        `carry — ${outcome.detail}.`,
        "This is an image problem, not a problem with your AWS setup. Nothing has been created, modified or deleted",
        "and there is nothing to clean up. Use an image whose setup tree carries the package named above.",
      ];
    case "rolled_back": {
      const cause = outcome.cause;
      const rollbackFailed = outcome.status.endsWith("ROLLBACK_FAILED");
      return [
        rollbackFailed
          ? `${act.id} failed. CloudFormation rollback did not finish (${outcome.status}).`
          : `${act.id} failed. CloudFormation reports ${outcome.status}.`,
        cause === null
          ? "AWS reported no failing resource, which is unusual — read the stack's events yourself."
          : `The cause, first by time: ${cause.logicalId} (${cause.resourceType}) ${cause.status} — ${cause.reason}. Every other failure in that list is a consequence of this one.`,
        ...(outcome.survivors.length === 0
          ? [
              rollbackFailed
                ? "The events list no surviving resources."
                : "CloudFormation reports nothing left standing from this attempt.",
            ]
          : [`Still standing from this attempt: ${outcome.survivors.join(", ")}.`]),
        ...strandedCertificateLines(outcome.stranded ?? []),
        ...(act.disclosure.retains.length === 0
          ? []
          : [
              `Kept even by a delete: ${act.disclosure.retains.map((r) => (r.name === "" ? r.logicalId : r.name)).join(", ")}.`,
            ]),
        ...(rollbackFailed
          ? [`Open Events for ${outcome.stackId} in CloudFormation to see why rollback failed.`]
          : [
              "This stack name cannot be reused. Deleting it is yours to run, not Warden's:",
              `  aws cloudformation delete-stack --stack-name ${outcome.stackId} --region ${region}`,
            ]),
      ];
    }
    case "unknown":
      if (outcome.reason.startsWith("BOOTSTRAP_PROPOSAL_APPROVAL_MISMATCH:")) return [outcome.reason];
      if (outcome.reason.startsWith("CFN_OUTCOME_UNKNOWN:"))
        return [
          ...(outcome.awsFacts ?? []),
          formatSetupRefusal("CFN_OUTCOME_UNKNOWN", "APPROVED", "The outcome is unknown. Nothing is lost."),
        ];
      return [
        ...(outcome.awsFacts ?? []),
        `${act.id} is UNKNOWN, which is not the same as failed.`,
        outcome.reason === "credential_expired_while_watching"
          ? "Your AWS session expired while watching. CloudFormation is still building: that work continues without you — losing your session did not stop it."
          : outcome.reason,
        `The stack is ${outcome.stackId ?? "not known here"}; last status ${outcome.lastStatus ?? "not seen"}.`,
        "Refresh your session and run the same command again: it reads the environment and picks up where the environment is.",
      ];
    case "executed_unverified":
      return [
        `${act.id} ran and is NOT yet verified. CloudFormation completed the stack operation and what AWS reports it`,
        `executed is what you approved — and ${act.verifiedBy} has not read an environment that says this step is done.`,
        verifySentence(act, outcome.verdict),
        "The next setup run checks readiness again.",
      ];
    case "verify_failed":
      return [
        `${act.id} VERIFY FAILED — the dangerous one. AWS said the stack operation succeeded and the environment says the step is not done.`,
        verifySentence(act, outcome.verdict),
        "Warden will not retry this. Read both, decide which is wrong, and act yourself.",
      ];
    case "diverged":
      return [
        `${act.id} DIVERGED: what you approved is not what AWS reports it executed. The install stops here.`,
        ...divergenceLines(outcome.rederivation),
      ];
    case "denied":
      return outcome.awsLines
        ? [...outcome.awsLines]
        : [
            `${act.id} DENIED: your session may not ${outcome.service}:${outcome.action}. AWS said ${outcome.code}.`,
            "The environment may be partly changed. Nothing is retried and nothing is undone; the next run re-reads it.",
          ];
    case "window_refused":
      return [...outcome.lines];
    case "failed":
      return outcome.awsLines
        ? [...outcome.awsLines]
        : [`${act.id} failed: ${outcome.reason}. Nothing is retried and nothing is undone.`];
  }
}

/** A window refusal as the act's outcome, its next action the act run again. */
function windowRefused(_act: Act, r: WindowRefusal, window: WindowPort): ActOutcome {
  return {
    state: "window_refused",
    code: r.code,
    lines: windowRefusalLines(r, "warden setup", windowDeployRoleName(window)),
  };
}

// ---- after genesis: the gate head ----

export type GateActOutcome =
  | { state: "applied"; stack: string; changeSetArn: string; planSha256: string }
  | { state: "recovered"; stack: string; planSha256: string }
  | { state: "refused"; code: string; detail: string }
  | { state: "not_approved"; planSha256: string; deleted: boolean };

/**
 * A plan that will not be applied leaves its change set on the stack. The install service deletes it, and the words
 * a refusal or a stop ends with say so: this returns them, and whether it was deleted. The delete is asked for the
 * plan and nothing else; a change set CloudFormation has executed is never deleted.
 */
async function discarded(
  client: GateClient,
  plan: { plan_sha256: string; change_set_arn: string },
): Promise<{ deleted: boolean; words: string }> {
  if (plan.change_set_arn === "") return { deleted: false, words: "" };
  const out = await client.send({ op: "discard", plan_sha256: plan.plan_sha256 });
  if (!out.ok) {
    return {
      deleted: false,
      words: ` Its change set could not be deleted (${out.code}) and stays on the stack, unexecuted: delete it when you read this.`,
    };
  }
  return out.op === "discard" && out.deleted
    ? { deleted: true, words: " Its change set was deleted." }
    : { deleted: false, words: "" };
}

/**
 * One stack act through the gate head: after genesis it plans from its own derived and signed values; before genesis,
 * inside its bootstrap window, from `keeperParams`, setup's values on the installer's authority.
 */
export async function applyThroughGate(
  client: GateClient,
  input: {
    act: Act;
    releaseSha256: string;
    keeperParams?: Readonly<Record<string, string>>;
    /**
     * Before genesis: the stack's resources that exist now, so AWS's change list in the gate's plan is held to the
     * card's disclosure before anything is asked, as the workstation's own change sets were; a row the card did not
     * declare stops the act.
     */
    disclosed?: {
      gateFields?: Readonly<Record<string, string>>;
      existingResources: ReadonlySet<string>;
      recoverStackId?: string;
      creation?: readonly TemplateResource[];
      expected?: {
        template: string;
        parameters: Readonly<Record<string, string>>;
        defaults: Readonly<Record<string, string>>;
      };
    };
  },
  io: { out(line: string): void; approve(planSha256: string, logicalIds: readonly string[]): Promise<boolean> },
): Promise<GateActOutcome> {
  const stack = input.act.stack;
  if (stack === undefined)
    return {
      state: "refused",
      code: raiseSetupRefusal("GATE_STACK_UNKNOWN", "APPROVED"),
      detail: `${input.act.id} names no stack`,
    };
  const planned = await client.send({
    op: "plan",
    release_sha256: input.releaseSha256,
    index_chain: [],
    stack: stack.name,
    // Facts (the install id among them) are the install service's own; it refuses a request that sends one.
    keeper_params: Object.fromEntries(
      Object.entries(input.keeperParams ?? {}).filter(([name]) => !FACT_PARAMETERS.includes(name)),
    ),
  });
  if (!planned.ok) return { state: "refused", code: planned.code, detail: planned.detail };
  if (planned.op !== "plan")
    return {
      state: "refused",
      code: raiseSetupRefusal("GATE_ANSWER_INVALID", "APPROVED"),
      detail: "the install service did not answer a plan",
    };
  for (const line of planCard(planned.plan)) io.out(line);
  const all = allRefusals(planned.plan.refusals);
  if (all !== null) {
    const gone = await discarded(client, planned.plan);
    return {
      state: "refused",
      code: all.code,
      detail: gone.words === "" ? all.detail : `${all.detail.replace(/\.$/, "")}.${gone.words}`,
    };
  }
  const recovery = planned.plan.recovery;
  if (recovery !== undefined && recovery.stack_id !== input.disclosed?.recoverStackId) {
    return {
      state: "refused",
      code: raiseSetupRefusal("NOT_DECLARED", "APPROVED"),
      detail: "the install service plans to remove a stack the step summary did not show",
    };
  }
  if (recovery === undefined && input.disclosed?.recoverStackId !== undefined) {
    return {
      state: "refused",
      code: raiseSetupRefusal("NOT_DECLARED", "APPROVED"),
      detail: "the step summary removes a failed create the install service does not plan",
    };
  }
  if (input.disclosed !== undefined && recovery === undefined) {
    const rows: ChangeRow[] = rowsOfGatePlan(planned.plan);
    const expected = input.disclosed.expected;
    const template = planned.plan.template;
    // The install service records the hub's start time itself; it sets no resource and no condition.
    const bound = planned.plan.params.filter((p) => p.name !== SILENCE_COUNTS_FROM);
    const parameterDigests = new Map(bound.map((p) => [p.name, p.value_sha256]));
    const differs =
      expected !== undefined &&
      (template.matched === "unread" ||
        template.raw_sha256 !== expected.template ||
        planned.plan.stack !== stack.name ||
        planned.plan.release_sha256 !== input.releaseSha256 ||
        parameterDigests.size !== bound.length ||
        // A value the plan left out is the template's default, or the step differs from what was approved.
        bound.some(
          (p) =>
            !Object.hasOwn(expected.parameters, p.name) &&
            (!Object.hasOwn(expected.defaults, p.name) ||
              p.value_sha256 !== sha256Hex(expected.defaults[p.name] ?? "")),
        ) ||
        Object.entries(expected.parameters).some(
          ([name, value]) => name !== SILENCE_COUNTS_FROM && parameterDigests.get(name) !== sha256Hex(value),
        ));
    const resources = input.disclosed.creation === undefined ? [] : creationDifferences(input.disclosed.creation, rows);
    if (differs || resources.length > 0) {
      const gone = await discarded(client, planned.plan);
      return {
        state: "refused",
        code: raiseSetupRefusal("NOT_DECLARED", "APPROVED"),
        detail: `${resources.length ? resources.join(", ") : stack.name} differs from the approved step. Run warden setup show --step ${input.act.id} to review it again.${gone.words}`,
      };
    }

    const declared =
      input.disclosed.creation === undefined
        ? gateChanges(input.act, rows, { existingResources: input.disclosed.existingResources })
        : { ok: true, findings: [], matched: rows, unfulfilled: [] };
    for (const line of renderChanges(input.act, declared)) io.out(line);
    if (!declared.ok) {
      const gone = await discarded(client, planned.plan);
      return {
        state: "refused",
        code: raiseSetupRefusal("NOT_DECLARED", "APPROVED"),
        detail: `CloudFormation reported ${declared.findings.length} change(s) this step did not declare.${gone.words}`,
      };
    }
    const approved = input.disclosed.gateFields;
    if (approved) {
      const fresh = gateReview(planned.plan, input.keeperParams ?? {}).fields;
      const changed = [...new Set([...Object.keys(approved), ...Object.keys(fresh)])].filter(
        (name) => approved[name] !== fresh[name],
      );
      if (changed.length) {
        const gone = await discarded(client, planned.plan);
        return {
          state: "refused",
          code: raiseSetupRefusal("NOT_DECLARED", "APPROVED"),
          detail: `The update changed since approval: ${changed.join(", ")}.${gone.words}`,
        };
      }
    }
  }
  if (
    !(await io.approve(
      planned.plan.plan_sha256,
      planned.plan.changes.map((change) => change.logical_id),
    ))
  ) {
    const gone = await discarded(client, planned.plan);
    return { state: "not_approved", planSha256: planned.plan.plan_sha256, deleted: gone.deleted };
  }
  const applied = await client.send({ op: "apply", plan_sha256: planned.plan.plan_sha256 });
  if (!applied.ok) return { state: "refused", code: applied.code, detail: applied.detail };
  if (applied.op !== "apply")
    return {
      state: "refused",
      code: raiseSetupRefusal("GATE_ANSWER_INVALID", "APPROVED"),
      detail: "the install service did not answer an apply",
    };
  if (recovery !== undefined)
    return { state: "recovered", stack: recovery.stack, planSha256: planned.plan.plan_sha256 };
  return {
    state: "applied",
    stack: applied.stack,
    changeSetArn: applied.change_set_arn,
    planSha256: planned.plan.plan_sha256,
  };
}

export type GateStackEnd =
  | { readonly state: "settled" }
  | { readonly state: "failed" | "running"; readonly line: string };

const EVENT_EVERY_POLLS = 15;
const PROGRESS_EVERY_POLLS = 150;

/** After the gate applied a plan: the stack read until it settles, for the act's own budget; then "running". */
export async function awaitGateStack(
  aws: AwsCaller,
  act: Act,
  io: { sleep: (ms: number) => Promise<void>; out?: (line: string) => void; now?: () => number; progress?: true },
  pollMs = CHANGE_SET_POLL_MS,
): Promise<GateStackEnd> {
  const stack = act.stack;
  if (stack === undefined) return { state: "failed", line: `${act.id} names no stack` };
  const reader = inRegion(aws, stack.region);
  const budgetMs = Math.max(CHANGE_SET_BUDGET_MS, act.disclosure.typicalMs) * WATCH_BUDGET_MULTIPLIER;
  const polls = Math.ceil(budgetMs / Math.max(1, pollMs));
  const started = (io.now ?? Date.now)();
  const until = new Date(started + polls * pollMs).toISOString();
  const since = new Date(started - 60_000);
  const seen = new Set<string>();
  const events: StackEvent[] = [];
  const shown = (status: string) => (/^[A-Z_]{1,40}$/.test(status) ? status : "unread");
  for (let i = 0; ; i++) {
    const read = await readStackStatus(reader, stack.name);
    const status = read?.status ?? "";
    const done = /_COMPLETE$/.test(status) && !/ROLLBACK/.test(status);
    const failed = !done && /(FAILED|ROLLBACK)/.test(status);
    if (read !== null && (failed || i % EVENT_EVERY_POLLS === 0)) {
      const fresh = await newStackEvents(reader, read.id, seen, since).catch(() => []);
      events.push(...fresh);
      for (const e of fresh) {
        io.out?.(eventLine(act.id === ACT.ecsDeploy ? { ...e, reason: "" } : e));
      }
    }
    if (done) return { state: "settled" };
    if (io.progress === true && !failed && (i === 0 || i % PROGRESS_EVERY_POLLS === 0)) {
      io.out?.(`Waiting on CloudFormation stack ${stack.name} ${shown(status)}. Checking until ${until}.`);
    }
    if (failed) {
      const cause = firstFailure(events);
      const why =
        cause === null
          ? ""
          : `; first failure ${cause.logicalId}${act.id === ACT.ecsDeploy ? "" : `: ${cause.reason.slice(0, 300)}`}`;
      return { state: "failed", line: `${stack.name} did not settle: ${shown(status)}${why}` };
    }
    if (i + 1 >= polls) {
      return {
        state: "running",
        line: `${stack.name} still reads ${shown(status)} after ${Math.round(budgetMs / 60_000)} minutes`,
      };
    }
    await io.sleep(pollMs);
  }
}

export function stillRunningLines(act: Act, line: string): string[] {
  return [
    `${act.id} is still in progress, which is not failed: ${line}.`,
    "CloudFormation goes on without this command. Do not delete or retry the stack.",
    "Run warden setup plan later: it reads the stack where it is.",
  ];
}

export async function awaitGateStackGone(
  aws: AwsCaller,
  act: Act,
  sleep: (ms: number) => Promise<void>,
  pollMs = CHANGE_SET_POLL_MS,
): Promise<string | null> {
  const stack = act.stack;
  if (stack === undefined) return `${act.id} names no stack`;
  const reader = inRegion(aws, stack.region);
  const polls = Math.ceil((CHANGE_SET_BUDGET_MS * WATCH_BUDGET_MULTIPLIER) / Math.max(1, pollMs));
  for (let i = 0; i < polls; i++) {
    const status = (await readStackStatus(reader, stack.name))?.status ?? "DELETE_COMPLETE";
    if (status === "DELETE_COMPLETE") return null;
    if (status === "DELETE_FAILED") return `${stack.name} is DELETE_FAILED`;
    await sleep(pollMs);
  }
  return `${stack.name} was not removed within the watch budget`;
}

export function gateActLines(act: Act, out: GateActOutcome): string[] {
  switch (out.state) {
    case "recovered":
      return [
        `${act.id}: the install service removed the failed create of ${out.stack} and what it kept (plan ${out.planSha256.slice(0, 16)}).`,
      ];
    case "applied":
      return [`${act.id}: the install service applied plan ${out.planSha256.slice(0, 16)} to ${out.stack}.`];
    case "not_approved":
      return [
        `${act.id}: plan ${out.planSha256.slice(0, 16)} was not approved. Nothing was applied.${out.deleted ? " Its change set was deleted." : ""}`,
      ];
    case "refused":
      // A recovery that stopped part-way has removed what its detail lists: "nothing was applied" would be untrue.
      if (out.code === "GATE_RECOVERY_FAILED")
        return [
          `${act.id}: the install service's recovery stopped: ${out.code}. ${out.detail}.`,
          `${act.id}: run the step again; its plan proves what is left of the failed create and removes it.`,
        ];
      return [
        `${act.id}: the install service refused: ${out.code}. ${out.detail.replace(/\.$/, "")}. Nothing was applied.`,
      ];
  }
}

import { createHash, randomBytes } from "node:crypto";
import { guardedCloudFormationSend } from "../../install/cfn-guarded-send.js";
import { GATE_CHANGE_SET_PREFIX, SILENCE_COUNTS_FROM } from "../../install/contract.js";
import { onlyEdgeProtectionChangeSet } from "../../install/edge-protection.js";
import { logPropertyUpdate } from "../../install/log-encryption.js";
import { canonicalJson, type Json, parseTemplateStrict } from "../../release/canon.js";
import { type CanonLine, canonMatches, type FileLine, fileMatches } from "../../release/files.js";
import type { GateCode } from "../codes.js";
import { bootstrapRoleProof, type GateRoleReduction, narrowingChanges } from "../mode.js";
import { type EdgeLoadBalancerState, edgeLifecycleRefusal } from "./edge-lifecycle.js";
import { LOGICAL_ID, shapeOf, templateResources, templateShape } from "./shape.js";

// CloudFormation planning. Given one verified template of the release and
// the parameter values already resolved (slice classes and signs them), the gate:
//   1. judges the release's own template's shape before asking CloudFormation anything (shape.ts);
//   2. creates a change set: RoleARN Wardensec-Deploy, the fixed capability, the fixed creation tags `wardensec:install` and
//      `wardensec:release`, no notification ARNs, no stack policy, CREATE only when DescribeStacks says the stack does
//      not exist, named with the gate's prefix, a hash of what it proposes and a nonce from the gate's own RNG (the
//      ClientToken is the name, so nobody can pre-create or replay the gate's change set);
//   3. waits for it, at most five minutes;
//   4. hashes what CloudFormation holds for the change set (GetTemplate, Original): equal to the release's `file` line
//      is `raw`, equal by its `canon` line is `canon`, neither is GATE_TEMPLATE_FOREIGN; the Processed stage must equal
//      the Original (GATE_TEMPLATE_SHAPE otherwise). This is the load-bearing integrity check: it hashes what
//      CloudFormation will execute;
//   5. reads every page of the change set's changes, hashes them (RFC 8785), and refuses a change to a resource the
//      template does not declare, or of another type (GATE_CHANGE_UNDECLARED), and any replacement or removal of a
//      resource named in `never_replace`.
// A stack the plan finds in UPDATE_ROLLBACK_FAILED (an operation made outside the deploy window fails at its first
// handler, and its rollback can fail too) is first continued back to its last complete state, every resource handled,
// inside the plan's own window; the plan refuses GATE_STACK_STUCK naming the state when that does not complete.
// Nothing here executes a change set. The port is the gate's CloudFormation reads, CreateChangeSet,
// ContinueUpdateRollback and the delete of a change set the gate made and will not execute (discardChangeSet).

/** How long the gate waits for CloudFormation to finish creating a change set (3.9.3 step 2). */
export const CFN_WAIT_MS = 5 * 60_000;
/** How long a plan waits for a stuck rollback it continued to reach UPDATE_ROLLBACK_COMPLETE. */
export const RECOVERY_WAIT_MS = 5 * 60_000;
/** CloudFormation's words for a change set refused for access, by the stack's role or the caller. */
const DENIED = /AccessDenied|not authorized|cannot be assumed/i;
const POLL_MS = 5_000;
const CAPABILITIES = ["CAPABILITY_NAMED_IAM"] as const;
const MAX_PAGES = 100;
/** CloudFormation's words for a change set that would change nothing. */
const NO_CHANGES = /didn't contain changes|No updates are to be performed/;

export interface CreateChangeSetInput {
  readonly StackName: string;
  readonly ChangeSetName: string;
  readonly ChangeSetType: "CREATE" | "UPDATE";
  readonly ClientToken: string;
  readonly RoleARN?: string;
  readonly Capabilities: readonly string[];
  readonly Tags?: readonly { readonly Key: string; readonly Value: string }[];
  readonly Parameters: readonly { readonly ParameterKey: string; readonly ParameterValue: string }[];
  readonly Description: string;
  readonly IncludeNestedStacks: false;
  readonly TemplateBody?: string;
  readonly TemplateURL?: string;
}

/** One change as DescribeChangeSet (IncludePropertyValues) reports it. Every field is CloudFormation's text. */
export interface RawChange {
  readonly action: string;
  readonly logicalId: string;
  readonly resourceType: string;
  readonly replacement: string | null;
  readonly scope?: readonly string[];
  readonly beforeContext?: string;
  readonly afterContext?: string;
  readonly details?: Json;
}

/** What DescribeChangeSet says the change set holds besides its changes. Every field is CloudFormation's text.
 *  DescribeChangeSet does not report the RoleARN or the change set type; those are the gate's own create's, which the
 *  nonce makes certain (nobody else can have created the change set the gate's ARN names). */
export interface HeldChangeSet {
  readonly changeSetId: string;
  readonly changeSetName: string;
  readonly stackId: string;
  readonly stackName: string;
  readonly description: string | null;
  readonly parameters: readonly { readonly ParameterKey: string; readonly ParameterValue: string }[];
  readonly capabilities: readonly string[];
  readonly notificationArns: readonly string[];
  readonly tags?: readonly { readonly Key: string; readonly Value: string }[];
  readonly includeNestedStacks: boolean;
}

export interface ChangeSetPage {
  readonly held: HeldChangeSet;
  readonly status: string;
  readonly statusReason: string | null;
  readonly executionStatus?: string | null;
  readonly changes: readonly RawChange[];
  readonly next: string | null;
}

/** The gate's CloudFormation: its reads, CreateChangeSet, a stuck rollback's recovery and a change set's delete; nothing here executes. */
export interface CfnPort {
  describeStack(stackName: string): Promise<
    | "absent"
    | {
        readonly stackId?: string;
        readonly status: string;
        readonly silenceCountsFrom?: string;
        readonly tags?: readonly { readonly Key: string; readonly Value: string }[];
        readonly edgeLoadBalancer?: EdgeLoadBalancerState;
      }
  >;
  /**
   * ContinueUpdateRollback with no resource skipped. The windowed port writes the stack's window marker before the call
   * and passes its token as `clientToken`; a call with none is refused before it is made.
   */
  continueUpdateRollback(stackName: string, clientToken?: string): Promise<void>;
  /** CreateChangeSet's own answer: the change set's Id and its stack's Id. */
  createChangeSet(input: CreateChangeSetInput): Promise<{ readonly arn: string; readonly stackId: string }>;
  describeChangeSet(changeSet: string, token: string | null, stackId?: string): Promise<ChangeSetPage>;
  getStackTemplate(stackId: string): Promise<string>;
  getTemplate(changeSetArn: string, stage: "Original" | "Processed"): Promise<string>;
  recordVacantIntent?(input: CfnPlanInput, token: string): Promise<void>;
  recordOriginalCreate?(
    input: CfnPlanInput,
    result: CfnPlanResult,
    original: { arn: string; stackId: string },
    vacant: boolean,
  ): Promise<void>;
  /** The change set's ExecutionStatus (AVAILABLE, EXECUTE_IN_PROGRESS, EXECUTE_COMPLETE, ...), or "gone" when it does not exist. */
  executionOf(changeSetArn: string): Promise<string>;
  /**
   * DeleteChangeSet of one change set on its exact stack. A deploy window binds every stack write to the stack the
   * request names, so the stack's ARN is never left out. A change set that is already gone is not an error.
   */
  deleteChangeSet(changeSetArn: string, stackId: string): Promise<void>;
}

export interface Clock {
  now(): number;
  sleep(ms: number): Promise<void>;
}

export interface CfnPlanInput {
  readonly caller?: "applier";
  readonly stackName: string;
  readonly release_sha256: string;
  readonly file: FileLine;
  readonly canon: CanonLine;
  /** The template's bytes, already held to its `file` line. */
  readonly templateBytes: Uint8Array;
  /** Inline, or the gate's own copy's URL with the version its own put returned. */
  readonly delivery: { readonly body: string } | { readonly url: string };
  /** Every parameter value, resolved by the gate. */
  readonly params: readonly { readonly name: string; readonly value: string }[];
  readonly installId: string;
  readonly deployRoleArn: string;
  /** Logical ids `params.json` names `never_replace`. */
  readonly neverReplace: readonly string[];
}

export interface ChangeLine {
  readonly action: string;
  readonly logical_id: string;
  readonly resource_type: string;
  readonly replacement: string;
}

export interface CfnRefusal {
  readonly code: GateCode;
  readonly detail: string;
}

export interface CfnPlanResult {
  readonly change_set_arn: string | null;
  /** The change set's name; its last 32 hex are the nonce the gate drew for it. Null when nothing was created. */
  readonly change_set_name: string | null;
  /** The ARN of the stack that holds the change set. Internal evidence only, present once the change set was made. */
  readonly stack_id?: string;
  readonly template: { readonly file: string; readonly raw_sha256: string; readonly matched: "raw" | "canon" | null };
  readonly changes_sha256: string | null;
  readonly changes: readonly ChangeLine[];
  /** Internal evidence only. Descriptive values stay out of the public plan rows. */
  readonly policyDocumentOnly?: ReadonlySet<string>;
  readonly gateRoleReduction?: GateRoleReduction | { readonly issue: string };
  /** Empty for a plan the later steps may consider. */
  readonly refusals: readonly CfnRefusal[];
  /** True when CloudFormation refused the change set's creation for access: a grant that may not have settled. */
  readonly denied?: true;
  /** The status a recovered stack read last, when the plan continued a stuck rollback; absent otherwise. */
  readonly recovered?: string;
}

const sha256Hex = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
const ACTION = /^(Add|Modify|Remove|Import|Dynamic)$/;
const TYPE = /^[A-Za-z0-9]{1,64}(::[A-Za-z0-9]{1,64}){2,3}$/;
const REPLACEMENT = /^(True|False|Conditional)$/;

/** The gate's RNG: `n` random bytes. */
export type Random = (n: number) => Uint8Array;
const NONCE_BYTES = 16;
const NONCE = /^[0-9a-f]{32}$/;
export const APPLIER_CHANGE_SET_PREFIX = "wd-applier-";

function changeSetPrefix(input: CfnPlanInput): string {
  return input.caller === "applier" ? APPLIER_CHANGE_SET_PREFIX : GATE_CHANGE_SET_PREFIX;
}

/** The change set's name: the gate's prefix, the first 16 hex of a hash over what it proposes, and a fresh nonce of
 *  32 hex from the gate's RNG. The name is also the ClientToken, so it cannot be computed ahead of the gate. */
export function changeSetName(input: CfnPlanInput, nonce: string): string {
  if (!NONCE.test(nonce)) throw new Error("change set nonce: 32 lowercase hex");
  const proposal = canonicalJson({
    release_sha256: input.release_sha256,
    stack: input.stackName,
    raw: input.file.sha256,
    params: input.params.map((p) => [p.name, sha256Hex(p.value)]),
    delivery: "body" in input.delivery ? "body" : input.delivery.url,
  });
  return `${changeSetPrefix(input)}${sha256Hex(proposal).slice(0, 16)}-${nonce}`;
}

const pairs = (xs: readonly { readonly [k: string]: string }[], k: string, v: string): string[] =>
  xs.map((x) => canonicalJson([x[k] ?? null, x[v] ?? null])).sort();
const sameSet = (a: readonly string[], b: readonly string[]) =>
  a.length === b.length && [...a].sort().every((x, i) => x === [...b].sort()[i]);

/** Parameters the template declares NoEcho: DescribeChangeSet masks their values. */
function noEchoParams(template: Json): ReadonlySet<string> {
  const out = new Set<string>();
  const params = (template as { Parameters?: unknown } | null)?.Parameters;
  if (params === null || typeof params !== "object" || Array.isArray(params)) return out;
  for (const [k, v] of Object.entries(params as Record<string, unknown>)) {
    const ne = (v as { NoEcho?: unknown } | null)?.NoEcho;
    if (ne === true || ne === "true" || ne === "True") out.add(k);
  }
  return out;
}

/** Re-derives the change set from its description: every field the gate set must be held as the gate set it, and the
 * change set must be the one the gate's own create returned. Each mismatch names the field, never its value.
 */
function heldMismatches(
  held: HeldChangeSet,
  sent: CreateChangeSetInput,
  own: { readonly arn: string; readonly stackId: string },
  noEcho: ReadonlySet<string>,
  existingTags: HeldChangeSet["tags"],
): string[] {
  const bad: string[] = [];
  if (held.changeSetId !== own.arn) bad.push("ChangeSetId");
  if (held.changeSetName !== sent.ChangeSetName) bad.push("ChangeSetName");
  if (held.stackId !== own.stackId) bad.push("StackId");
  if (held.stackName !== sent.StackName) bad.push("StackName");
  if ((held.description ?? "") !== sent.Description) bad.push("Description");
  if (held.includeNestedStacks !== false) bad.push("IncludeNestedStacks");
  if (held.notificationArns.length > 0) bad.push("NotificationARNs");
  if (!sameSet(held.capabilities, sent.Capabilities)) bad.push("Capabilities");
  const tags = sent.ChangeSetType === "CREATE" ? sent.Tags : existingTags;
  if (
    (sent.ChangeSetType === "CREATE" || held.tags !== undefined) &&
    (tags === undefined || !sameSet(pairs(held.tags ?? [], "Key", "Value"), pairs(tags, "Key", "Value")))
  )
    bad.push("Tags");
  const masked = held.parameters.map((p) =>
    noEcho.has(p.ParameterKey) && p.ParameterValue === "****"
      ? {
          ParameterKey: p.ParameterKey,
          ParameterValue: sent.Parameters.find((q) => q.ParameterKey === p.ParameterKey)?.ParameterValue ?? "****",
        }
      : p,
  );
  if (
    !sameSet(pairs(masked, "ParameterKey", "ParameterValue"), pairs(sent.Parameters, "ParameterKey", "ParameterValue"))
  ) {
    bad.push("Parameters");
  }
  return bad;
}

function nameOf(id: string): string {
  return LOGICAL_ID.test(id) ? id : "a resource outside the logical-id grammar";
}

/** What the gate asks CloudFormation for: everything is the gate's own, and the name is also the ClientToken. */
function proposal(input: CfnPlanInput, name: string, type: "CREATE" | "UPDATE"): CreateChangeSetInput {
  return {
    StackName: input.stackName,
    ChangeSetName: name,
    ChangeSetType: type,
    ClientToken: name,
    RoleARN: input.deployRoleArn,
    Capabilities: [...CAPABILITIES],
    ...(type === "CREATE"
      ? {
          Tags: [
            { Key: "wardensec:install", Value: input.installId },
            { Key: "wardensec:release", Value: input.release_sha256 },
          ],
        }
      : {}),
    Parameters: input.params.map((p) => ({ ParameterKey: p.name, ParameterValue: p.value })),
    Description: `wardensec install service ${name.slice(changeSetPrefix(input).length)}`,
    IncludeNestedStacks: false,
    ...("body" in input.delivery ? { TemplateBody: input.delivery.body } : { TemplateURL: input.delivery.url }),
  };
}

/** Plans one stack. Never executes. Every refusal names the gate's own values. */
export async function planStack(
  port: CfnPort,
  input: CfnPlanInput,
  clock: Clock,
  random: Random = (n) => randomBytes(n),
  beforeCreate?: () => CfnRefusal | null,
): Promise<CfnPlanResult> {
  const template = { file: input.file.name, raw_sha256: input.file.sha256, matched: null };
  let name: string | null = null;
  const refuse = (refusals: readonly CfnRefusal[], arn: string | null = null): CfnPlanResult => ({
    change_set_arn: arn,
    change_set_name: name,
    template,
    changes_sha256: null,
    changes: [],
    refusals,
  });

  // 1. The release's own template: its bytes are its line, and its shape is allowed.
  if (!fileMatches(input.file.name, input.templateBytes, input.file)) {
    return refuse([{ code: "GATE_TEMPLATE_FOREIGN", detail: `${input.file.name}: bytes are not its file line` }]);
  }
  const shape = templateShape(input.templateBytes);
  if (shape.length > 0) return refuse(shape);
  const declared = templateResources(parseTemplateStrict(input.templateBytes)) as ReadonlyMap<string, string>;

  // 2. The change set, after a stuck rollback is recovered.
  let existing = await port.describeStack(input.stackName);
  let recovered: string | undefined;
  if (existing !== "absent" && existing.status === "UPDATE_ROLLBACK_FAILED") {
    if (input.caller === "applier") {
      return refuse([{ code: "GATE_STACK_STUCK", detail: "The stack needs an independently verified rollback." }]);
    }
    const r = await recoverRollback(port, input.stackName, clock);
    recovered = r.status;
    if (r.refusal !== null) return { ...refuse([r.refusal]), recovered };
    existing = await port.describeStack(input.stackName);
  }
  if (existing !== "absent" && existing.status === "ROLLBACK_IN_PROGRESS") {
    return refuse([
      {
        code: "GATE_STACK_STUCK",
        detail: `${input.stackName}: its first create failed and left it ${existing.status}, which CloudFormation never updates; plan again once the rollback has settled, and the install service names the delete it needs`,
      },
    ]);
  }
  if (existing !== "absent" && NEEDS_DELETE.has(existing.status)) {
    const del = `aws cloudformation delete-stack --stack-name ${input.stackName}, in its Region`;
    const issue: CfnRefusal = FAILED_CREATE.has(existing.status)
      ? {
          code: "GATE_STACK_FAILED_CREATE",
          detail: `${input.stackName} is ${existing.status}: its first create failed, and CloudFormation can neither update it nor create it again. Only a plan before the first signature removes a failed create, and only what it proves empty and its own; after the first signature the install service removes nothing, so delete the stack (${del}) and what it kept yourself, then plan again`,
        }
      : {
          code: "GATE_STACK_NEEDS_DELETE",
          detail: `${input.stackName} is ${existing.status}, which CloudFormation never updates. Its delete is the AWS administrator's: ${del}; the next ring creates it again`,
        };
    return { ...refuse([issue]), ...(recovered === undefined ? {} : { recovered }) };
  }
  const kept = recovered === undefined ? {} : { recovered };
  if (existing !== "absent" && busy(existing.status))
    return { ...refuse([inProgress(input.stackName, existing.status)]), ...kept };
  const create = existing === "absent" || existing.status === "REVIEW_IN_PROGRESS";
  // A concurrent hub creation between parameter resolution and the status read must not reset its clock.
  const silence = input.params.find((p) => p.name === SILENCE_COUNTS_FROM);
  if (
    existing !== "absent" &&
    !create &&
    silence !== undefined &&
    silence.value !== (existing.silenceCountsFrom ?? "0")
  ) {
    return refuse([{ code: "GATE_PLAN_STALE", detail: `${input.stackName}: the recorded start of silence changed` }]);
  }
  const nonceBytes = random(NONCE_BYTES);
  if (nonceBytes.length !== NONCE_BYTES) throw new Error("the install service's RNG returned the wrong length");
  name = changeSetName(input, Buffer.from(nonceBytes).toString("hex"));
  const sent = proposal(input, name, create ? "CREATE" : "UPDATE");
  let own: { readonly arn: string; readonly stackId: string };
  const blocked = beforeCreate?.();
  if (blocked) {
    name = null;
    return refuse([blocked]);
  }
  if (existing === "absent") await port.recordVacantIntent?.(input, sent.ClientToken);
  try {
    own = await guardedCloudFormationSend<{ readonly arn: string; readonly stackId: string }>({
      operation: "CreateChangeSet",
      target: input.stackName,
      send: () => port.createChangeSet(sent),
      read: async () => {
        const stackNow = await port.describeStack(input.stackName);
        const stackId = existing !== "absent" ? existing.stackId : stackNow !== "absent" ? stackNow.stackId : undefined;
        if (stackId === undefined) return null;
        try {
          const page = await port.describeChangeSet(sent.ChangeSetName, null, stackId);
          return page.held.changeSetName === sent.ChangeSetName &&
            page.held.stackId === stackId &&
            page.held.stackName === input.stackName
            ? { accepted: { arn: page.held.changeSetId, stackId } }
            : null;
        } catch (error) {
          if (changeSetGone(error)) return { notPresent: true as const };
          throw error;
        }
      },
      sleep: (ms) => clock.sleep(ms),
    });
  } catch (e) {
    // Another operation started between the read and the call (CloudFormation's ValidationError "is in
    // CREATE_IN_PROGRESS state and can not be updated"): the same wait, never a fold failure.
    const now = await port.describeStack(input.stackName).catch(() => "absent" as const);
    if (now !== "absent" && busy(now.status)) {
      name = null;
      return { ...refuse([inProgress(input.stackName, now.status)]), ...kept };
    }
    throw e;
  }
  const out = await inspectChangeSet(
    port,
    input,
    sent,
    own,
    clock,
    declared,
    existing === "absent" ? undefined : existing.tags,
  );
  if (sent.ChangeSetType === "CREATE" && out.refusals.length === 0)
    await port.recordOriginalCreate?.(input, out, own, existing === "absent");
  return recovered === undefined ? out : { ...out, recovered };
}

/** A stack mid-operation, which CloudFormation refuses a change set on; REVIEW_IN_PROGRESS takes a CREATE one. */
function busy(status: string): boolean {
  return status.endsWith("_IN_PROGRESS") && status !== "REVIEW_IN_PROGRESS";
}

function inProgress(stackName: string, status: string): CfnRefusal {
  const word = STATUS_WORD.test(status) ? status : "an unknown status";
  return {
    code: "GATE_STACK_IN_PROGRESS",
    detail: `${stackName} is ${word}: CloudFormation is still working on it, so nothing was planned and no change set was made. It settles by itself; plan again once it does`,
  };
}

export const NEEDS_DELETE: ReadonlySet<string> = new Set([
  "ROLLBACK_COMPLETE",
  "ROLLBACK_FAILED",
  "CREATE_FAILED",
  "DELETE_FAILED",
]);
const FAILED_CREATE = new Set(["ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "CREATE_FAILED"]);
const ROLLING_BACK = new Set(["UPDATE_ROLLBACK_IN_PROGRESS", "UPDATE_ROLLBACK_COMPLETE_CLEANUP_IN_PROGRESS"]);
const STATUS_WORD = /^[A-Z_]{1,40}$/;

/**
 * Continues a stuck rollback (no ResourcesToSkip: every resource goes back to its last complete state) and waits for
 * UPDATE_ROLLBACK_COMPLETE within RECOVERY_WAIT_MS. Any other state, or the wait running out, is GATE_STACK_STUCK
 * naming the state read.
 */
async function recoverRollback(
  port: CfnPort,
  stackName: string,
  clock: Clock,
): Promise<{ status: string; refusal: CfnRefusal | null }> {
  await guardedCloudFormationSend({
    operation: "ContinueUpdateRollback",
    target: stackName,
    send: () => port.continueUpdateRollback(stackName),
    read: async () => {
      const now = await port.describeStack(stackName);
      if (now === "absent") return null;
      return ROLLING_BACK.has(now.status) || now.status === "UPDATE_ROLLBACK_COMPLETE" ? { accepted: undefined } : null;
    },
    sleep: (ms) => clock.sleep(ms),
  });
  const deadline = clock.now() + RECOVERY_WAIT_MS;
  for (;;) {
    const s = await port.describeStack(stackName);
    const status = s === "absent" ? "absent" : STATUS_WORD.test(s.status) ? s.status : "an unknown status";
    if (status === "UPDATE_ROLLBACK_COMPLETE") return { status, refusal: null };
    const stuck = (why: string) => ({ status, refusal: { code: "GATE_STACK_STUCK" as const, detail: why } });
    if (!ROLLING_BACK.has(status)) return stuck(`${stackName}: its continued rollback left it ${status}`);
    if (clock.now() + POLL_MS > deadline) {
      return stuck(`${stackName}: still ${status} five minutes after its rollback was continued`);
    }
    await clock.sleep(POLL_MS);
  }
}

/**
 * Re-runs the checks of steps 3 to 5 against a change set the gate created earlier: nothing is
 * created. The change set must carry the gate's prefix and be the one the ARN names; its stack is the one its own
 * description reports, and everything else it holds must still be exactly what the gate proposes now.
 */
export async function recheckStack(
  port: CfnPort,
  input: CfnPlanInput,
  changeSet: { readonly arn: string; readonly name: string },
  clock: Clock,
): Promise<CfnPlanResult> {
  const template = { file: input.file.name, raw_sha256: input.file.sha256, matched: null };
  const refuse = (detail: string): CfnPlanResult => ({
    change_set_arn: changeSet.arn,
    change_set_name: changeSet.name,
    template,
    changes_sha256: null,
    changes: [],
    refusals: [{ code: "GATE_PLAN_STALE", detail }],
  });
  if (!isGateChangeSet(changeSet.arn, changeSet.name))
    return refuse("the change set is not one the install service created");
  if (!fileMatches(input.file.name, input.templateBytes, input.file)) return refuse("the template is not the plan's");
  const shape = templateShape(input.templateBytes);
  if (shape.length > 0) return { ...refuse("the template's shape is refused"), refusals: shape };
  const declared = templateResources(parseTemplateStrict(input.templateBytes)) as ReadonlyMap<string, string>;
  const first = await port.describeChangeSet(changeSet.arn, null);
  const existing = await port.describeStack(input.stackName);
  if (existing !== "absent" && existing.stackId !== undefined && existing.stackId !== first.held.stackId) {
    return refuse("the stack identity changed since the install service planned it");
  }
  const create = existing === "absent" || existing.status === "REVIEW_IN_PROGRESS";
  const sent = proposal(input, changeSet.name, create ? "CREATE" : "UPDATE");
  return inspectChangeSet(
    port,
    input,
    sent,
    { arn: changeSet.arn, stackId: first.held.stackId },
    clock,
    declared,
    existing === "absent" ? undefined : existing.tags,
  );
}

/** The gate can check a bootstrap close only when every reported row is a permitted reduction. */
export function narrowBootstrapPlan(result: CfnPlanResult, noCluster: boolean): CfnPlanResult {
  return {
    ...result,
    refusals: [...result.refusals, ...narrowingChanges(result.changes, noCluster, result.gateRoleReduction)],
  };
}

/** What became of a change set the gate was asked to drop. */
export type Discarded = "deleted" | "executed" | "gone" | "foreign";

const changeSetGone = (error: unknown): boolean => {
  const code = error instanceof Error ? (error as { code?: unknown }).code : undefined;
  return code === "ChangeSetNotFound" || code === "ChangeSetNotFoundException";
};

/**
 * Deletes a change set the gate made and read and will not execute: a preview, or a plan whose apply is refused. Only
 * the gate's own (its prefix, its nonce, named by its ARN) is ever deleted, and never one CloudFormation has taken to
 * execute: an executed change set is the stack's record of the operation and stays. The delete names the stack too:
 * `stackId` when the caller's plan holds it, otherwise the stack the change set's own description reports.
 */
export async function discardChangeSet(
  port: CfnPort,
  arn: string,
  name: string,
  caller?: "applier",
  stackId?: string,
): Promise<Discarded> {
  if (!(caller === "applier" ? isApplierChangeSet(arn, name) : isGateChangeSet(arn, name))) return "foreign";
  const state = await port.executionOf(arn);
  if (state === "gone") return "gone";
  if (state.startsWith("EXECUTE_")) return "executed";
  let stack = stackId;
  if (stack === undefined) {
    try {
      stack = (await port.describeChangeSet(arn, null)).held.stackId;
    } catch (error) {
      if (changeSetGone(error)) return "gone";
      throw error;
    }
  }
  const on = stack;
  await guardedCloudFormationSend({
    operation: "DeleteChangeSet",
    target: arn,
    send: () => port.deleteChangeSet(arn, on),
    read: async () => ((await port.executionOf(arn)) === "gone" ? { accepted: undefined } : null),
    sleep: (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  });
  return "deleted";
}

const CHANGE_SET_NAME = /^wd-gate-[0-9a-f]{16}-[0-9a-f]{32}$/;
const APPLIER_CHANGE_SET_NAME = /^wd-applier-[0-9a-f]{16}-[0-9a-f]{32}$/;
const CHANGE_SET_ARN =
  /^arn:aws(-[a-z]+)*:cloudformation:[a-z0-9-]+:\d{12}:changeSet\/([A-Za-z0-9-]{1,128})\/[0-9a-f-]{36}$/;

/** A change set the gate may execute: its name carries the gate's prefix and nonce, and its ARN names that name. */
export function isGateChangeSet(arn: string, name: string): boolean {
  if (!CHANGE_SET_NAME.test(name)) return false;
  const m = CHANGE_SET_ARN.exec(arn);
  return m !== null && m[2] === name;
}

export function isApplierChangeSet(arn: string, name: string): boolean {
  return APPLIER_CHANGE_SET_NAME.test(name) && CHANGE_SET_ARN.exec(arn)?.[2] === name;
}

async function inspectChangeSet(
  port: CfnPort,
  input: CfnPlanInput,
  sent: CreateChangeSetInput,
  own: { readonly arn: string; readonly stackId: string },
  clock: Clock,
  declared: ReadonlyMap<string, string>,
  existingTags: HeldChangeSet["tags"],
): Promise<CfnPlanResult> {
  const template = { file: input.file.name, raw_sha256: input.file.sha256, matched: null };
  const name = sent.ChangeSetName;
  const arn = own.arn;
  const refuse = (refusals: readonly CfnRefusal[], a: string | null = null): CfnPlanResult => ({
    change_set_arn: a,
    change_set_name: name,
    stack_id: own.stackId,
    template,
    changes_sha256: null,
    changes: [],
    refusals,
  });
  // 3. Wait for it.
  const describe = (token: string | null) => port.describeChangeSet(arn, token);
  const deadline = clock.now() + CFN_WAIT_MS;
  let first = await describe(null);
  while (first.status === "CREATE_PENDING" || first.status === "CREATE_IN_PROGRESS") {
    if (clock.now() + POLL_MS > deadline) {
      return refuse(
        [
          {
            code: "GATE_EXECUTE_PENDING",
            detail: `${name}: waiting for CloudFormation to finish preparing the change set`,
          },
        ],
        arn,
      );
    }
    await clock.sleep(POLL_MS);
    first = await describe(null);
  }
  const empty = first.status === "FAILED" && NO_CHANGES.test(first.statusReason ?? "");
  if (first.status !== "CREATE_COMPLETE" && !empty) {
    if (DENIED.test(first.statusReason ?? "")) {
      const denied = { code: "GATE_CHANGE_SET_FAILED" as const, detail: `${name}: CloudFormation was refused access` };
      return { ...refuse([denied], arn), denied: true };
    }
    return refuse([{ code: "GATE_CHANGE_SET_FAILED", detail: `${name}: CloudFormation could not create it` }], arn);
  }
  // The change set is the gate's own, holding exactly what the gate proposed (3.9.2: re-derive from the description).
  const held = heldMismatches(
    first.held,
    sent,
    own,
    noEchoParams(parseTemplateStrict(input.templateBytes)),
    existingTags,
  );
  if (held.length > 0) {
    return refuse(
      [
        {
          code: "GATE_CHANGE_SET_FAILED",
          detail: `${name}: holds ${held.join(", ")} the install service did not propose`,
        },
      ],
      arn,
    );
  }
  if (empty) {
    return {
      change_set_arn: arn,
      change_set_name: name,
      stack_id: own.stackId,
      template,
      changes_sha256: sha256Hex(canonicalJson([])),
      changes: [],
      refusals: [],
    };
  }

  const refusals: CfnRefusal[] = [];

  // 4. What CloudFormation holds is the release's template, and nothing processes it.
  const original = new TextEncoder().encode(await port.getTemplate(arn, "Original"));
  let matched: "raw" | "canon" | null = null;
  if (fileMatches(input.file.name, original, input.file)) matched = "raw";
  else if (canonMatches(input.file.name, original, input.canon)) matched = "canon";
  else {
    refusals.push({
      code: "GATE_TEMPLATE_FOREIGN",
      detail: `${input.file.name}: CloudFormation holds sha256 ${sha256Hex(original)}, the release ${input.file.sha256}`,
    });
  }
  const processed = await port.getTemplate(arn, "Processed");
  if (processed !== new TextDecoder().decode(original)) {
    refusals.push({ code: "GATE_TEMPLATE_SHAPE", detail: `${input.file.name}: Original and Processed differ` });
  } else if (matched !== null) {
    refusals.push(...shapeOf(parseTemplateStrict(original)));
  }

  // 5. Every change, every page.
  const raw: RawChange[] = [];
  let page: ChangeSetPage = first;
  for (let n = 0; ; n++) {
    raw.push(...page.changes);
    if (page.next === null) break;
    if (n + 1 >= MAX_PAGES) {
      refusals.push({ code: "GATE_CHANGE_SET_FAILED", detail: `${name}: more than ${MAX_PAGES} pages of changes` });
      break;
    }
    page = await describe(page.next);
  }
  const never = new Set(input.neverReplace);
  const changes: ChangeLine[] = [];
  for (const c of raw) {
    const action = ACTION.test(c.action) ? c.action : "Unknown";
    const type = TYPE.test(c.resourceType) ? c.resourceType : "Unknown";
    const replacement = c.replacement !== null && REPLACEMENT.test(c.replacement) ? c.replacement : "Unknown";
    const id = nameOf(c.logicalId);
    changes.push({ action, logical_id: id, resource_type: type, replacement });
    // A removal names a resource the new template does not declare; every other change must be declared, as is.
    if (action !== "Remove" && declared.get(c.logicalId) !== c.resourceType) {
      refusals.push({ code: "GATE_CHANGE_UNDECLARED", detail: `${id} (${type}): not declared by ${input.file.name}` });
      continue;
    }
    if (action === "Unknown" || type === "Unknown" || (action === "Modify" && replacement === "Unknown")) {
      refusals.push({ code: "GATE_CHANGE_UNDECLARED", detail: `${id}: a change outside CloudFormation's words` });
      continue;
    }
    if (
      input.caller === "applier" &&
      input.stackName === "wardensec-gate" &&
      input.params.some(({ name }) => name === "LogsKeyArn") &&
      id === "GateLogGroup" &&
      action === "Modify" &&
      (replacement !== "False" ||
        !Array.isArray(c.details) ||
        c.details.length === 0 ||
        !c.details.every(
          (detail) =>
            detail !== null &&
            typeof detail === "object" &&
            !Array.isArray(detail) &&
            logPropertyUpdate({
              attribute: typeof detail.attribute === "string" ? detail.attribute : null,
              name: typeof detail.name === "string" ? detail.name : null,
              path: typeof detail.path === "string" ? detail.path : null,
            }),
        ))
    ) {
      refusals.push({
        code: "GATE_CHANGE_UNDECLARED",
        detail: "The install service log group may change only its encryption key or tags in place.",
      });
    }
    if (never.has(c.logicalId) && (action === "Remove" || replacement === "True" || replacement === "Conditional")) {
      refusals.push({
        code: "GATE_CHANGE_UNDECLARED",
        detail: `${id}: ${action === "Remove" ? "removed" : `replacement ${replacement}`}, and it is never replaced`,
      });
    }
  }
  const policyDocumentOnly = new Set(
    raw
      .filter(
        (c) =>
          Array.isArray(c.details) &&
          c.details.length === 1 &&
          c.details.every(
            (d) =>
              d !== null &&
              typeof d === "object" &&
              !Array.isArray(d) &&
              d.attribute === "Properties" &&
              d.name === "PolicyDocument" &&
              (d.path === null || d.path === "/Properties/PolicyDocument") &&
              d.requiresRecreation === "Never" &&
              d.changeSource === "DirectModification" &&
              d.evaluation === "Static",
          ),
      )
      .map((c) => c.logicalId),
  );
  const generation = input.params.find((p) => p.name === "EdgeGeneration")?.value;
  if (input.stackName === "wardensec-edge" && generation !== undefined) {
    const current = await port.describeStack(input.stackName);
    const fresh = current === "absent" || current.status === "REVIEW_IN_PROGRESS";
    const state = fresh ? null : current.edgeLoadBalancer;
    const next = {
      generation,
      traffic: input.params.find((p) => p.name === "EdgeTraffic")?.value ?? "active",
      protection: input.params.find((p) => p.name === "EdgeDeletionProtection")?.value ?? "",
    };
    if (state === undefined)
      refusals.push({ code: "GATE_DRIFT", detail: "The current edge generation could not be read." });
    else {
      const previous =
        state && state.protection !== next.protection
          ? await port
              .getStackTemplate(own.stackId)
              .then((body) => new TextEncoder().encode(body))
              .catch(() => null)
          : null;
      const refusal = edgeLifecycleRefusal(
        state,
        next,
        changes,
        () =>
          onlyEdgeProtectionChangeSet(
            raw,
            first.next,
            `wardensec-${input.installId}-e${generation}`,
            next.protection === "on",
            previous,
            original,
          ),
        input.params.find((p) => p.name === "SignerIngressCidrs")?.value.split(",").length === 3,
      );
      if (refusal) refusals.push(refusal);
    }
  }
  const gateRoles = raw.filter((row) => row.logicalId === "GateRole" && row.resourceType === "AWS::IAM::Role");
  const gateRole = gateRoles.length === 1 ? gateRoles[0] : undefined;
  const reduction = bootstrapRoleProof(gateRole);
  const changesJson = raw.map((c) => ({
    action: c.action,
    logicalId: c.logicalId,
    resourceType: c.resourceType,
    replacement: c.replacement,
    details: c.details ?? null,
    ...(c.scope === undefined ? {} : { scope: [...c.scope] }),
    ...(c.beforeContext !== undefined && c.afterContext !== undefined
      ? { before_sha256: sha256Hex(c.beforeContext), after_sha256: sha256Hex(c.afterContext) }
      : {}),
  })) as Json;
  return {
    change_set_arn: arn,
    change_set_name: name,
    stack_id: own.stackId,
    template: { ...template, matched },
    changes_sha256: sha256Hex(canonicalJson(changesJson)),
    changes,
    ...(policyDocumentOnly.size === 0 ? {} : { policyDocumentOnly }),
    ...(reduction ? { gateRoleReduction: reduction } : {}),
    refusals,
  };
}

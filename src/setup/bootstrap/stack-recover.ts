import { createHash } from "node:crypto";
import { inRegion, isStackAbsent } from "../../install/aws.js";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { removalArn } from "../../install/removal-target.js";
import { type Described, describeOneStack } from "../stack-reads.js";
import type { BootstrapChangeSetReceipt } from "./change-set-receipts.js";
// The bootstrap door's reads and its one guarded delete live with A02's other sends; nothing runs at load, so the
// import of each other is safe.
import { deleteOwnShell, describeShell, listShellChangeSets, listShellResources } from "./index.js";

// One stack Warden itself left empty or failed (a review shell whose change set never ran, or a create that rolled
// back) is cleared on its own, and the approved run goes on. Three kinds of stack reach here: the administrator's
// base at A02, the hub at A06 and each Region's forwarding stack. The same rule holds for all three: the stack is
// deleted only when, read live just before the delete, its exact ARN is one this install's own receipt recorded (or
// it carries this install's tag and its first change set carries this install's request token), it holds no
// resource on any page of its resource list, and CloudFormation is not working on it. A name, an empty list alone or
// a preview with no receipt never proves it. It is called deleted only once CloudFormation reads it as gone.

export type StackRecoverKind = "base" | "hub" | "region";

export interface StackRecoverTarget {
  readonly kind: StackRecoverKind;
  /** The stack's name, which only finds it; the delete names its ARN. */
  readonly stack: string;
  readonly region: string;
  /** The account the stack's ARN must name; absent, the account of the session that found it by name. */
  readonly account?: string;
  /** The service role the stack may name: none for the administrator's own stacks. */
  readonly role?: string;
  /** The command that resumes the approved plan; empty when the caller prints it itself. */
  readonly resume: string;
}

export interface StackOwnershipReceipt {
  /** The exact stack ARNs this install's own persisted operation receipts recorded under this stack's name. */
  readonly stackIds: readonly string[];
  /** The ARN of the stack the approved request in hand will reuse: it is not this helper's to delete. */
  readonly reuse?: string;
  /** The other proof: this install's id on the stack's wardensec:install tag ... */
  readonly installId?: string;
  /** ... and its first change set made by one of this install's own request tokens. */
  readonly originTokens?: readonly string[];
}

export interface StackRecoverDeps {
  /** The administrator's own bootstrap door in the stack's Region (bootstrapAws). */
  readonly aws: AwsCaller;
  readonly sleep: (ms: number) => Promise<void>;
  readonly pollMs?: number;
  /** Persists the delete request before it is sent (the reconcile contract of src/install/cfn-guarded-send.ts). */
  readonly recordIntent?: (request: Readonly<Record<string, unknown>>) => boolean;
  /** The client request token of the stack's first CREATE change set (src/gate/create-origin.ts), for the tag proof. */
  readonly firstToken?: (stackId: string) => Promise<string | null>;
}

export type StackOwnership =
  | { readonly state: "absent" }
  | { readonly state: "reused"; readonly stackId: string }
  | { readonly state: "owned"; readonly stackId: string; readonly status: string }
  | { readonly state: "hold"; readonly stackId: string | null; readonly why: string };

export type StackRecovery =
  | { readonly state: "absent" }
  | { readonly state: "reused"; readonly stackId: string }
  | { readonly state: "deleted"; readonly stackId: string; readonly lines: readonly string[] }
  | { readonly state: "held"; readonly stackId: string | null; readonly lines: readonly string[] }
  | { readonly state: "unverified"; readonly stackId: string; readonly lines: readonly string[] };

/** The states of a stack that holds nothing it made: never executed, or a create that rolled back. */
export const RECOVERABLE_SHELLS: ReadonlySet<string> = new Set([
  "REVIEW_IN_PROGRESS",
  "ROLLBACK_COMPLETE",
  "CREATE_FAILED",
]);
const GONE = "DELETE_COMPLETE";
export const RECOVER_POLLS = 24;

const KIND_WORDS: Readonly<Record<StackRecoverKind, string>> = {
  base: "administrator base",
  hub: "hub",
  region: "Regional forwarding",
};
const ACT: Readonly<Record<StackRecoverKind, string>> = { base: "a02", hub: "a06", region: "a06r" };

const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");
/** One token per stack ARN, so a lost reply is settled by readback and never sent twice under another. */
export const recoverToken = (kind: StackRecoverKind, stackId: string) =>
  `wardensec-${ACT[kind]}-shell-${sha256(stackId).slice(0, 24)}`;

function codeOf(e: unknown): string {
  if (e instanceof AwsCallError) return e.code;
  return e instanceof Error && e.name !== "Error" ? e.name : "no answer";
}

const scopeOf = (target: StackRecoverTarget, stackId: string) => {
  const [, partition = "", account = ""] =
    /^arn:(aws(?:-[a-z]+)*):cloudformation:[^:]*:([0-9]{12}):/.exec(stackId) ?? [];
  return { partition, account: target.account ?? account, region: target.region, install: "" };
};
const resumeLine = (target: StackRecoverTarget, lead: string) =>
  target.resume === "" ? [] : [`${lead} ${target.resume}`];

/** The stacks this install's receipts recorded under one name, read from the journal's CREATE receipts. */
export function receiptOwnership(
  receipts: readonly BootstrapChangeSetReceipt[] | null | undefined,
  stack: string,
  reuse?: string,
): StackOwnershipReceipt {
  const mine = (receipts ?? []).filter((r) => r.stack === stack);
  return {
    stackIds: [...new Set(mine.map((r) => r.stackId))],
    originTokens: [...new Set(mine.map((r) => r.token))],
    ...(reuse === undefined ? {} : { reuse }),
  };
}

/**
 * Whether the one stack under `target.stack` may be deleted now: read live, by its name to find it and by its exact ARN
 * to judge it. `owned` only with every proof read and true; any read that fails or is cut short is a hold, never
 * "empty" or "none".
 */
export async function verifyStackOwnershipForRecovery(
  deps: Pick<StackRecoverDeps, "aws" | "firstToken">,
  target: StackRecoverTarget,
  receipt: StackOwnershipReceipt,
): Promise<StackOwnership> {
  const hold = (stackId: string | null, why: string): StackOwnership => ({ state: "hold", stackId, why });
  let found: Described | null;
  try {
    // Discovery by name reads only; nothing below acts on the name.
    found = await describeShell(deps.aws, target.stack);
  } catch (e) {
    return hold(null, `its description could not be read (${codeOf(e)})`);
  }
  if (found === null || found.StackStatus === GONE) return { state: "absent" };
  const stackId = found.StackId ?? "";
  if (!removalArn(stackId, target.stack, scopeOf(target, stackId)))
    return hold(stackId || null, `its ARN is not a stack of that name in this account and ${target.region}`);
  if (receipt.reuse !== undefined && stackId === receipt.reuse) return { state: "reused", stackId };

  let exact: Described | null;
  try {
    exact = await describeShell(deps.aws, stackId);
  } catch (e) {
    return hold(stackId, `its description by ARN could not be read (${codeOf(e)})`);
  }
  if (exact?.StackId !== stackId) return hold(stackId, "it did not read back under its own ARN");
  const status = exact.StackStatus ?? "";
  if (status === GONE) return { state: "absent" };

  let proved = receipt.stackIds.includes(stackId);
  if (!proved && receipt.installId !== undefined && deps.firstToken !== undefined) {
    const tags = (exact.Tags ?? []).filter((t) => t.Key === "wardensec:install");
    if (tags.length === 1 && tags[0]?.Value === receipt.installId) {
      const first = await deps.firstToken(stackId).catch(() => null);
      proved = first !== null && (receipt.originTokens ?? []).includes(first);
    }
  }
  if (!proved)
    return hold(
      stackId,
      "no receipt of this install records that exact stack ARN, so Warden cannot prove this install made it",
    );
  if (status.endsWith("_IN_PROGRESS") && status !== "REVIEW_IN_PROGRESS")
    return hold(stackId, `CloudFormation is working on it now (${status})`);
  if (!RECOVERABLE_SHELLS.has(status))
    return hold(stackId, `it is ${status || "in no state CloudFormation named"}, not an empty or failed stack`);
  if (exact.RoleARN !== undefined && exact.RoleARN !== target.role)
    return hold(stackId, "it names a service role this install did not give it");

  if (status === "REVIEW_IN_PROGRESS") {
    let sets: Awaited<ReturnType<typeof listShellChangeSets>>;
    try {
      sets = await listShellChangeSets(deps.aws, stackId);
    } catch (e) {
      return hold(stackId, `its change sets could not all be read (${codeOf(e)})`);
    }
    const busy = sets.find(
      (c) => c.ExecutionStatus === "EXECUTE_IN_PROGRESS" || (c.Status ?? "").endsWith("_IN_PROGRESS"),
    );
    if (busy !== undefined)
      return hold(stackId, `CloudFormation is working on its change set ${busy.ChangeSetId ?? ""}`.trimEnd());
  }

  let resources: Awaited<ReturnType<typeof listShellResources>>;
  try {
    resources = await listShellResources(deps.aws, stackId);
  } catch (e) {
    return hold(
      stackId,
      `its resource list could not be read in full (${codeOf(e)}), so Warden cannot say it holds nothing`,
    );
  }
  const live = resources.filter((r) => r.ResourceStatus !== GONE);
  if (live.length > 0)
    return hold(
      stackId,
      `it still holds ${live.length} resource${live.length === 1 ? "" : "s"} (${live[0]?.LogicalResourceId ?? "unnamed"} first)`,
    );
  return { state: "owned", stackId, status };
}

function checkLine(target: StackRecoverTarget, stackId: string | null): string {
  return `Check only that stack: aws cloudformation describe-stacks --stack-name ${stackId ?? target.stack} --region ${target.region}`;
}

/** A hold is Warden's own refusal: it names the one stack, says it is Warden's, and gives the scoped step. */
export function heldLines(target: StackRecoverTarget, stackId: string | null, why: string): string[] {
  return [
    `Warden held ${target.stack}${stackId === null ? "" : ` (${stackId})`} in ${target.region} and deleted nothing: ${why}. This is Warden's own ownership check, not an error from AWS.`,
    checkLine(target, stackId),
    ...(stackId === null || !removalArn(stackId, target.stack, scopeOf(target, stackId))
      ? []
      : [
          "Only after an administrator verifies ownership and an empty resource list, delete that stack by ID:",
          `aws cloudformation delete-stack --stack-name ${stackId} --region ${target.region}`,
        ]),
    ...(target.resume ? ["Then resume the approved plan:", target.resume] : []),
  ];
}

function unverifiedLines(target: StackRecoverTarget, stackId: string, why: string): string[] {
  return [
    `${target.stack} (${stackId}) is this install's own empty ${KIND_WORDS[target.kind]} stack and is still standing: ${why}.`,
    checkLine(target, stackId),
    ...resumeLine(target, "Once CloudFormation no longer lists it, resume the approved plan:"),
  ];
}

/** The stack's state read by its ARN: "gone" once CloudFormation answers it deleted, null when the read fails. */
async function stateOf(deps: Pick<StackRecoverDeps, "aws">, stackId: string): Promise<string | null> {
  try {
    const now = await describeShell(deps.aws, stackId);
    if (now === null) return GONE;
    return now.StackId === stackId ? (now.StackStatus ?? null) : null;
  } catch (e) {
    return isStackAbsent(e, stackId) ? GONE : null;
  }
}

/**
 * The one shared recovery for the three kinds of stack: proves the stack is this install's and empty, deletes that
 * stack alone by its ARN, and reads it back gone. Anything else holds with Warden's own words and the scoped step.
 */
export async function recoverOwnedEmptyOrFailedStack(
  deps: StackRecoverDeps,
  target: StackRecoverTarget,
  receipt: StackOwnershipReceipt,
): Promise<StackRecovery> {
  const owned = await verifyStackOwnershipForRecovery(deps, target, receipt);
  if (owned.state === "absent" || owned.state === "reused") return owned;
  if (owned.state === "hold")
    return { state: "held", stackId: owned.stackId, lines: heldLines(target, owned.stackId, owned.why) };
  const { stackId } = owned;
  const request = { StackName: stackId, ClientRequestToken: recoverToken(target.kind, stackId) };
  try {
    // Sent only here, right after every proof above read true, and only by the stack's ARN.
    await deleteOwnShell(deps.aws, request, {
      recordIntent: () => deps.recordIntent?.({ operation: "DeleteStack", request }) !== false,
      read: async () => {
        const now = await stateOf(deps, stackId);
        if (now === GONE || now === "DELETE_IN_PROGRESS") return { accepted: undefined };
        return now !== null && RECOVERABLE_SHELLS.has(now) ? { notPresent: true as const } : null;
      },
      sleep: deps.sleep,
    });
  } catch (e) {
    if (e instanceof AwsCallError && /AccessDenied|UnauthorizedOperation/.test(e.code))
      return {
        state: "held",
        stackId,
        lines: [
          `AWS refused the delete of ${target.stack} (${stackId}) in ${target.region} (${e.code}${e.deniedBy === null ? "" : `, an explicit deny in a ${e.deniedBy}`}); Warden had proved it this install's own and empty, and it is still standing.`,
          ...heldLines(target, stackId, "AWS refused this session's delete").slice(1),
        ],
      };
    return {
      state: "unverified",
      stackId,
      lines: unverifiedLines(target, stackId, `the delete request got no answer Warden could verify (${codeOf(e)})`),
    };
  }
  for (let poll = 0; poll < RECOVER_POLLS; poll++) {
    const now = await stateOf(deps, stackId);
    if (now === GONE)
      return {
        state: "deleted",
        stackId,
        lines: [
          `${target.stack} (${stackId}) was this install's own empty ${KIND_WORDS[target.kind]} stack; Warden deleted that stack alone and CloudFormation no longer lists it.`,
        ],
      };
    if (now === null || now === "DELETE_FAILED") break;
    await deps.sleep(deps.pollMs ?? 5000);
  }
  return {
    state: "unverified",
    stackId,
    lines: unverifiedLines(target, stackId, "CloudFormation has not yet read it back as deleted"),
  };
}

const RegionOf = /^arn:aws(?:-[a-z]+)*:cloudformation:([a-z0-9-]+):[0-9]{12}:stack\//;

/**
 * What `setup whoami` says of the stacks this machine's setup made for previews and steps that were not executed:
 * each one CloudFormation still lists, by its ARN and state, and any it could not read. A stack is never called
 * deleted here; one that reads back gone is simply not listed.
 */
export async function standingShellLines(
  aws: AwsCaller,
  receipts: readonly BootstrapChangeSetReceipt[] | null,
): Promise<string[]> {
  if (receipts === null)
    return [
      "The receipts of the stacks setup made on this machine could not be read, so Warden does not say they are gone.",
    ];
  const lines: string[] = [];
  const seen = new Set<string>();
  for (const r of receipts) {
    if (seen.has(r.stackId)) continue;
    seen.add(r.stackId);
    const region = RegionOf.exec(r.stackId)?.[1];
    if (region === undefined) continue;
    let d: Described | null;
    try {
      d = await describeOneStack(inRegion(aws, region), r.stackId, true);
    } catch (e) {
      if (isStackAbsent(e, r.stackId)) continue;
      lines.push(
        `Not read: ${r.stack} (${r.stackId}) could not be read (${codeOf(e)}); Warden does not say it is gone.`,
      );
      continue;
    }
    const status = d?.StackStatus ?? GONE;
    if (d?.StackId !== r.stackId || !RECOVERABLE_SHELLS.has(status)) continue;
    lines.push(
      `Still standing: ${r.stack} (${r.stackId}) is ${status}, made by setup on this machine${r.declined ? " for a step you declined" : ""}. The next run of the approved plan deletes it once it proves it holds nothing.`,
    );
  }
  return lines;
}

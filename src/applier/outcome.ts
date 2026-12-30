import { MAX_APPROVAL_INTENTS, MAX_REVIEW_INTENTS, MEMBER_REVIEW_PHASES } from "../authority/deployment-limits.js";
import { canon, parseCanonical } from "../authority/kernel/canon.js";
import { isObject, isSha256 } from "../authority/kernel/kinds/read.js";
import { AwsError } from "../awslite/http.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { approvedScopeLists, scopeUnion } from "../install/approval-scopes.js";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { readMemberState } from "../install/member-deployment-state.js";
import { canonicalJson } from "../release/canon.js";
import { matchesMemberOperation, memberOperationSettled } from "./member.js";
import { readStartingState, type StartingState, startingStateSha256 } from "./starting-state.js";

export type DeploymentOutcome = "applied" | "already-current" | "pending" | "rolled-back" | "failed" | "not-applied";

type Observed = "applied" | "rolled-back" | "failed" | "no-change";

export type Evidence = {
  v: 1;
  approval: string;
  intent: string;
  slot: number;
  operation: "stack" | "member";
  resource: string;
  token: string | null;
  template: string;
  result: "attempted" | Observed;
};

export const outcomeAttemptKey = (approval: string, intent: string) =>
  `claims/applied/outcome-attempt/${approval}/${intent}.json`;
export const outcomeKey = (approval: string, intent: string) => `claims/applied/outcome/${approval}/${intent}.json`;

export const outcomeIndexKey = (approval: string) => `claims/applied/outcome/${approval}/index.json`;

export const rejectedScopeKey = (approval: string) => `claims/applied/scope-refused/${approval}.json`;
export function rejectedScopeBytes(approval: string, scopes: readonly (readonly string[])[]) {
  return Buffer.from(canon({ v: 1, approval, scopes: scopes.map((rows) => [...rows]) }));
}

export function outcomeIndexBytes(
  approval: string,
  intents: readonly string[],
  preparation: string | null,
  scopes?: readonly (readonly string[])[],
) {
  if (scopes && canon(scopeUnion(scopes)) !== canon([...intents].sort())) throw Error("scope index mismatch");
  return Buffer.from(
    canon(
      scopes
        ? {
            v: 2,
            approval,
            preparation,
            scopes: scopes.map((rows) => Buffer.from(rows.join(""), "hex").toString("base64url")),
          }
        : { v: 1, approval, intents: [...intents].sort(), preparation },
    ),
  );
}
export function readOutcomeIndex(bytes: Uint8Array, approval: string) {
  const parsed = parseCanonical(Buffer.from(bytes).toString("utf8"));
  if (!parsed.ok || !isObject(parsed.value)) return null;
  const { preparation, scopes } = parsed.value;
  if (preparation !== null && !isSha256(preparation)) return null;
  let groups: string[][] | undefined;
  if (scopes !== undefined) {
    if (!Array.isArray(scopes) || !scopes.length || scopes.length > MEMBER_REVIEW_PHASES.length) return null;
    groups = [];
    for (const encoded of scopes) {
      if (
        typeof encoded !== "string" ||
        !encoded.length ||
        encoded.length > Math.ceil((MAX_REVIEW_INTENTS * 32 * 4) / 3)
      )
        return null;
      const packed = Buffer.from(encoded, "base64url");
      if (packed.length % 32 !== 0 || !packed.length || packed.toString("base64url") !== encoded) return null;
      const hashes: string[] = [];
      for (let i = 0; i < packed.length; i += 32) hashes.push(packed.subarray(i, i + 32).toString("hex"));
      if (new Set(hashes).size !== hashes.length) return null;
      groups.push(hashes);
    }
  }
  const intents = groups ? scopeUnion(groups) : parsed.value.intents;
  if (
    !Array.isArray(intents) ||
    !intents.length ||
    intents.length > (groups ? MAX_APPROVAL_INTENTS : MAX_REVIEW_INTENTS) ||
    !intents.every(isSha256) ||
    new Set(intents).size !== intents.length
  )
    return null;
  if (!Buffer.from(bytes).equals(outcomeIndexBytes(approval, intents, preparation, groups))) return null;
  return { intents, preparation, ...(groups ? { scopes: groups } : {}) };
}

export function boundOutcomeIndex(
  bytes: Uint8Array,
  approval: string,
  body: import("../authority/kernel/kinds/read.js").JsonObject,
) {
  const index = readOutcomeIndex(bytes, approval);
  if (!index) throw Error("unread approval index");
  const groups = approvedScopeLists(body, index.scopes ?? [index.intents]);
  if ((index.scopes && canon(groups) !== canon(index.scopes)) || canon(scopeUnion(groups)) !== canon(index.intents))
    throw Error("index disagrees with signed approval");
  const stage = body.defend_deployment;
  const parent = isObject(stage) && stage.stage === "activate" ? stage.preparation_sha256 : null;
  if (parent !== index.preparation) throw Error("unbound preparation index");
  return { ...index, scopes: groups };
}
export function parseOutcome(bytes: Uint8Array, approval: string, intent: string): Evidence | null {
  const parsed = parseCanonical(Buffer.from(bytes).toString("utf8"));
  if (!parsed.ok || !isObject(parsed.value)) return null;
  const { resource, token, slot, template, result, operation } = parsed.value;
  if (
    typeof resource !== "string" ||
    (token !== null && typeof token !== "string") ||
    typeof slot !== "number" ||
    !Number.isSafeInteger(slot) ||
    slot < 1 ||
    !isSha256(template) ||
    (operation !== "stack" && operation !== "member") ||
    (token === null
      ? result !== "no-change"
      : result !== "attempted" && result !== "applied" && result !== "rolled-back" && result !== "failed")
  )
    return null;
  const record: Evidence = {
    v: 1,
    approval,
    intent,
    resource,
    token,
    slot,
    template,
    operation,
    result: result as Evidence["result"],
  };
  return Buffer.from(bytes).equals(Buffer.from(canon(record))) ? record : null;
}

export async function readStackOutcome(
  cfn: Pick<CloudFormationClient, "describeStackEvents">,
  resource: string,
  name: string,
  token: string,
): Promise<"applied" | "rolled-back" | "failed" | "pending"> {
  if (!/^wardensec-[0-9a-f]{16}$/.test(token)) return "pending";
  const seen = new Set<string>();
  let next: string | null = null;
  do {
    const page = await cfn.describeStackEvents(resource, next);
    const event = page.items.find(
      ({ stackId, resourceType, logicalResourceId, clientRequestToken }) =>
        stackId === resource &&
        resourceType === "AWS::CloudFormation::Stack" &&
        logicalResourceId === name &&
        clientRequestToken === token,
    );
    if (event !== undefined) {
      const status = event.resourceStatus;
      if (status?.includes("ROLLBACK") && status.endsWith("_COMPLETE")) return "rolled-back";
      if (status?.endsWith("_FAILED")) return "failed";
      return status === "UPDATE_COMPLETE" || status === "CREATE_COMPLETE" ? "applied" : "pending";
    }
    next = page.next;
    if (next !== null) {
      if (seen.has(next)) return "pending";
      seen.add(next);
    }
  } while (next !== null);
  return "pending";
}

export function outcomeBytes(
  approval: string,
  intent: DeploymentIntent,
  slot: number,
  resource: string,
  token: string | null,
  template: string,
  result: Evidence["result"] = token === null ? "no-change" : "attempted",
) {
  return Buffer.from(
    canon({
      v: 1,
      approval,
      intent: deploymentIntentSha256(intent),
      slot,
      operation: intent.target.kind === "stack" ? "stack" : "member",
      resource,
      token,
      template,
      result,
    } satisfies Evidence),
  );
}

/**
 * CloudFormation compared the signed template and values with this stack and would change nothing. The stack then holds
 * the signed release, or, for a release that changes only words or resources that are off here, it keeps the earlier
 * template and must still hold the signed starting state.
 */
export const unchangedAsSigned = (
  held: StartingState,
  intent: DeploymentIntent,
  templateSha256: string,
  releaseDeployment: boolean,
): boolean =>
  held.stack_id !== null &&
  ((held.template_sha256 === templateSha256 && canonicalJson(held.parameters) === canonicalJson(intent.parameters)) ||
    (releaseDeployment && startingStateSha256(held) === intent.before_sha256));

export async function readOutcome(
  cfn: CloudFormationClient,
  approval: string,
  intent: DeploymentIntent,
  bytes: Uint8Array,
  observe?: (bytes: Uint8Array) => Promise<void>,
): Promise<DeploymentOutcome> {
  const record = parseOutcome(bytes, approval, deploymentIntentSha256(intent));
  if (record === null || record.operation !== (intent.target.kind === "stack" ? "stack" : "member")) return "pending";
  const { resource, token, slot, template, result } = record;
  const observed = async (status: Exclude<Observed, "no-change">): Promise<DeploymentOutcome> => {
    if (result === "attempted") {
      if (!observe) return "pending";
      await observe(outcomeBytes(approval, intent, slot, resource, token, template, status));
    }
    return status;
  };
  const target = intent.target;
  if (target.kind === "member-instances") {
    if (resource !== target.stackset_id) return "pending";
    if (token === null)
      return (await readMemberState(cfn, intent, template))?.current === true ? "already-current" : "pending";
    if (!/^wd-applier-[0-9a-f]{40}$/.test(token)) return "pending";
    const operation = await cfn.describeStackSetOperation(resource, token).catch((error: unknown) => {
      if (error instanceof AwsError && error.code === "OperationNotFoundException") return null;
      throw error;
    });
    if (!operation || !matchesMemberOperation(operation, resource, token)) return "pending";
    if (operation.status === "FAILED" || operation.status === "STOPPED") return observed("failed");
    return (await memberOperationSettled(cfn, intent, template, token)) ? observed("applied") : "pending";
  }
  const prefix = `arn:aws:cloudformation:${intent.region}:${intent.account}:stack/${target.name}/`;
  if (!resource.startsWith(prefix)) return "pending";
  if (token === null) {
    const live = await readStartingState(cfn, intent, intent.install_id, true);
    // CloudFormation had nothing to change: the stack holds the signed values, or still its signed starting state.
    return live?.stack_id === resource &&
      live.template_sha256 === template &&
      (canonicalJson(live.parameters) === canonicalJson(intent.parameters) ||
        startingStateSha256(live) === intent.before_sha256)
      ? "already-current"
      : "pending";
  }
  const status = await readStackOutcome(cfn, resource, target.name, token);
  return status === "pending" ? status : observed(status);
}

export const unsentKey = (approval: string) => `claims/applied/outcome/${approval}/unsent.json`;
export const unsentBytes = (approval: string, commitment: string, preparation: string) =>
  Buffer.from(canonicalJson({ v: 1, approval, commitment, preparation }));

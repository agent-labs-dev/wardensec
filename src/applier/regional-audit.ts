import { createHash } from "node:crypto";
import type { Now } from "../authority/kernel/clock.js";
import { type FoldInput, fold } from "../authority/kernel/fold.js";
import { REGION } from "../authority/kernel/kinds/read.js";
import { AwsError } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import { StackDoesNotExist } from "../awslite/query.js";
import { type CloudFormationClient, stackParameterMap } from "../awslite/svc/cloudformation.js";
import type { EventsClient } from "../awslite/svc/events.js";
import { clearForm, signedState } from "../gate/apply/carry.js";
import { STACK_NAMES } from "../install/contract.js";
import { deployRoleArnOf } from "../install/deploy-window-fuse.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import type { StartingState } from "../install/deployment-state.js";
import {
  memberAuditName,
  REGIONAL_AUDIT_TEMPLATE,
  regionalAuditParametersMatch,
  WATCH_RULES,
} from "../install/regional-audit.js";
import { canonicalJson, parseTemplateStrict } from "../release/canon.js";
import { removalStarted } from "../verifier/removal.js";
import type { StackArtifact } from "./stack.js";
import { startingStateSha256 } from "./starting-state.js";

const GLOBAL_REGION = "us-east-1";

export interface ApprovedRegionalAudit {
  readonly releaseSha256: string;
  readonly parameters: Readonly<Record<string, string>>;
}

export type RegionalAuditTargetState =
  | { readonly kind: "absent" }
  | { readonly kind: "review_in_progress"; readonly stackId: string }
  | { readonly kind: "complete"; readonly stackId: string }
  | { readonly kind: "drifted"; readonly stackId: string }
  | { readonly kind: "unowned" }
  | { readonly kind: "refused"; readonly status: string };

export interface ExpectedRegionalAudit {
  readonly parameters: Readonly<Record<string, string>>;
  readonly templateCanonSha256: string;
}

/**
 * Post-genesis regional forwarding is authorized solely by the signed install parameters in the folded ledger,
 * cross-checked against the live hub stack; the request carries only the Region name and never reopens bootstrap.
 */
export async function approvedRegionalAuditConfig(
  readLedger: () => Promise<{ readonly input: FoldInput; readonly now: Now }>,
  hubCfn: Pick<CloudFormationClient, "describeStacks">,
  scope: {
    readonly account: string;
    readonly homeRegion: string;
    readonly installId: string;
    readonly targetRegion: string;
  },
): Promise<ApprovedRegionalAudit | null> {
  if (
    !REGION.test(scope.targetRegion) ||
    scope.targetRegion === scope.homeRegion ||
    memberAuditName(scope.targetRegion) === null
  ) {
    return null;
  }
  const ledger = await readLedger();
  const state = fold(ledger.input, ledger.now);
  if (state.status !== "folded" || state.degraded !== null || state.genesis === null || removalStarted(state)) {
    return null;
  }
  const releaseSha256 = state.trust.adopted?.release_sha256 ?? null;
  if (releaseSha256 === null) return null;

  const stacks = await collectPages((token) => hubCfn.describeStacks(STACK_NAMES.hub, token), {
    maxPages: 2,
    maxItems: 1,
  });
  const live = stacks[0];
  if (
    stacks.length !== 1 ||
    live === undefined ||
    !live.stackId.startsWith(`arn:aws:cloudformation:${scope.homeRegion}:${scope.account}:stack/${STACK_NAMES.hub}/`) ||
    !/^(CREATE|UPDATE|IMPORT)_COMPLETE$/.test(live.stackStatus)
  ) {
    return null;
  }
  const liveParams = stackParameterMap(live.parameters);
  if (liveParams.InstallId !== scope.installId) return null;
  const stateBucketName = live.outputs.find((output) => output.key === "StateBucketName")?.value ?? "";
  if (stateBucketName !== `wardensec-state-${scope.account}-${scope.installId}`) return null;

  const hubSigned = signedState(state.install_records.params, "hub", state.genesis.commitment);
  const signedRegions = hubSigned.get("RegionalAuditRegions");
  if (signedRegions === undefined) return null;
  const regionsRaw = clearForm(signedRegions, liveParams.RegionalAuditRegions, null);
  if (regionsRaw === null) return null;

  const signedOptOut = hubSigned.get("RegionalAuditOptOut");
  const optOutRaw = signedOptOut === undefined ? "" : clearForm(signedOptOut, liveParams.RegionalAuditOptOut, "");
  if (optOutRaw === null) return null;

  const optedOut = new Set(optOutRaw.split(",").filter((entry) => entry.length > 0));
  const approved = new Set(
    regionsRaw.split(",").filter((entry) => REGION.test(entry) && entry !== scope.homeRegion && !optedOut.has(entry)),
  );
  if (!approved.has(scope.targetRegion)) return null;

  // Every parameter of this operation is signature-covered: an estate whose signed snapshot carries no
  // TrailLogGroupName re-snapshots through base-update instead of borrowing the live hub value.
  const signedTrailGroup = hubSigned.get("TrailLogGroupName");
  if (signedTrailGroup === undefined) return null;
  const trailLogGroupName = clearForm(signedTrailGroup, liveParams.TrailLogGroupName, null);
  if (trailLogGroupName === null || trailLogGroupName.length === 0) return null;

  return {
    releaseSha256,
    parameters: {
      InstallId: scope.installId,
      HubAccountId: scope.account,
      HubRegion: scope.homeRegion,
      GlobalRegion: GLOBAL_REGION,
      HubClusterName: "",
      TrailLogGroupName: trailLogGroupName,
      StateBucketName: stateBucketName,
      VpceIds: "",
      NatEgressCidrs: "",
      ReconEnabled: "no",
      RegionalAuditOnly: "yes",
    },
  };
}

/**
 * Verifies whether the target regional forwarder stack is absent, an owned empty shell, already complete, or foreign.
 * An owned complete stack counts as complete only when its parameters (and, when a
 * canonical template digest is given, its held template) equal the approved configuration; otherwise it is drifted.
 */
export async function inspectRegionalAuditTarget(
  targetCfn: Pick<CloudFormationClient, "describeStacks"> & Partial<Pick<CloudFormationClient, "getTemplate">>,
  scope: {
    readonly deployRoleSuffix?: "V2";
    readonly account: string;
    readonly targetRegion: string;
    readonly installId: string;
  },
  expected: ExpectedRegionalAudit,
): Promise<RegionalAuditTargetState> {
  const stackName = memberAuditName(scope.targetRegion);
  if (stackName === null) return { kind: "unowned" };
  const stacks = await collectPages((token) => targetCfn.describeStacks(stackName, token), {
    maxPages: 2,
    maxItems: 1,
  }).catch((error: unknown) => {
    if (error instanceof StackDoesNotExist) return [];
    throw error;
  });
  if (stacks.length === 0) return { kind: "absent" };
  const row = stacks[0];
  if (stacks.length !== 1 || row === undefined) return { kind: "unowned" };
  const deployRoleArn = deployRoleArnOf({ ...scope, partition: "aws" });
  const installTags = row.tags.filter((tag) => tag.key === "wardensec:install");
  const owned =
    row.stackName === stackName &&
    row.stackId.startsWith(`arn:aws:cloudformation:${scope.targetRegion}:${scope.account}:stack/${stackName}/`) &&
    row.roleArn === deployRoleArn &&
    installTags.length === 1 &&
    installTags[0]?.value === scope.installId;
  if (!owned) return { kind: "unowned" };
  if (row.stackStatus === "REVIEW_IN_PROGRESS") return { kind: "review_in_progress", stackId: row.stackId };
  if (/^(CREATE|UPDATE|IMPORT)_COMPLETE$/.test(row.stackStatus)) {
    if (!regionalAuditParametersMatch(row.parameters, expected.parameters))
      return { kind: "drifted", stackId: row.stackId };
    if (targetCfn.getTemplate === undefined) return { kind: "drifted", stackId: row.stackId };
    const held = await targetCfn.getTemplate(row.stackId, { stage: "Original" });
    const heldSha = createHash("sha256")
      .update(canonicalJson(parseTemplateStrict(Buffer.from(held.templateBody))))
      .digest("hex");
    if (heldSha !== expected.templateCanonSha256) return { kind: "drifted", stackId: row.stackId };
    return { kind: "complete", stackId: row.stackId };
  }
  return { kind: "refused", status: row.stackStatus };
}

/**
 * The three forwarding rules, read by their exact names in the target Region. A rule that is absent, disabled or
 * held under another ARN is missing; a read that fails for any other reason throws, so it is never read as present.
 */
export async function regionalAuditRulesState(
  events: Pick<EventsClient, "describeRule">,
  scope: { readonly account: string; readonly partition: string; readonly targetRegion: string },
): Promise<"present" | "missing"> {
  for (const name of Object.values(WATCH_RULES)) {
    let rule: Awaited<ReturnType<EventsClient["describeRule"]>>;
    try {
      rule = await events.describeRule(name);
    } catch (error) {
      if (error instanceof AwsError && error.code === "ResourceNotFoundException") return "missing";
      throw error;
    }
    if (
      rule.name !== name ||
      rule.state !== "ENABLED" ||
      rule.arn !== `arn:${scope.partition}:events:${scope.targetRegion}:${scope.account}:rule/${name}`
    )
      return "missing";
  }
  return "present";
}

/**
 * Builds the DeploymentIntent for a regional forwarder stack: a vacant create when `before` is absent, or a repair
 * of the exact held stack `before` names when it is given.
 */
export function regionalAuditIntent(
  scope: {
    readonly account: string;
    readonly targetRegion: string;
    readonly installId: string;
    readonly releaseSha256: string;
  },
  parameters: Readonly<Record<string, string>>,
  artifact: StackArtifact,
  before?: StartingState,
): DeploymentIntent | null {
  const stackName = memberAuditName(scope.targetRegion);
  if (stackName === null || artifact.file.name !== REGIONAL_AUDIT_TEMPLATE) return null;
  if (before !== undefined && before.stack_id === null) return null;
  const beforeSha = startingStateSha256(
    before ?? {
      stack_id: null,
      name: stackName,
      account: scope.account,
      region: scope.targetRegion,
    },
  );
  return {
    v: 2,
    install_id: scope.installId,
    account: scope.account,
    region: scope.targetRegion,
    target: { kind: "stack", name: stackName },
    release_sha256: scope.releaseSha256,
    template_sha256: artifact.file.sha256,
    parameters,
    code: {},
    before_sha256: beforeSha,
    nonce: beforeSha,
  };
}

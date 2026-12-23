import { createHash } from "node:crypto";
import { AwsError } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { guardedCloudFormationSend } from "../install/cfn-guarded-send.js";
import { isPinnedS3Version, STACK_NAMES } from "../install/contract.js";
import { type DeploymentIntent, deploymentIntentSha256 } from "../install/deployment-intent.js";
import { readMemberState } from "../install/member-deployment-state.js";

export { readMemberState } from "../install/member-deployment-state.js";

import { canonicalJson, type Json } from "../release/canon.js";
import type { VerifiedRelease } from "../release/verify.js";
import { asObject } from "./code.js";
import { SignedArchiveRefused, type SignedArchiveStore, verifySignedArchive } from "./signing.js";

const digest = (value: string) => createHash("sha256").update(value).digest("hex");

export async function memberCode(
  intent: DeploymentIntent,
  template: Json,
  release: VerifiedRelease,
  signing: { readonly store: SignedArchiveStore; readonly profileArn: string; readonly version: string },
): Promise<Readonly<Record<string, string>> | null> {
  const target = intent.target;
  const params = intent.parameters;
  if (target.kind === "member-instances") {
    if (
      (target.instance_region !== undefined && ![intent.region, "us-east-1"].includes(target.instance_region)) ||
      target.accounts.length !== 1 ||
      params.MemberExecutionRoleName !== "Wardensec-MemberExec" ||
      params.FencePolicyArn !==
        `arn:aws:iam::${target.accounts[0]}:policy/wardensec/Wardensec-Defend-Fence-${intent.install_id}`
    )
      return null;
  } else if (
    target.name !== STACK_NAMES.memberDefend ||
    params.MemberExecutionRoleName !== "" ||
    params.FencePolicyArn !== "" ||
    params.GlobalRegion !== intent.region
  ) {
    return null;
  }
  const input = release.text.files.find((row) => row.name === "wardensec-fence-writer.zip");
  const key = params.FenceWriterSignedKey ?? "";
  const version = params.FenceWriterSignedVersion;
  const sha = /^member-code\/([0-9a-f]{64})$/.exec(key)?.[1];
  if (
    !input ||
    !sha ||
    !isPinnedS3Version(version) ||
    params.HubAccountId !== intent.account ||
    params.HubRegion !== intent.region ||
    params.InstallId !== intent.install_id ||
    params.SigningProfileVersionArn !== `${signing.profileArn}/${signing.version}` ||
    params.FenceWriterCodeSha256 !== Buffer.from(sha, "hex").toString("base64")
  )
    return null;
  const resources = asObject(asObject(template).Resources);
  const fn = asObject(asObject(resources.FenceWriterFunction).Properties);
  const config = asObject(asObject(resources.FenceWriterCodeSigningConfig).Properties);
  const actual = canonicalJson({
    code: fn.Code ?? null,
    config: fn.CodeSigningConfigArn ?? null,
    allowed: asObject(config.AllowedPublishers).SigningProfileVersionArns ?? null,
    handling: asObject(config.CodeSigningPolicies).UntrustedArtifactOnDeployment ?? null,
  });
  if (
    actual !==
    canonicalJson({
      code: {
        S3Bucket: { "Fn::Sub": `wardensec-templates-\${HubAccountId}-\${HubRegion}-\${InstallId}` },
        S3Key: { Ref: "FenceWriterSignedKey" },
        S3ObjectVersion: { Ref: "FenceWriterSignedVersion" },
      },
      config: {
        "Fn::If": [
          "HubAccount",
          { "Fn::GetAtt": ["FenceWriterCodeSigningConfig", "CodeSigningConfigArn"] },
          { "Fn::ImportValue": { "Fn::Sub": "wardensec-member-fence-admin-signing-config-arn-${InstallId}" } },
        ],
      },
      allowed: [{ Ref: "SigningProfileVersionArn" }],
      handling: "Enforce",
    })
  )
    return null;
  if (
    Object.entries(resources).some(
      ([id, value]) => id !== "FenceWriterFunction" && asObject(value).Type === "AWS::Lambda::Function",
    )
  )
    return null;
  const verified = await verifySignedArchive(signing.store, {
    release: release.text.release,
    input,
    key,
    version,
    profileArn: signing.profileArn,
    profileVersion: signing.version,
    functionName: "wardensec-fence-writer",
    step: "A17b",
  });
  if (!verified.ok) throw new SignedArchiveRefused(verified.code, verified.detail);
  return { FenceWriterFunction: verified.inputSha256 };
}

export function memberOperationId(intent: DeploymentIntent, reconciledState?: string, approval?: string): string {
  const hash = deploymentIntentSha256(intent);
  const key = [hash, approval, reconciledState].filter((part) => part !== undefined).join("/");
  return `wd-applier-${(key === hash ? hash : digest(key)).slice(0, 40)}`;
}

export function matchesMemberOperation(
  observed: Awaited<ReturnType<CloudFormationClient["describeStackSetOperation"]>> | null,
  stackSetId: string,
  operationId: string,
): boolean {
  return observed?.stackSetId === stackSetId && observed.operationId === operationId;
}

/** Confirm both the operation and all of its intended accounts before a receipt can authorize reconciliation. */
export async function memberOperationSettled(
  cfn: Pick<
    CloudFormationClient,
    "describeStackSetOperation" | "listStackSetOperationResults" | "describeStackSet" | "describeStackInstance"
  >,
  intent: DeploymentIntent,
  canonSha256: string,
  operation: string,
): Promise<boolean> {
  if (intent.target.kind !== "member-instances") return false;
  const id = intent.target.stackset_id;
  const status = await cfn.describeStackSetOperation(id, operation).catch(() => null);
  if (status?.status !== "SUCCEEDED" || !matchesMemberOperation(status, id, operation)) return false;
  const results = await collectPages((token) => cfn.listStackSetOperationResults(id, operation, token), {
    maxPages: 100,
    maxItems: 100,
  });
  const targets = new Set(intent.target.accounts);
  const instanceRegion = intent.target.instance_region ?? intent.region;
  if (
    results.length !== targets.size ||
    !results.every(
      ({ account, region, status }) => region === instanceRegion && status === "SUCCEEDED" && targets.delete(account),
    )
  )
    return false;
  return (await readMemberState(cfn, intent, canonSha256))?.current === true;
}

export async function applyMemberInstances(
  cfn: Pick<
    CloudFormationClient,
    "describeStackSet" | "describeStackInstance" | "updateStackInstances" | "describeStackSetOperation"
  >,
  intent: DeploymentIntent,
  canonSha256: string,
  stillApproved: () => Promise<boolean>,
  reconcile = false,
  recordStarted?: (
    operation: string,
    request: Parameters<CloudFormationClient["updateStackInstances"]>[0],
  ) => Promise<void>,
  scopeOnly = false,
  approval?: string,
): Promise<{ readonly operation: string } | "unchanged" | "refused"> {
  if (intent.target.kind !== "member-instances" || !(await stillApproved())) return "refused";
  const held = await readMemberState(cfn, intent, canonSha256, scopeOnly);
  if (held === null || (!reconcile && held.before !== intent.before_sha256)) return "refused";
  if (held.current) return "unchanged";
  const overrides = Object.entries(intent.parameters)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, value]) => ({ key, value }));
  const operationId = memberOperationId(intent, reconcile ? held.before : undefined, approval);
  const request = {
    stackSet: held.id,
    accounts: intent.target.accounts,
    regions: [intent.target.instance_region ?? intent.region],
    overrides,
    operationId,
  };
  await recordStarted?.(operationId, request);
  if (!(await stillApproved())) return "refused";
  // The request is recorded above; a lost reply is settled by the operation's own exact readback, never resent.
  const result = await guardedCloudFormationSend<{ readonly operationId: string }>({
    operation: "UpdateStackInstances",
    target: held.id,
    send: () => cfn.updateStackInstances(request),
    read: async () => {
      try {
        const operation = await cfn.describeStackSetOperation(held.id, operationId);
        return matchesMemberOperation(operation, held.id, operationId) ? { accepted: { operationId } } : null;
      } catch (error) {
        if (error instanceof AwsError && error.code === "OperationNotFoundException")
          return { notPresent: true as const };
        throw error;
      }
    },
    sleep: (ms) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
  });
  return result.operationId === operationId ? { operation: operationId } : "refused";
}

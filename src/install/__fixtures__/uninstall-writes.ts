import { createHash } from "node:crypto";
import { expect } from "vitest";
import { readProgress } from "../../footprint/uninstall-progress.js";
import { removalToken } from "../removal-target.js";
import type { UninstallEstate } from "./uninstall-estate.js";
import { EDGE_ALB, STATE_BUCKET, TOPIC, VALIDATION_SETS } from "./uninstall-estate.js";

export interface UninstallWrite {
  readonly service: string;
  readonly action: string;
  readonly input: Readonly<Record<string, unknown>>;
}

export function isUninstallWrite(action: string): boolean {
  return /^(?:Delete|Disable|Detach|Attach|Put|Update|Modify|Publish|Tag|Untag|Schedule|Stop|Change|Deregister|Execute|Create)/.test(
    action,
  );
}

/** Exercise every write from both transports against the fake's independently modeled ownership. */
export function expectUninstallWrites(
  calls: readonly UninstallWrite[],
  approved: boolean,
  scope: (write: UninstallWrite) => boolean,
): void {
  const writes = calls.filter(({ action }) => isUninstallWrite(action));
  if (!approved) expect(writes).toEqual([]);
  for (const write of writes) expect(scope(write), `${write.service}:${write.action}`).toBe(true);
}

export function signedUninstallScope(estate: UninstallEstate, written: UninstallWrite): boolean {
  const { action, service, input } = written;
  const ids = new Set(estate.inventory.rows.map((r) => r.id));
  const approvedStack = (id: unknown) =>
    typeof id === "string" &&
    /^arn:aws:cloudformation:us-east-1:111111111111:stack\/wardensec-[a-z-]+\/[a-z0-9-]{36}$/.test(id) &&
    estate.stackIdOf(id.split("/")[1] ?? "") === id &&
    estate.initialStackIds.has(id);
  if (service === "scheduler")
    return (
      action === "UpdateSchedule" &&
      ["wardensec-ecs", "wardensec-gate", "wardensec-gate-bell"].includes(String(input.GroupName)) &&
      input.State === "DISABLED"
    );
  if (service === "events" && action === "DisableRule")
    return (
      estate.inventory.rows.some((row) => row.kind === "AWS::Events::Rule" && row.id === input.Name) &&
      ["default", "wardensec-trail"].includes(String(input.EventBusName))
    );
  if (service === "ecs" && action === "UpdateService")
    return (
      input.desiredCount === 0 &&
      input.cluster === "arn:aws:ecs:us-east-1:111111111111:cluster/wardensec" &&
      ids.has(String(input.service))
    );
  if (service === "cloudwatch" && action === "DisableAlarmActions")
    return (
      Array.isArray(input.AlarmNames) &&
      input.AlarmNames.length === 1 &&
      estate.inventory.rows.some(
        (row) =>
          (row.kind === "AWS::CloudWatch::Alarm" || row.kind === "AWS::CloudWatch::CompositeAlarm") &&
          row.id === (input.AlarmNames as string[])[0],
      )
    );
  if (service === "lambda" && action === "PutFunctionConcurrency") {
    const arn = String(input.FunctionName);
    return (
      input.ReservedConcurrentExecutions === 0 &&
      estate.inventory.rows.some(
        (row) =>
          row.kind === "AWS::Lambda::Function" &&
          (row.id === arn || arn === `arn:aws:lambda:us-east-1:111111111111:function:${row.id}`),
      )
    );
  }
  if (service === "ecs" && action === "StopTask")
    return (
      input.cluster === "arn:aws:ecs:us-east-1:111111111111:cluster/wardensec" &&
      /^arn:aws:ecs:us-east-1:111111111111:task\/wardensec\/[a-f0-9]{32}$/.test(String(input.task))
    );
  if (service === "cloudformation") {
    if (
      action === "ExecuteChangeSet" &&
      approvedStack(input.StackName) &&
      input.StackName === estate.stackIdOf("wardensec-edge")
    ) {
      const token =
        "wd-edge-unprotect-" +
        createHash("sha256")
          .update(String(input.StackName) + "\n" + EDGE_ALB)
          .digest("hex")
          .slice(0, 24);
      return (
        input.ClientRequestToken === token &&
        typeof input.ChangeSetName === "string" &&
        input.ChangeSetName.startsWith(`arn:aws:cloudformation:us-east-1:111111111111:changeSet/${token}/`) &&
        /^[a-f0-9-]{36}$/.test(input.ChangeSetName.split("/")[2] ?? "")
      );
    }
    if (action === "ExecuteChangeSet" || action === "DeleteChangeSet")
      return input.ChangeSetName === estate.retiringChange;
    return (
      ["DeleteStack", "CreateChangeSet", "UpdateTerminationProtection"].includes(action) &&
      approvedStack(input.StackName)
    );
  }
  if (service === "iam") {
    const policy = input.PolicyArn;
    const family = estate.initialStackIds.has(estate.stackIdOf("wardensec-ecs"))
      ? "Wardensec-Deploy-Ecs"
      : "Wardensec-Deploy";
    // The window's fuse: attached and detached like a grant, and its deadline written on that one policy, no role.
    const fuse = `arn:aws:iam::111111111111:policy/${family}-Fuse`;
    if (action === "CreatePolicyVersion" || action === "DeletePolicyVersion") return policy === fuse;
    return (
      input.RoleName === "Wardensec-Deploy" &&
      (action === "TagRole" ||
        action === "UntagRole" ||
        (typeof policy === "string" &&
          (policy === fuse ||
            [1, 2, 3, 4, 5, 6].some((number) => policy === `arn:aws:iam::111111111111:policy/${family}-${number}`))))
    );
  }
  if (service === "s3") {
    if (action === "DeleteObjectVersion")
      return (
        input.Bucket === `wardensec-release-111111111111-${estate.inventory.install_id}` &&
        input.Key === `gate/create-receipts/intent/${"a".repeat(64)}.json` &&
        ["receipt1", "receipt2"].includes(String(input.VersionId))
      );
    if (action === "PutObject" && (input.Key === "fuse-lock/eks.json" || input.Key === "fuse-lock/ecs.json")) {
      const body = JSON.parse(Buffer.from(input.Body as Uint8Array).toString("utf8"));
      return (
        input.ExpectedBucketOwner === "111111111111" &&
        input.Bucket === `wardensec-templates-111111111111-us-east-1-${estate.inventory.install_id}` &&
        (body.holder === null || typeof body.holder === "string") &&
        typeof body.expiresAt === "number" &&
        (input.IfNoneMatch === "*" || /^"[^"\r\n]+"$/.test(String(input.IfMatch)))
      );
    }
    if (action === "PutObject" && input.Key === "deploy-window.json") {
      const body = JSON.parse(Buffer.from(input.Body as Uint8Array).toString("utf8"));
      return (
        input.ExpectedBucketOwner === "111111111111" &&
        input.Bucket === `wardensec-release-111111111111-${estate.inventory.install_id}` &&
        body.protocol === 1 &&
        /^[a-f0-9-]{36}$/.test(body.revision) &&
        (body.frozen === null || (body.pending === null && /^[a-f0-9-]{36}$/.test(body.frozen))) &&
        (body.pending === null ||
          (["attach", "detach", "tag", "untag"].includes(body.pending.action) &&
            typeof body.pending.target === "string")) &&
        (input.IfNoneMatch === "*" || /^"[^"\r\n]+"$/.test(String(input.IfMatch)))
      );
    }
    if (action === "PutObject" && String(input.Key).includes("/uninstall/retry-")) {
      try {
        const record = JSON.parse(String(input.Body));
        const root = estate.stackIdOf("wardensec-ecs");
        const progress = estate.progress
          .map((v) => readProgress(JSON.parse(v.slice(v.indexOf("\n") + 1))))
          .filter((p) => p !== null);
        if (
          !estate.initialStackIds.has(root) ||
          !progress.some((p) => p.uninstall_id === record.approval) ||
          record.root !== root ||
          record.token !== removalToken(root, estate.inventory.install_id, estate.decommissionRef) ||
          record.account !== "111111111111" ||
          record.install !== estate.inventory.install_id ||
          record.v !== 1 ||
          record.kind !== "ecs-delete-reservation"
        )
          return false;
        const { preceding: _preceding, ...context } = record;
        const key = `wardensec/${estate.inventory.install_id}/uninstall/retry-${createHash("sha256").update(JSON.stringify(context)).digest("hex")}/progress.json`;
        return (
          input.Bucket === STATE_BUCKET &&
          input.Key === key &&
          (input.IfNoneMatch === "*" || /^"[a-z0-9-]+"$/i.test(String(input.IfMatch)))
        );
      } catch {
        return false;
      }
    }
    if (action === "PutObject" && String(input.Key).endsWith("/attempts/progress.json"))
      return (
        input.Bucket === STATE_BUCKET &&
        estate.progress.some((value) => {
          const progress = readProgress(JSON.parse(value.slice(value.indexOf("\n") + 1)));
          return (
            progress &&
            input.Key ===
              `wardensec/${estate.inventory.install_id}/uninstall/${progress.uninstall_id}/attempts/progress.json`
          );
        }) &&
        (input.IfNoneMatch === "*" || /^"[a-z0-9-]+"$/i.test(String(input.IfMatch)))
      );
    if (action === "PutObject")
      return (
        input.Bucket === STATE_BUCKET &&
        new RegExp(`^wardensec/${estate.inventory.install_id}/uninstall/[0-9A-HJKMNP-TV-Z]{26}/progress\\.json$`).test(
          String(input.Key),
        )
      );
    return (
      (action === "DeleteBucket" || action === "DeleteObjects") &&
      ids.has(String(input.Bucket)) &&
      !/(?:State|Authority)Bucket$/.test(String(input.Bucket))
    );
  }
  if (service === "sns") return action === "Publish" && input.TopicArn === TOPIC;
  if (service === "organizations")
    return action === "DetachPolicy" && input.TargetId === "111111111111" && ids.has(String(input.PolicyId));
  if (service === "ecs" && action === "DeregisterTaskDefinition")
    return typeof input.taskDefinition === "string" && estate.ownedRevisions.has(input.taskDefinition);
  if (service === "ecs" && action === "DeleteTaskDefinitions") {
    const revisions = input.taskDefinitions;
    return (
      Array.isArray(revisions) && revisions.every((arn) => typeof arn === "string" && estate.ownedRevisions.has(arn))
    );
  }
  if (service === "kube" && action === "DeleteObject")
    return estate.initialKube.has(String(input.key)) && input.uid === String(input.key).replace("/", "--");
  if (service === "route53") {
    if (action === "DeleteHostedZone") return ids.has(String(input.Id));
    if (action !== "ChangeResourceRecordSets" || !ids.has(String(input.HostedZoneId))) return false;
    return (
      JSON.stringify(input.ChangeBatch) ===
      JSON.stringify({
        Changes: VALIDATION_SETS.map((ResourceRecordSet) => ({ Action: "DELETE", ResourceRecordSet })),
      })
    );
  }
  if (service === "cognito-idp")
    return ["UpdateUserPool", "DeleteUserPool"].includes(action) && ids.has(String(input.UserPoolId));
  if (service === "elasticloadbalancing")
    return action === "ModifyLoadBalancerAttributes" && ids.has(String(input.LoadBalancerArn));
  if (service === "logs")
    return (
      (action === "DeleteLogGroup" && ids.has(String(input.logGroupName))) ||
      (action === "PutLogGroupDeletionProtection" &&
        input.deletionProtectionEnabled === false &&
        ids.has(String(input.logGroupIdentifier)))
    );
  if (service === "kms")
    return (
      ["ScheduleKeyDeletion", "DeleteAlias"].includes(action) &&
      (ids.has(String(input.KeyId ?? input.AliasName)) ||
        input.KeyId === `arn:aws:kms:us-east-1:111111111111:key/4adacf4c-33a5-4459-ad6a-dc01a6e0548c`)
    );
  if (service === "cloudtrail") return action === "DeleteTrail" && ids.has(String(input.Name));
  return false;
}

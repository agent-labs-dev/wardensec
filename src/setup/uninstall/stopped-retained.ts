import { z } from "zod";
import { AwsCallError } from "../../install/aws-call.js";
import { listDnsRecords } from "../../install/dns-records.js";
import { FENCE_POLICY_KIND } from "../../install/fence-policy.js";
import type { RetainedInput, RetainedOps } from "../../install/retained.js";
import { removalName, retainedEnd, retainedStart } from "../uninstall-words.js";
import type { StoppedDeps } from "./kept.js";
import { poolFirst } from "./leftover-pool.js";
import { bucketOwner } from "./leftovers.js";
import { withReminder } from "./live.js";
import { applierRemovalBucket, confirmRetainedGone, removeStoppedKey } from "./stopped-read.js";

export function stoppedRetainedOps(
  d: StoppedDeps,
  retainedInput: RetainedInput & { refused: (what: string) => void },
  baseOps: RetainedOps,
  clearRefusal: () => void,
) {
  const scheduledKeys = new Map<string, number | "absent">();
  const ops: typeof baseOps = {
    ...baseOps,
    async removeRetained(kind, id, region, install, deferWait) {
      if (deferWait === "verifyEcs") return baseOps.removeRetained(kind, id, region, install, deferWait);
      clearRefusal();
      d.print([retainedStart(id)]);
      if (kind === "AWS::KMS::Key")
        return removeStoppedKey(d, retainedInput, baseOps, scheduledKeys, id, region, install);
      const result = await withReminder(
        d.print,
        () => removalName(id),
        () => poolFirst(d, baseOps, retainedInput.refused, kind, id, region, install, deferWait),
      );
      if (typeof result === "object" && kind === "AWS::S3::Bucket" && applierRemovalBucket(d, id, install))
        d.print([`${id}: use the administrator session that holds custody of this bucket, then run warden uninstall.`]);
      if (result === "removed" || result === "absent") {
        try {
          if (kind === "AWS::S3::Bucket" && (await bucketOwner(d, id, install)) !== "gone")
            return { failed: "S3 did not confirm the bucket was gone." };
          if (
            ["AWS::KMS::Alias", "AWS::Logs::LogGroup", FENCE_POLICY_KIND].includes(kind) &&
            !(await confirmRetainedGone(d.sleep, () => baseOps.liveIdentity(kind, id, region, install)))
          )
            return { failed: "The resource's own service did not confirm that it was gone." };
          const confirmAbsent = (error: unknown, code: string, status: number) => {
            if (!(error instanceof AwsCallError && error.code === code && error.httpStatus === status)) throw error;
            return true;
          };
          if (kind === "AWS::Cognito::UserPool") {
            const gone = await d.aws.call("cognito-idp", "DescribeUserPool", { UserPoolId: id }, z.unknown()).then(
              () => false,
              (error: unknown) => confirmAbsent(error, "ResourceNotFoundException", 400),
            );
            if (!gone) return { failed: "Cognito did not confirm the user pool was gone." };
          }
          if (kind === "AWS::Route53::HostedZone") {
            const gone = await listDnsRecords(d.aws, id).then(
              () => false,
              (error: unknown) => confirmAbsent(error, "NoSuchHostedZone", 404),
            );
            if (!gone) return { failed: "Route 53 did not confirm the hosted zone was gone." };
          }
        } catch (error) {
          return {
            failed:
              error instanceof AwsCallError
                ? `${error.service}:${error.action} answered ${error.code}`
                : "The deletion readback was inconclusive.",
          };
        }
        if (result === "removed") d.print([retainedEnd(id)]);
      }
      return result;
    },
  };
  return { ops, scheduledKeys };
}

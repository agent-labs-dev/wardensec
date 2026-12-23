import type { DefendClass } from "../../authority/kernel/genesiscarry.js";
import type { Json } from "../../authority/kernel/strictjson.js";

/** Families in the signed Defend configuration, for the actions offered by the consent screen. */
const families: Readonly<Record<string, DefendClass>> = {
  "aws.iam.role.quarantine": "identity",
  "aws.iam.role.fence": "identity",
  "aws.iam.role.perimeter": "identity",
  "aws.iam.user.quarantine": "identity",
  "aws.iam.user.fence": "identity",
  "aws.eks.access_entry.suspend": "identity",
  "k8s.pod.isolate": "contain",
  "k8s.node.cordon": "contain",
  "k8s.cronjob.suspend": "contain",
  "aws.s3.bucket.block_public": "exposure",
  "aws.ecs.task.isolate": "contain",
  "aws.ec2.instance.isolate": "contain",
  "aws.iam.access_key.deactivate": "exposure",
  "aws.ec2.snapshot.unshare": "exposure",
  "aws.ec2.image.unshare": "exposure",
  "aws.wafv2.ipset.block": "exposure",
  "aws.elbv2.listener.set_tls_policy": "exposure",
};

export function familySwitchedOff(classes: readonly DefendClass[], items: Json | undefined): boolean {
  return (
    Array.isArray(items) &&
    items.some((item) => {
      const family =
        item && typeof item === "object" && !Array.isArray(item) ? families[String(item.action)] : undefined;
      return family !== undefined && !classes.includes(family);
    })
  );
}

import { ASG_OPS } from "./asg.js";
import { BUCKET_OPS, ENTRY_OPS, KUBE_OPS } from "./containment.js";
import { EC2_OPS } from "./ec2.js";
import { SHARE_OPS } from "./ec2-share.js";
import { TASK_OPS } from "./ecs.js";
import { IAM_OPS } from "./iam.js";
import { FENCE_OPS } from "./iam-fence.js";
import { PERIMETER_OPS } from "./iam-perimeter.js";
import { LISTENER_OPS } from "./listener-policy.js";
import { WAF_OPS } from "./wafv2.js";

export const ROUTED: readonly (readonly [string, readonly string[]])[] = Object.freeze([
  ["kube", KUBE_OPS],
  ["entry", ENTRY_OPS],
  ["bucket", BUCKET_OPS],
  ["iam", IAM_OPS],
  ["perimeter", PERIMETER_OPS],
  ["fence", FENCE_OPS],
  ["ecs", TASK_OPS],
  ["ec2", EC2_OPS],
  ["share", SHARE_OPS],
  ["asg", ASG_OPS],
  ["waf", WAF_OPS],
  ["listener", LISTENER_OPS],
]);

export const handOf = (op: unknown): string | null =>
  typeof op === "string" ? (ROUTED.find(([, ops]) => ops.includes(op))?.[0] ?? null) : null;

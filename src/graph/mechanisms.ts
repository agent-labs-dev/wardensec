import type { CollectorId, CollectorReceipt } from "../model/index.js";
import { MODELLED as MODELLED_AWS } from "./edges/aws.js";
import { MODELLED_K8S } from "./edges/k8s.js";
import type { Certainty, EvalBasis } from "./eval.js";
import type { EdgeBasis } from "./types.js";

// Mechanisms and completeness per jewel.

// The closed list (observability: the `MechanismId` enum).
export const MECHANISM_IDS = [
  "identity_policy",
  "trust_policy",
  "boundary",
  "scp",
  "rcp",
  "s3_bucket_policy",
  "s3_acl",
  "s3_access_point",
  "kms_key_policy",
  "kms_grant",
  "k8s_rbac",
  "eks_access_entry",
  "aws_auth",
  "pod_identity",
  "irsa",
  "imds",
  "network",
  "secretsmanager_policy",
  "lambda_policy",
  "sqs_policy",
  "sns_policy",
  "ecr_policy",
  "backup_vault_policy",
  "session_policy",
  "iam_roles_anywhere",
  "identity_center",
] as const;
export type MechanismId = (typeof MECHANISM_IDS)[number];

// An edge's certainty (observability: the `Certainty` enum).
export const CERTAINTIES = ["proven", "conditional", "unknown"] as const satisfies readonly Certainty[];

export const MECHANISM_STATUSES = ["modelled", "read_not_modelled", "not_read"] as const;
export type MechanismStatus = (typeof MECHANISM_STATUSES)[number];

// Every narrower name is one of these: the edge bases, the evaluator's bases and both builders' modelled lists.
type Subset<A, B> = [A] extends [B] ? true : false;
const SUBSETS: [
  Subset<EdgeBasis, MechanismId>,
  Subset<EvalBasis, MechanismId>,
  Subset<Certainty, (typeof CERTAINTIES)[number]>,
] = [true, true, true];
void SUBSETS;

// The collectors whose OK receipts mean a mechanism was read, or null when nothing reads it today: Secrets Manager
// resource policies, access points, session policies (no state source, ever), Roles Anywhere and Identity Center The
// resource-policy collector reads the Lambda, SQS, SNS, ECR and Backup policies, one receipt per service under that
// service's collector id.
const READ_BY: Record<MechanismId, readonly CollectorId[] | null> = {
  identity_policy: ["iam"],
  trust_policy: ["iam"],
  boundary: ["iam"],
  scp: ["orgs"],
  rcp: ["orgs"],
  s3_bucket_policy: ["s3"],
  s3_acl: ["s3"],
  s3_access_point: null,
  kms_key_policy: ["kms"],
  kms_grant: ["kms"],
  k8s_rbac: ["k8s"],
  eks_access_entry: ["eks"],
  aws_auth: ["k8s"],
  pod_identity: ["eks", "k8s"],
  irsa: ["k8s", "iam"],
  imds: ["eks", "ec2"],
  network: ["ec2"],
  secretsmanager_policy: ["secretsmanager"],
  lambda_policy: ["lambda"],
  sqs_policy: ["sqs"],
  sns_policy: ["sns"],
  ecr_policy: ["ecr"],
  backup_vault_policy: ["backup"],
  session_policy: null,
  iam_roles_anywhere: null,
  identity_center: null,
};

// What the edge builders model.
export const BUILDER_MODELLED: ReadonlySet<MechanismId> = new Set<MechanismId>([...MODELLED_AWS, ...MODELLED_K8S]);

export interface MechanismEntry {
  id: MechanismId;
  status: MechanismStatus;
}

// A collector's read is OK when it left at least one receipt and every receipt it left is OK.
function readOk(receipts: readonly CollectorReceipt[], collector: CollectorId): boolean {
  const mine = receipts.filter((r) => r.collector === collector);
  return mine.length > 0 && mine.every((r) => r.status === "OK");
}

export function mechanismStatuses(
  receipts: readonly CollectorReceipt[],
  modelled: ReadonlySet<MechanismId> = BUILDER_MODELLED,
): MechanismEntry[] {
  return MECHANISM_IDS.map((id) => {
    const by = READ_BY[id];
    const read = by?.every((c) => readOk(receipts, c)) === true;
    return { id, status: !read ? "not_read" : modelled.has(id) ? "modelled" : "read_not_modelled" };
  });
}

// The kinds of thing a jewel can be, each with every mechanism that can grant access to it. Mechanisms that only ever
// narrow access (boundaries, SCPs, RCPs, session policies) are not here: leaving one unmodelled can overstate a path,
// never hide one.
export const JEWEL_TYPES = [
  "principal",
  "account_admin",
  "kms_key",
  "s3_bucket",
  "secret",
  "ssm_parameter",
  "lambda_function",
  "sqs_queue",
  "sns_topic",
  "ecr_repository",
  "backup_vault",
  "db",
  "log_group",
  "trail",
  "k8s_identity",
] as const;
export type JewelType = (typeof JEWEL_TYPES)[number];

const PRINCIPAL_GRANTS: readonly MechanismId[] = [
  "identity_policy",
  "trust_policy",
  "eks_access_entry",
  "aws_auth",
  "k8s_rbac",
  "pod_identity",
  "irsa",
  "imds",
  "iam_roles_anywhere",
  "identity_center",
];

export const GRANTED_BY: Record<JewelType, readonly MechanismId[]> = {
  principal: PRINCIPAL_GRANTS,
  account_admin: PRINCIPAL_GRANTS,
  kms_key: ["identity_policy", "kms_key_policy", "kms_grant"],
  s3_bucket: ["identity_policy", "s3_bucket_policy", "s3_acl", "s3_access_point"],
  secret: ["identity_policy", "secretsmanager_policy"],
  ssm_parameter: ["identity_policy"],
  lambda_function: ["identity_policy", "lambda_policy"],
  sqs_queue: ["identity_policy", "sqs_policy"],
  sns_topic: ["identity_policy", "sns_policy"],
  ecr_repository: ["identity_policy", "ecr_policy"],
  backup_vault: ["identity_policy", "backup_vault_policy"],
  db: ["identity_policy", "network"],
  log_group: ["identity_policy"],
  trail: ["identity_policy"],
  k8s_identity: ["k8s_rbac", "eks_access_entry", "aws_auth"],
};

export type CompletenessReason = "cap" | MechanismId;

export interface JewelCompleteness {
  complete: boolean;
  // "cap" first when the search was bounded for this jewel, then each granting mechanism not modelled, in list order.
  reasons: CompletenessReason[];
}

export function jewelCompleteness(
  type: JewelType,
  statuses: readonly MechanismEntry[],
  capHit: boolean,
): JewelCompleteness {
  const status = new Map(statuses.map((s) => [s.id, s.status]));
  const reasons: CompletenessReason[] = capHit ? ["cap"] : [];
  for (const id of GRANTED_BY[type]) if (status.get(id) !== "modelled") reasons.push(id);
  return { complete: reasons.length === 0, reasons };
}

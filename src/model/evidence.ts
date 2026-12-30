import bs58 from "bs58";
import { z } from "zod";
import {
  AccountId,
  ApiName,
  ClusterName,
  Eid,
  FieldPath,
  IsoDateTime,
  JsonValue,
  KeyedHash,
  PosInt,
  RegionOrGlobal,
  ResHandle,
  RunId,
  Sha256Hex,
  StrHandle,
  sha256Bytes,
  Token,
} from "./primitives.js";
import type { CollectorId } from "./receipt.js";

/** `t/<uuid>` → `ev/t-<uuid>`, `e/<id>` → `ev/e-<id>`: reversible, within the console's id shape. */
export function evidenceIdOf(ref: string): string | null {
  const m = /^([te])\/([A-Za-z0-9-]{1,60})$/.exec(ref);
  return m === null ? null : `ev/${m[1]}-${m[2]}`;
}

// Phase-1 evidence kinds, one line per collector. Every token in Rule.needs, controls and I2 must be a member.
export const NODE_PORT_NETWORK_SCOPE = "node-port-network";

export const EvidenceKind = z.enum([
  "iam.user",
  "iam.role",
  "iam.group",
  "iam.policy",
  "iam.access_key",
  "iam.credential_report",
  "iam.oidc_provider",
  "iam.saml_provider",
  "iam.instance_profile",
  "iam.password_policy",
  "orgs.organization",
  "orgs.account",
  "orgs.policy",
  "cloudtrail.trail",
  "cloudtrail.trail_bucket",
  "kms.key",
  "kms.alias",
  "kms.grant",
  "s3.bucket",
  "s3.account_pab",
  "ec2.instance",
  "ec2.security_group",
  "ec2.snapshot",
  "ec2.image",
  "ec2.imds_defaults",
  "ec2.snapshot_block_public_access",
  "ec2.volume",
  "ec2.ebs_defaults",
  "ec2.instance_profile_assoc",
  "ec2.address",
  "ec2.nat_gateway",
  "ec2.vpc_endpoint",
  "ec2.eni",
  "rds.instance",
  "rds.cluster",
  "rds.snapshot",
  "rds.export_task",
  "eks.cluster",
  "eks.nodegroup",
  "eks.access_entry",
  "eks.pod_identity_assoc",
  "eks.addon",
  "guardduty.detector",
  "guardduty.finding",
  // The eks-audit collector (multi-cluster): aggregate rows over a cluster's control-plane streams, keyed under the
  // cluster like k8s.*.
  "eksaudit.stream",
  "eksaudit.principal",
  "eksaudit.rbac_use",
  "eksaudit.rbac_write",
  "eksaudit.awsauth_write",
  "eksaudit.sensitive_verb",
  "eksaudit.anonymous",
  "eksaudit.legacy_token",
  "eksaudit.denied",
  "eksaudit.delete",
  "eksaudit.self_admission",
  "eksaudit.node_identity",
  // A workload, job or webhook configuration written, read from the daily classes query (V-030).
  "eksaudit.workload_write",
  "flow.inbound_port",
  "flow.source",
  "flow.egress_peer",
  "k8s.namespace",
  "k8s.node",
  "k8s.pod",
  "k8s.serviceaccount",
  "k8s.configmap",
  "k8s.service",
  "k8s.workload",
  "k8s.rbac_binding",
  "k8s.rbac_role",
  "k8s.webhook",
  "k8s.vap",
  "k8s.networkpolicy",
  "k8s.ingress",
  "k8s.aws_auth",
  "k8s.externalsecret",
  "k8s.metrics",
  "events.rule",
  "logs.metric_filter",
  "cloudwatch.alarm",
  "sm.resource_policy",
  // The resource-policy collector: each resource with its own policy, as the graph evaluates it, and "PolicyRead"
  // saying whether AWS answered with a policy or with none.
  "lambda.function",
  "sqs.queue",
  "sns.topic",
  "ecr.repository",
  "backup.vault",
  // The config collector: whether AWS Config records in a region (joined with its status) and where it delivers.
  "accessanalyzer.inventory",
  "config.region",
  "config.recorder",
  "config.delivery",
  // The AI and agent surface collector: one record per Lambda function URL of a function classified as model tooling,
  // an agent builder or an MCP server (V-034).
  "ai.endpoint",
  // The CI/CD identity collector: a CodeBuild project and a stored source credential. V-033 reads them.
  "cicd.project",
  "cicd.source_credential",
  // The Cognito posture collector: a user pool with its sign-up, verification, MFA and password settings, and a summary
  // of its app clients.
  "cognito.pool",
  // The CloudHSM collector: one cluster. V-038 reads it for the blast radius of a control-plane change.
  "cloudhsm.cluster",
  // The load balancer collector: one balancer with its listeners and the instances, addresses, functions and balancers its
  // target groups hand traffic to. The API Gateway collector: one REST, HTTP or WebSocket API with its stages and the
  // functions and listeners a method or route with no authorizer reaches. The vulnerability ranking reads both.
  "elb.load_balancer",
  "apigw.api",
  // The account contacts collector: whether the account's security alternate contact is registered. V-100 reads it.
  "account.contact",
  // The Identity Center and Roles Anywhere collector: instance, permission set and its policies, account assignment,
  // trust anchor, profile.
  "identitycenter.instance",
  "identitycenter.permission_set",
  "identitycenter.permission_policies",
  "identitycenter.assignment",
  "rolesanywhere.trust_anchor",
  "rolesanywhere.profile",
  // The secrets collector: a Secrets Manager secret with its resource policy, and an SSM parameter's metadata.
  "secretsmanager.secret",
  "ssm.parameter",
  "sw.package",
  "sw.platform",
  "sw.image",
  "insp.status",
  "insp.coverage",
  "insp.filter",
  "insp.finding",
  "canary",
]);
export type EvidenceKind = z.infer<typeof EvidenceKind>;

// Kinds that record what happened inside a window, not what exists: the eks-audit collector's aggregate rows.
export const ACTIVITY_KINDS: ReadonlySet<EvidenceKind> = new Set<EvidenceKind>([
  "eksaudit.principal",
  "eksaudit.rbac_use",
  "eksaudit.rbac_write",
  "eksaudit.awsauth_write",
  "eksaudit.sensitive_verb",
  "eksaudit.anonymous",
  "eksaudit.legacy_token",
  "eksaudit.denied",
  "eksaudit.delete",
  "eksaudit.self_admission",
  "eksaudit.node_identity",
  "eksaudit.workload_write",
  "flow.inbound_port",
  "flow.source",
  "flow.egress_peer",
]);
export const EVIDENCE_KINDS: readonly EvidenceKind[] = EvidenceKind.options;

// Listings that return only what was updated inside a window: a record whose last update is older than the window
// leaves the listing by construction, not by deletion.
export interface ListingWindow {
  hours: number;
  updatedAt: (r: EvidenceRecord) => string | undefined;
}

export const LISTING_WINDOWS = {
  "guardduty.finding": {
    hours: 24,
    updatedAt: (r) => (typeof r.volatile.UpdatedAt === "string" ? r.volatile.UpdatedAt : undefined),
  },
} satisfies Partial<Record<EvidenceKind, ListingWindow>>;

export function listingWindow(kind: EvidenceKind): ListingWindow | undefined {
  const windows: Partial<Record<EvidenceKind, ListingWindow>> = LISTING_WINDOWS;
  return windows[kind];
}

// Which collector's receipt vouches for a kind; `canary` is a synthetic fixture kind and has none, and the `sw.*`
// inventory kinds are vouched for by the vulns receipts instead (below).
export const KIND_COLLECTOR: Readonly<Record<EvidenceKind, CollectorId | null>> = {
  "iam.user": "iam",
  "iam.role": "iam",
  "iam.group": "iam",
  "iam.policy": "iam",
  "iam.access_key": "iam",
  "iam.credential_report": "iam",
  "iam.oidc_provider": "iam",
  "iam.saml_provider": "iam",
  "iam.instance_profile": "iam",
  "iam.password_policy": "iam",
  "orgs.organization": "orgs",
  "orgs.account": "orgs",
  "orgs.policy": "orgs",
  "cloudtrail.trail": "cloudtrail-posture",
  "cloudtrail.trail_bucket": "cloudtrail-posture",
  "kms.key": "kms",
  "kms.alias": "kms",
  "kms.grant": "kms",
  "s3.bucket": "s3",
  "s3.account_pab": "s3",
  "ec2.instance": "ec2",
  "ec2.security_group": "ec2",
  "ec2.snapshot": "ec2",
  "ec2.image": "ec2",
  "ec2.imds_defaults": "ec2",
  "ec2.snapshot_block_public_access": "ec2",
  "ec2.volume": "ec2",
  "ec2.ebs_defaults": "ec2",
  "ec2.instance_profile_assoc": "ec2",
  "ec2.address": "ec2",
  "ec2.nat_gateway": "ec2",
  "ec2.vpc_endpoint": "ec2",
  "ec2.eni": "ec2",
  "rds.instance": "rds",
  "rds.cluster": "rds",
  "rds.snapshot": "rds",
  "rds.export_task": "rds",
  "eks.cluster": "eks",
  "eks.nodegroup": "eks",
  "eks.access_entry": "eks",
  "eks.pod_identity_assoc": "eks",
  "eks.addon": "eks",
  "eksaudit.stream": "eks-audit",
  "eksaudit.principal": "eks-audit",
  "eksaudit.rbac_use": "eks-audit",
  "eksaudit.rbac_write": "eks-audit",
  "eksaudit.awsauth_write": "eks-audit",
  "eksaudit.sensitive_verb": "eks-audit",
  "eksaudit.anonymous": "eks-audit",
  "eksaudit.legacy_token": "eks-audit",
  "eksaudit.denied": "eks-audit",
  "eksaudit.delete": "eks-audit",
  "eksaudit.workload_write": "eks-audit",
  "eksaudit.self_admission": "eks-audit",
  "eksaudit.node_identity": "eks-audit",
  "flow.inbound_port": "flowlogs",
  "flow.source": "flowlogs",
  "flow.egress_peer": "flowlogs",
  "guardduty.detector": "guardduty",
  "guardduty.finding": "guardduty",
  "k8s.namespace": "k8s",
  "k8s.node": "k8s",
  "k8s.pod": "k8s",
  "k8s.serviceaccount": "k8s",
  "k8s.configmap": "k8s",
  "k8s.service": "k8s",
  "k8s.workload": "k8s",
  "k8s.rbac_binding": "k8s",
  "k8s.rbac_role": "k8s",
  "k8s.webhook": "k8s",
  "k8s.vap": "k8s",
  "k8s.networkpolicy": "k8s",
  "k8s.ingress": "k8s",
  "k8s.aws_auth": "k8s",
  "k8s.externalsecret": "k8s",
  "k8s.metrics": "k8s",
  "events.rule": "selfcheck",
  "logs.metric_filter": "selfcheck",
  "cloudwatch.alarm": "selfcheck",
  "sm.resource_policy": "selfcheck",
  "lambda.function": "lambda",
  "sqs.queue": "sqs",
  "sns.topic": "sns",
  "ecr.repository": "ecr",
  "backup.vault": "backup",
  "accessanalyzer.inventory": "accessanalyzer",
  "config.region": "config",
  "config.recorder": "config",
  "config.delivery": "config",
  "ai.endpoint": "ai-surface",
  "cicd.project": "cicd-identity",
  "cicd.source_credential": "cicd-identity",
  "cognito.pool": "cognito",
  "cloudhsm.cluster": "cloudhsm",
  "elb.load_balancer": "elb",
  "apigw.api": "apigateway",
  "account.contact": "account-contacts",
  "identitycenter.instance": "identity-center",
  "identitycenter.permission_set": "identity-center",
  "identitycenter.permission_policies": "identity-center",
  "identitycenter.assignment": "identity-center",
  "rolesanywhere.trust_anchor": "identity-center",
  "rolesanywhere.profile": "identity-center",
  "secretsmanager.secret": "secretsmanager",
  "ssm.parameter": "ssm-parameters",
  // the inventory is vouched for by vulns/<run_id>/receipts.json (src/vulns/receipts.ts), per source and scope, not by
  // one collector's receipt, and is stored beside the run's manifest (vulns/<run_id>/inventory.json.gz), never in the
  // evidence baseline.
  "sw.package": null,
  "sw.platform": null,
  "sw.image": null,
  // Inspector's answers are windows and a coverage list, not a full listing the differ can age out; the vulns receipts
  // vouch for them.
  "insp.status": null,
  "insp.coverage": null,
  "insp.filter": null,
  "insp.finding": null,
  canary: null,
};

// The kinds whose record is itself the answer that the state was read: no collector receipt stands behind it, and it is
// written only when the read answered. It is held against the record of the run before; one missing is unread, never gone.
export const SELF_VOUCHING_KINDS: ReadonlySet<EvidenceKind> = new Set<EvidenceKind>(["insp.status"]);

// Which kinds a declared gap's `subject` leaves unread (DeclaredGap), keyed `<collector>:<subject>`: the join every
// consumer of `declared[]` makes — the differ to hold a vanished record of the subject rather than call it GONE,
// `declaredUnread` to withhold an absence claim over it.
export const DECLARED_SUBJECT_KINDS: Readonly<Record<string, readonly EvidenceKind[]>> = {
  "kms:keys": ["kms.key", "kms.grant"],
  "s3:trail_bucket": ["s3.bucket"],
  "s3:account_pab": ["s3.account_pab"],
  // Classic load balancers are counted, not read (collectors/aws/elb.ts): what stands behind a load balancer there is
  // not known whole.
  "elb:classic_load_balancers": ["elb.load_balancer"],
  // A database whose engine this release does not know (collectors/aws/rds.ts): its own record is read whole, and only
  // the engine's version row is missing.
  "rds:database_engines": ["sw.platform"],
  // A resource whose own policy refused the policy read (collectors/aws/resource-policies.ts).
  "lambda:functions": ["lambda.function"],
  "sqs:queues": ["sqs.queue"],
  "sns:topics": ["sns.topic"],
  "ecr:repositories": ["ecr.repository"],
  "backup:vaults": ["backup.vault"],
  "secretsmanager:secrets": ["secretsmanager.secret"],
  // Organization-wide reads a plain member account cannot make (receipt.ts ORG_ADMIN_ONLY): the roots, trusted access
  // and delegated administrators fold into the organization record, so it stays unread with them.
  "orgs:org_accounts": ["orgs.account"],
  "orgs:org_policies": ["orgs.policy"],
  "orgs:org_roots": ["orgs.organization"],
  "orgs:org_service_access": ["orgs.organization"],
  "orgs:org_delegated_admins": ["orgs.organization"],
  // An Identity Center instance another account owns (receipt.ts IDENTITY_CENTER_ELSEWHERE): its permission sets, their
  // policies and their assignments.
  "identity-center:permission_sets": [
    "identitycenter.permission_set",
    "identitycenter.permission_policies",
    "identitycenter.assignment",
  ],
  // A cluster whose authenticator log type is switched off (receipt.ts CLUSTER_LOG_OFF): the authenticator's mappings.
  // The audit stream switched off is left unmapped, so every kind the cluster's AWS-side read makes stays unread.
  "eks-audit:authenticator_stream": ["eksaudit.principal"],
};

export function declaredKinds(collector: string, subject: string): readonly EvidenceKind[] | undefined {
  return DECLARED_SUBJECT_KINDS[`${collector}:${subject}`];
}

// The one `s3.account_pab` record per account has no name of its own; this is its stable id (normalise/kinds.ts), and
// what the s3 collector keys when it declares the read unmade, so the two agree by construction.
export const ACCOUNT_PAB_STABLE_ID = "account-public-access-block";

export const AssetClass = z.enum([
  "identity",
  "audit_log",
  "secret_store",
  "signing_key",
  "prod_db",
  "registry",
  "sensitive_origin",
  "none",
]);
export type AssetClass = z.infer<typeof AssetClass>;

// The sweep patterns in order, then instruction bait; the last three belong to the `crypto` detector pack.
export const DetectorId = z.enum([
  "aws_access_key_id",
  "aws_secret_key",
  "jwt",
  "pem",
  "slack_token",
  "github_token",
  "sk_prefix_key",
  "google_api_key",
  "presigned_url",
  "url_userinfo",
  "email",
  "ipv4",
  "ipv6",
  "phone",
  // Last of the core pack.
  "high_entropy",
  // Text planted to steer an AI reviewer (V-044): its own `text` partition of the registry, never a credential and
  // never a mask for one. Always on (core pack).
  "instruction_bait",
  "hex64",
  "evm_address",
  "bip39",
]);
export type DetectorId = z.infer<typeof DetectorId>;

const RequestParamKey = z.string().regex(/^[A-Za-z0-9_.-]{1,64}$/, "expected a request parameter name");

export const EvidenceSource = z.strictObject({
  api: ApiName,
  account: AccountId,
  region: RegionOrGlobal,
  cluster: ClusterName.optional(),
  page: PosInt,
  response_sha256: Sha256Hex,
  // Allowlisted request parameters only: enum-like tokens, numbers, booleans.
  request: z.record(RequestParamKey, z.union([Token, z.number(), z.boolean()])),
});
export type EvidenceSource = z.infer<typeof EvidenceSource>;

export const EvidenceResource = z.strictObject({
  type: Token,
  stable_id_h: KeyedHash,
  handle: ResHandle,
});
export type EvidenceResource = z.infer<typeof EvidenceResource>;

// A content-bearing value is never stored: detector class + keyed hash only (field policy).
export const Fingerprint = z.strictObject({
  detector: DetectorId,
  hmac: KeyedHash,
});
export type Fingerprint = z.infer<typeof Fingerprint>;

// How a record was tied to the cluster it is ABOUT.
export const ClusterAttributionBasis = z.enum([
  // The read happened inside that cluster (source.cluster); nothing else is needed.
  "in_cluster_read",
  // The EKS control plane named the cluster on the object itself: DescribeCluster `name`, DescribeNodegroup /
  // DescribeAddon / DescribeAccessEntry / DescribePodIdentityAssociation `clusterName`.
  "eks_api",
  // The record came out of the cluster's own log group, `/aws/eks/<name>/cluster`, which the EKS control plane writes
  // to.
  "control_plane_log",
  // GuardDuty named the EKS cluster its finding is about (Resource.EksClusterDetails.Name).
  "guardduty_resource",
  // A service-managed ENI whose description EKS writes ("Amazon EKS <cluster>"), RequesterManaged proven.
  "control_plane_eni",
  // Joined: the instance's launch template is a managed node group's, and the EKS API named that group's cluster.
  "nodegroup",
  // Joined: the interface or instance carries a security group that belongs to exactly one cluster's VPC config.
  "security_group",
  // The estate's own `kubernetes.io/cluster/<name>=owned` or `eks:cluster-name` tag.
  "cluster_tag",
]);
export type ClusterAttributionBasis = z.infer<typeof ClusterAttributionBasis>;
export const CLUSTER_ATTRIBUTION_BASES: readonly ClusterAttributionBasis[] = ClusterAttributionBasis.options;

// Bases AWS itself writes and a workload in the watched estate cannot forge.
export const ATTESTED_CLUSTER_BASES: ReadonlySet<ClusterAttributionBasis> = new Set<ClusterAttributionBasis>([
  "in_cluster_read",
  "eks_api",
  "guardduty_resource",
  "control_plane_eni",
  "nodegroup",
]);

export function clusterBasisAttested(basis: ClusterAttributionBasis): boolean {
  return ATTESTED_CLUSTER_BASES.has(basis);
}

// Which cluster a record is ABOUT, and what says so.
export const ClusterAttribution = z.strictObject({
  cluster: ClusterName,
  basis: ClusterAttributionBasis,
});
export type ClusterAttribution = z.infer<typeof ClusterAttribution>;

export const EvidenceRecord = z.strictObject({
  eid: Eid,
  // sha256(canonical(material ∪ fingerprints)): a swapped inline credential is CHANGED.
  ahash: Sha256Hex,
  // sha256(canonical(volatile)): never drives CHANGED or suppressions.
  vhash: Sha256Hex,
  kind: EvidenceKind,
  source: EvidenceSource,
  resource: EvidenceResource,
  observed_at: IsoDateTime,
  // The cluster this record is about, when the item itself named one (normalise/cluster.ts). Optional: most records
  // belong to no cluster, and a record whose evidence does not decide carries nothing.
  cluster_attribution: ClusterAttribution.optional(),
  // Typed per kind by the collector schema; scalars/enums/format-validated ids only.
  material: z.record(z.string(), JsonValue),
  volatile: z.record(z.string(), JsonValue),
  // Every string not marked trusted, by field path, as a side-table handle.
  untrusted: z.record(FieldPath, StrHandle),
  fingerprints: z.record(FieldPath, Fingerprint),
  asset_class: AssetClass,
  collector_run_id: RunId,
});
export type EvidenceRecord = z.infer<typeof EvidenceRecord>;

// Narrows EvidenceRecord to one kind with typed material/volatile attributes.
export function evidenceRecordOf<K extends EvidenceKind, M extends z.ZodType, V extends z.ZodType>(
  kind: K,
  material: M,
  volatile: V,
) {
  return EvidenceRecord.extend({ kind: z.literal(kind), material, volatile });
}

// eid = "e/" + base58(sha256(kind|account|region|stable_id))[0:12].
export function eidFor(kind: EvidenceKind, account: string, region: string, stableId: string): Eid {
  return `e/${bs58.encode(sha256Bytes(`${kind}|${account}|${region}|${stableId}`)).slice(0, 12)}`;
}

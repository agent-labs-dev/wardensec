import type { AwsActionPair } from "../install/aws-call.js";
import { RESPONDER_ACTIONS } from "../install/checks/types.js";

// Setup mode's AWS door: all a `warden setup` process may ask AWS for. It only adds to the checklist rows' reads;
// deployed mode's door (RESPONDER_ACTIONS and the scanner's clients) must never change.

// Stack writes use the approved administrator session or the independent applier.
export const STACK_MUTATING_ACTIONS = [] as const satisfies readonly AwsActionPair[];

/**
 * Every CloudFormation write that shapes a stack or a StackSet, from the service's authorization reference
 * (https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudformation.html). No deployed role
 * holds one and no deployed module constructs one; the list is fixed, so those checks never narrow with a door.
 */
export const CLOUDFORMATION_STACK_WRITES = [
  "CancelUpdateStack",
  "ContinueUpdateRollback",
  "CreateChangeSet",
  "CreateStack",
  "CreateStackInstances",
  "CreateStackRefactor",
  "CreateStackSet",
  "DeleteChangeSet",
  "DeleteStack",
  "DeleteStackInstances",
  "DeleteStackSet",
  "ExecuteChangeSet",
  "ExecuteStackRefactor",
  "ImportStacksToStackSet",
  "RollbackStack",
  "SetStackPolicy",
  "SignalResource",
  "StopStackSetOperation",
  "UpdateStack",
  "UpdateStackInstances",
  "UpdateStackSet",
  "UpdateTerminationProtection",
] as const;

// Stocking: the verified release into the customer's own release store.
export const STOCK_MUTATING_ACTIONS = [
  ["s3", "PutObject"],
  ["ecr", "InitiateLayerUpload"],
  ["ecr", "UploadLayerPart"],
  ["ecr", "CompleteLayerUpload"],
  ["ecr", "PutImage"],
] as const satisfies readonly AwsActionPair[];

// Administrator sign-in recovery, against the installed pool and current roster.
export const DOOR_MUTATING_ACTIONS = [
  ["cognito-idp", "AdminCreateUser"],
  ["cognito-idp", "AdminSetUserPassword"],
  ["cognito-idp", "AdminDeleteSoftwareToken"],
] as const satisfies readonly AwsActionPair[];

// The verifier's zip, signed with the install's own signing profile after it hashed to the release's digest.
export const SIGNING_MUTATING_ACTIONS = [["signer", "StartSigningJob"]] as const satisfies readonly AwsActionPair[];

// `warden defend confirm <token>` confirms with AuthenticateOnUnsubscribe=true, so only this account can remove the
// address.
export const DEFEND_CONFIRM_MUTATING_ACTIONS = [
  ["sns", "ConfirmSubscription"],
] as const satisfies readonly AwsActionPair[];

// The gate's verb, on `wardensec-gate:live` only.
export const GATE_ACTIONS = [["lambda", "InvokeFunction"]] as const;

export const MUTATING_ACTIONS = [
  ...STACK_MUTATING_ACTIONS,
  ...STOCK_MUTATING_ACTIONS,
  ...DOOR_MUTATING_ACTIONS,
  ...SIGNING_MUTATING_ACTIONS,
  ...DEFEND_CONFIRM_MUTATING_ACTIONS,
] as const;

// The reads setup mode adds to the ones the checklist rows already make. It is deliberately NOT in RESPONDER_ACTIONS
// and must never be: the hosted /install page runs as a Lambda role that is reachable from the internet, and a role
// that may read an S3 object is a different thing from one that may not.
// Verify the physical trail and audit log groups before approving metric filters.
export const METRIC_GROUP_READ = ["logs", "DescribeLogGroups"] as const;
export const SETUP_ADDED_READ_ACTIONS = [
  METRIC_GROUP_READ,
  ["logs", "DescribeResourcePolicies"],
  ["cloudformation", "DescribeStackResources"],
  ["cloudformation", "DescribeChangeSet"],
  ["cloudformation", "ListChangeSets"],
  // The gate client's integrity check: the template CloudFormation holds for a change set it named, stage Original,
  // hashed against the release.
  ["cloudformation", "GetTemplate"],
  ["s3", "GetObject"],
  // Stocking's read-backs.
  ["s3", "HeadObject"],
  ["ecr", "BatchCheckLayerAvailability"],
  ["ecr", "BatchGetImage"],
  ["sts", "GetCallerIdentity"],
  // A00 preflight's reads the responder's list does not already hold.
  ["organizations", "ListAWSServiceAccessForOrganization"],
  ["organizations", "ListDelegatedAdministrators"],
  ["route53", "ListHostedZonesByName"],
  // A00 and A05 judge the cluster's Kubernetes version against what EKS serves.
  ["eks", "DescribeClusterVersions"],
  ["eks", "DescribePodIdentityAssociation"],
  // A00's Elastic IP usage and quota. DescribeVpcs and DescribeVpcEndpoints are already the responder's.
  ["ec2", "DescribeAddresses"],
  ["ec2", "DescribeAccountAttributes"],
  ["lambda", "GetAccountSettings"],
  // A08 and A09's reads.
  ["route53", "ListHostedZones"],
  ["ec2", "DescribeInternetGateways"],
  // instance tags in Warden's node subnets, read by no checklist row.
  ["ec2", "DescribeInstances"],
  // A05's node volumes: the account's default EBS key.
  ["ec2", "GetEbsDefaultKmsKeyId"],
  // A06's ProxiedRegions: the regions this account has enabled.
  ["ec2", "DescribeRegions"],
  ["iam", "ListGroups"],
  ["iam", "ListPolicies"],
  ["iam", "ListRoles"],
  ["sns", "ListTopics"],
  ["signer", "DescribeSigningJob"],
  // A17 folds the authority ledger itself before any Defend write path exists.
  ["s3", "ListObjectVersions"],
  ["iam", "ListRoleTags"],
  // who can change Defend's code.
  ["iam", "ListUsers"],
  // IAM authorizes the listing as s3:ListBucket.
  ["s3", "ListObjectsV2"],
  ["sns", "GetSubscriptionAttributes"],
] as const satisfies readonly AwsActionPair[];

export const SETUP_READ_ACTIONS = [...SETUP_ADDED_READ_ACTIONS, ...RESPONDER_ACTIONS] as const;

export const SETUP_ACTIONS = [...SETUP_READ_ACTIONS, ...MUTATING_ACTIONS] as const;
/** The whole door: the SDK door and the gate's one verb, which awslite signs. */
export const SETUP_DOOR = [
  ...SETUP_ACTIONS,
  ...GATE_ACTIONS,
  // The live-alias proof (src/gate/code-pin.ts), which awslite signs.
  ["lambda", "GetAlias"],
  ["lambda", "ListVersionsByFunction"],
] as const;

export type SetupActionPair = (typeof SETUP_ACTIONS)[number];
export type SetupService = SetupActionPair[0];
export type SetupAction<S extends SetupService> = Extract<SetupActionPair, readonly [S, string]>[1];

export function isMutating(service: string, action: string): boolean {
  return MUTATING_ACTIONS.some(([s, a]) => s === service && a === action);
}

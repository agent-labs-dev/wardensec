import type { CollectorId } from "../../model/receipt.js";

// The vulnerability scanner's inventory sources: planned by the scanner's own sweep, not by the evidence run's
// per-region cells, so not in LANDED_AWS_COLLECTORS.
export { type BeanstalkResult, collectBeanstalk } from "./beanstalk.js";
// AWS collector registry (catalog). Every phase-1 AWS collector has landed and exports its entry point here; a P2
// collector id fails loudly until its PR lands, so a scope is never silently "collected" by a stub.
export { collectCloudTrailEvents, type EventsOptions, type EventsResult } from "./cloudtrail-events.js";
export { collectCloudTrailPosture, type PostureResult } from "./cloudtrail-posture.js";
export { collectDataServices, type DataServicesResult } from "./dataservices.js";
export { collectEc2, type Ec2Options, type Ec2Result } from "./ec2.js";
export { collectEks, type EksResult } from "./eks.js";
export { collectEksAudit, type EksAuditOptions, type EksAuditResult } from "./eks-audit.js";
export { collectFlowLogs, type FlowLogsDeps, type FlowLogsOptions, type FlowLogsResult } from "./flowlogs.js";
export { collectGuardDuty, type GuardDutyOptions, type GuardDutyResult } from "./guardduty.js";
export { collectIam, type IamResult } from "./iam.js";
export { collectKms, type KmsResult } from "./kms.js";
export { collectOrgs, type OrgsOptions, type OrgsResult } from "./orgs.js";
export { collectRds, type RdsResult } from "./rds.js";
export { collectS3, type S3Options, type S3Result } from "./s3.js";
// The trail-stream reader: one hub log group for the organisation, read when the event source is the stream; not a
// per-cell collector, so not in LANDED_AWS_COLLECTORS.
export {
  collectTrailStream,
  type TopCaller,
  type TrailStreamDeps,
  type TrailStreamOptions,
  type TrailStreamResult,
} from "./trail-stream.js";
export type {
  AwsClientFactory,
  CollectorDeps,
  PageSink,
  RawPage,
  S3ControlReads,
  ScopeContext,
} from "./types.js";

export const LANDED_AWS_COLLECTORS: readonly CollectorId[] = [
  "iam",
  "orgs",
  "cloudtrail-posture",
  "cloudtrail-events",
  "kms",
  "s3",
  "ec2",
  "rds",
  "eks",
  "guardduty",
  "eks-audit",
  "flowlogs",
  // the identity-center collector, SSM Parameter Store and Secrets Manager (the resource- policy collector's sixth
  // service), wired in run/collect.ts.
  "identity-center",
  "ssm-parameters",
  "secretsmanager",
  // the AWS Config collector and the other five resource-policy services, wired in run/collect.ts.
  "accessanalyzer",
  "config",
  "lambda",
  "sqs",
  "sns",
  "ecr",
  "backup",
  // the cicd-identity and ai-surface collectors, wired in run/collect.ts.
  "cicd-identity",
  "ai-surface",
  // the cognito, cloudhsm and account-contacts (V-100) collectors, wired in run/collect.ts.
  "cognito",
  "cloudhsm",
  "account-contacts",
  "elb",
  "apigateway",
  // the managed data services beyond RDS, wired in run/collect.ts.
  "dataservices",
];

import type { AthenaClient } from "@aws-sdk/client-athena";
import type { CloudTrailClient } from "@aws-sdk/client-cloudtrail";
import type { CloudWatchLogsClient } from "@aws-sdk/client-cloudwatch-logs";
import type { EC2Client } from "@aws-sdk/client-ec2";
import type { EKSClient } from "@aws-sdk/client-eks";
import type { GuardDutyClient } from "@aws-sdk/client-guardduty";
import type { IAMClient } from "@aws-sdk/client-iam";
import type { KMSClient } from "@aws-sdk/client-kms";
import type { OrganizationsClient } from "@aws-sdk/client-organizations";
import type { RDSClient } from "@aws-sdk/client-rds";
import type { S3Client } from "@aws-sdk/client-s3";
import type { EventFamily, EventFamilyCoverage } from "../../model/event.js";
import type { EvidenceSource } from "../../model/evidence.js";
import type {
  AccountId,
  IsoDateTime,
  JsonValue,
  KeyedHash,
  Region,
  RegionOrGlobal,
  RunId,
} from "../../model/primitives.js";
import type { CollectorId, CollectorReceipt } from "../../model/receipt.js";
import type { ObsLog } from "../../obs/log.js";
import type { Clock } from "./clock.js";
import type { RateLimiters, RetryPolicy } from "./ratelimit.js";

// budget.api_calls_per_account: one counter shared by every collector and region of an account.
export class ApiCallBudget {
  used = 0;
  constructor(readonly max: number) {}

  take(): boolean {
    if (this.used >= this.max) return false;
    this.used += 1;
    return true;
  }

  get remaining(): number {
    return Math.max(0, this.max - this.used);
  }
}

export interface CollectorBudget {
  api_calls: ApiCallBudget;
  bytes_per_collector: number;
  // Absolute clock value; pagination stops past it with BudgetExhausted.
  deadline_ms?: number;
}

// One collector × scope invocation. `region` is "global" for IAM (client pinned to <GLOBAL_REGION>, I4).
export interface ScopeContext {
  run_id: RunId;
  account: AccountId;
  region: RegionOrGlobal;
  clock: Clock;
  limiters: RateLimiters;
  signal?: AbortSignal;
  retry: RetryPolicy;
  budget: CollectorBudget;
  log: ObsLog;
  keyed?: (value: string) => KeyedHash;
}

// A page streamed into the normaliser (stage 2 → 3): the JSON-ready response with its provenance.
export interface RawPage {
  collector: CollectorId;
  source: EvidenceSource;
  observed_at: IsoDateTime;
  items: number;
  body: JsonValue;
}

export type PageSink = (page: RawPage) => void | Promise<void>;

// The one S3 Control read the s3 slice makes (account PAB), taken as a function.
export interface S3ControlReads {
  getPublicAccessBlock(input: { AccountId: AccountId }): Promise<object>;
}

// Clients come from the credential broker (1a, src/aws/clients.ts): spoke session per account, retryMode adaptive,
// maxAttempts 5, UA wardensec/<ver> run/<run_id>. IAM and Organizations clients are always <GLOBAL_REGION>;
// S3 clients are path-style and never follow a region redirect.
export interface AwsClientFactory {
  iam(account: AccountId): IAMClient;
  organizations(account: AccountId): OrganizationsClient;
  cloudtrail(account: AccountId, region: Region, options?: { singleAttempt: true }): CloudTrailClient;
  kms(account: AccountId, region: Region): KMSClient;
  s3(account: AccountId, region: Region): S3Client;
  // null: this estate routes no S3 Control host; the account-PAB read is declared unmade.
  s3control(account: AccountId): S3ControlReads | null;
  ec2(account: AccountId, region: Region): EC2Client;
  rds(account: AccountId, region: Region): RDSClient;
  eks(account: AccountId, region: Region): EKSClient;
  guardduty(account: AccountId, region: Region): GuardDutyClient;
  // The cluster-scoped eks-audit collector reads a cluster's control-plane group in the cluster's own region.
  logs(account: AccountId, region: Region): CloudWatchLogsClient;
  // The flowlogs collector queries a flow-log bucket through Athena in the bucket's region (flowlogs row).
  athena(account: AccountId, region: Region): AthenaClient;
}

export interface CollectorDeps {
  clients: AwsClientFactory;
  // The run's keyed hasher, the one evidence carries as `stable_id_h`: a collector that declares a gap names its
  // members in that form, so the differ can hold exactly the unread records and resolve the rest.
  keyed?: (value: string) => KeyedHash;
}

export interface CollectorResult {
  receipt: CollectorReceipt;
}

// An event-source collector (`cloudtrail-events`, and the trail-stream reader after it) returns, beside its receipt,
// one per-name receipt per family it was asked to read (per-name vouching).
export interface EventSourceFamily {
  family: EventFamily;
  coverage: EventFamilyCoverage;
}

export interface EventSourceResult extends CollectorResult {
  families: EventSourceFamily[];
}

export function scopeContextDeadline(ctx: ScopeContext, seconds: number): number {
  const own = ctx.clock.now() + seconds * 1000;
  return ctx.budget.deadline_ms === undefined ? own : Math.min(own, ctx.budget.deadline_ms);
}

import { AwsError } from "../awslite/http.js";
import type { Credentials } from "../awslite/sigv4.js";
import { cloudTrailClient } from "../awslite/svc/cloudtrail.js";
import { ec2Client } from "../awslite/svc/ec2.js";
import { eksClient } from "../awslite/svc/eks.js";
import { iamClient } from "../awslite/svc/iam.js";
import { kmsClient } from "../awslite/svc/kms.js";
import { lambdaClient } from "../awslite/svc/lambda.js";
import { lambdaRefreshClient } from "../awslite/svc/lambda-refresh.js";
import type { ServiceOptions } from "../awslite/svc/service.js";
import { type Described, type DescribeOutcome, type Describer, type RefreshTarget, UnroutedRead } from "./refresh.js";
import { scanReadPass } from "./scan-read.js";
import {
  COMPOSED_APIS,
  type ComposedAnswer,
  composedOf,
  describedOf,
  RECORDED_APIS,
  type TickNormaliser,
} from "./tick-records.js";

// The tick's describer: one targeted read of the resource a write named, in the account and region the write landed in,
// with that account's own session.

/** The reads awslite does not carry yet (bucket policy, secret metadata, DB instances): the run's SDK clients. */
export interface SdkDescribes {
  bucketPolicy(account: string, region: string, bucket: string, signal: AbortSignal): Promise<void>;
  secret(account: string, region: string, id: string, signal: AbortSignal): Promise<void>;
  dbInstance(account: string, region: string, id: string, signal: AbortSignal): Promise<void>;
  /**
   * The whole SDK answer of a recorded describe (tick-records.ts RECORDED_APIS), for the target's account and region:
   * what the sweep's collector pages, so the record the tick makes is the sweep's own.
   */
  answer?(t: RefreshTarget, region: string, signal: AbortSignal): Promise<unknown>;
  /**
   * The reads a composed record is made of (tick-records.ts COMPOSED_APIS): a principal with its attached policies and
   * inline policy names, an instance profile, a bucket's exposure reads, the account's block.
   */
  composed?(t: RefreshTarget, region: string, signal: AbortSignal): Promise<ComposedAnswer>;
}

export interface DescriberDeps {
  /** The account's credentials (the hub's own or an assumed spoke session); null when the account has no session. */
  credentialsFor(account: string): Promise<Credentials | null>;
  /** Where the global services are called from (the hub's home region). */
  home_region: string;
  sdk: SdkDescribes;
  /** the normaliser's context for a page of a scope, under the install's keyring. */
  records?: { normalise: TickNormaliser; now: () => number };
  /** Test seam: the transport and clock every awslite client of a describe is built with. */
  options?: Pick<ServiceOptions, "transport" | "now">;
}

const GONE = new Set([
  "NoSuchEntity",
  "NoSuchEntityException",
  "NotFoundException",
  "ResourceNotFoundException",
  "InvalidGroup.NotFound",
  "InvalidInstanceID.NotFound",
  "InvalidInstanceID.Malformed",
  "TrailNotFoundException",
  "DBInstanceNotFound",
  "DBInstanceNotFoundFault",
  "NoSuchBucket",
]);
const DENIED = new Set([
  "AccessDenied",
  "AccessDeniedException",
  "UnauthorizedOperation",
  "UnauthorizedAccess",
  "AuthFailure",
]);
const THROTTLED = new Set(["Throttling", "ThrottlingException", "RequestLimitExceeded", "TooManyRequestsException"]);

/** An error from any client as a closed outcome. Messages are never read. */
export function outcomeOfError(e: unknown): DescribeOutcome {
  const code =
    e instanceof AwsError
      ? e.code
      : typeof (e as { name?: unknown } | null)?.name === "string"
        ? (e as { name: string }).name
        : "";
  if (e instanceof AwsError) {
    if (e.kind === "throttled") return "throttled";
    if (e.kind === "denied") return "denied";
    if (e.kind === "not_found") return "gone";
  }
  if (GONE.has(code)) return "gone";
  if (DENIED.has(code)) return "denied";
  if (THROTTLED.has(code)) return "throttled";
  return "failed";
}

export function awsliteDescriber(deps: DescriberDeps): Describer {
  return async (t: RefreshTarget, signal: AbortSignal): Promise<DescribeOutcome | Described> => {
    if (signal.aborted) return "failed";
    const creds = await deps.credentialsFor(t.account);
    if (creds === null) return "failed";
    const at = (region: string): ServiceOptions => ({ region, credentials: () => creds, ...deps.options });
    const region = t.region === "global" ? deps.home_region : t.region;
    try {
      if (deps.records !== undefined && deps.sdk.answer !== undefined && RECORDED_APIS[t.api] !== undefined) {
        const answer = await deps.sdk.answer(t, region, signal);
        return describedOf(t, answer, deps.records.normalise, new Date(deps.records.now()).toISOString());
      }
      if (deps.records !== undefined && deps.sdk.composed !== undefined && COMPOSED_APIS[t.api] !== undefined) {
        const answer = await deps.sdk.composed(t, region, signal);
        const at = new Date(deps.records.now()).toISOString();
        return composedOf(t, answer, deps.records.normalise, at, deps.home_region);
      }
      switch (t.api) {
        case "iam:GetRole":
          await scanReadPass("tick_runtime", () => iamClient(at(deps.home_region)).getRole(t.id));
          break;
        case "iam:GetUser":
          await scanReadPass("tick_runtime", () => iamClient(at(deps.home_region)).getUser(t.id));
          break;
        case "iam:GetPolicy":
          await scanReadPass("tick_runtime", () => iamClient(at(deps.home_region)).getPolicy(t.id));
          break;
        // Kept as records only (COMPOSED_APIS): without the run's SDK clients there is no read to make.
        case "iam:GetInstanceProfile":
        case "s3:GetAccountPublicAccessBlock":
          return "failed";
        case "ec2:DescribeSecurityGroups": {
          const page = await scanReadPass("tick_runtime", () =>
            ec2Client(at(region)).describeSecurityGroups({ ids: [t.id] }, null),
          );
          if (page.items.length === 0) return "gone";
          break;
        }
        case "ec2:DescribeInstances": {
          const page = await scanReadPass("tick_runtime", () => ec2Client(at(region)).describeInstances([t.id], null));
          if (page.items.length === 0) return "gone";
          break;
        }
        case "kms:DescribeKey":
          await scanReadPass("tick_runtime", () => kmsClient(at(region)).describeKey(t.id));
          break;
        case "lambda:GetPolicy":
          await scanReadPass("tick_runtime", () => lambdaClient(at(region)).getPolicy(t.id));
          break;
        case "lambda:GetRuntimeManagementConfig":
          await scanReadPass("tick_runtime", () => lambdaRefreshClient(at(region)).getRuntimeManagementConfig(t.id));
          break;
        case "lambda:ListFunctionUrlConfigs":
          await scanReadPass("tick_runtime", () => lambdaRefreshClient(at(region)).listFunctionUrlConfigs(t.id));
          break;
        case "eks:DescribeCluster":
          await eksClient(at(region)).describeCluster(t.id);
          break;
        case "cloudtrail:GetTrailStatus":
          await scanReadPass("tick_runtime", () => cloudTrailClient(at(region)).getTrailStatus(t.id));
          break;
        case "s3:GetBucketPolicy":
          await deps.sdk.bucketPolicy(t.account, region, t.id, signal);
          break;
        case "secretsmanager:DescribeSecret":
          await deps.sdk.secret(t.account, region, t.id, signal);
          break;
        case "rds:DescribeDBInstances":
          await deps.sdk.dbInstance(t.account, region, t.id, signal);
          break;
      }
      return "found";
    } catch (e) {
      if (e instanceof UnroutedRead) return "unrouted";
      // A bucket with no policy exists: the policy the write changed is now empty, which is an answer.
      if (t.api === "s3:GetBucketPolicy" && (e as { name?: unknown } | null)?.name === "NoSuchBucketPolicy")
        return "found";
      return outcomeOfError(e);
    }
  };
}

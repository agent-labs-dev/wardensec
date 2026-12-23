import { Writable } from "node:stream";
import { AthenaClient } from "@aws-sdk/client-athena";
import { CloudTrailClient } from "@aws-sdk/client-cloudtrail";
import { CloudWatchLogsClient } from "@aws-sdk/client-cloudwatch-logs";
import { EC2Client } from "@aws-sdk/client-ec2";
import { EKSClient } from "@aws-sdk/client-eks";
import { GuardDutyClient } from "@aws-sdk/client-guardduty";
import { IAMClient } from "@aws-sdk/client-iam";
import { KMSClient } from "@aws-sdk/client-kms";
import { OrganizationsClient } from "@aws-sdk/client-organizations";
import { RDSClient } from "@aws-sdk/client-rds";
import { S3Client } from "@aws-sdk/client-s3";
import { createObsLogger } from "../../../log.js";
import { type AccountId, GLOBAL_REGION, type Region, type RegionOrGlobal } from "../../../model/primitives.js";
import { RateLimiters, type RetryPolicy } from "../ratelimit.js";
import {
  ApiCallBudget,
  type AwsClientFactory,
  type CollectorBudget,
  type RawPage,
  type ScopeContext,
} from "../types.js";
import { FakeClock } from "./clock.js";

export const ACCOUNT: AccountId = "123456789012";
export const HUB_ACCOUNT: AccountId = "210987654321";
export const RUN_ID = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
export const PREV_RUN_ID = "01J9Q0AAAAAAAAAAAAAAAAAAAA";
export const HOME_REGION: Region = "eu-west-1";
export const HUB_ROLE_ARN = `arn:aws:iam::${HUB_ACCOUNT}:role/Wardensec-Hub-ReadOnly`;
export const SPOKE_ROLE_ARN = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Spoke-ReadOnly`;
export const HUB_SESSION_NAME = "eks-reference-wardensec-0a1b2c3d";

// Offline clients: aws-sdk-client-mock stubs send() on the class, so no request ever leaves the process.
const DUMMY_CREDENTIALS = { accessKeyId: "WDKYIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" };

function unmockedS3Control(): Error {
  const e = new Error("s3control is not mocked in this test");
  e.name = "S3ControlUnmocked";
  return e;
}

// Every client the phase-1 collectors take; a test that needs a specific S3 Control answer overrides `s3control`.
export function offlineClients(overrides: Partial<AwsClientFactory> = {}): AwsClientFactory {
  return {
    iam: () => new IAMClient({ region: GLOBAL_REGION, credentials: DUMMY_CREDENTIALS }),
    organizations: () => new OrganizationsClient({ region: GLOBAL_REGION, credentials: DUMMY_CREDENTIALS }),
    cloudtrail: (_account, region) => new CloudTrailClient({ region, credentials: DUMMY_CREDENTIALS }),
    kms: (_account, region) => new KMSClient({ region, credentials: DUMMY_CREDENTIALS }),
    s3: (_account, region) =>
      new S3Client({ region, credentials: DUMMY_CREDENTIALS, forcePathStyle: true, followRegionRedirects: false }),
    s3control: () => ({ getPublicAccessBlock: () => Promise.reject(unmockedS3Control()) }),
    ec2: (_account, region) => new EC2Client({ region, credentials: DUMMY_CREDENTIALS }),
    rds: (_account, region) => new RDSClient({ region, credentials: DUMMY_CREDENTIALS }),
    eks: (_account, region) => new EKSClient({ region, credentials: DUMMY_CREDENTIALS }),
    guardduty: (_account, region) => new GuardDutyClient({ region, credentials: DUMMY_CREDENTIALS }),
    logs: (_account, region) => new CloudWatchLogsClient({ region, credentials: DUMMY_CREDENTIALS }),
    athena: (_account, region) => new AthenaClient({ region, credentials: DUMMY_CREDENTIALS }),
    ...overrides,
  };
}

export interface CtxOptions {
  account?: AccountId;
  region?: RegionOrGlobal;
  clock?: FakeClock;
  budget?: Partial<CollectorBudget>;
  retry?: Partial<RetryPolicy>;
}

export interface TestCtx {
  ctx: ScopeContext;
  clock: FakeClock;
  pages: RawPage[];
  sink: (page: RawPage) => void;
}

export function makeCtx(opts: CtxOptions = {}): TestCtx {
  const clock = opts.clock ?? new FakeClock();
  const pages: RawPage[] = [];
  const log = createObsLogger({ level: "silent", destination: new Writable({ write: (_c, _e, cb) => cb() }) });
  const ctx: ScopeContext = {
    run_id: RUN_ID,
    account: opts.account ?? ACCOUNT,
    region: opts.region ?? "global",
    clock,
    limiters: new RateLimiters(clock),
    // Deterministic backoff: no jitter, short delays.
    retry: { maxAttempts: 3, baseMs: 100, capMs: 1000, random: () => 1, ...opts.retry },
    budget: {
      api_calls: new ApiCallBudget(25000),
      bytes_per_collector: 200 * 1024 * 1024,
      ...opts.budget,
    },
    log,
  };
  return { ctx, clock, pages, sink: (p) => pages.push(p) };
}

// The message matters: AWS names the policy layer that refused there and nowhere else, and `denialCause()`
// reads it. The default says nothing, which is the `Unknown` case.
export function accessDenied(name = "AccessDeniedException", message = "not authorized"): Error {
  const e = new Error(message);
  e.name = name;
  Object.assign(e, { $metadata: { httpStatusCode: 403 }, $fault: "client" });
  return e;
}

export function throttled(name = "ThrottlingException"): Error {
  const e = new Error("rate exceeded");
  e.name = name;
  Object.assign(e, { $metadata: { httpStatusCode: 400 }, $fault: "client", $retryable: { throttling: true } });
  return e;
}

// What EKS answers when the call does not apply to the resource at all — ListAccessEntries on a CONFIG_MAP
// cluster. A 400 that is not a throttle and not a denial: the class the collectors must not read as truncation.
export function invalidRequest(name = "InvalidRequestException"): Error {
  const e = new Error("not supported for this cluster");
  e.name = name;
  Object.assign(e, { $metadata: { httpStatusCode: 400 }, $fault: "client" });
  return e;
}

export function notFound(name = "NoSuchEntityException"): Error {
  const e = new Error("absent");
  e.name = name;
  Object.assign(e, { $metadata: { httpStatusCode: 404 }, $fault: "client" });
  return e;
}

export function serverError(name = "InternalFailure"): Error {
  const e = new Error("try later");
  e.name = name;
  Object.assign(e, { $metadata: { httpStatusCode: 500 }, $fault: "server" });
  return e;
}

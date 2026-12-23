import { type GetBucketAclOutput, S3Client } from "@aws-sdk/client-s3";
import type { AccountId, Region } from "../../../model/primitives.js";
import type { S3ClientFactory, S3ControlReads } from "../s3.js";
import { ACCOUNT } from "./context.js";

// Offline S3 clients for the s3 collector tests: one path-style client per regional host, each mocked as an
// instance (aws-sdk-client-mock) so a test can assert which host a bucket call went to. The S3 Control read is a
// recording fake: the collector takes the one read as S3ControlReads, so no client is needed here.

export const TRAIL_BUCKET = "org-trail-bucket";
// A literal, so it also types as the SDK's BucketLocationConstraint in GetBucketLocation mocks.
export const TRAIL_BUCKET_REGION = "us-west-2" as const satisfies Region;
export const OTHER_BUCKET = `app-assets-${ACCOUNT}`;
export const THIRD_BUCKET = "wardensec-state-123456789012-abcdefgh";

const DUMMY_CREDENTIALS = { accessKeyId: "WDKYIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" };

export const PAB_ALL_TRUE = {
  BlockPublicAcls: true,
  IgnorePublicAcls: true,
  BlockPublicPolicy: true,
  RestrictPublicBuckets: true,
};

export const PAB_PARTIAL = {
  BlockPublicAcls: true,
  IgnorePublicAcls: false,
  BlockPublicPolicy: true,
  RestrictPublicBuckets: false,
};

// The CloudTrail delivery policy shape: ACL check + write under the org prefix, TLS required.
export const TRAIL_BUCKET_POLICY = JSON.stringify({
  Version: "2012-10-17",
  Statement: [
    {
      Sid: "AWSCloudTrailAclCheck",
      Effect: "Allow",
      Principal: { Service: "cloudtrail.amazonaws.com" },
      Action: "s3:GetBucketAcl",
      Resource: `arn:aws:s3:::${TRAIL_BUCKET}`,
    },
    {
      Sid: "AWSCloudTrailWrite",
      Effect: "Allow",
      Principal: { Service: "cloudtrail.amazonaws.com" },
      Action: "s3:PutObject",
      Resource: `arn:aws:s3:::${TRAIL_BUCKET}/AWSLogs/o-exampleorgid/*`,
      Condition: { StringEquals: { "s3:x-amz-acl": "bucket-owner-full-control" } },
    },
    {
      Sid: "DenyInsecureTransport",
      Effect: "Deny",
      Principal: "*",
      Action: "s3:*",
      Resource: [`arn:aws:s3:::${TRAIL_BUCKET}`, `arn:aws:s3:::${TRAIL_BUCKET}/*`],
      Condition: { Bool: { "aws:SecureTransport": "false" } },
    },
  ],
});

export const OWNER = {
  ID: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  DisplayName: "example-owner",
};

export const ACL_OWNER_ONLY: GetBucketAclOutput = {
  Owner: OWNER,
  Grants: [
    { Grantee: { Type: "CanonicalUser", ID: OWNER.ID, DisplayName: OWNER.DisplayName }, Permission: "FULL_CONTROL" },
  ],
};

export const ACL_PUBLIC_READ: GetBucketAclOutput = {
  Owner: OWNER,
  Grants: [
    { Grantee: { Type: "CanonicalUser", ID: OWNER.ID, DisplayName: OWNER.DisplayName }, Permission: "FULL_CONTROL" },
    { Grantee: { Type: "Group", URI: "http://acs.amazonaws.com/groups/global/AllUsers" }, Permission: "READ" },
    {
      Grantee: { Type: "AmazonCustomerByEmail", EmailAddress: "someone@example.test", DisplayName: "someone" },
      Permission: "READ_ACP",
    },
  ],
};

export interface FakeS3Control extends S3ControlReads {
  calls: { AccountId: AccountId }[];
  answer: (input: { AccountId: AccountId }) => Promise<object>;
}

export interface OfflineS3 {
  clients: S3ClientFactory;
  control: FakeS3Control;
  // The client bound to a regional host, created on first use; the set of hosts touched is `regions()`.
  client(region: Region): S3Client;
  regions(): Region[];
  // Every (account, region) the collector asked the factory for, in order.
  requested: { account: AccountId; region: Region }[];
}

export function offlineS3(answer?: FakeS3Control["answer"]): OfflineS3 {
  const byRegion = new Map<Region, S3Client>();
  const requested: OfflineS3["requested"] = [];
  const client = (region: Region): S3Client => {
    const existing = byRegion.get(region);
    if (existing) return existing;
    const c = new S3Client({
      region,
      credentials: DUMMY_CREDENTIALS,
      forcePathStyle: true,
      followRegionRedirects: false,
    });
    byRegion.set(region, c);
    return c;
  };
  const control: FakeS3Control = {
    calls: [],
    answer: answer ?? (() => Promise.resolve({ PublicAccessBlockConfiguration: PAB_ALL_TRUE })),
    getPublicAccessBlock(input) {
      control.calls.push(input);
      return control.answer(input);
    },
  };
  return {
    clients: {
      s3: (account, region) => {
        requested.push({ account, region });
        return client(region);
      },
      s3control: () => control,
    },
    control,
    client,
    regions: () => [...byRegion.keys()],
    requested,
  };
}

// An S3 error as the SDK raises it: the XML <Code> as the name, the HTTP status in $metadata.
export function s3Error(code: string, status: number): Error {
  const e = new Error(code);
  e.name = code;
  Object.assign(e, { $metadata: { httpStatusCode: status }, $fault: status >= 500 ? "server" : "client" });
  return e;
}

export const noSuchPab = (): Error => s3Error("NoSuchPublicAccessBlockConfiguration", 404);
export const noSuchBucketPolicy = (): Error => s3Error("NoSuchBucketPolicy", 404);
export const noOwnershipControls = (): Error => s3Error("OwnershipControlsNotFoundError", 404);
export const noSuchBucket = (): Error => s3Error("NoSuchBucket", 404);
// A bucket-level call sent to a regional host that is not the bucket's: S3 answers 301 and the client stays put.
export const permanentRedirect = (): Error => s3Error("PermanentRedirect", 301);

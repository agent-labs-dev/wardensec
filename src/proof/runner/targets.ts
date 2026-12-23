import type { JsonValue } from "../../model/primitives.js";
import { boundaryArn, flagPrefix, PROOF_PATH } from "../names.js";
import type { JsonObject } from "./call.js";

// What a call names: every ARN anywhere in its params, and the top-level parameters resolved to ARNs. A top-level
// parameter is either one known to carry no resource or one with a resolver; any other is reported unresolved, never
// guessed, so a resource under an unexpected name (EC2's `Resources`, DynamoDB's `RequestItems`) fails closed.

export interface Where {
  readonly run: string;
  readonly account: string;
  readonly region: string;
}

export interface Targets {
  readonly arns: readonly string[];
  readonly unresolved: readonly string[];
}

const ARN_IN_TEXT = /arn:[a-z0-9-]+:[a-z0-9-]+:[a-z0-9-]*:[0-9a-z-]*:[^\s"',\]}]+/g;

// Top-level parameter names that carry no resource: session names, inline policy names, paging, tags, documents.
const NOT_RESOURCE = new Set(
  [
    "RoleSessionName",
    "SourceIdentity",
    "ExternalId",
    "PolicyName",
    "PolicyDocument",
    "AssumeRolePolicyDocument",
    "Policy",
    "Path",
    "PathPrefix",
    "Description",
    "Tags",
    "TagKeys",
    "DurationSeconds",
    "MaxSessionDuration",
    "NextToken",
    "nextToken",
    "Marker",
    "MaxItems",
    "MaxResults",
    "maxResults",
    "ClientRequestToken",
    "SecretString",
    "Value",
    "Type",
    "Overwrite",
    "VersionId",
    "VersionStage",
    "Body",
    "ContentType",
    "MessageBody",
    "Message",
    "Subject",
    "logStreamName",
    "logStreamNamePrefix",
    "Filters",
    "PolicyArns",
    "Item",
    "ConditionExpression",
    "UpdateExpression",
    "KeyConditionExpression",
    "FilterExpression",
    "ProjectionExpression",
    "ExpressionAttributeNames",
    "ExpressionAttributeValues",
    "ReturnValues",
    "ConsistentRead",
    "Limit",
    "ExclusiveStartKey",
    "Metadata",
    "ContentEncoding",
    "MessageAttributes",
    "DelaySeconds",
  ].map((k) => k.toLowerCase()),
);

/** Top-level `Key` is an object key in S3 (read with `Bucket`) and an item's key in DynamoDB: data, not a resource. */
const KEY_IS_DATA = new Set(["s3", "dynamodb"]);

const asStrings = (v: JsonValue | undefined): string[] =>
  typeof v === "string" ? [v] : Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];

/** IAM names the run owns live under the proof path; any other name is read as a real one at the root path. */
function iamPath(name: string, w: Where, params: JsonObject, op: string): string {
  if (op.startsWith("Create") && typeof params.Path === "string") return params.Path;
  const owned =
    name.startsWith(flagPrefix(w.run)) || name.startsWith(`foothold-${w.run}-`) || name.startsWith("Proof-");
  return owned ? PROOF_PATH : "/";
}

type Resolver = (value: string, w: Where, params: JsonObject, op: string) => string | null;

const arnOr =
  (make: (v: string, w: Where) => string): Resolver =>
  (v, w) =>
    v.startsWith("arn:") ? v : make(v, w);

const iam =
  (kind: string): Resolver =>
  (v, w, params, op) =>
    v.startsWith("arn:") ? v : `arn:aws:iam::${w.account}:${kind}${iamPath(v, w, params, op)}${v}`;

const SQS_URL = /^https:\/\/sqs\.([a-z0-9-]+)\.amazonaws\.com\/(\d{12})\/([A-Za-z0-9_.-]{1,80})$/;

// Only services that can hold a flag need resolvers; a write elsewhere is refused as unresolved.
const RESOLVE: Readonly<Record<string, Resolver>> = {
  "iam:RoleName": iam("role"),
  "iam:UserName": iam("user"),
  "iam:GroupName": iam("group"),
  "iam:InstanceProfileName": iam("instance-profile"),
  "iam:PolicyArn": (v) => (v.startsWith("arn:") ? v : null),
  "iam:OpenIDConnectProviderArn": (v) => (v.startsWith("arn:") ? v : null),
  "iam:SAMLProviderArn": (v) => (v.startsWith("arn:") ? v : null),
  "sts:RoleArn": (v) => (v.startsWith("arn:") ? v : null),
  "sts:PrincipalArn": (v) => (v.startsWith("arn:") ? v : null),
  "s3:Bucket": (v) => `arn:aws:s3:::${v}`,
  "secretsmanager:SecretId": arnOr((v, w) => `arn:aws:secretsmanager:${w.region}:${w.account}:secret:${v}`),
  "secretsmanager:Name": arnOr((v, w) => `arn:aws:secretsmanager:${w.region}:${w.account}:secret:${v}`),
  "ssm:Name": arnOr((v, w) => `arn:aws:ssm:${w.region}:${w.account}:parameter/${v.replace(/^\//, "")}`),
  "ssm:Names": arnOr((v, w) => `arn:aws:ssm:${w.region}:${w.account}:parameter/${v.replace(/^\//, "")}`),
  "logs:logGroupName": (v, w) => `arn:aws:logs:${w.region}:${w.account}:log-group:${v}`,
  "logs:logGroupIdentifier": arnOr((v, w) => `arn:aws:logs:${w.region}:${w.account}:log-group:${v}`),
  "dynamodb:TableName": arnOr((v, w) => `arn:aws:dynamodb:${w.region}:${w.account}:table/${v}`),
  "sqs:QueueName": (v, w) => `arn:aws:sqs:${w.region}:${w.account}:${v}`,
  "sqs:QueueUrl": (v) => {
    const m = SQS_URL.exec(v);
    return m === null ? null : `arn:aws:sqs:${m[1]}:${m[2]}:${m[3]}`;
  },
  "sns:TopicArn": (v) => (v.startsWith("arn:") ? v : null),
  "sns:TargetArn": (v) => (v.startsWith("arn:") ? v : null),
  "sns:Name": (v, w) => `arn:aws:sns:${w.region}:${w.account}:${v}`,
  "lambda:FunctionName": arnOr((v, w) => `arn:aws:lambda:${w.region}:${w.account}:function:${v}`),
  "ecr:repositoryName": (v, w, params) => {
    const registry = typeof params.registryId === "string" ? params.registryId : w.account;
    return `arn:aws:ecr:${w.region}:${registry}:repository/${v}`;
  },
  "ecr:registryId": () => "",
};

function s3Object(params: JsonObject): string | null {
  return typeof params.Bucket === "string" && typeof params.Key === "string"
    ? `arn:aws:s3:::${params.Bucket}/${params.Key}`
    : null;
}

function arnsInValue(v: JsonValue, out: string[]): void {
  if (typeof v === "string") {
    for (const m of v.matchAll(ARN_IN_TEXT)) out.push(m[0]);
  } else if (Array.isArray(v)) {
    for (const x of v) arnsInValue(x, out);
  } else if (v !== null && typeof v === "object") {
    for (const [k, x] of Object.entries(v)) {
      arnsInValue(k, out);
      arnsInValue(x, out);
    }
  }
}

/** An AWS-owned ARN (account "aws", a managed policy) cannot be written in the estate: a reference, not a target. */
export const awsOwned = (arn: string): boolean => arn.split(":")[4] === "aws";

/** An IAM create may name one boundary only: the proof boundary of the account it runs in (brief 6.2 A3). */
const PROOF_BOUNDARY = "the proof boundary";

export function targetsOf(service: string, op: string, params: JsonObject, w: Where): Targets {
  const arns: string[] = [];
  const unresolved: string[] = [];
  const object = service === "s3" ? s3Object(params) : null;
  for (const [key, value] of Object.entries(params)) {
    if (service === "iam" && key === "PermissionsBoundary") {
      if (value !== boundaryArn(w.account)) unresolved.push(`iam:PermissionsBoundary other than ${PROOF_BOUNDARY}`);
      continue;
    }
    arnsInValue(key, arns);
    arnsInValue(value, arns);
    if (NOT_RESOURCE.has(key.toLowerCase())) continue;
    if (key === "Key" && KEY_IS_DATA.has(service)) continue;
    const resolve = RESOLVE[`${service}:${key}`];
    const values = asStrings(value);
    if (resolve === undefined || values.length === 0) {
      unresolved.push(`${service}:${key}`);
      continue;
    }
    for (const v of values) {
      const arn = resolve(v, w, params, op);
      if (arn === null) unresolved.push(`${service}:${key}`);
      else if (arn !== "") arns.push(arn);
    }
  }
  if (object !== null) arns.push(object);
  return { arns: [...new Set(arns.filter((a) => !awsOwned(a)))], unresolved: [...new Set(unresolved)] };
}

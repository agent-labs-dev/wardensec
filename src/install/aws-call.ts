import { type ZodType, z } from "zod";
import { isWardenSubject, pagerSubject } from "../awslite/pager-subject.js";
import { requireApprovedStackTags } from "../awslite/stack-tags.js";
import { CFN_GUARDED_READS } from "./cfn-reconciliation-table.js";
import { STACK_NAMES } from "./contract.js";
import { measuresNetwork, recordRoundTrip } from "./network-profile.js";
import {
  dispatchCloudFormation,
  freshRoleAdmission,
  heldDispatchCheck,
  iamReservation,
  type SignedIamRequest,
  serialStackRequest,
  serialStackRequestBytes,
  stackDepartureContext,
  windowContext,
} from "./window-context.js";

// The install's one door to AWS.

// Services by their IAM prefix, so an allowlist here and an IAM statement in a template compare verbatim.
export const AWS_SDK_CLIENTS = {
  accessanalyzer: { pkg: "@aws-sdk/client-accessanalyzer", client: "AccessAnalyzerClient" },
  acm: { pkg: "@aws-sdk/client-acm", client: "ACMClient" },
  cloudformation: { pkg: "@aws-sdk/client-cloudformation", client: "CloudFormationClient" },
  cloudtrail: { pkg: "@aws-sdk/client-cloudtrail", client: "CloudTrailClient" },
  cloudwatch: { pkg: "@aws-sdk/client-cloudwatch", client: "CloudWatchClient" },
  "cognito-idp": { pkg: "@aws-sdk/client-cognito-identity-provider", client: "CognitoIdentityProviderClient" },
  ec2: { pkg: "@aws-sdk/client-ec2", client: "EC2Client" },
  ecr: { pkg: "@aws-sdk/client-ecr", client: "ECRClient" },
  eks: { pkg: "@aws-sdk/client-eks", client: "EKSClient" },
  elasticloadbalancing: { pkg: "@aws-sdk/client-elastic-load-balancing-v2", client: "ElasticLoadBalancingV2Client" },
  inspector2: { pkg: "@aws-sdk/client-inspector2", client: "Inspector2Client" },
  iam: { pkg: "@aws-sdk/client-iam", client: "IAMClient" },
  lambda: { pkg: "@aws-sdk/client-lambda", client: "LambdaClient" },
  logs: { pkg: "@aws-sdk/client-cloudwatch-logs", client: "CloudWatchLogsClient" },
  organizations: { pkg: "@aws-sdk/client-organizations", client: "OrganizationsClient" },
  route53: { pkg: "@aws-sdk/client-route-53", client: "Route53Client" },
  route53domains: { pkg: "@aws-sdk/client-route-53-domains", client: "Route53DomainsClient" },
  s3: { pkg: "@aws-sdk/client-s3", client: "S3Client" },
  secretsmanager: { pkg: "@aws-sdk/client-secrets-manager", client: "SecretsManagerClient" },
  // Setup mode signs the verifier's zip with the install's own signing profile; nothing deployed reaches it.
  signer: { pkg: "@aws-sdk/client-signer", client: "SignerClient" },
  sns: { pkg: "@aws-sdk/client-sns", client: "SNSClient" },
  sts: { pkg: "@aws-sdk/client-sts", client: "STSClient" },
  wafv2: { pkg: "@aws-sdk/client-wafv2", client: "WAFV2Client" },
} as const satisfies Record<string, { pkg: string; client: string }>;

export type AwsService = keyof typeof AWS_SDK_CLIENTS;
export type AwsActionPair = readonly [service: AwsService, action: string];

export const AWS_CALL_TIMEOUT_MS = 5000;
export const LAPTOP_TIMEOUT_MS = 20_000;

export interface AwsCallOptions {
  timeoutMs?: number;
  /** A caller will inspect durable outcomes before attempting this write again. */
  singleAttempt?: boolean;
  /** Receive the authenticated response Date from a single successful S3 request. */
  s3ResponseDate?: (date: unknown) => void;
  /** Receive the Date header of every answer, for a caller that needs AWS's own time. */
  responseDate?: (date: unknown) => void;
  /** The base-stack read that supplies hosting evidence to the window guard itself. */
  windowHostingEvidence?: boolean;
  /** Recheck a signed deadline after loading the SDK and resolving credentials. */
  beforeSend?: () => void;
  /**
   * Called each time the request is handed to the AWS client, after every window check. A throw stops that send.
   * `clockOffsetMs` is what the client adds to this computer's clock when it signs, learned from AWS's answers.
   */
  onSend?: (clockOffsetMs: number) => void;
  // Defaults to the caller's region; route53domains answers in us-east-1 only.
  region?: string;
}

export interface AwsCaller {
  call<T>(
    service: AwsService,
    action: string,
    input: Readonly<Record<string, unknown>>,
    output: ZodType<T>,
    opts?: AwsCallOptions,
  ): Promise<T>;
}

// ---------------------------------------------------------------------------------------------------------------
// Operations that answer a part of what they list.
//
// An AWS list or describe call answers one page and says where the next begins (NextToken, NextMarker, Marker,
// ContinuationToken, IsTruncated, nextToken, Route 53's NextDNSName...). A caller that reads the first page and stops
// reads a part of the estate as the whole of it: in one walk it read 100 of the hub's 208 resources and judged the
// other 108 absent. This table names every operation this door calls that answers in parts, the request and response
// fields that carry the continuation, and `callAllPages` reads every page of one. tools/paging-calls.test.ts holds the
// call sites of these operations (here and through src/awslite) to it: each reads every page, or names the limit that
// bounds it.

export interface PagedOperation {
  /**
   * The request field and the response field that carry the continuation, in order: the response field of one page is
   * the request field of the next. Empty for an operation that answers a first part and offers no next (`capped`).
   */
  readonly continuation: readonly (readonly [request: string, response: string])[];
  /** The response flag that says more remains (IAM, Route 53, S3). Absent: more remains while a continuation is set. */
  readonly truncated?: string;
  /**
   * An operation that answers at most this many items and has no next page at all (DescribeStackResources answers the
   * first 100 resources of a stack). The only reads of it that are whole are ones its input narrows to one item.
   */
  readonly capped?: number;
}

const FROM_TOKEN = [["NextToken", "NextToken"]] as const;
const FROM_NEXT_TOKEN = [["nextToken", "nextToken"]] as const;
const FROM_MARKER = [["Marker", "Marker"]] as const;
const FROM_ELB_MARKER = [["Marker", "NextMarker"]] as const;

/** Keyed `<service>:<Action>`, the services by their IAM prefix. */
export const PAGED_OPERATIONS: Readonly<Record<string, PagedOperation>> = Object.freeze({
  "accessanalyzer:ListAnalyzers": { continuation: FROM_NEXT_TOKEN },
  "logs:DescribeResourcePolicies": { continuation: FROM_NEXT_TOKEN },
  "logs:DescribeLogGroups": { continuation: FROM_NEXT_TOKEN },
  "cloudformation:DescribeChangeSet": { continuation: FROM_TOKEN },
  "cloudformation:DescribeStackEvents": { continuation: FROM_TOKEN },
  "cloudformation:DescribeStackResources": { continuation: [], capped: 100 },
  "cloudformation:DescribeStacks": { continuation: FROM_TOKEN },
  "cloudformation:ListChangeSets": { continuation: FROM_TOKEN },
  "cloudformation:ListStacks": { continuation: FROM_TOKEN },
  "cloudformation:ListStackInstances": { continuation: FROM_TOKEN },
  "cloudformation:ListStackResources": { continuation: FROM_TOKEN },
  "cloudtrail:ListTags": { continuation: FROM_TOKEN },
  "ecr:DescribeRepositories": { continuation: FROM_NEXT_TOKEN },
  "organizations:ListTagsForResource": { continuation: FROM_TOKEN },
  "cloudtrail:LookupEvents": { continuation: FROM_TOKEN },
  "cloudwatch:DescribeAlarms": { continuation: FROM_TOKEN },
  "cloudwatch:GetMetricData": { continuation: FROM_TOKEN },
  "ec2:DescribeVolumes": { continuation: FROM_TOKEN },
  "ec2:DescribeInstances": { continuation: FROM_TOKEN },
  "ec2:DescribeInternetGateways": { continuation: FROM_TOKEN },
  "ec2:DescribeNetworkAcls": { continuation: FROM_TOKEN },
  "ec2:DescribeManagedPrefixLists": { continuation: FROM_TOKEN },
  "ec2:DescribeNatGateways": { continuation: FROM_TOKEN },
  "ec2:DescribeNetworkInterfaces": { continuation: FROM_TOKEN },
  "ec2:DescribeRouteTables": { continuation: FROM_TOKEN },
  "ec2:DescribeSecurityGroups": { continuation: FROM_TOKEN },
  "ec2:DescribeSubnets": { continuation: FROM_TOKEN },
  "ec2:DescribeVpcEndpoints": { continuation: FROM_TOKEN },
  "ec2:DescribeVpcPeeringConnections": { continuation: FROM_TOKEN },
  "ec2:DescribeVpcs": { continuation: FROM_TOKEN },
  "ecr:ListImages": { continuation: FROM_NEXT_TOKEN },
  "eks:DescribeClusterVersions": { continuation: FROM_NEXT_TOKEN },
  "eks:ListAddons": { continuation: FROM_NEXT_TOKEN },
  "eks:ListClusters": { continuation: FROM_NEXT_TOKEN },
  "eks:ListNodegroups": { continuation: FROM_NEXT_TOKEN },
  "eks:ListPodIdentityAssociations": { continuation: FROM_NEXT_TOKEN },
  "elasticloadbalancing:DescribeLoadBalancers": { continuation: FROM_ELB_MARKER },
  "elasticloadbalancing:DescribeListeners": { continuation: FROM_ELB_MARKER },
  "elasticloadbalancing:DescribeRules": { continuation: FROM_ELB_MARKER },
  "elasticloadbalancing:DescribeTargetGroups": { continuation: FROM_ELB_MARKER },
  "iam:ListAttachedRolePolicies": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:ListAttachedUserPolicies": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:ListEntitiesForPolicy": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:ListGroupsForUser": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:ListMFADevices": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:ListRolePolicies": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "lambda:ListVersionsByFunction": { continuation: [["Marker", "NextMarker"]] },
  "iam:ListRoleTags": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:ListGroups": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:ListPolicies": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:ListPolicyVersions": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:ListRoles": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:ListUserPolicies": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:ListUsers": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:SimulateCustomPolicy": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "iam:SimulatePrincipalPolicy": { continuation: FROM_MARKER, truncated: "IsTruncated" },
  "organizations:ListAWSServiceAccessForOrganization": { continuation: FROM_TOKEN },
  "organizations:ListAccounts": { continuation: FROM_TOKEN },
  "organizations:ListDelegatedAdministrators": { continuation: FROM_TOKEN },
  "organizations:ListPoliciesForTarget": { continuation: FROM_TOKEN },
  "organizations:ListRoots": { continuation: FROM_TOKEN },
  "route53:ListHostedZones": { continuation: [["Marker", "NextMarker"]], truncated: "IsTruncated" },
  "route53:ListHostedZonesByName": {
    continuation: [
      ["DNSName", "NextDNSName"],
      ["HostedZoneId", "NextHostedZoneId"],
    ],
    truncated: "IsTruncated",
  },
  "route53:ListResourceRecordSets": {
    continuation: [
      ["StartRecordName", "NextRecordName"],
      ["StartRecordType", "NextRecordType"],
      ["StartRecordIdentifier", "NextRecordIdentifier"],
    ],
    truncated: "IsTruncated",
  },
  "s3:ListBuckets": { continuation: [["ContinuationToken", "ContinuationToken"]] },
  "s3:ListObjectVersions": {
    continuation: [
      ["KeyMarker", "NextKeyMarker"],
      ["VersionIdMarker", "NextVersionIdMarker"],
    ],
    truncated: "IsTruncated",
  },
  "s3:ListObjectsV2": { continuation: [["ContinuationToken", "NextContinuationToken"]], truncated: "IsTruncated" },
  "secretsmanager:ListSecrets": { continuation: FROM_TOKEN },
  "sns:ListSubscriptionsByTopic": { continuation: FROM_TOKEN },
  "sns:ListTopics": { continuation: FROM_TOKEN },
});

/** The most pages `callAllPages` reads of one listing before it refuses the listing whole. */
export const MAX_LISTING_PAGES = 100;

const ContinuationField = z.union([z.string(), z.null()]).optional();
const TruncatedFlag = z.union([z.boolean(), z.string()]).optional();

/** Continuation markers read on every paged operation's page beside the operation's own response fields. */
const CONTINUATION_MARKERS = [
  "Marker",
  "NextMarker",
  "NextKeyMarker",
  "NextVersionIdMarker",
  "NextToken",
  "ContinuationToken",
] as const;

/** The markers a page of `op` may carry: its own and the shared ones, less a request field the page only echoes. */
function markersOf(op: PagedOperation): string[] {
  const own = op.continuation.map(([, response]) => response);
  const echoed = op.continuation.map(([request]) => request).filter((request) => !own.includes(request));
  return [...new Set([...own, ...CONTINUATION_MARKERS])].filter((m) => !echoed.includes(m));
}

/**
 * The one rule for a page of a paged operation, used by `callAllPages` and by the door on every answer it parses, so a
 * reader with its own loop or a first-page read is held to it too. A page is complete only when its truncation flag is
 * false (on an operation with no flag: absent) and it carries no continuation marker. A page that says more remains
 * continues by the operation's own response fields. Anything else is an incomplete read, refused as MalformedPage.
 * Returns the next request's continuation, or null after the last page.
 */
export function pageContinuation(
  service: string,
  action: string,
  page: Readonly<Record<string, unknown>>,
): Record<string, string> | null {
  const key = `${service}:${action}`;
  const op = Object.hasOwn(PAGED_OPERATIONS, key) ? PAGED_OPERATIONS[key] : undefined;
  if (op === undefined || op.continuation.length === 0) {
    throw new AwsCallError(service, action, "NotPaged", null, "this operation has no next page to read");
  }
  const malformed = (why: string) => new AwsCallError(service, action, "MalformedPage", null, why);
  const own = op.continuation.map(([, response]) => response);
  const present = markersOf(op).filter((m) => page[m] !== undefined && page[m] !== null);
  const given = op.continuation.filter(([, response]) => typeof page[response] === "string" && page[response] !== "");
  const next = () => Object.fromEntries(given.map(([request, response]) => [request, page[response] as string]));
  const flag = page[op.truncated ?? "IsTruncated"];
  if (op.truncated === undefined && flag === undefined) {
    if (present.some((m) => !own.includes(m)))
      throw malformed("the page names a continuation this listing does not use");
    return given.length === 0 ? null : next();
  }
  if (flag === true || flag === "true") {
    if (given.length === 0) throw malformed("the page says more remains and not where");
    return next();
  }
  if (flag === false || flag === "false") {
    if (present.length > 0) throw malformed("the page says it is the last and names where to go on");
    return null;
  }
  throw malformed("the page does not say whether more remains");
}

/**
 * Every page of a paged operation, in order: the first with `input`, each next with the continuation the page before it
 * gave. `output` is the caller's schema for one page; the continuation fields are read beside it, so a schema that does
 * not name them still pages. Each page is held to `pageContinuation`. A listing that never ends (a continuation seen
 * before), or runs past `maxPages`, is refused whole as an AwsCallError, never returned cut short; any page's error fails
 * the listing.
 * An optional observer sees parsed pages even if a later page fails.
 */
export async function callAllPages<T extends object>(
  aws: AwsCaller,
  service: AwsService,
  action: string,
  input: Readonly<Record<string, unknown>>,
  output: ZodType<T>,
  opts: AwsCallOptions & { maxPages?: number; onPage?: (page: T) => void } = {},
): Promise<T[]> {
  const op = PAGED_OPERATIONS[`${service}:${action}`];
  if (op === undefined || op.continuation.length === 0) {
    throw new AwsCallError(service, action, "NotPaged", null, "this operation has no next page to read");
  }
  const { maxPages = MAX_LISTING_PAGES, onPage, ...callOpts } = opts;
  const fields: Record<string, z.ZodTypeAny> = {};
  for (const marker of markersOf(op)) fields[marker] = ContinuationField;
  fields[op.truncated ?? "IsTruncated"] = TruncatedFlag;
  const widened = z.intersection(output, z.object(fields));
  const pages: T[] = [];
  const seen = new Set<string>();
  let next: Record<string, string> = {};
  for (;;) {
    if (pages.length >= maxPages) {
      throw new AwsCallError(service, action, "PageLimit", null, `the listing runs past ${maxPages} pages`);
    }
    const page = (await aws.call(service, action, { ...input, ...next }, widened, callOpts)) as T &
      Record<string, unknown>;
    pages.push(page);
    onPage?.(page);
    const after = pageContinuation(service, action, page);
    if (after === null) return pages;
    const key = JSON.stringify(Object.entries(after));
    if (seen.has(key)) throw new AwsCallError(service, action, "PageLoop", null, "the listing repeats a continuation");
    seen.add(key);
    next = after;
  }
}

/**
 * Every page of a paged operation, joined: the first page, with its list `key` holding the items of every page in
 * order. For the caller that wants "the whole listing" as one answer in the shape of one page.
 */
export async function callAllListed<T extends object, K extends keyof T>(
  aws: AwsCaller,
  service: AwsService,
  action: string,
  input: Readonly<Record<string, unknown>>,
  output: ZodType<T>,
  key: K,
  opts: AwsCallOptions & { maxPages?: number } = {},
): Promise<T> {
  const pages = await callAllPages(aws, service, action, input, output, opts);
  const first = pages[0] as T;
  const items = pages.flatMap((p) => (p[key] as unknown as readonly unknown[] | undefined) ?? []);
  return { ...first, [key]: items };
}

/**
 * The policy types AWS names in an access-denied message as `with an explicit deny in a <type>`
 * (https://docs.aws.amazon.com/IAM/latest/UserGuide/troubleshoot_access-denied.html).
 */
export const DENYING_POLICY_TYPES = [
  "service control policy",
  "resource control policy",
  "VPC endpoint policy",
  "permissions boundary",
  "session policy",
  "resource-based policy",
  "identity-based policy",
  "role trust policy",
] as const;
export type DenyingPolicyType = (typeof DENYING_POLICY_TYPES)[number];

const EXPLICIT_DENY = new RegExp(
  `with an explicit deny in (?:a|an|the) (${DENYING_POLICY_TYPES.join("|")})(?:[:\\s]|$)`,
);

/** The policy type an access-denied message names as its explicit deny, or null when it names none. */
export function explicitDenyIn(message: unknown): DenyingPolicyType | null {
  if (typeof message !== "string") return null;
  const m = EXPLICIT_DENY.exec(message.slice(0, 4096));
  return (m?.[1] as DenyingPolicyType | undefined) ?? null;
}

/**
 * What an access-denied message says about WHICH call was refused and WHERE no policy allowed it: `is not authorized to
 * perform: <service>:<Action> ... because no <policy type> allows ...`. Only the action name and the policy type are
 * kept, each from a closed shape, never the principal or the resource the message also names. The action is not always
 * the one the caller made: a service that checks a second permission on the caller's behalf (a firewall read asks the
 * load balancer service or the user pool service) names that one.
 */
const NOT_AUTHORIZED = /is not authorized to perform: ([a-z0-9-]{1,40}:[A-Za-z0-9*]{1,128})(?![A-Za-z0-9*:])/;
const NO_POLICY_ALLOWS = new RegExp(`because no (${DENYING_POLICY_TYPES.join("|")}) allows`);

export interface Refusal {
  readonly action: string;
  /** The policy type that allowed nothing, when the message says; "resource-based policy" is a service's own refusal. */
  readonly noAllowIn: DenyingPolicyType | null;
}

export function refusalIn(message: unknown): Refusal | null {
  if (typeof message !== "string") return null;
  const head = message.slice(0, 4096);
  const action = NOT_AUTHORIZED.exec(head)?.[1];
  if (action === undefined) return null;
  const noAllowIn = (NO_POLICY_ALLOWS.exec(head)?.[1] as DenyingPolicyType | undefined) ?? null;
  return { action, noAllowIn };
}

// S3's code from CloudFormation's TemplateURL fetch failure ("... Error: NoSuchKey"); never the message.
const S3_FETCH =
  /^S3 (?:(object does not exist)\b(?:[\s\S]*?\bError: ([A-Z][A-Za-z]{1,63})\b)?|error: (Access Denied)\b)/;

export function s3FetchErrorIn(message: unknown): string | null {
  if (typeof message !== "string") return null;
  const m = S3_FETCH.exec(message.slice(0, 4096));
  if (m === null) return null;
  if (m[3] !== undefined) return "AccessDenied";
  return m[2] ?? "NoSuchKey";
}

/** Only the two exact CloudFormation responses for the requested name or ARN establish absence. */
export function missingStackMessage(message: unknown, stack: string): boolean {
  return message === `Stack with id ${stack} does not exist` || message === `Stack [${stack}] does not exist`;
}

// ---------------------------------------------------------------------------------------------------------------
// Retrying what AWS asked us to try again.
//
// One burst of reads is enough for CloudFormation to answer Throttling, and a step that read its stack one logical id at
// a time was refused whole by one such answer. The door retries, in this one place, so every caller (the paging
// helpers, the setup reads, the responder's reads) gets it. It retries only what is safe to ask twice: a read, or a
// write that carries the token AWS uses to recognise a repeat. Anything else that throttles or fails is thrown at once,
// unchanged, because a write that may have landed must not be sent again by a loop nobody is watching.

export const AWS_RETRY = Object.freeze({ baseMs: 200, capMs: 5000, maxAttempts: 8, budgetMs: 30_000 });

const THROTTLE_CODES: ReadonlySet<string> = new Set([
  "Throttling",
  "ThrottlingException",
  "RequestLimitExceeded",
  "TooManyRequestsException",
  "RequestThrottled",
  "RequestThrottledException",
  "ProvisionedThroughputExceededException",
]);
// The codes the door gives its own failures: the deadline it set, and the transport's.
const TRANSIENT_CODES: ReadonlySet<string> = new Set([
  "Timeout",
  "TimeoutError",
  "RequestTimeout",
  "RequestTimeoutException",
  "NetworkingError",
  "ECONNRESET",
  "ETIMEDOUT",
  "EPIPE",
  "ECONNREFUSED",
  "EAI_AGAIN",
  "ENETUNREACH",
  "EHOSTUNREACH",
  "UND_ERR_SOCKET",
  "UND_ERR_CONNECT_TIMEOUT",
]);

const READ_VERB = /^(Describe|List|Get|Head|Lookup|Simulate|Search|BatchGet)[A-Z]/;

// Writes that CloudFormation recognises a repeat of by the token the call carries: the same token is the same request.
const IDEMPOTENT_BY_TOKEN: Readonly<Record<string, string>> = Object.freeze({
  "cloudformation:CreateChangeSet": "ClientToken",
  "cloudformation:ExecuteChangeSet": "ClientRequestToken",
  "cloudformation:CreateStack": "ClientRequestToken",
  "cloudformation:UpdateStack": "ClientRequestToken",
  "cloudformation:DeleteStack": "ClientRequestToken",
});

/** Whether AWS answered with one of the throttling codes: the request was refused before it was acted on. */
export function isThrottleCode(code: string): boolean {
  return THROTTLE_CODES.has(code);
}

/** Whether the call may be sent again after a throttle or a transient failure without doing anything twice. */
export function mayRetry(service: string, action: string, input: Readonly<Record<string, unknown>>): boolean {
  if (READ_VERB.test(action)) return true;
  const field = IDEMPOTENT_BY_TOKEN[`${service}:${action}`];
  if (field === undefined) return false;
  const token = input[field];
  return typeof token === "string" && token !== "";
}

export function isTransient(code: string, httpStatus: number | null): boolean {
  return (
    THROTTLE_CODES.has(code) ||
    TRANSIENT_CODES.has(code) ||
    httpStatus === 429 ||
    httpStatus === 503 ||
    (httpStatus !== null && httpStatus >= 500 && httpStatus <= 599)
  );
}

/** How long AWS asked us to wait, in ms, from the Retry-After header or the SDK's own hint; null when it did not. */
function retryAfterMs(e: unknown, now: number): number | null {
  if (typeof e !== "object" || e === null) return null;
  const err = e as {
    $response?: { headers?: Record<string, unknown> };
    $retryAfterHint?: unknown;
  };
  const header = err.$response?.headers?.["retry-after"];
  if (typeof header === "string" && header.trim() !== "") {
    const seconds = Number(header);
    if (Number.isFinite(seconds) && seconds >= 0) return Math.round(seconds * 1000);
    const at = Date.parse(header);
    if (Number.isFinite(at)) return Math.max(0, at - now);
  }
  const hint = err.$retryAfterHint;
  if (hint instanceof Date && Number.isFinite(hint.getTime())) return Math.max(0, hint.getTime() - now);
  return null;
}

// What AWS asked each failure to wait, kept beside the error so the error itself carries no more than its code.
const retryHints = new WeakMap<AwsCallError, number>();

const refusalOf = (e: AwsCallError): Refusal | null =>
  e.deniedAction === null ? null : { action: e.deniedAction, noAllowIn: e.noAllowIn };

/** "failed with Throttling", and after how many tries when the door tried more than once. For a step's sentence. */
export function failedWith(e: AwsCallError): string {
  return `failed with ${e.code}${e.tried}`;
}

export class AwsCallError extends Error {
  #providerMessage: string | null;
  readonly service: string;
  readonly action: string;
  readonly code: string;
  readonly httpStatus: number | null;
  // What the caller can say about this failure beyond its code — the SDK package that did not load, most of all.
  readonly detail: string | null;
  // The policy type AWS's message named as an explicit deny; only that type is kept, never the message.
  readonly deniedBy: DenyingPolicyType | null;
  // The action AWS says it refused, and the policy type it says allowed nothing: what separates a grant this session
  // lacks ("identity-based policy") from a service refusing the account whatever its roles hold ("resource-based
  // policy", as Organizations does to a member account).
  readonly deniedAction: string | null;
  readonly noAllowIn: DenyingPolicyType | null;
  /** How many times the door sent the call (1 unless it retried), and how long it spent doing so. */
  readonly attempts: number;
  readonly elapsedMs: number;

  constructor(
    service: string,
    action: string,
    code: string,
    httpStatus: number | null,
    detail?: string,
    deniedBy: DenyingPolicyType | null = null,
    refusal: Refusal | null = null,
    tries: { attempts: number; elapsedMs: number } = { attempts: 1, elapsedMs: 0 },
    providerMessage: string | null = null,
  ) {
    const status = httpStatus === null ? "" : ` (HTTP ${httpStatus})`;
    const tried = triesSentence(tries.attempts, tries.elapsedMs);
    super(`${service}:${action} failed: ${code}${status}${tried}${detail === undefined ? "" : `: ${detail}`}`);
    this.name = "AwsCallError";
    this.#providerMessage = providerMessage;
    this.service = service;
    this.action = action;
    this.code = code;
    this.httpStatus = httpStatus;
    this.detail = detail ?? null;
    this.deniedBy = deniedBy;
    this.deniedAction = refusal?.action ?? null;
    this.noAllowIn = refusal?.noAllowIn ?? null;
    this.attempts = tries.attempts;
    this.elapsedMs = tries.elapsedMs;
  }

  /** Explicit display only. Kept out of Error.message, object spreads and JSON. */
  get providerMessage(): string | null {
    return this.#providerMessage;
  }

  /** " after 8 tries over 30 s" for a call the door sent more than once; empty for one it sent once. */
  get tried(): string {
    return triesSentence(this.attempts, this.elapsedMs);
  }
}

function triesSentence(attempts: number, elapsedMs: number): string {
  return attempts > 1 ? ` after ${attempts} tries over ${Math.max(1, Math.round(elapsedMs / 1000))} s` : "";
}

export type SdkLoader = (pkg: string) => Promise<unknown>;

const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const ACTION = /^[A-Z][A-Za-z0-9]{1,127}$/;
const ERROR_CODE = /^[A-Za-z0-9_.-]{1,64}$/;

interface SdkCommand {
  middlewareStack?: {
    add(
      middleware: (next: (args: unknown) => Promise<unknown>) => (args: unknown) => Promise<unknown>,
      options: { step: "deserialize"; priority: "low"; name: string },
    ): void;
  };
}

interface SdkClient {
  readonly config?: { readonly systemClockOffset?: number };
  send(command: unknown, options?: { abortSignal?: AbortSignal }): Promise<unknown>;
}
type Constructor<T> = new (arg: unknown) => T;

function runtimeLoader(pkg: string): Promise<unknown> {
  return import(pkg);
}

function errorCode(e: unknown): { code: string; httpStatus: number | null } {
  if (typeof e !== "object" || e === null) return { code: "Error", httpStatus: null };
  const err = e as {
    name?: unknown;
    code?: unknown;
    $metadata?: { httpStatusCode?: unknown };
  };
  let code = typeof err.name === "string" && ERROR_CODE.test(err.name) ? err.name : "Error";
  // A socket that was reset or timed out is an Error whose `code` says which; keep that, and only that.
  if (code === "Error" && typeof err.code === "string" && TRANSIENT_CODES.has(err.code)) code = err.code;
  const status = err.$metadata?.httpStatusCode;
  return { code, httpStatus: typeof status === "number" && Number.isInteger(status) ? status : null };
}

function withoutMetadata(raw: unknown): unknown {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return raw;
  return Object.fromEntries(Object.entries(raw).filter(([key]) => key !== "$metadata"));
}

/** The SDK signs with this resolved identity for the lifetime of a setup invocation. */
export type CredentialSnapshot = Readonly<{
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}>;

/**
 * The snapshot as one SDK client may hold it: a fresh, plain, extensible copy, never the snapshot itself. The SDK
 * writes onto the credential object it is given (its `$source` attribution tag, @aws-sdk/core setCredentialFeature):
 * on a frozen object that write throws a TypeError before any request is sent, and on a shared one it would let one
 * client change what Warden and every other client hold. So each client gets its own copy, and the snapshot stays
 * immutable for Warden's own code.
 */
export function sdkCredentials(snapshot: CredentialSnapshot): {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
} {
  return {
    accessKeyId: snapshot.accessKeyId,
    secretAccessKey: snapshot.secretAccessKey,
    ...(snapshot.sessionToken === undefined ? {} : { sessionToken: snapshot.sessionToken }),
  };
}

export function runtimeAwsCaller(opts: {
  region: string;
  allow: readonly AwsActionPair[];
  loader?: SdkLoader;
  credentials?: CredentialSnapshot | undefined;
  // What every call on this caller gets when it does not ask for its own.
  timeoutMs?: number;
  retryRead?: <T>(read: () => Promise<T>) => Promise<T>;
  // The clock, the wait and the dice of the retry, so a test can watch them. Real ones by default.
  sleep?: (ms: number) => Promise<void>;
  now?: () => number;
  random?: () => number;
}): AwsCaller {
  if (!REGION.test(opts.region)) throw new Error("an AWS caller needs an AWS region");
  const allowed = new Set(opts.allow.map(([service, action]) => `${service}:${action}`));
  const loader = opts.loader ?? runtimeLoader;
  const clients = new Map<string, SdkClient>();
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const now = opts.now ?? Date.now;
  const random = opts.random ?? Math.random;

  return {
    async call<T>(
      service: AwsService,
      action: string,
      input: Readonly<Record<string, unknown>>,
      output: ZodType<T>,
      callOpts: AwsCallOptions = {},
    ): Promise<T> {
      const pair = `${String(service)}:${String(action)}`;
      if (!Object.hasOwn(AWS_SDK_CLIENTS, service) || !ACTION.test(action) || !allowed.has(pair)) {
        throw new AwsCallError(String(service).slice(0, 64), String(action).slice(0, 128), "ActionNotAllowed", null);
      }
      if (service === "cloudformation" && (action === "CreateChangeSet" || action === "UpdateStack")) {
        requireApprovedStackTags(
          action === "UpdateStack" ? "UPDATE" : input.ChangeSetType,
          Object.hasOwn(input, "Tags"),
        );
      }
      const startsOperation =
        service === "cloudformation" &&
        (action === "ExecuteChangeSet" || action === "DeleteStack" || action === "ContinueUpdateRollback");
      const region = callOpts.region ?? opts.region;
      if (!REGION.test(region)) throw new AwsCallError(service, action, "InvalidRegion", null);
      // A publish's subject is checked before anything is built: a number, an object or nothing is no subject.
      const snsPublish = service === "sns" && action === "Publish";
      if (snsPublish && !isWardenSubject(input.Subject))
        throw new AwsCallError(service, action, "InvalidSubject", null, "an SNS publish needs its own subject");
      const timeoutMs = callOpts.timeoutMs ?? opts.timeoutMs ?? AWS_CALL_TIMEOUT_MS;
      const spec = AWS_SDK_CLIENTS[service];

      let loaded: unknown;
      try {
        loaded = await loader(spec.pkg);
      } catch {
        throw new AwsCallError(service, action, "SdkUnavailable", null, `${spec.pkg} did not load`);
      }
      const exports = typeof loaded === "object" && loaded !== null ? (loaded as Record<string, unknown>) : {};
      const ClientClass = exports[spec.client];
      const CommandClass = exports[`${action}Command`];
      if (typeof ClientClass !== "function" || typeof CommandClass !== "function") {
        throw new AwsCallError(service, action, "SdkUnavailable", null, `${spec.pkg} has no ${action}Command`);
      }
      const windowHostingRead =
        callOpts.windowHostingEvidence === true &&
        service === "cloudformation" &&
        action === "DescribeStacks" &&
        input.StackName === STACK_NAMES.base;
      const guarded = !windowHostingRead && service === "cloudformation" && windowContext.getStore() !== undefined;
      const retryRead =
        !guarded && callOpts.singleAttempt !== true && mayRetry(service, action, {}) ? opts.retryRead : undefined;
      const reservation =
        service === "iam" && ["TagRole", "UntagRole", "AttachRolePolicy", "DetachRolePolicy"].includes(action)
          ? iamReservation.getStore()
          : undefined;
      const singleSend =
        guarded || reservation !== undefined || callOpts.singleAttempt === true || retryRead !== undefined;
      const clientKey = `${service}@${region}${singleSend ? ":once" : ""}`;
      let client = clients.get(clientKey);
      let warm = client !== undefined;
      if (client === undefined) {
        client = new (ClientClass as Constructor<SdkClient>)({
          region,
          ...(singleSend ? { maxAttempts: 1 } : {}),
          ...(opts.credentials === undefined ? {} : { credentials: sdkCredentials(opts.credentials) }),
        });
        clients.set(clientKey, client);
      }

      const attempt = async (): Promise<T> => {
        const controller = new AbortController();
        let timer: ReturnType<typeof setTimeout> | undefined;
        let raw: unknown;
        try {
          const request =
            snsPublish && typeof input.Subject === "string"
              ? { ...input, Subject: pagerSubject(input.Subject) }
              : input;
          const command = new (CommandClass as Constructor<SdkCommand>)(request);
          // From here this caller can tell a request that was refused before the wire from one that left.
          const departure =
            guarded && !CFN_GUARDED_READS.has(action) && command.middlewareStack
              ? stackDepartureContext.getStore()
              : undefined;
          departure?.track();
          const budget =
            service === "cloudformation" && (action === "CreateChangeSet" || action === "ExecuteChangeSet")
              ? heldDispatchCheck.getStore()
              : undefined;
          const check = budget
            ? () => {
                budget();
                callOpts.beforeSend?.();
              }
            : callOpts.beforeSend;
          if (check) {
            check();
            command.middlewareStack?.add(
              (next) => (args) => {
                check();
                return next(args);
              },
              { step: "deserialize", priority: "low", name: "checkRemovalDeadline" },
            );
          }
          // SDK preparation and transport are bounded. The admission and reservation reads
          // each have their own deadline, so restart the wire budget after those checks.
          let expire: () => void;
          const timedOut = new Promise<never>((_, reject) => {
            expire = () => {
              controller.abort();
              reject(new AwsCallError(service, action, "Timeout", null, `no answer in ${timeoutMs} ms`));
            };
          });
          const arm = () => {
            if (controller.signal.aborted) throw new AwsCallError(service, action, "Timeout", null);
            timer = setTimeout(expire, timeoutMs);
          };
          const admission =
            service === "cloudformation" && ["CreateChangeSet", "ExecuteChangeSet"].includes(action)
              ? freshRoleAdmission.getStore()
              : undefined;
          if (admission) {
            if (!command.middlewareStack) throw new AwsCallError(service, action, "AdmissionFenceUnavailable", null);
            command.middlewareStack.add(
              (next) => async (args) => {
                clearTimeout(timer);
                await admission();
                arm();
                return next(args);
              },
              { step: "deserialize", priority: "low", name: "verifyFreshRoleAdmission" },
            );
          }
          if (reservation) {
            await reservation();
            if (reservation.signed && !command.middlewareStack)
              throw new AwsCallError(service, action, "SignedRequestUnavailable", null);
            command.middlewareStack?.add(
              (next) => async (args) => {
                clearTimeout(timer);
                if (reservation.signed) {
                  const request = (args as { request?: SignedIamRequest & { headers?: Record<string, unknown> } })
                    .request;
                  await reservation.signed(request?.headers?.["x-amz-date"], request);
                } else {
                  await reservation();
                }
                arm();
                return next(args);
              },
              {
                step: "deserialize",
                priority: "low",
                name: "verifyIamReservation",
              },
            );
          }
          const responseDate =
            callOpts.responseDate ??
            (service === "s3" && callOpts.singleAttempt === true ? callOpts.s3ResponseDate : undefined);
          if (responseDate) {
            command.middlewareStack?.add(
              (next) => async (args) => {
                const result = await next(args);
                const response = (result as { response?: { headers?: Record<string, unknown> } }).response;
                responseDate(response?.headers?.date);
                return result;
              },
              {
                step: "deserialize",
                priority: "low",
                name: "readServerDate",
              },
            );
          }
          // Added last, so it runs after every other check, next to the transport.
          if (departure)
            command.middlewareStack?.add(
              (next) => (args) => {
                const { request } = args as { request?: SignedIamRequest };
                departure.leave(request?.headers?.["x-amz-date"]);
                return next(args);
              },
              { step: "deserialize", priority: "low", name: "recordStackDeparture" },
            );
          callOpts.onSend?.(client.config?.systemClockOffset ?? 0);
          arm();
          // Only a connection already open times the network. Setup's budgets follow what its own reads take.
          const timed = warm && measuresNetwork(pair);
          const sent = performance.now();
          raw = await Promise.race([client.send(command, { abortSignal: controller.signal }), timedOut]);
          warm = true;
          if (timed) recordRoundTrip(performance.now() - sent);
        } catch (e) {
          if (e instanceof AwsCallError) throw e;
          const { code, httpStatus } = errorCode(e);
          const message = (e as { message?: unknown } | null)?.message;
          const deniedBy = explicitDenyIn(message);
          const s3 = service === "cloudformation" ? s3FetchErrorIn(message) : null;
          const absent =
            service === "cloudformation" &&
            (action === "DescribeStacks" || action === "DescribeStackEvents" || action === "DescribeStackResources") &&
            code === "ValidationError" &&
            httpStatus === 400 &&
            typeof input.StackName === "string" &&
            missingStackMessage(message, input.StackName);
          const absentResource =
            service === "cloudformation" &&
            action === "DescribeStackResources" &&
            code === "ValidationError" &&
            httpStatus === 400 &&
            typeof input.StackName === "string" &&
            typeof input.LogicalResourceId === "string" &&
            (message === `Resource ${input.LogicalResourceId} does not exist for stack ${input.StackName}` ||
              (() => {
                const name =
                  /^arn:[a-z0-9-]+:cloudformation:[a-z0-9-]+:[0-9]{12}:stack\/([A-Za-z0-9-]+)\/[0-9a-f-]{36}$/.exec(
                    input.StackName,
                  )?.[1];
                return (
                  name !== undefined &&
                  message === `Resource ${input.LogicalResourceId} does not exist for stack ${name}`
                );
              })());
          const detail = absent
            ? "Stack does not exist"
            : absentResource
              ? "Stack resource does not exist"
              : s3 === null
                ? undefined
                : `S3 answered ${s3}`;
          const sdkAttempts = (e as { $metadata?: { attempts?: unknown } } | null)?.$metadata?.attempts;
          const tries =
            startsOperation && typeof sdkAttempts === "number" && sdkAttempts > 1
              ? { attempts: sdkAttempts, elapsedMs: 0 }
              : undefined;
          const failed = new AwsCallError(
            service,
            action,
            code,
            httpStatus,
            detail,
            deniedBy,
            refusalIn(message),
            tries,
            httpStatus !== null && typeof message === "string" ? message : null,
          );
          const asked = retryAfterMs(e, now());
          if (asked !== null) retryHints.set(failed, asked);
          throw failed;
        } finally {
          clearTimeout(timer);
        }

        const body = withoutMetadata(raw);
        // A page that contradicts itself is an incomplete read for every reader, however it pages.
        const paged = Object.hasOwn(PAGED_OPERATIONS, pair) ? PAGED_OPERATIONS[pair] : undefined;
        if (paged !== undefined && paged.continuation.length > 0) {
          pageContinuation(
            service,
            action,
            typeof body === "object" && body !== null ? (body as Record<string, unknown>) : {},
          );
        }
        const parsed = output.safeParse(body);
        if (!parsed.success) {
          const paths = [...new Set(parsed.error.issues.map((i) => i.path.map(String).join(".") || "<root>"))];
          throw new AwsCallError(
            service,
            action,
            "InvalidResponse",
            null,
            `unexpected shape at ${paths.slice(0, 5).join(", ")}`,
          );
        }
        return parsed.data;
      };

      if (retryRead) return retryRead(attempt);
      const retryable = callOpts.singleAttempt !== true && mayRetry(service, action, input);
      const began = now();
      for (let attempts = 1; ; attempts += 1) {
        try {
          if (!guarded) return await attempt();
          const dispatch = () =>
            dispatchCloudFormation(
              attempt,
              (error) =>
                error instanceof AwsCallError &&
                error.service === service &&
                error.action === action &&
                error.attempts === 1 &&
                error.httpStatus === 403,
              retryable && attempts === 1,
              callOpts.beforeSend,
            );
          if (serialStackRequest.getStore() === undefined) return await dispatch();
          const request = CFN_GUARDED_READS.has(action) ? null : serialStackRequestBytes(region, action, input);
          return await serialStackRequest.run(request, dispatch);
        } catch (e) {
          if ((guarded && !CFN_GUARDED_READS.has(action)) || !(e instanceof AwsCallError) || !retryable) throw e;
          if (!isTransient(e.code, e.httpStatus)) {
            if (attempts === 1 || !startsOperation) throw e;
            // A later denial does not prove an earlier timed-out operation failed.
            throw new AwsCallError(
              e.service,
              e.action,
              e.code,
              e.httpStatus,
              e.detail ?? undefined,
              e.deniedBy,
              refusalOf(e),
              { attempts, elapsedMs: now() - began },
              e.providerMessage,
            );
          }
          const elapsedMs = now() - began;
          const window = Math.min(AWS_RETRY.capMs, AWS_RETRY.baseMs * 2 ** (attempts - 1));
          const hinted = retryHints.get(e);
          const wait = Math.max(Math.floor(random() * window), Math.min(hinted ?? 0, AWS_RETRY.budgetMs));
          if (attempts >= AWS_RETRY.maxAttempts || elapsedMs + wait > AWS_RETRY.budgetMs) {
            throw new AwsCallError(
              e.service,
              e.action,
              e.code,
              e.httpStatus,
              e.detail ?? undefined,
              e.deniedBy,
              refusalOf(e),
              {
                attempts,
                elapsedMs,
              },
              e.providerMessage,
            );
          }
          await sleep(wait);
        }
      }
    },
  };
}

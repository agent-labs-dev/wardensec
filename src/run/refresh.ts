import type { Clock } from "../aws/ratelimit.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import type { EvidenceRecord } from "../model/evidence.js";
import type { Eid } from "../model/primitives.js";
import type { CollectorId } from "../model/receipt.js";

// The tick's change-driven refresh: a write event names its resource, so the tick describes that resource alone instead
// of re-listing the account.

export type RefreshApi =
  | "iam:GetRole"
  | "iam:GetUser"
  | "iam:GetPolicy"
  | "iam:GetInstanceProfile"
  | "s3:GetBucketPolicy"
  | "s3:GetAccountPublicAccessBlock"
  | "ec2:DescribeSecurityGroups"
  | "ec2:DescribeInstances"
  | "kms:DescribeKey"
  | "lambda:GetPolicy"
  | "lambda:GetRuntimeManagementConfig"
  | "lambda:ListFunctionUrlConfigs"
  | "secretsmanager:DescribeSecret"
  | "eks:DescribeCluster"
  | "cloudtrail:GetTrailStatus"
  | "rds:DescribeDBInstances";

interface Rule {
  collector: CollectorId;
  api: RefreshApi;
  // The requestParameters key that names the resource; "account" when the resource is the account itself.
  param: string | ((request: Record<string, unknown>) => unknown);
  id: RegExp;
  // IAM is global: one target per account, whatever region the call landed in.
  global?: true;
}

const IAM_NAME = /^[\w+=,.@-]{1,64}$/;
const ARN_PARTITION = "arn:aws(?:-[a-z]+)*";
const POLICY_ARN = new RegExp(`^${ARN_PARTITION}:iam::\\d{12}:policy/[\\w+=,.@/-]{1,512}$`);
const BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
const SG = /^sg-[0-9a-f]{8,17}$/;
const INSTANCE = /^i-[0-9a-f]{8,17}$/;
const KMS_KEY = new RegExp(
  `^(?:${ARN_PARTITION}:kms:[a-z0-9-]{1,32}:\\d{12}:key/)?(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32})$`,
);
const LAMBDA = new RegExp(`^(?:${ARN_PARTITION}:lambda:[a-z0-9-]{1,32}:\\d{12}:function:)?[A-Za-z0-9_-]{1,64}$`);
const SECRET = new RegExp(
  `^(?:${ARN_PARTITION}:secretsmanager:[a-z0-9-]{1,32}:\\d{12}:secret:)?[A-Za-z0-9/_+=.@-]{1,512}$`,
);
const EKS_CLUSTER = /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/;
const TRAIL = new RegExp(`^(?:${ARN_PARTITION}:cloudtrail:[a-z0-9-]{1,32}:\\d{12}:trail/)?[A-Za-z0-9._-]{3,128}$`);
const DB_INSTANCE = /^[A-Za-z][A-Za-z0-9-]{0,62}$/;

const ACCOUNT_PARAM = "account";

const rules = (source: string, names: readonly string[], rule: Rule): [string, Rule][] =>
  names.map((n) => [`${source} ${n}`, rule]);

export const REFRESH_TABLE: ReadonlyMap<string, Rule> = new Map<string, Rule>([
  ...rules(
    "iam.amazonaws.com",
    [
      "CreateRole",
      "AttachRolePolicy",
      "DetachRolePolicy",
      "PutRolePolicy",
      "DeleteRolePolicy",
      "UpdateAssumeRolePolicy",
      "PutRolePermissionsBoundary",
      "DeleteRolePermissionsBoundary",
    ],
    { collector: "iam", api: "iam:GetRole", param: "roleName", id: IAM_NAME, global: true },
  ),
  ...rules(
    "iam.amazonaws.com",
    [
      "CreateUser",
      "AttachUserPolicy",
      "DetachUserPolicy",
      "PutUserPolicy",
      "DeleteUserPolicy",
      "CreateAccessKey",
      "UpdateAccessKey",
      "CreateLoginProfile",
      "UpdateLoginProfile",
    ],
    { collector: "iam", api: "iam:GetUser", param: "userName", id: IAM_NAME, global: true },
  ),
  ...rules("iam.amazonaws.com", ["CreateInstanceProfile", "AddRoleToInstanceProfile"], {
    collector: "iam",
    api: "iam:GetInstanceProfile",
    param: "instanceProfileName",
    id: IAM_NAME,
    global: true,
  }),
  ...rules("iam.amazonaws.com", ["CreatePolicyVersion", "SetDefaultPolicyVersion"], {
    collector: "iam",
    api: "iam:GetPolicy",
    param: "policyArn",
    id: POLICY_ARN,
    global: true,
  }),
  ...rules(
    "s3.amazonaws.com",
    [
      "PutBucketPolicy",
      "DeleteBucketPolicy",
      "PutBucketAcl",
      "PutBucketPublicAccessBlock",
      "DeleteBucketPublicAccessBlock",
    ],
    { collector: "s3", api: "s3:GetBucketPolicy", param: "bucketName", id: BUCKET },
  ),
  // The account's own block: the write names no resource but the account it landed in, and one read answers for every
  // region.
  ...rules("s3.amazonaws.com", ["PutAccountPublicAccessBlock", "DeleteAccountPublicAccessBlock"], {
    collector: "s3",
    api: "s3:GetAccountPublicAccessBlock",
    param: ACCOUNT_PARAM,
    id: /^\d{12}$/,
    global: true,
  }),
  ...rules(
    "ec2.amazonaws.com",
    [
      "AuthorizeSecurityGroupIngress",
      "AuthorizeSecurityGroupEgress",
      "RevokeSecurityGroupIngress",
      "RevokeSecurityGroupEgress",
    ],
    { collector: "ec2", api: "ec2:DescribeSecurityGroups", param: "groupId", id: SG },
  ),
  ...rules("ec2.amazonaws.com", ["ModifySecurityGroupRules"], {
    collector: "ec2",
    api: "ec2:DescribeSecurityGroups",
    param: (params) => {
      // EC2 Query wraps the id. Older events can carry the flat parameter.
      const request = params.ModifySecurityGroupRulesRequest;
      return request && typeof request === "object" && "GroupId" in request ? request.GroupId : params.groupId;
    },
    id: SG,
  }),
  ...rules("ec2.amazonaws.com", ["ModifyInstanceAttribute", "ModifyInstanceMetadataOptions"], {
    collector: "ec2",
    api: "ec2:DescribeInstances",
    param: "instanceId",
    id: INSTANCE,
  }),
  ...rules(
    "kms.amazonaws.com",
    ["PutKeyPolicy", "ScheduleKeyDeletion", "DisableKey", "DisableKeyRotation", "CreateGrant"],
    { collector: "kms", api: "kms:DescribeKey", param: "keyId", id: KMS_KEY },
  ),
  ...rules("lambda.amazonaws.com", ["AddPermission20150331v2"], {
    collector: "lambda",
    api: "lambda:GetPolicy",
    param: "functionName",
    id: LAMBDA,
  }),
  ...rules("lambda.amazonaws.com", ["UpdateFunctionConfiguration20150331v2"], {
    collector: "lambda",
    api: "lambda:GetRuntimeManagementConfig",
    param: "functionName",
    id: LAMBDA,
  }),
  ...rules("lambda.amazonaws.com", ["CreateFunctionUrlConfig20211031", "UpdateFunctionUrlConfig20211031"], {
    collector: "lambda",
    api: "lambda:ListFunctionUrlConfigs",
    param: "functionName",
    id: LAMBDA,
  }),
  ...rules("secretsmanager.amazonaws.com", ["PutResourcePolicy", "DeleteResourcePolicy"], {
    collector: "secretsmanager",
    api: "secretsmanager:DescribeSecret",
    param: "secretId",
    id: SECRET,
  }),
  ...rules("eks.amazonaws.com", ["UpdateClusterConfig"], {
    collector: "eks",
    api: "eks:DescribeCluster",
    param: "name",
    id: EKS_CLUSTER,
  }),
  ...rules("eks.amazonaws.com", ["CreateAccessEntry", "AssociateAccessPolicy", "DeleteAccessEntry"], {
    collector: "eks",
    api: "eks:DescribeCluster",
    param: "clusterName",
    id: EKS_CLUSTER,
  }),
  ...rules("cloudtrail.amazonaws.com", ["PutEventSelectors"], {
    collector: "cloudtrail-posture",
    api: "cloudtrail:GetTrailStatus",
    param: "trailName",
    id: TRAIL,
  }),
  ...rules("cloudtrail.amazonaws.com", ["StopLogging", "UpdateTrail", "DeleteTrail"], {
    collector: "cloudtrail-posture",
    api: "cloudtrail:GetTrailStatus",
    param: "name",
    id: TRAIL,
  }),
  ...rules("rds.amazonaws.com", ["ModifyDBInstance"], {
    collector: "rds",
    api: "rds:DescribeDBInstances",
    param: "dBInstanceIdentifier",
    id: DB_INSTANCE,
  }),
]);

// Per tick: at most this many describes per (account, region), and this many in all (src/run/budget.ts holds both
// inside the tick's throttle budget).
export const REFRESH_MAX_PER_SCOPE = 40;
export const REFRESH_MAX_PER_TICK = 400;

// Why an event names no target. Closed: these are the only words a skip is counted under.
export const REFRESH_SKIPS = Object.freeze([
  "not_targeted",
  "read_only",
  "failed_call",
  "out_of_scope",
  "unnamed",
  "duplicate",
  "over_budget",
] as const);
export type RefreshSkip = (typeof REFRESH_SKIPS)[number];

export interface RefreshTarget {
  account: string;
  region: string;
  collector: CollectorId;
  api: RefreshApi;
  id: string;
}

export interface RefreshScope {
  accounts: ReadonlySet<string>;
  regions: ReadonlySet<string>;
}

export interface RefreshEvent {
  // The account the lane's envelope names (src/collectors/aws/trail-stream.ts laneLine).
  account: string;
  event: TrailEvent;
}

export interface RefreshPlan {
  events: number;
  targets: RefreshTarget[];
  skipped: Record<RefreshSkip, number>;
  // Every write the table names became a target: nothing was left to the sweep for lack of budget.
  complete: boolean;
}

const ACCOUNT = /^\d{12}$/;
const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;

const zeroSkips = (): Record<RefreshSkip, number> =>
  Object.fromEntries(REFRESH_SKIPS.map((k) => [k, 0])) as Record<RefreshSkip, number>;

export function planRefresh(
  events: readonly RefreshEvent[],
  scope: RefreshScope,
  caps: { per_scope: number; per_tick: number } = { per_scope: REFRESH_MAX_PER_SCOPE, per_tick: REFRESH_MAX_PER_TICK },
): RefreshPlan {
  const skipped = zeroSkips();
  const seen = new Set<string>();
  const perScope = new Map<string, number>();
  const targets: RefreshTarget[] = [];
  for (const { account: envelope, event: e } of events) {
    const rule = REFRESH_TABLE.get(`${e.eventSource} ${e.eventName}`);
    if (rule === undefined) {
      skipped.not_targeted += 1;
      continue;
    }
    if (e.readOnly === true) {
      skipped.read_only += 1;
      continue;
    }
    // A call that failed changed nothing; the denial itself is the lane rules' business, not the refresh's.
    if (e.errorCode !== undefined) {
      skipped.failed_call += 1;
      continue;
    }
    const account = e.recipientAccountId ?? envelope;
    const region = rule.global === true ? "global" : (e.awsRegion ?? "");
    if (
      !ACCOUNT.test(account) ||
      account !== envelope ||
      !scope.accounts.has(account) ||
      (region !== "global" && (!REGION.test(region) || !scope.regions.has(region)))
    ) {
      skipped.out_of_scope += 1;
      continue;
    }
    const raw =
      typeof rule.param === "function"
        ? rule.param(e.requestParameters ?? {})
        : rule.param === ACCOUNT_PARAM
          ? account
          : e.requestParameters?.[rule.param];
    if (typeof raw !== "string" || !rule.id.test(raw)) {
      skipped.unnamed += 1;
      continue;
    }
    const key = `${account}\u0000${region}\u0000${rule.api}\u0000${raw}`;
    if (seen.has(key)) {
      skipped.duplicate += 1;
      continue;
    }
    const scopeKey = `${account}\u0000${region}`;
    const inScope = perScope.get(scopeKey) ?? 0;
    if (inScope >= caps.per_scope || targets.length >= caps.per_tick) {
      skipped.over_budget += 1;
      continue;
    }
    seen.add(key);
    perScope.set(scopeKey, inScope + 1);
    targets.push({ account, region, collector: rule.collector, api: rule.api, id: raw });
  }
  targets.sort(
    (a, b) =>
      a.account.localeCompare(b.account) ||
      a.region.localeCompare(b.region) ||
      a.api.localeCompare(b.api) ||
      (a.id < b.id ? -1 : a.id > b.id ? 1 : 0),
  );
  return { events: events.length, targets, skipped, complete: skipped.over_budget === 0 };
}

// ---- execution ----

// "unrouted": a read the install declares it does not make (an account whose S3 Control host is not listed), as the
// full run declares it; an answer, never a failure.
export const DESCRIBE_OUTCOMES = Object.freeze(["found", "gone", "denied", "throttled", "failed", "unrouted"] as const);
export type DescribeOutcome = (typeof DESCRIBE_OUTCOMES)[number];

/**
 * What a describer answers: the closed outcome and, where the target's kind has a normaliser, the record the sweep's
 * own boundary made of the resource (`found`), or the identity the write removed (`gone`).
 */
export interface Described {
  outcome: DescribeOutcome;
  record?: EvidenceRecord;
  gone_eid?: Eid;
}

/** Thrown by a read the install does not route; the describer answers "unrouted". */
export class UnroutedRead extends Error {}

export type Describer = (target: RefreshTarget, signal: AbortSignal) => Promise<DescribeOutcome | Described>;

export interface RefreshRun {
  outcomes: Record<DescribeOutcome | "not_reached", number>;
  // The plan was complete and every target answered found, gone or unrouted.
  complete: boolean;
  // The records the found targets made and the identities the gone ones removed: the tick's state-mode pass reads them.
  records: EvidenceRecord[];
  gone: Eid[];
  // Targets that answered found or gone and kept no record: left to the sweep, counted.
  unrecorded: number;
}

/** Describes the plan's targets one after another until the deadline. */
export async function executeRefresh(
  plan: RefreshPlan,
  describe: Describer,
  opts: { clock: Clock; deadline_ms: number; signal: AbortSignal },
): Promise<RefreshRun> {
  const outcomes = Object.fromEntries([...DESCRIBE_OUTCOMES, "not_reached"].map((k) => [k, 0])) as Record<
    DescribeOutcome | "not_reached",
    number
  >;
  const records: EvidenceRecord[] = [];
  const gone: Eid[] = [];
  let unrecorded = 0;
  for (const target of plan.targets) {
    if (opts.signal.aborted || opts.clock.now() >= opts.deadline_ms) {
      outcomes.not_reached += 1;
      continue;
    }
    let outcome: DescribeOutcome;
    let record: EvidenceRecord | undefined;
    let goneEid: Eid | undefined;
    try {
      const answer = await describe(target, opts.signal);
      const o = typeof answer === "string" ? { outcome: answer } : answer;
      outcome = o.outcome;
      if (!(DESCRIBE_OUTCOMES as readonly string[]).includes(outcome)) outcome = "failed";
      else if (typeof answer !== "string") {
        record = answer.record;
        goneEid = answer.gone_eid;
      }
    } catch {
      outcome = "failed";
    }
    outcomes[outcome] += 1;
    if (outcome === "found" && record !== undefined) records.push(record);
    else if (outcome === "gone" && goneEid !== undefined) gone.push(goneEid);
    else if (outcome === "found" || outcome === "gone") unrecorded += 1;
  }
  const answered = outcomes.found + outcomes.gone + outcomes.unrouted;
  return { outcomes, complete: plan.complete && answered === plan.targets.length, records, gone, unrecorded };
}

import { readFailures } from "./read-failures.js";

// A resource's kind as the board names it (s3_bucket, iam.role) in the words a person reads: "S3 bucket", "IAM role".
const SPELLED: Readonly<Record<string, string>> = {
  acm: "ACM",
  alb: "ALB",
  api: "API",
  aws: "AWS",
  cloudfront: "CloudFront",
  cloudtrail: "CloudTrail",
  cloudwatch: "CloudWatch",
  dynamodb: "DynamoDB",
  ebs: "EBS",
  ec2: "EC2",
  ecr: "ECR",
  ecs: "ECS",
  efs: "EFS",
  eks: "EKS",
  elb: "ELB",
  eventbridge: "EventBridge",
  guardduty: "GuardDuty",
  iam: "IAM",
  json: "JSON",
  k8s: "Kubernetes",
  kms: "KMS",
  lambda: "Lambda",
  nlb: "NLB",
  oidc: "OIDC",
  rds: "RDS",
  s3: "S3",
  sns: "SNS",
  spki: "SPKI",
  sqs: "SQS",
  ssm: "SSM",
  sso: "SSO",
  vpc: "VPC",
};

// Kinds whose name in words is not their spelled parts: an assumed role is a role session.
const KIND_WORDS: Readonly<Record<string, string>> = { assumedrole: "Role session", "aws iam role": "IAM role" };

export function resourceKindWords(type: string): string {
  const own =
    KIND_WORDS[
      type
        .replace(/[_.:\s]+/g, " ")
        .trim()
        .toLowerCase()
    ];
  if (own !== undefined) return own;
  const words = type
    .split(/[_.:\s]+/)
    .filter((w) => w !== "")
    .map((w) => SPELLED[w.toLowerCase()] ?? w.toLowerCase());
  const [first = "", ...rest] = words;
  return [`${first.charAt(0).toUpperCase()}${first.slice(1)}`, ...rest].join(" ");
}

/** Above a finding's evidence references: what each one is. */
export const FINDING_NAMELESS = "(its name is not in this run's record)";

/** A row's resource cell for a resource with no name: after its kind. */
export const FINDING_NAME_UNREAD = readFailures.name("incomplete");

/** The records a finding rests on, read back from its run (pages/finding.ts recordHtml). */
export const FINDING_REMEDY_WORDS = {
  public_address: "Move the instance to a private subnet behind a load balancer or gateway.",
  public_by_design: "Record this instance as public on purpose",
  guardduty: "In Settings, review",
  optional_protections: "GuardDuty optional protections",
  empty_scope: (grade: string, subject: string) =>
    `The scan found no workloads these optional plans would cover in ${subject}, so the finding is ${grade}. A signed exception for that scope stops this report only while the scan still finds it empty.`,
  empty_scope_link: "Review an empty-Region exception",
} as const;

/** Why a finding has its grade (pages/finding.ts severityExplanation): the rule's range and each recorded modifier. */
export const FINDING_SEVERITY_WORDS = Object.freeze({
  summary: "Why this severity",
  fixed: (grade: string) =>
    `The rule grades this finding ${grade}. Its range is that one grade, so no modifier moves it.`,
  range: (floor: string, ceiling: string, steps: number, assigned: string, hasModifiers = false) =>
    `The rule's range is ${floor} to ${ceiling}. It starts at ${floor}; ${
      steps === 0
        ? hasModifiers
          ? "the recorded modifiers cancel out"
          : "no modifier moved it"
        : `the modifiers below add up to ${Math.abs(steps)} ${Math.abs(steps) === 1 ? "step" : "steps"} ${steps > 0 ? "up" : "down"}, kept within the range`
    }. Assigned: ${assigned}.`,
  range_set: (floor: string, ceiling: string, assigned: string, hasModifiers = true) =>
    hasModifiers
      ? `The rule's range is ${floor} to ${ceiling}. Assigned: ${assigned}. These modifiers were recorded:`
      : `The rule's range is ${floor} to ${ceiling}; assigned ${assigned}, with no modifiers recorded.`,
  pinned: {
    before_watch: "Shown at Info and never judged: every call it groups was made before Watch began.",
    own: "Shown at Info and never judged: it is about Warden's own install.",
  },
  none: "No modifier was recorded, so the grade is the rule's starting point.",
  inputs: "See the cited inputs",
  modifier: {
    internet: "Reachable from the internet.",
    external_principal: "Reachable by a principal outside your accounts.",
    "asset_class:audit_log": "Touches an audit log.",
    "asset_class:secret_store": "Touches a secret store.",
    "asset_class:signing_key": "Touches a signing key.",
    freshness: "The rule marks this finding as time-sensitive.",
    reopened: "It came back after being fixed.",
    "deployer:-1": "An infrastructure change by a deployer your policy names (counts down).",
    "public_by_design:-1": "Recorded as public on purpose in Settings (counts down).",
  } as Readonly<Record<string, string>>,
});

/** Findings filtered by a live-event rule, which files no scan finding (pages/findings.ts). */
export const FINDINGS_LANE_WORDS = Object.freeze({
  empty: "No scan findings match this live-event rule.",
  link: "See this rule's page",
});

/** A cited record's run, so its evidence can be followed to the scan that read it. */
export const FINDING_RECORD_RUN = (run: string) => `read by run ${run}`;

export const FINDING_RECORD_WORDS = Object.freeze({
  lead: "What Warden read that decided this finding: the call, where and when, and the values it read.",
  at: (where: string, when: string) => `in ${where}, read ${when}`,
});

/** The brief for a coding agent (pages/finding.ts agent). */
export const FINDING_BRIEF_WORDS = Object.freeze({
  show: (lines: number) => `Show the whole brief (${lines} lines)`,
  copy: "Copy the brief",
});

/**
 * A resource name as a person reads it: a role session's ARN as its role and session, a role's or user's ARN as its
 * name. Any other name is kept as written.
 */
export function resourceNameWords(name: string): string {
  const m = /^arn:aws[a-z-]*:(?:sts|iam)::\d{12}:(?:assumed-role|role|user)\/(.+)$/.exec(name);
  return m?.[1] ?? name;
}

// A trail-stop finding once a start of that trail was read; the finding stays as its rule decides.
export const FINDING_TRAIL_BACK = Object.freeze({
  off: (from: string, to: string) => `Logging was off from ${from} to ${to} and is on again.`,
  stopped_by: " stopped it.",
  again: (from: string, to: string, since: string) =>
    `Logging was off from ${from} to ${to}, was started again, and is off again since ${since}.`,
  stays:
    "Warden may not have every call made in that span. This finding stays while the stop is in Warden's read: the stop is still what happened.",
  fix: "Nothing to restore: the trail is logging again. Find out why it was stopped: if no one on your team stopped it, treat the identity that did as stolen.",
});

/** Why a target the finding was about is not offered. */
export function containGoneWords(
  g: { readonly arn: string; readonly type: "iam.role" | "iam.user"; readonly why: string; readonly by?: string },
  when: string | null,
): string {
  const kind = g.type === "iam.role" ? "role" : "user";
  const name = `‹${resourceNameWords(g.arn)}›`;
  const by = g.by === undefined ? "" : ` by ‹${resourceNameWords(g.by)}›`;
  if (g.why === "absent")
    return `The ${kind} ${name} no longer exists: Warden's whole read of IAM did not find it. There is nothing left to contain.`;
  const at = when === null ? "" : ` at ${when}`;
  if (g.why === "again")
    return `A ${kind} named ${name} was made again${at}${by}. AWS gave it another id, so it is not the ${kind} this finding is about, and no containment is offered for it.`;
  return `The ${kind} ${name} was deleted${at}${by}. There is nothing left to contain.`;
}

/** The finding title that the Findings list folds into a scheduled-deletion group. */
export const KMS_PENDING_DELETION_TITLE = "Customer KMS key is scheduled for deletion";

/** The posture checks that file once per Region, shown once per account under Problems across regions. */
export const GD_FEATURE_OFF_TITLE = "GuardDuty protection feature disabled";
export const REGIONAL_PROBLEM_CHECKS: ReadonlySet<string> = new Set([
  `V-002::${GD_FEATURE_OFF_TITLE}`,
  "V-051::No active external-access analyzer was listed",
  "V-002::GuardDuty detector absent in an enabled region",
  "V-002::GuardDuty detector presence unobserved",
  "V-051::EBS default encryption is off in the region",
]);
export const EMPTY_REGION_EXCEPTIONS_LINK = "Review empty-region exceptions";

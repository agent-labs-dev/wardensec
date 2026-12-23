// A board input shaped like a busy day on a synthetic estate: every state and severity, names that carry every
// character an HTML page must escape, verdicts, unobserved causes, a 40-run history. Nothing here names a real
// estate — accounts are synthetic ids, names are invented. Shared with the plumbing side's e2e.

import type { z } from "zod";
import type { TemplateId } from "../../model/finding.js";
import type { DashboardFinding, DashboardInput, DashboardRunSummary } from "../dashboard-types.js";
import { copyFor } from "../templates.js";

type Finding = z.infer<typeof DashboardFinding>;
type RunSummary = z.infer<typeof DashboardRunSummary>;

export const DASH_ACCT_A = "123456789012";
export const DASH_ACCT_B = "234567890123";
export const DASH_ACCT_C = "345678901234";
export const DASH_REGION = "us-east-1";
export const DASH_INSTANCE = "wardensec";
export const DASH_BUCKET = `wardensec-state-${DASH_ACCT_A}-abcdefgh`;
export const DASH_RUNBOOKS_URL = "https://github.invalid/your-org/wardensec/tree/main/runbooks";
export const DASH_ANALYST_ROLE = "wardensec-analyst";

// Names an estate could hand the page: markup, quotes, the digest's own tag delimiters, mrkdwn, a mention, an
// ARN. Every one must reach the page escaped and only escaped.
export const HOSTILE_NAMES = {
  script: "<script>alert('board')</script>",
  quotes: `backup-"prod" & 'staging' <restore>`,
  arn: `arn:aws:iam::${DASH_ACCT_B}:role/ci-deployer-<b>x</b>`,
  tags: "‹inner›(res-999) *bold* _under_ `tick` @channel",
  long: `payments-${"x".repeat(80)}-<end>`,
  bucket: "audit-logs.example-org.invalid",
  key: "alias/audit-trail-cmk",
  cluster: "payments-prod-cluster",
} as const;

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function dashFid(i: number): string {
  return `f/2QQQn5Xk${B58[Math.floor(i / B58.length) % B58.length]}${B58[i % B58.length]}`;
}

export function dashRunId(i: number): string {
  return `01J9Q3ZK2M7HX8ABCDEFGHJK${B32[Math.floor(i / B32.length) % B32.length]}${B32[i % B32.length]}`;
}

export const DASH_RUN_ID = dashRunId(39);

function isoDay(i: number, hh = "06"): string {
  const d = new Date(Date.UTC(2026, 7, 2 + i, 0, 0, 0));
  return `${d.toISOString().slice(0, 10)}T${hh}:00:00Z`;
}

export const DASH_TODAY = isoDay(39);

const TEMPLATE: Readonly<Record<string, TemplateId>> = {
  "V-001": "R-02",
  "V-002": "R-03",
  "V-003": "R-05",
  "V-004": "R-04",
  "V-008": "R-06",
  "V-009": "R-07",
  "V-010": "R-08",
  "V-012": "R-09",
  "V-013a": "R-12",
  "V-022": "R-10",
  "V-025": "R-01",
};

interface Spec {
  rule_id: string;
  title: string;
  severity: Finding["severity"];
  state: Finding["state"];
  age_days: number;
  account: string;
  region?: string;
  cluster?: string;
  resources: Finding["resources"];
  observed: string;
  verdict?: Finding["verdict"];
  cause?: Finding["cause"];
  suppression?: Finding["suppression"];
  noCopy?: boolean;
}

const ALIAS: Readonly<Record<string, string | undefined>> = {
  [DASH_ACCT_A]: "prod-acct",
  [DASH_ACCT_B]: undefined,
  [DASH_ACCT_C]: "sandbox",
};

function finding(i: number, s: Spec): Finding {
  const template = TEMPLATE[s.rule_id];
  const copy =
    template === undefined || s.noCopy === true
      ? undefined
      : copyFor({ rule_id: s.rule_id, title: s.title, remediation_template: template });
  const alias = ALIAS[s.account];
  return {
    fid: dashFid(i),
    rule_id: s.rule_id,
    title: s.title,
    severity: s.severity,
    state: s.state,
    age_days: s.age_days,
    first_seen: isoDay(Math.max(0, 39 - s.age_days)),
    last_seen: s.state === "RESOLVED" ? isoDay(38) : DASH_TODAY,
    account: { id: s.account, ...(alias === undefined ? {} : { alias }) },
    ...(s.region === undefined ? {} : { region: s.region }),
    ...(s.cluster === undefined ? {} : { cluster: s.cluster }),
    resources: s.resources,
    observed: s.observed,
    ...(copy === undefined
      ? {}
      : { what: copy.what, why: copy.why, fix: copy.fix, agent: copy.agent, runbook: copy.runbook }),
    evidence: [`e/${B58.slice(i % 40, (i % 40) + 12).padEnd(12, "Z")}`, "t/4b1c9e0a-1234-4abc-8def-0123456789ab"],
    ...(s.verdict === undefined ? {} : { verdict: s.verdict }),
    ...(s.cause === undefined ? {} : { cause: s.cause }),
    ...(s.suppression === undefined ? {} : { suppression: s.suppression }),
  };
}

const T_EV = "t/4b1c9e0a-1234-4abc-8def-0123456789ab";

function specs(): Spec[] {
  const out: Spec[] = [
    {
      rule_id: "V-002",
      title: "Trail KMS key disabled or scheduled for deletion",
      severity: "critical",
      state: "NEW",
      age_days: 0,
      account: DASH_ACCT_B,
      resources: [{ type: "kms_key", handle: "res-412", name: HOSTILE_NAMES.key }],
      observed: `ScheduleKeyDeletion on the org-trail CMK ${HOSTILE_NAMES.key} (alias ${HOSTILE_NAMES.quotes})`,
      verdict: { verdict: "supported", reason: "the deletion event names the trail's key", ev: T_EV },
    },
    {
      rule_id: "V-004",
      title: "Access key minted on another user",
      severity: "critical",
      state: "NEW",
      age_days: 0,
      account: DASH_ACCT_A,
      resources: [
        { type: "iam_user", handle: "user-7", name: HOSTILE_NAMES.script },
        { type: "iam_user", handle: "user-8", name: HOSTILE_NAMES.arn },
        { type: "iam_access_key", handle: "res-77" },
      ],
      observed: `CreateAccessKey by ${HOSTILE_NAMES.arn} on ${HOSTILE_NAMES.script}, 3 keys in 40 s`,
      verdict: { verdict: "contradicted", reason: "the caller is the user's own session", ev: T_EV },
    },
    {
      rule_id: "V-013a",
      title: "EC2 instance accepts IMDSv1",
      severity: "high",
      state: "CHANGED",
      age_days: 12,
      account: DASH_ACCT_A,
      region: "us-west-2",
      resources: [{ type: "launch_template", handle: "res-91", name: HOSTILE_NAMES.tags }],
      observed: `weak-IMDS instance set grew 2 → 5; new instances outside allowlisted ASG (LT ${HOSTILE_NAMES.tags})`,
      verdict: { verdict: "unsupported", reason: "no record ties the new instances to the template", ev: T_EV },
    },
    {
      rule_id: "V-009",
      title: "OIDC provider client id added",
      severity: "high",
      state: "REOPENED",
      age_days: 3,
      account: DASH_ACCT_C,
      resources: [{ type: "oidc_provider", handle: "res-55", name: HOSTILE_NAMES.long }],
      observed: `client id added to ${HOSTILE_NAMES.long}`,
    },
    {
      rule_id: "V-012",
      title: "Access entry created or widened by a deployer identity",
      severity: "medium",
      state: "NEW",
      age_days: 0,
      account: DASH_ACCT_A,
      region: "us-east-1",
      cluster: HOSTILE_NAMES.cluster,
      resources: [{ type: "eks_access_entry", handle: "res-31", name: `${HOSTILE_NAMES.cluster}/admin-<x>` }],
      observed: "CreateAccessEntry with AmazonEKSClusterAdminPolicy",
    },
    {
      rule_id: "V-010",
      title: "Administrator-equivalent AWS-managed policy on a service principal",
      severity: "high",
      state: "PERSISTING",
      age_days: 41,
      account: DASH_ACCT_A,
      resources: [{ type: "iam_role", handle: "res-12", name: "arn:aws:iam::123456789012:role/legacy-admin" }],
      observed: "AdministratorAccess attached; last used 41 d ago",
    },
    {
      rule_id: "V-022",
      title: "Console login without MFA",
      severity: "critical",
      state: "OPEN",
      age_days: 9,
      account: DASH_ACCT_B,
      resources: [{ type: "iam_user", handle: "user-2", name: "ops-break-glass" }],
      observed: "ConsoleLogin with MFAUsed=No",
      verdict: { verdict: "supported", reason: "the login record carries MFAUsed=No", ev: T_EV },
    },
    {
      rule_id: "V-002",
      title: "GuardDuty detector disabled",
      severity: "high",
      state: "UNOBSERVED",
      age_days: 5,
      account: DASH_ACCT_C,
      region: "eu-west-1",
      resources: [{ type: "guardduty_detector", handle: "res-60" }],
      observed: "detector state unread this run",
      cause: "failure",
    },
    {
      rule_id: "V-002",
      title: "Trail bucket unobserved",
      severity: "medium",
      state: "UNOBSERVED",
      age_days: 5,
      account: DASH_ACCT_B,
      resources: [{ type: "s3_bucket", handle: "res-70", name: HOSTILE_NAMES.bucket }],
      observed: `bucket ${HOSTILE_NAMES.bucket} not read: trail_bucket_region unset`,
      cause: "config",
    },
    {
      rule_id: "V-002",
      title: "Trail KMS key unobserved",
      severity: "medium",
      state: "UNOBSERVED",
      age_days: 20,
      account: DASH_ACCT_A,
      resources: [{ type: "kms_key", handle: "res-80", name: "alias/refused-by-policy" }],
      observed: "the key policy refuses DescribeKey to the reader",
      cause: "policy",
    },
    {
      rule_id: "V-014a",
      title: "EKS API endpoint exposure undecidable from evidence",
      severity: "low",
      state: "UNOBSERVED",
      age_days: 30,
      account: DASH_ACCT_A,
      region: "us-east-1",
      cluster: HOSTILE_NAMES.cluster,
      resources: [{ type: "eks_cluster", handle: "res-2", name: HOSTILE_NAMES.cluster }],
      observed: "publicAccessCidrs not collected by this build",
      cause: "build",
    },
    {
      rule_id: "V-013a",
      title: "EC2 instance accepts IMDSv1",
      severity: "high",
      state: "SUPPRESSED",
      age_days: 60,
      account: DASH_ACCT_C,
      region: "us-west-2",
      resources: [{ type: "ec2_instance", handle: "res-14", name: "i-0abc<def>" }],
      observed: "HttpTokens optional on 1 instance",
      suppression: { id: "S-0012", expires: isoDay(45), owner: "someone@example.invalid" },
    },
    {
      rule_id: "V-002",
      title: "CloudTrail trail not logging",
      severity: "critical",
      state: "RESOLVED",
      age_days: 2,
      account: DASH_ACCT_B,
      resources: [{ type: "cloudtrail_trail", handle: "res-3", name: "org-trail & co" }],
      observed: "Trail logging restored",
    },
    {
      rule_id: "V-013a",
      title: "EC2 instance metadata hop limit above 1",
      severity: "medium",
      state: "RESOLVED",
      age_days: 8,
      account: DASH_ACCT_A,
      region: "us-west-2",
      resources: [{ type: "ec2_instance", handle: "res-15", name: "i-0ffff" }],
      observed: "Weak-IMDS instance gone",
    },
    {
      rule_id: "V-025",
      title: "Admission manager is a human identity",
      severity: "high",
      state: "PERSISTING",
      age_days: 15,
      account: DASH_ACCT_A,
      resources: [],
      observed: "admission.managers lists a user identity",
      noCopy: true,
    },
  ];
  // The long tail of the open board: a spread of severities and ages, some of them with names, so ordering
  // and the row layout are exercised past the hand-written cases.
  const sev: Finding["severity"][] = ["critical", "high", "medium", "low", "info"];
  for (let i = 0; i < 20; i++) {
    out.push({
      rule_id: i % 2 === 0 ? "V-003" : "V-008",
      title:
        i % 2 === 0 ? "Default policy version changed on an attached policy by a non-deployer" : "AMI shared publicly",
      severity: sev[i % sev.length] ?? "info",
      state: i % 7 === 0 ? "OPEN" : "PERSISTING",
      age_days: 100 - i * 4,
      account: [DASH_ACCT_A, DASH_ACCT_B, DASH_ACCT_C][i % 3] ?? DASH_ACCT_A,
      ...(i % 2 === 1 ? { region: ["us-east-1", "eu-west-1", "ap-southeast-1"][i % 3] } : {}),
      resources: [
        { type: i % 2 === 0 ? "iam_policy" : "ami", handle: `res-${200 + i}`, name: `tail-resource-${i} <${i}>` },
        { type: "iam_user", handle: `user-${20 + i}` },
        ...(i % 5 === 0 ? [{ type: "iam_role", handle: `res-${300 + i}`, name: `third-name-${i}` }] : []),
      ],
      observed: `tail observation ${i} on tail-resource-${i} <${i}>`,
      ...(i % 4 === 0 ? { verdict: { verdict: "supported" as const, reason: `record ${i} agrees`, ev: T_EV } } : {}),
    });
  }
  return out;
}

function summary(i: number): RunSummary {
  const failed = i === 17;
  return {
    run_id: dashRunId(i),
    started: isoDay(i),
    state: failed ? "FAILED" : i % 9 === 4 ? "PARTIAL" : "COMPLETE",
    layout: failed ? "failed" : i % 3 === 0 ? "daily" : "quiet",
    counts: {
      new: failed ? 0 : (i * 7) % 5,
      changed: (i * 3) % 4,
      reopened: i % 11 === 0 ? 1 : 0,
      resolved: (i * 5) % 3,
      open_critical: 1 + (i % 3),
      open_high: 4 + (i % 6),
      unobserved: i % 4,
      suppressed: 1,
    },
    model: {
      asked: (i * 2) % 7,
      verified: (i * 2) % 5,
      disputed: i % 3,
      unsettled: i % 2,
      calls: i % 4,
      usd: Number(((i % 4) * 0.155).toFixed(2)),
    },
    coverage_line: `Warden read 3 accounts, 17 regions and 1 cluster on run ${i}.`,
  };
}

export function dashboardHistory(): DashboardInput["history"] {
  return { schema_version: 1, runs: Array.from({ length: 40 }, (_, i) => summary(i)) };
}

const CONSOLE = `https://${DASH_REGION}.console.aws.amazon.com/s3/object/${DASH_BUCKET}?prefix=wardensec/${DASH_INSTANCE}`;

export function dashboardLinks(runId = DASH_RUN_ID): DashboardInput["links"] {
  return {
    bundle_url: `${CONSOLE}/findings/${runId}.json.gz`,
    board_url: `${CONSOLE}/dashboard/index.html`,
    run_page_url: `${CONSOLE}/dashboard/runs/${runId}.html`,
    switch_role_url: `https://signin.aws.amazon.com/switchrole?account=${DASH_ACCT_A}&roleName=${DASH_ANALYST_ROLE}&displayName=${DASH_ANALYST_ROLE}`,
    runbooks_url: DASH_RUNBOOKS_URL,
  };
}

export function dashboardInput(): DashboardInput {
  const findings = specs().map((s, i) => finding(i, s));
  return {
    generated_at: "2026-09-10T06:04:12Z",
    run: {
      run_id: DASH_RUN_ID,
      instance_id: DASH_INSTANCE,
      started: DASH_TODAY,
      finished: "2026-09-10T06:04:10Z",
      state: "PARTIAL",
      layout: "daily",
      degraded_by: ["LLM_UNAVAILABLE"],
    },
    trust_line:
      "Warden read 3 accounts, 17 regions and 1 cluster; 2 reads did not complete, and silence from those scopes means nothing.",
    consequence_line: "2 findings could not be re-checked; they stay as they were.",
    config_lines: [
      "Set trail_bucket_region for prod-acct so the trail bucket can be read (R-14).",
      "Redeploy the watched account stack in sandbox (R-14).",
    ],
    declared_lines: ["s3-control — 1 of 3 reads declared not made (public access block, account level)."],
    model_line: "llm: narrative unavailable (LLM_UNAVAILABLE) — rules-only digest",
    coverage: {
      accounts: [3, 3],
      regions: [16, 17],
      clusters: [1, 1],
      collectors: [28, 30],
      controls: { pass: 8, fail: 1, na: 0 },
      receipts: [
        { collector: "guardduty", account: DASH_ACCT_C, region: "eu-west-1", status: "FAILED", reason: "AccessDenied" },
        { collector: "s3", account: DASH_ACCT_B, status: "PARTIAL", reason: "Throttled" },
        { collector: "iam", account: DASH_ACCT_A, status: "OK" },
        { collector: "eks", account: DASH_ACCT_A, region: "us-east-1", cluster: HOSTILE_NAMES.cluster, status: "OK" },
      ],
    },
    accounts: [{ id: DASH_ACCT_A, alias: "prod-acct" }, { id: DASH_ACCT_B }, { id: DASH_ACCT_C, alias: "sandbox" }],
    findings,
    suppressions_expiring: [{ id: "S-0012", rule_id: "V-013a", owner: "someone@example.invalid", days_left: 6 }],
    links: dashboardLinks(),
    footer: {
      image_digest: `sha256:${"ab".repeat(32)}`,
      rulepack_version: "v1.4",
      policy_git_sha: "c0ffee1234567",
      policy_hash: "cd".repeat(32),
      schedule: "0 6 * * *",
    },
    history: dashboardHistory(),
  };
}

// The same board with nothing on it: a first run on a clean estate.
export function emptyDashboardInput(): DashboardInput {
  const base = dashboardInput();
  return {
    ...base,
    run: { ...base.run, state: "COMPLETE", layout: "quiet", degraded_by: [] },
    consequence_line: undefined,
    model_line: undefined,
    trust_line:
      "Warden read 3 accounts, 17 regions and 1 cluster, every self-check passed, and nothing was left unread.",
    config_lines: [],
    declared_lines: [],
    coverage: { ...base.coverage, receipts: [], controls: { pass: 9, fail: 0, na: 0 }, regions: [17, 17] },
    findings: [],
    suppressions_expiring: [],
    history: { schema_version: 1, runs: [summary(39)] },
  };
}

import { createHash } from "node:crypto";
import { exceptionFloor } from "../../authority/kernel/classes.js";
import { isNeverQuiet } from "../../authority/kernel/policykeys.js";
import { EID, SHA_A, evidence as sampleEvidence, finding as sampleFinding } from "../../model/__fixtures__/samples.js";
import type { EvidenceRecord } from "../../model/evidence.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import { CollectorId } from "../../model/receipt.js";
import {
  DASH_ACCT_A,
  DASH_ACCT_B,
  DASH_ACCT_C,
  dashboardInput,
  HOSTILE_NAMES,
} from "../../render/__fixtures__/dashboard.js";
import { CHECK_COPY } from "../../render/check-copy.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { DEMO_FEATURES } from "./demo-estate.js";
import { demoCoverageProjection, demoEvidenceId } from "./demo-reconcile.js";

// A board the size a real install writes, for anything that has to be measured rather than asserted: the page weight,
// the render time and the row count of the Findings screen are all functions of how many findings the board carries,
// and the hand-written board fixture carries 35. A number taken against 35 rows says nothing about the screen a person
// actually opens. Nothing here names a real estate: every row is built from the dashboard fixture's own synthetic
// accounts and invented names.
//
// The default is a large board: 500 findings of which 25 are critical.

type Row = DashboardInput["findings"][number];

export const BIG_BOARD_FINDINGS = 500;
export const BIG_BOARD_CRITICAL = 25;

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// A finding id is derived from its fingerprint and nothing else, so a board row can only carry an id the findings
// bundle will also carry if both are built from the same fingerprint. Building them any other way gives a console
// where every Decide form refuses after the operator has filled it in — the board shows a finding the bundle does not.
function fingerprintOf(i: number, ruleId: string): string {
  return fingerprintFor(ruleId, 1, [`${EID}:generated-${i}`]);
}

const ACCOUNTS: readonly { id: string; alias?: string }[] = [
  { id: DASH_ACCT_A, alias: "prod-acct" },
  { id: DASH_ACCT_B },
  { id: DASH_ACCT_C, alias: "sandbox" },
];

const REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-1"] as const;

const STATES: readonly Row["state"][] = [
  "NEW",
  "CHANGED",
  "REOPENED",
  "PERSISTING",
  "OPEN",
  "OPEN",
  "PERSISTING",
  "UNOBSERVED",
  "SUPPRESSED",
  "RESOLVED",
];

const RULES: readonly { rule_id: string; title: string }[] = [
  { rule_id: "V-001", title: "Root account used" },
  { rule_id: "V-002", title: "Trail KMS key disabled or scheduled for deletion" },
  { rule_id: "V-003", title: "Default policy version changed on an attached policy by a non-deployer" },
  { rule_id: "V-004", title: "Access key minted on another user" },
  { rule_id: "V-008", title: "AMI shared publicly" },
  { rule_id: "V-009", title: "OIDC provider client id added" },
  { rule_id: "V-010", title: "Administrator-equivalent AWS-managed policy on a service principal" },
  { rule_id: "V-012", title: "Access entry created or widened by a deployer identity" },
  { rule_id: "V-013a", title: "EC2 instance accepts IMDSv1" },
  { rule_id: "V-022", title: "Console login without MFA" },
];

const T_EV = "t/4b1c9e0a-1234-4abc-8def-0123456789ab";

// The copy a finding carries when its rule has a remediation template. It is most of the weight of a board, so it is
// taken from a row of the hand-written fixture that has it rather than invented here: the length is then the product's
// own.
function copyFrom(base: readonly Row[]): Pick<Row, "what" | "why" | "fix" | "agent" | "runbook"> {
  const withCopy = base.find((f) => f.agent !== undefined && f.what !== undefined);
  if (withCopy === undefined) return {};
  return {
    ...(withCopy.what === undefined ? {} : { what: withCopy.what }),
    ...(withCopy.why === undefined ? {} : { why: withCopy.why }),
    ...(withCopy.fix === undefined ? {} : { fix: withCopy.fix }),
    ...(withCopy.agent === undefined ? {} : { agent: withCopy.agent }),
    ...(withCopy.runbook === undefined ? {} : { runbook: withCopy.runbook }),
  };
}

function generatedRow(i: number, fid: string, severity: Row["severity"], copy: ReturnType<typeof copyFrom>): Row {
  const rule = RULES[i % RULES.length];
  const account = ACCOUNTS[i % ACCOUNTS.length];
  const state = STATES[i % STATES.length] ?? "OPEN";
  const region = REGIONS[i % REGIONS.length] ?? "us-east-1";
  const accountId = account?.id ?? DASH_ACCT_A;
  const age = (i * 7) % 180;
  const day = (i % 27) + 1;
  return {
    fid,
    rule_id: rule?.rule_id ?? "V-001",
    title: rule?.title ?? "Root account used",
    severity,
    state,
    age_days: age,
    first_seen: `2026-08-${String(day).padStart(2, "0")}T06:00:00Z`,
    last_seen: "2026-09-10T06:00:00Z",
    account: account?.alias === undefined ? { id: accountId } : { id: accountId, alias: account.alias },
    region,
    ...(i % 6 === 0 ? { cluster: `${HOSTILE_NAMES.cluster}-${i % 4}` } : {}),
    resources: [
      {
        type: "iam_role",
        handle: `res-${1000 + i}`,
        name: `arn:aws:iam::${accountId}:role/service-role/generated-workload-${i}`,
      },
      { type: "ec2_instance", handle: `res-${2000 + i}`, name: `i-0${i.toString(16).padStart(16, "0")}` },
      { type: "s3_bucket", handle: `res-${3000 + i}`, name: `logs-archive-${i}.example-org.invalid` },
      {
        type: "iam_policy",
        handle: `res-${4000 + i}`,
        name: `arn:aws:iam::${accountId}:policy/generated/workload-${i}-inline-boundary`,
      },
      ...(i % 3 === 0
        ? [
            {
              type: "launch_template",
              handle: `res-${5000 + i}`,
              name: `arn:aws:ec2:${region}:${accountId}:launch-template/lt-generated-workload-${i}`,
            },
          ]
        : []),
    ],
    observed: `${rule?.title ?? "finding"} on generated-workload-${i} in ${region} (account ${accountId}): first seen ${age} days ago and still present on the run that wrote this board; the weak set grew from ${i % 4} to ${(i % 4) + 2} between the two runs, and none of the new members is covered by an allowlist entry.`,
    ...copy,
    evidence: [
      `e/${B58.slice(i % 40, (i % 40) + 12).padEnd(12, "Z")}`,
      `e/${B58.slice((i + 7) % 40, ((i + 7) % 40) + 12).padEnd(12, "Z")}`,
      `e/${B58.slice((i + 14) % 40, ((i + 14) % 40) + 12).padEnd(12, "Z")}`,
      T_EV,
    ],
    evidence_cited: 4 + (i % 9),
    evidence_joined: 4,
    resources_total: 4 + (i % 7),
    ...(i % 5 === 0
      ? { verdict: { verdict: "supported" as const, reason: `the record names generated-workload-${i}`, ev: T_EV } }
      : {}),
    ...(state === "SUPPRESSED"
      ? {
          suppression: {
            id: `S-${String(1000 + (i % 9000)).padStart(4, "0")}`,
            expires: "2026-11-01T06:00:00Z",
            owner: "someone@example.invalid",
          },
        }
      : {}),
  };
}

// The bundle entry behind a generated row: the same finding id, the same rule, the same account, and one evidence
// citation, so the console's decide path can bind it exactly as it binds a real one.
function generatedFinding(i: number, row: Row): Finding {
  return {
    ...sampleFinding(),
    finding_id: row.fid,
    fingerprint: fingerprintOf(i, row.rule_id),
    rule_id: row.rule_id,
    rule_version: "1.0",
    title: row.title,
    mode: "state",
    severity: { floor: "info", ceiling: "critical", assigned: row.severity, reasons: [] },
    state: "NEW",
    first_seen: row.first_seen,
    last_seen: row.last_seen,
    age_days: row.age_days,
    account: row.account.id,
    region: row.region ?? "global",
    resources: row.resources.map((r) => ({ handle: r.handle, type: "AWS::IAM::Role", asset_class: "identity" })),
    evidence: [{ ref: EID, fields: ["material.PasswordEnabled"], ahash_at_eval: SHA_A }],
    facts: { check: "generated", index: i, weak_count: (i % 4) + 2 },
  };
}

export interface BigBoard {
  // What the board shows.
  input: DashboardInput;
  // What the run's findings bundle holds for the generated rows, in the same order. The hand-written rows at the front
  // of the board are not here: whatever seeded them owns them.
  bundle: Finding[];
  // Finding-scoped evidence records cited by demo board rows.
  evidence?: EvidenceRecord[];
}

// `total` findings of which `critical` are critical. `keep` are rows some other fixture already seeded, kept at the
// front so anything that names one of them still finds it; the generated tail follows the severity shape of a board
// that has been running a while — a thin band of critical over a wide band of high and medium and a tail of low and
// info.
export function bigBoard(
  keep: readonly Row[] = [],
  total = BIG_BOARD_FINDINGS,
  critical = BIG_BOARD_CRITICAL,
): BigBoard {
  const base = dashboardInput();
  const copy = copyFrom(base.findings);
  const rows: Row[] = [...keep];
  const bundle: Finding[] = [];
  const spread: readonly Row["severity"][] = ["high", "medium", "high", "low", "medium", "info", "high", "medium"];
  for (let i = 0; rows.length < total; i++) {
    const short = rows.filter((f) => f.severity === "critical").length < critical;
    const severity: Row["severity"] = short && i % 8 === 0 ? "critical" : (spread[i % spread.length] ?? "medium");
    const ruleId = RULES[i % RULES.length]?.rule_id ?? "V-001";
    const fid = findingIdFor(fingerprintOf(i, ruleId));
    if (rows.some((r) => r.fid === fid)) continue;
    const row = generatedRow(i, fid, severity, copy);
    rows.push(row);
    bundle.push(generatedFinding(i, row));
  }
  return { input: { ...base, findings: rows }, bundle };
}

// The board alone, for anything that only needs the size.
export function bigBoardInput(total = BIG_BOARD_FINDINGS, critical = BIG_BOARD_CRITICAL): DashboardInput {
  return bigBoard([], total, critical).input;
}

// ---- the public demo's estate board ----------------------------------------------------------------------------------
//
// DEMO ONLY (tools/console-local.ts). The board the public demo reads: one estate of four
// accounts, each with its alias, read in full by a clean full scan; findings built from the real rule catalogue's
// titles, each with the rule's own guidance (src/render/check-copy.ts), on resources with the names a running estate
// has. Nothing names a real estate: the accounts are the fixture accounts and every name is invented.

/** The demo estate's accounts: the hub Warden runs in, and the three it watches. */
export const DEMO_ESTATE_ACCOUNTS: readonly { readonly id: string; readonly alias: string }[] = [
  { id: "111122223333", alias: "security-hub" },
  { id: DASH_ACCT_A, alias: "prod-acct" },
  { id: DASH_ACCT_B, alias: "shared-services" },
  { id: DASH_ACCT_C, alias: "sandbox" },
];
const [HUB_ACCT, PROD_ACCT, SHARED_ACCT, SANDBOX_ACCT] = DEMO_ESTATE_ACCOUNTS.map((a) => a.id) as [
  string,
  string,
  string,
  string,
];

interface Kind {
  readonly rule: string;
  readonly title: string;
  readonly severity: Row["severity"];
  readonly type: string;
  /** Each place the finding stands: [account, region, resource name]. */
  readonly on: readonly (readonly [string, string, string])[];
  /** A state every place holds, for the findings a ranked risk on the Risks page names: open in every run. */
  readonly state?: Row["state"];
}

const R1 = "us-east-1";
const R2 = "eu-west-1";
const KINDS: readonly Kind[] = [
  {
    rule: "V-015",
    title: "Bucket readable by anyone",
    severity: "critical",
    type: "s3_bucket",
    on: [
      [PROD_ACCT, "us-east-1", "press-kit-public"],
      [PROD_ACCT, "us-east-1", "old-campaign-site"],
      [SHARED_ACCT, "us-east-1", "docs-site-legacy"],
      [SANDBOX_ACCT, "us-west-2", "hackathon-uploads"],
      [SANDBOX_ACCT, "us-west-2", "customer-uploads-staging"],
    ],
  },
  {
    rule: "V-014",
    title: "Publicly accessible database open to the internet on its port",
    severity: "critical",
    type: "rds_instance",
    on: [
      [PROD_ACCT, "us-east-1", "orders-replica-2"],
      [SHARED_ACCT, "us-east-1", "legacy-reporting-mysql"],
      [SHARED_ACCT, "us-east-1", "ops-metrics-db"],
      [SANDBOX_ACCT, "us-west-2", "analytics-pg-test"],
    ],
  },
  {
    rule: "V-004",
    title: "New access key on a user whose existing key is aged (180 d) or idle (30 d)",
    severity: "critical",
    type: "iam_user",
    on: [[PROD_ACCT, "global", "ci-deploy-bot"]],
    state: "PERSISTING",
  },
  {
    rule: "V-014a",
    title: "EKS API endpoint public to any address",
    severity: "high",
    type: "eks_cluster",
    on: [[PROD_ACCT, "eu-west-1", "prod-eu"]],
    state: "PERSISTING",
  },
  {
    rule: "V-009",
    title: "Web-identity trust without a subject or audience condition",
    severity: "high",
    type: "iam_role",
    on: [[PROD_ACCT, "global", "ci-deploy-oidc"]],
    state: "PERSISTING",
  },
  {
    rule: "V-015",
    title: "Bucket public access block not fully enabled",
    severity: "high",
    type: "s3_bucket",
    on: [
      [PROD_ACCT, "us-east-1", "marketing-assets-prod"],
      [PROD_ACCT, "us-east-1", "invoice-pdfs-archive"],
      [PROD_ACCT, "us-east-1", "checkout-logs"],
      [PROD_ACCT, "us-east-1", "cdn-origin-assets"],
      [PROD_ACCT, "eu-west-1", "web-static-eu"],
      [SHARED_ACCT, "us-east-1", "build-cache-ci"],
      [SHARED_ACCT, "us-east-1", "artifact-mirror"],
      [SHARED_ACCT, "us-east-1", "terraform-state-shared"],
      [SHARED_ACCT, "us-east-1", "container-scan-reports"],
      [SHARED_ACCT, "eu-west-1", "ci-artifacts-eu"],
      [SANDBOX_ACCT, "us-west-2", "data-lake-raw-test"],
      [SANDBOX_ACCT, "us-west-2", "ml-scratch"],
      [SANDBOX_ACCT, "us-west-2", "sandbox-uploads"],
      [SANDBOX_ACCT, "us-west-2", "demo-videos"],
    ],
  },
  {
    rule: "V-015a",
    title: "Account public access block not fully enabled",
    severity: "medium",
    type: "aws_account",
    on: [
      [SHARED_ACCT, "global", "shared-services"],
      [SANDBOX_ACCT, "global", "sandbox"],
    ],
  },
  {
    rule: "V-013",
    title: "Launch template launches instances that accept IMDSv1",
    severity: "high",
    type: "launch_template",
    on: [
      [PROD_ACCT, "us-east-1", "lt-batch-workers"],
      [PROD_ACCT, "us-east-1", "lt-legacy-api"],
      [PROD_ACCT, "us-east-1", "lt-image-resizer"],
      [PROD_ACCT, "us-east-1", "lt-search-indexer"],
      [PROD_ACCT, "us-east-1", "lt-cron-runner"],
      [PROD_ACCT, "eu-west-1", "lt-reporting-eu"],
      [SHARED_ACCT, "us-east-1", "lt-bastion"],
      [SHARED_ACCT, "us-east-1", "lt-gitlab-runner"],
      [SHARED_ACCT, "us-east-1", "lt-jenkins-agent"],
      [SHARED_ACCT, "us-east-1", "lt-legacy-mq"],
      [SANDBOX_ACCT, "us-west-2", "lt-sandbox-dev"],
      [SANDBOX_ACCT, "us-west-2", "lt-perf-test"],
    ],
  },
  {
    rule: "V-013",
    title: "EKS node launch template launches nodes with a metadata hop limit above 1",
    severity: "medium",
    type: "launch_template",
    on: [
      [PROD_ACCT, "us-east-1", "eks-ng-payments-general"],
      [PROD_ACCT, "us-east-1", "eks-ng-payments-batch"],
      [PROD_ACCT, "eu-west-1", "eks-ng-prod-eu-spot"],
      [HUB_ACCT, "us-east-1", "eks-ng-platform"],
    ],
  },
  {
    rule: "V-008",
    title: "EBS snapshot block-public-access blocks new sharing only",
    severity: "medium",
    type: "aws_region",
    on: [
      [PROD_ACCT, "us-east-1", "us-east-1"],
      [PROD_ACCT, "eu-west-1", "eu-west-1"],
      [HUB_ACCT, "us-east-1", "us-east-1"],
    ],
  },
  {
    rule: "V-010",
    title: "Administrator-equivalent AWS-managed policy on a principal without recent use",
    severity: "high",
    type: "iam_role",
    on: [
      [PROD_ACCT, "global", "legacy-admin-break-glass"],
      [PROD_ACCT, "global", "terraform-runner-old"],
      [SHARED_ACCT, "global", "migration-tool-2024"],
      [SHARED_ACCT, "global", "jenkins-admin-old"],
      [SANDBOX_ACCT, "global", "poc-admin"],
    ],
  },
  {
    rule: "V-002",
    title: "CloudTrail log file validation disabled",
    severity: "high",
    type: "cloudtrail_trail",
    on: [
      [PROD_ACCT, "us-east-1", "prod-acct-trail"],
      [SHARED_ACCT, "us-east-1", "shared-services-trail"],
      [SANDBOX_ACCT, "us-west-2", "sandbox-trail"],
      [HUB_ACCT, "us-east-1", "security-hub-trail"],
    ],
  },
  {
    rule: "V-002",
    title: "EKS audit logging disabled",
    severity: "high",
    type: "eks_cluster",
    on: [[PROD_ACCT, "eu-west-1", "prod-eu"]],
  },
  {
    rule: "V-009",
    title: "Role trust to a bare principal id (deleted principal residue)",
    severity: "medium",
    type: "iam_role",
    on: [
      [PROD_ACCT, "global", "vendor-readonly-2023"],
      [PROD_ACCT, "global", "contractor-audit-2024"],
      [SHARED_ACCT, "global", "dr-replication-old"],
      [SHARED_ACCT, "global", "sso-bridge-legacy"],
      [SANDBOX_ACCT, "global", "poc-crossaccount"],
    ],
  },
  {
    rule: "V-008",
    title: "EBS snapshot public sharing not blocked",
    severity: "medium",
    type: "aws_region",
    on: [
      [PROD_ACCT, "us-east-1", "us-east-1"],
      [PROD_ACCT, "eu-west-1", "eu-west-1"],
      [PROD_ACCT, "us-west-2", "us-west-2"],
      [SHARED_ACCT, "us-east-1", "us-east-1"],
      [SHARED_ACCT, "us-west-2", "us-west-2"],
      [SHARED_ACCT, "ap-southeast-1", "ap-southeast-1"],
      [SANDBOX_ACCT, "us-east-1", "us-east-1"],
      [SANDBOX_ACCT, "us-west-2", "us-west-2"],
      [SANDBOX_ACCT, "eu-west-1", "eu-west-1"],
      [SANDBOX_ACCT, "sa-east-1", "sa-east-1"],
      [HUB_ACCT, "us-east-1", "us-east-1"],
      [HUB_ACCT, "eu-west-1", "eu-west-1"],
    ],
  },
  {
    rule: "V-024",
    title: "AWS Config recorder is not recording",
    severity: "medium",
    type: "aws_region",
    on: [
      [SANDBOX_ACCT, "us-east-1", "us-east-1"],
      [SANDBOX_ACCT, "us-west-2", "us-west-2"],
      [SANDBOX_ACCT, "eu-west-1", "eu-west-1"],
      [SANDBOX_ACCT, "ap-northeast-1", "ap-northeast-1"],
      [SANDBOX_ACCT, "sa-east-1", "sa-east-1"],
      [SHARED_ACCT, "ap-southeast-1", "ap-southeast-1"],
      [SHARED_ACCT, "eu-north-1", "eu-north-1"],
    ],
  },
  {
    rule: "V-023",
    title: "ECR repository lets image tags be overwritten",
    severity: "low",
    type: "ecr_repository",
    on: [
      [SHARED_ACCT, "us-east-1", "payments-api"],
      [SHARED_ACCT, "us-east-1", "web-frontend"],
      [SHARED_ACCT, "us-east-1", "batch-runner"],
      [SHARED_ACCT, "us-east-1", "ledger-sync"],
      [SHARED_ACCT, "us-east-1", "notifications"],
      [SHARED_ACCT, "us-east-1", "search-indexer"],
      [SHARED_ACCT, "us-east-1", "image-resizer"],
      [SHARED_ACCT, "us-east-1", "partner-gateway"],
      [SHARED_ACCT, "us-east-1", "admin-portal"],
      [SHARED_ACCT, "us-east-1", "fraud-scoring"],
      [SHARED_ACCT, "eu-west-1", "web-frontend-eu"],
    ],
  },
  {
    rule: "V-023",
    title: "Workload runs an image by tag, not by digest",
    severity: "low",
    type: "k8s_deployment",
    on: [
      [PROD_ACCT, "us-east-1", "payments/checkout-api"],
      [PROD_ACCT, "us-east-1", "payments/ledger-sync"],
      [PROD_ACCT, "us-east-1", "payments/fraud-scoring"],
      [PROD_ACCT, "us-east-1", "web/frontend"],
      [PROD_ACCT, "us-east-1", "web/admin-portal"],
      [PROD_ACCT, "us-east-1", "search/indexer"],
      [PROD_ACCT, "eu-west-1", "web/frontend-eu"],
      [PROD_ACCT, "eu-west-1", "payments/checkout-api-eu"],
      [HUB_ACCT, "us-east-1", "ops/log-shipper"],
      [HUB_ACCT, "us-east-1", "ops/metrics-agent"],
    ],
  },
  // The findings behind the ranked risks on the Risks page (demo-estate.ts demoPosture): each risk names these rows.
  {
    rule: "V-010",
    title: "IAM privilege-escalation actions allowed on Resource *",
    severity: "high",
    type: "iam_user",
    on: [[PROD_ACCT, "global", "ci-deploy-bot"]],
    state: "PERSISTING",
  },
  {
    rule: "V-041",
    title: "IAM role with no recorded use in 90 days; consumer status unknown",
    severity: "medium",
    type: "iam_role",
    on: [
      [PROD_ACCT, "global", "exports-reader-legacy"],
      [PROD_ACCT, "global", "partner-sync-2024"],
    ],
    state: "PERSISTING",
  },
  {
    rule: "V-002",
    title: "S3 data events not recorded for a sensitive bucket",
    severity: "medium",
    type: "s3_bucket",
    on: [
      [PROD_ACCT, "us-east-1", "prod-invoices"],
      [PROD_ACCT, "us-east-1", "prod-ledger-archive"],
    ],
    state: "PERSISTING",
  },
  {
    rule: "V-022",
    title: "Console user with a password and no MFA",
    severity: "medium",
    type: "iam_user",
    on: [
      [PROD_ACCT, "global", "jalvarez"],
      [PROD_ACCT, "global", "mchen"],
      [PROD_ACCT, "global", "ops-oncall"],
      [PROD_ACCT, "global", "finance-reports"],
      [PROD_ACCT, "global", "rokafor"],
      [SHARED_ACCT, "global", "spatel"],
      [SHARED_ACCT, "global", "build-admin"],
      [SHARED_ACCT, "global", "tnguyen"],
      [SHARED_ACCT, "global", "lberg"],
      [SANDBOX_ACCT, "global", "akowalski"],
      [SANDBOX_ACCT, "global", "intern-2024"],
      [SANDBOX_ACCT, "global", "dhaddad"],
      [SANDBOX_ACCT, "global", "qa-shared"],
      [SANDBOX_ACCT, "global", "emensah"],
    ],
    state: "PERSISTING",
  },
];

// The states a board that has run a while carries, in a fixed spread: most are open, a few new, changed or reopened,
// some suppressed by a signed exception, some resolved, a few not seen by the last scan.
const DEMO_STATES: readonly Row["state"][] = [
  "PERSISTING",
  "OPEN",
  "PERSISTING",
  "NEW",
  "PERSISTING",
  "OPEN",
  "RESOLVED",
  "PERSISTING",
  "CHANGED",
  "SUPPRESSED",
  "PERSISTING",
  "REOPENED",
  "OPEN",
  "RESOLVED",
  "UNOBSERVED",
];

const ALIAS = new Map(DEMO_ESTATE_ACCOUNTS.map((a) => [a.id, a.alias]));

// The watched clusters, by where they run: the board names the one a cluster or workload finding is in, so the
// clusters table and Risks count the same findings.
export const DEMO_REGIONS =
  "us-east-1,us-east-2,us-west-1,us-west-2,ca-central-1,eu-west-1,eu-west-2,eu-west-3,eu-central-1,eu-north-1,ap-south-1,ap-northeast-1,ap-northeast-2,ap-northeast-3,ap-southeast-1,ap-southeast-2,sa-east-1".split(
    ",",
  );
export const DEMO_REGION_SCOPES = DEMO_REGIONS.map((region) => ({ account: PROD_ACCT, region }));
export const CLUSTERS = [
  [HUB_ACCT, R1, "platform-hub"],
  [PROD_ACCT, R1, "payments-prod-cluster"],
  [PROD_ACCT, R2, "prod-eu"],
] as const;
function clusterOf(type: string, account: string, region: string, name: string): string | undefined {
  if (type === "eks_cluster") return name;
  if (type !== "k8s_deployment") return undefined;
  return CLUSTERS.find(([a, r]) => a === account && r === region)?.[2];
}

function resourceName(type: string, account: string, region: string, name: string): string {
  switch (type) {
    case "iam_role":
      return `arn:aws:iam::${account}:role/${name}`;
    case "iam_user":
      return `arn:aws:iam::${account}:user/${name}`;
    case "s3_bucket":
    case "aws_region":
      return name;
    case "aws_account":
      return account;
    case "rds_instance":
      return `arn:aws:rds:${region}:${account}:db:${name}`;
    case "eks_cluster":
      return `arn:aws:eks:${region}:${account}:cluster/${name}`;
    case "launch_template":
      return `arn:aws:ec2:${region}:${account}:launch-template/${name}`;
    case "load_balancer":
      return name;
    case "cloudtrail_trail":
      return `arn:aws:cloudtrail:${region}:${account}:trail/${name}`;
    case "ecr_repository":
      return `arn:aws:ecr:${region}:${account}:repository/${name}`;
    default:
      return name;
  }
}

/**
 * The demo board: `total` findings (`critical` of them critical) cycled from the estate's kinds. Each row carries its
 * rule's real title and guidance, a resource with its estate name, and a fingerprint the findings bundle shares.
 */
export function demoEstateBoard(total = 120, critical = 10): BigBoard {
  const base = dashboardInput();
  const places = KINDS.flatMap((k) => k.on.map((on) => ({ k, on })));
  const crit = places.filter((p) => p.k.severity === "critical");
  const rest = places.filter((p) => p.k.severity !== "critical");
  // Every critical place (up to `critical`), then every other place until the board holds `total`: each row is its own
  // resource, as a scan of a running estate finds it.
  const chosen = [...crit.slice(0, critical), ...rest].slice(0, total);
  const rows: Row[] = [];
  const bundle: Finding[] = [];
  const evidenceRecords: EvidenceRecord[] = [];
  const baseEv = sampleEvidence();
  chosen.forEach(({ k, on: [account, region, name] }, i) => {
    const res = resourceName(k.type, account, region === "global" ? R1 : region, name);
    const fp = fingerprintFor(k.rule, 1, [`${EID}:${account}:${res}:${k.title}`]);
    const fid = findingIdFor(fp);
    const rawState = k.state ?? DEMO_STATES[i % DEMO_STATES.length] ?? "OPEN";
    const suppressible = !isNeverQuiet(k.rule) && exceptionFloor(k.rule) === null && k.severity !== "critical";
    const state: Row["state"] = rawState === "SUPPRESSED" && !suppressible ? "PERSISTING" : rawState;
    const cluster = clusterOf(k.type, account, region, name);
    // A region-wide setting names the region as its resource; "us-east-1 in us-east-1" says it twice.
    const where = region === "global" || name === region ? "" : ` in ${region}`;
    // A row first seen by the newest scan is new; any other was first seen at least a day before it.
    const age = state === "NEW" ? 0 : Math.max(1, (i * 11) % 160);
    const copy = CHECK_COPY[`${k.rule}::${k.title}`];
    const alias = ALIAS.get(account);
    const evId = demoEvidenceId(`${fid}:primary`);
    const evHash = createHash("sha256").update(`wardensec demo ahash ${fid}`).digest("hex");
    const evVhash = createHash("sha256").update(`wardensec demo vhash ${fid}`).digest("hex");
    const handle = `res-${1000 + i}`;
    evidenceRecords.push({
      ...baseEv,
      eid: evId,
      ahash: evHash,
      vhash: evVhash,
      source: {
        ...baseEv.source,
        account,
        region,
        response_sha256: evHash,
      },
      resource: {
        ...baseEv.resource,
        handle,
        stable_id_h: createHash("sha256").update(`wardensec demo stable ${res}`).digest("hex").slice(0, 32),
      },
      observed_at: "2026-09-10T06:00:00Z",
      material: { Rule: k.rule, Resource: name, Account: alias ?? account, Region: region, Check: k.title },
    });
    const row: Row = {
      fid,
      rule_id: k.rule,
      title: k.title,
      severity: k.severity,
      state,
      age_days: age,
      first_seen: new Date(Date.parse("2026-09-10T06:00:00Z") - age * 86_400_000).toISOString().replace(".000Z", "Z"),
      last_seen: "2026-09-10T06:00:00Z",
      account: alias === undefined ? { id: account } : { id: account, alias },
      ...(region === "global" ? {} : { region }),
      ...(cluster === undefined ? {} : { cluster }),
      resources: [{ type: k.type, handle, name: res }],
      observed: `${copy?.label === undefined ? k.title : `${copy.label[0]?.toUpperCase()}${copy.label.slice(1)}`}: ${name}${where} (${alias ?? account}).`,
      ...(copy?.what === undefined ? {} : { what: copy.what }),
      ...(copy?.why === undefined ? {} : { why: copy.why }),
      ...(copy?.fix === undefined ? {} : { fix: copy.fix }),
      ...(copy?.agent === undefined ? {} : { agent: copy.agent }),
      ...(copy?.runbook === undefined ? {} : { runbook: copy.runbook }),
      evidence: [evId],
      evidence_cited: 1,
      evidence_joined: 1,
      resources_total: 1,
      ...(i % 4 === 0
        ? {
            verdict: {
              verdict: "supported" as const,
              reason: `the record names ${name}`,
              ev: evId,
            },
          }
        : {}),
      ...(state === "SUPPRESSED"
        ? {
            suppression: {
              id: `S-${String(1000 + i).padStart(4, "0")}`,
              expires: "2026-10-08T06:00:00Z",
              owner: "alice@example.com",
            },
          }
        : {}),
    };
    rows.push(row);
    bundle.push({
      ...sampleFinding(),
      finding_id: fid,
      fingerprint: fp,
      rule_id: k.rule,
      rule_version: "1.0",
      title: k.title,
      mode: "state",
      severity: { floor: "info", ceiling: "critical", assigned: k.severity, reasons: [] },
      state,
      first_seen: row.first_seen,
      last_seen: row.last_seen,
      age_days: age,
      ...(state === "RESOLVED" ? { resolved_at: row.last_seen } : {}),
      ...(state === "CHANGED" ? { change: [{ path: "material.Resource", from_hash: evVhash, to_hash: evHash }] } : {}),
      ...(state === "SUPPRESSED" && row.suppression !== undefined
        ? {
            suppression: {
              id: row.suppression.id as NonNullable<Finding["suppression"]>["id"],
              expires: row.suppression.expires,
            },
          }
        : {}),
      account,
      region: region,
      resources: [{ handle, type: "AWS::IAM::Role", asset_class: "identity" }],
      evidence: [{ ref: evId, fields: ["material.Resource"], ahash_at_eval: evHash }],
      facts: { check: "demo", index: i },
    });
  });
  const OPEN: ReadonlySet<Row["state"]> = new Set(["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN"]);
  const openOf = (sev: Row["severity"]) => rows.filter((r) => r.severity === sev && OPEN.has(r.state)).length;
  const clusters = CLUSTERS;
  const coverage: DashboardInput["coverage"] = {
    ...base.coverage,
    accounts: [4, 4],
    regions: [DEMO_REGIONS.length, DEMO_REGIONS.length],
    clusters: [3, 3],
    clusters_from_aws: [3, 3],
    // Each cluster named, as the run reads it: the hub's from inside, the two others through the reader
    // each runs, all three from AWS too, so "3 of 3" and the rows say one thing.
    cluster_rows: clusters.map(([account, region, name]) => ({
      account,
      region,
      name,
      observation: name === "platform-hub" ? "resident" : "aws",
      observed_from_aws: true,
      inside_read_at: base.run.finished,
    })),
    collectors: [30, 30],
    controls: { pass: 9, fail: 0, na: 0 },
    // Every collector read every account (VPC flow logs are off in this estate, so nothing reads them).
    receipts: [
      ...DEMO_ESTATE_ACCOUNTS.flatMap((a) =>
        CollectorId.options
          .filter((c) => c !== "flowlogs")
          .map((collector) => ({ collector, account: a.id, status: "OK" as const })),
      ),
      ...DEMO_REGION_SCOPES.map(({ account, region }) => ({
        collector: "eks",
        account,
        region,
        status: "OK" as const,
      })),
      ...clusters.map(([account, region, cluster]) => ({
        collector: "eks",
        account,
        region,
        cluster,
        status: "OK" as const,
      })),
    ],
  };
  const suppressedCount = rows.filter((r) => r.state === "SUPPRESSED").length;
  const coverageLine = demoCoverageProjection({ coverage }, DEMO_FEATURES, suppressedCount).summary;
  const digest = (s: string) => createHash("sha256").update(`wardensec demo ${s}`).digest("hex");
  return {
    input: {
      ...base,
      run: { ...base.run, state: "COMPLETE", degraded_by: [] },
      trust_line: coverageLine,
      consequence_line: "",
      config_lines: [],
      declared_lines: base.declared_lines,
      model_line: "llm: narrative ready; every claim checked by the second opinion",
      coverage,
      accounts: DEMO_ESTATE_ACCOUNTS.map((a) => ({ id: a.id, alias: a.alias })),
      suppressions_expiring: [],
      links: Object.fromEntries(
        Object.entries(base.links).map(([k, v]) => [
          k,
          typeof v === "string" ? v.replaceAll(`wardensec-state-${DASH_ACCT_A}`, `wardensec-state-${HUB_ACCT}`) : v,
        ]),
      ) as DashboardInput["links"],
      footer: {
        ...base.footer,
        image_digest: `sha256:${digest("image 1.0.0")}`,
        policy_hash: digest("policy 1.0.0"),
        policy_git_sha: digest("git 1.0.0").slice(0, 13),
      },
      history: {
        ...base.history,
        // The daily scans before this one, every one complete over the same estate; the newest counts this board.
        runs: base.history.runs.map((r, i, all) => {
          const back = all.length - 1 - i;
          const count = (st: Row["state"]) => rows.filter((x) => x.state === st).length;
          return {
            ...r,
            state: "COMPLETE" as const,
            coverage_line: "Warden read 4 accounts, 17 regions and 3 clusters.",
            counts:
              back === 0
                ? {
                    new: count("NEW"),
                    changed: count("CHANGED"),
                    reopened: count("REOPENED"),
                    resolved: count("RESOLVED"),
                    open_critical: openOf("critical"),
                    open_high: openOf("high"),
                    unobserved: count("UNOBSERVED"),
                    suppressed: count("SUPPRESSED"),
                  }
                : {
                    ...r.counts,
                    open_critical: openOf("critical") + (back > 20 ? 2 : back > 6 ? 1 : 0),
                    open_high: openOf("high") + Math.round(back / 4),
                    suppressed: count("SUPPRESSED"),
                  },
          };
        }),
      },
      findings: rows,
    },
    bundle,
    evidence: evidenceRecords,
  };
}

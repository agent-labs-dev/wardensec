import { EID, SHA_A, finding as sampleFinding } from "../../model/__fixtures__/samples.js";
import type { AccountReads } from "../../model/account-reads.js";
import type { EvidenceRecord } from "../../model/evidence.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import { isOwnFinding } from "../../model/own-finding.js";
import type { JsonValue as Json } from "../../model/primitives.js";
import { buildAgentPrompt } from "../../render/agent-prompt.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { copyFor } from "../../render/templates.js";
import { projectEvidence } from "../../rules/evidence-view.js";
import { detectorAbsentRegions } from "../../rules/finding-checks.js";
import { selfCodeSpec } from "../../rules/selfcodes/index.js";
import { declaredLinesOf } from "../../run/digest.js";

// DEMO ONLY (tools/console-fresh.ts, scenario "first-scan"): a new install right after its first full scan, the estate
// the first live install of the alpha.3 candidate read, as this release's rules write it. One account in 17 regions with
// one EKS cluster; the scan made all 400 of its reads, and its account read counts 395 of 396 planned scopes, because
// MemoryDB has no host in one region. The live scan filed 133 findings: 17 of its 19 criticals were one cause,
// GuardDuty off, one row per region, and root without MFA was high. This release still files GuardDuty off per region
// and grades root without MFA critical, so the same estate gives 133 findings
// (20 critical, 23 high, 16 medium, 27 low, 47 info), and 8 rows of Warden's checks on itself (rule V-025: 2 high,
// 5 medium, 1 info). The organization's list of accounts could not be read; groups of cluster objects could not be
// read. (The offline run writes no footprint, so the 18 places Warden could not list its own resources in are not shown
// here.) The run summary carries the ledger's counts, Warden's own rows included, as the run writes them. Each row
// carries the guidance and the agent brief the run attaches. Every name is invented; the account is the offline
// estate's, and the install's own.

type Row = DashboardInput["findings"][number];
type Sev = Row["severity"];

export const FIRST_SCAN_REGIONS = [
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-northeast-3",
  "ap-south-1",
  "ap-southeast-1",
  "ap-southeast-2",
  "ca-central-1",
  "eu-central-1",
  "eu-north-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "sa-east-1",
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
] as const;

/** The live facts this scenario holds to, for tests that compare pages against them. */
export const FIRST_SCAN_FACTS = Object.freeze({
  open: 133,
  by: Object.freeze({ critical: 20, high: 23, medium: 16, low: 27, info: 47 }),
  own: 8,
  ownBy: Object.freeze({ critical: 0, high: 2, medium: 5, low: 0, info: 1 }),
  reads: 400,
  scopes: { planned: 396, completed: 395 },
  regions: FIRST_SCAN_REGIONS.length,
  crdGroups: 6,
  notOffered: { service: "memorydb", region: "ap-northeast-3" },
});

const REGIONAL = [
  "ec2",
  "rds",
  "eks",
  "guardduty",
  "kms",
  "elb",
  "apigateway",
  "lambda",
  "ecr",
  "secretsmanager",
  "ssm",
  "sns",
  "sqs",
  "cognito",
  "accessanalyzer",
  "config",
  "logs",
  "events",
  "backup",
  "inspector2",
  "dataservices",
  "ai-surface",
  "securityhub",
] as const;
const GLOBAL = ["iam", "orgs", "cloudtrail-posture", "cloudtrail-events", "s3", "account-contacts"] as const;

interface Spec {
  readonly rule: string;
  readonly title: string;
  readonly sev: Sev;
  readonly n: number;
  /** Where each row is: per region, in the cluster, or global. */
  readonly at: "region" | "cluster" | "global" | "home";
  readonly name?: (i: number) => string;
}

// 133 rows: V-001 1, V-002 20, V-003 7, V-008 1, V-009 5, V-011a 2, V-012 7, V-013a 3, V-014a 3, V-022 1, V-023 8,
// V-043 1, V-051 71, V-100 3.
const SPECS: readonly Spec[] = [
  {
    rule: "V-002",
    title: "GuardDuty detector absent in an enabled region",
    sev: "critical",
    n: FIRST_SCAN_REGIONS.length,
    at: "region",
  },
  { rule: "V-022", title: "Root account has no MFA", sev: "critical", n: 1, at: "global", name: () => "root" },
  {
    rule: "V-002",
    title: "No multi-region trail covers the account",
    sev: "critical",
    n: 1,
    at: "home",
    name: () => "audit-trail",
  },
  {
    rule: "V-009",
    title: "Third-party role trust without sts:ExternalId",
    sev: "critical",
    n: 1,
    at: "global",
    name: () => "vendor-integration",
  },
  {
    rule: "V-001",
    title: "Credential-shaped inline value in workload configuration",
    sev: "high",
    n: 1,
    at: "cluster",
    name: () => "payments-api",
  },
  {
    rule: "V-002",
    title: "EKS authenticator logging disabled",
    sev: "high",
    n: 1,
    at: "home",
    name: () => "reference-cluster",
  },
  { rule: "V-002", title: "No multi-region organization trail", sev: "high", n: 1, at: "global" },
  {
    rule: "V-011a",
    title: "Root-attached service control policies do not deny every guarded tamper action",
    sev: "high",
    n: 1,
    at: "global",
    name: () => "o-example0001",
  },
  {
    rule: "V-011a",
    title: "No root-attached resource control policy requires aws:PrincipalOrgID",
    sev: "high",
    n: 1,
    at: "global",
    name: () => "o-example0001",
  },
  {
    rule: "V-012",
    title: "EKS access entry grants cluster-admin",
    sev: "high",
    n: 2,
    at: "home",
    name: (i) => `arn:aws:iam::ACCOUNT:role/platform-admin-${i + 1}`,
  },
  {
    rule: "V-012",
    title: "ClusterRole grants escalate, bind or impersonate",
    sev: "high",
    n: 1,
    at: "cluster",
    name: () => "ci-deployer",
  },
  {
    rule: "V-013a",
    title: "Account IMDS defaults do not require IMDSv2 with hop limit 1",
    sev: "high",
    n: 1,
    at: "global",
    name: () => "instance-metadata-defaults",
  },
  {
    rule: "V-014a",
    title: "EKS API endpoint public to any address",
    sev: "high",
    n: 1,
    at: "home",
    name: () => "reference-cluster",
  },
  {
    rule: "V-012",
    title: "ClusterRole grants cluster-wide secrets read",
    sev: "medium",
    n: 2,
    at: "cluster",
    name: (i) => `secrets-sync-${i + 1}`,
  },
  {
    rule: "V-013a",
    title: "EC2 instance metadata hop limit above 1",
    sev: "medium",
    n: 1,
    at: "home",
    name: () => "i-0a1b2c3d4e5f60718",
  },
  {
    rule: "V-013a",
    title: "Weak-IMDS instance set",
    sev: "medium",
    n: 1,
    at: "home",
    name: () => "i-0a1b2c3d4e5f60719",
  },
  {
    rule: "V-023",
    title: "Workload runs an image from a registry outside the allowed list",
    sev: "medium",
    n: 3,
    at: "cluster",
    name: (i) => `ingest-worker-${i + 1}`,
  },
  {
    rule: "V-051",
    title: "Customer KMS key is scheduled for deletion",
    sev: "high",
    n: 13,
    at: "home",
    name: (i) => `key-${String(i + 1).padStart(2, "0")}-archive`,
  },
  {
    rule: "V-009",
    title: "Role trusts an account outside the organization",
    sev: "medium",
    n: 2,
    at: "global",
    name: (i) => `partner-read-${i + 1}`,
  },
  {
    rule: "V-003",
    title: "IAM role created outside the deployment pipeline",
    sev: "medium",
    n: 3,
    at: "global",
    name: (i) => `hand-made-role-${i + 1}`,
  },
  {
    rule: "V-014a",
    title: "Lambda function URL allows unauthenticated calls",
    sev: "medium",
    n: 2,
    at: "home",
    name: (i) => `webhook-${i + 1}`,
  },
  {
    rule: "V-008",
    title: "Snapshot shared outside the organization",
    sev: "medium",
    n: 1,
    at: "home",
    name: () => "snap-0fedcba987654321",
  },
  {
    rule: "V-100",
    title: "Account password policy is weaker than the usual baseline",
    sev: "medium",
    n: 1,
    at: "global",
  },
  {
    rule: "V-012",
    title: "RoleBinding grants edit on a system namespace",
    sev: "low",
    n: 2,
    at: "cluster",
    name: (i) => `ops-edit-${i + 1}`,
  },
  {
    rule: "V-009",
    title: "Role trusts a whole account rather than a principal",
    sev: "low",
    n: 2,
    at: "global",
    name: (i) => `cross-read-${i + 1}`,
  },
  {
    rule: "V-003",
    title: "IAM user with an access key and console access",
    sev: "low",
    n: 2,
    at: "global",
    name: (i) => `build-user-${i + 1}`,
  },
  {
    rule: "V-023",
    title: "Container image has no provenance attestation",
    sev: "low",
    n: 5,
    at: "cluster",
    name: (i) => `service-${i + 1}`,
  },
  { rule: "V-100", title: "Account password policy allows reuse", sev: "low", n: 2, at: "global" },
  {
    rule: "V-051",
    title: "Access key not rotated in 90 days",
    sev: "low",
    n: 14,
    at: "global",
    name: (i) => `service-user-${i + 1}`,
  },
  {
    rule: "V-003",
    title: "IAM role unused for 90 days",
    sev: "info",
    n: 2,
    at: "global",
    name: (i) => `legacy-role-${i + 1}`,
  },
  {
    rule: "V-051",
    title: "Customer KMS key has no rotation",
    sev: "info",
    n: 13,
    at: "home",
    name: (i) => `key-${String(i + 20).padStart(2, "0")}-app`,
  },
  {
    rule: "V-051",
    title: "Security group allows all outbound traffic",
    sev: "info",
    n: 31,
    at: "region",
    name: (i) => `sg-${(0x1000 + i).toString(16)}0000000default`,
  },
  {
    rule: "V-043",
    title: "A principal used a privilege tier for the first time",
    sev: "info",
    n: 1,
    at: "global",
    name: () => "release-bot",
  },
];

// Warden's checks on itself: 2 high, 5 medium, 1 info, by the self codes' own titles.
const OWN: readonly {
  readonly code: Parameters<typeof selfCodeSpec>[0] | null;
  readonly title?: string;
  readonly sev: Sev;
}[] = [
  { code: "ORG_DELEGATION_MISSING", sev: "high" },
  { code: "DEADMAN_UNSUBSCRIBED", sev: "high" },
  { code: "SETUP_PLANE_OPEN", sev: "medium" },
  // By its title: the live install showed this row, and this build has no emitter for its code.
  { code: null, title: "Scanner not on a dedicated node group", sev: "medium" },
  { code: "SECRET_STORE_SHARED", sev: "medium" },
  { code: "ADMISSION_MANAGER_IS_HUMAN", sev: "medium" },
  { code: "BASELINE_UNVERIFIED", sev: "medium" },
  { code: null, title: "Configured CRD groups unreadable", sev: "info" },
];

function regionOf(i: number): string {
  return FIRST_SCAN_REGIONS[i % FIRST_SCAN_REGIONS.length] ?? "us-east-1";
}

// Each rule's own runbook (its remediation), so a row's guidance is its rule's, as the run writes it.
const TEMPLATE_OF: Readonly<Record<string, string>> = {
  "V-001": "R-02",
  "V-002": "R-03",
  "V-003": "R-05",
  "V-008": "R-06",
  "V-009": "R-07",
  "V-011a": "R-12",
  "V-012": "R-09",
  "V-013a": "R-12",
  "V-014a": "R-13",
  "V-022": "R-10",
  "V-023": "R-14",
  "V-025": "R-01",
  "V-043": "R-18",
  "V-051": "R-29",
  "V-100": "R-13",
};

// What the run's digest says it saw, for the rows a person opens first; the rest say the title, the name and where.
const OBSERVED: Readonly<Record<string, (name: string, account: string) => string>> = {
  "V-009::Third-party role trust without sts:ExternalId": (name) =>
    `Role ${name} trusts account 999988887777, outside your organization, with no sts:ExternalId condition in its trust policy: anyone in that account allowed to assume roles can use it.`,
  "V-002::GuardDuty detector absent in an enabled region": () =>
    "The list of GuardDuty detectors came back empty in this region.",
  "V-022::Root account has no MFA": (_name, account) =>
    `The root user of account ${account} has no MFA device, and its password can sign in to the console.`,
  "V-002::No multi-region trail covers the account": (name) =>
    `No trail records every region: ${name} records its home region only.`,
};

// A record id the run's own shape allows (e/ and 12 base58 letters): "FrstScan" and the row's number in base58.
const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
function b58(n: number): string {
  let out = "";
  let k = n;
  for (let i = 0; i < 4; i++) {
    out = (B58[k % 58] ?? "1") + out;
    k = Math.floor(k / 58);
  }
  return out;
}

function observedOf(title: string, name: string | undefined, where: Pick<Row, "region" | "cluster">): string {
  const place =
    where.cluster !== undefined
      ? `in the cluster ${where.cluster}`
      : where.region === undefined || where.region === "global"
        ? "account-wide"
        : `in region ${where.region}`;
  return `${title}${name === undefined ? "" : `: ${name}`}, ${place}.`;
}

/** The same first scan read from another install's shape (tools/console-fresh.ts, the scenarios after first-scan). */
export interface FirstScanVariant {
  /** Warden runs as ECS tasks on Fargate: no cluster rows, no Kubernetes reads, and the board's ECS lines. */
  readonly hosting?: "ecs";
  /** The account's only trail is another account's organization trail: its own trail rows are V-002's for that. */
  readonly orgTrail?: boolean;
  /** Rows the product's own checks filed from the variant's inputs (scenario-checks.ts), as their rules filed them. */
  readonly filed?: readonly Finding[];
  /** The resource each filed rule's row names, by rule. */
  readonly names?: Readonly<Record<string, string>>;
}

// What only an EKS install's estate gives: the rows of the cluster Warden runs in, and Warden's checks of it.
const EKS_TITLES: ReadonlySet<string> = new Set([
  "EKS authenticator logging disabled",
  "EKS access entry grants cluster-admin",
  "EKS API endpoint public to any address",
]);
const EKS_OWN: ReadonlySet<string> = new Set([
  "Scanner not on a dedicated node group",
  "SECRET_STORE_SHARED",
  "ADMISSION_MANAGER_IS_HUMAN",
  "Configured CRD groups unreadable",
  // The previous run's image read against its pod: the live ECS install's first scan did not raise it.
  "BASELINE_UNVERIFIED",
]);
// The account's own trail rows, which a member under another account's organization trail does not get.
const OWN_TRAIL: ReadonlySet<string> = new Set([
  "No multi-region trail covers the account",
  "No multi-region organization trail",
]);

export interface FirstScanBoard {
  readonly input: DashboardInput;
  readonly bundle: Finding[];
  readonly accountReads: AccountReads;
  /** The records the critical rows cite, as the run keeps them (state/s3.ts putEvidence). */
  readonly evidence: readonly EvidenceRecord[];
}

/** The record each critical row rests on: the call that read it, and the fields that decided it. */
const CITED: Readonly<
  Record<
    string,
    {
      readonly kind: EvidenceRecord["kind"];
      readonly api: string;
      readonly type: string;
      readonly region?: string;
      readonly material: Readonly<Record<string, Json>>;
      readonly fields: readonly string[];
    }
  >
> = {
  "V-009::Third-party role trust without sts:ExternalId": {
    kind: "iam.role",
    api: "iam:GetAccountAuthorizationDetails",
    type: "AWS::IAM::Role",
    material: {
      AssumeRolePolicyDocument: {
        Statement: [
          { Effect: "Allow", Principal: { AWS: "arn:aws:iam::999988887777:root" }, Action: "sts:AssumeRole" },
        ],
      },
      TrustConditions: [],
    },
    fields: ["material.AssumeRolePolicyDocument.Statement[].Principal", "material.TrustConditions"],
  },
  "V-022::Root account has no MFA": {
    kind: "iam.credential_report",
    api: "iam:GetCredentialReport",
    type: "AWS::IAM::User",
    material: {
      user: "<root_account>",
      mfa_active: false,
      password_enabled: "not_supported",
      access_key_1_active: false,
    },
    fields: ["material.mfa_active", "material.access_key_1_active"],
  },
  "V-002::No multi-region trail covers the account": {
    kind: "cloudtrail.trail",
    api: "cloudtrail:DescribeTrails",
    type: "AWS::CloudTrail::Trail",
    region: "us-east-1",
    material: {
      IsMultiRegionTrail: false,
      IsOrganizationTrail: false,
      HomeRegion: "us-east-1",
      LogFileValidationEnabled: true,
    },
    fields: ["material.IsMultiRegionTrail", "material.IsOrganizationTrail", "material.HomeRegion"],
  },
};

/**
 * The first scan's board over a run's own board (its run, times, links and footer): the rows, coverage and history as
 * the live install's first scan wrote them.
 */
export function firstScanBoard(base: DashboardInput, scopeHash: string, v: FirstScanVariant = {}): FirstScanBoard {
  const ecs = v.hosting === "ecs";
  const account = base.accounts[0]?.id ?? "123456789012";
  const cluster = base.coverage.cluster_rows?.[0]?.name ?? "reference-cluster";
  const home = "us-east-1";
  const at = base.run.started;
  const rows: Row[] = [];
  const bundle: Finding[] = [];
  const evidence: EvidenceRecord[] = [];
  let k = 0;
  const add = (
    rule: string,
    title: string,
    sev: Sev,
    where: Pick<Row, "region" | "cluster">,
    name?: string,
    filed?: Finding,
  ) => {
    const fingerprint = filed?.fingerprint ?? fingerprintFor(rule, 1, [`${EID}:first-scan-${k}`]);
    const fid = filed?.finding_id ?? findingIdFor(fingerprint);
    // A row the scan files on its first run is its baseline; one it could not judge stays unobserved.
    const state: Row["state"] = filed?.state === "UNOBSERVED" ? "UNOBSERVED" : "BASELINE";
    const region = where.region;
    const shown = name?.replace("ACCOUNT", account);
    const seen = CITED[`${rule}::${title}`]?.type ?? filed?.resources[0]?.type ?? "resource";
    const resources = shown === undefined ? [] : [{ type: seen, handle: `res-${7000 + k}`, name: shown }];
    const regions = filed === undefined ? [] : detectorAbsentRegions(filed);
    const observed =
      regions.length > 0
        ? `No GuardDuty detector in ${regions.join(", ")}.`
        : (OBSERVED[`${rule}::${title}`]?.(shown ?? "", account) ??
          filed?.coverage_note ??
          observedOf(title, shown, where));
    const ref = `e/FrstScan${b58(k)}`;
    const cites = CITED[`${rule}::${title}`];
    if (cites !== undefined)
      evidence.push({
        eid: ref,
        ahash: SHA_A,
        vhash: SHA_A,
        kind: cites.kind,
        source: {
          account,
          api: cites.api,
          page: 1,
          region: cites.region ?? "global",
          request: {},
          response_sha256: SHA_A,
        },
        resource: { handle: `res-${7000 + k}`, stable_id_h: "ab2e0d37500e4ae2c8f6455bfa355439", type: cites.type },
        observed_at: at,
        material: { ...cites.material },
        volatile: {},
        untrusted: {},
        fingerprints: {},
        asset_class: "identity",
        collector_run_id: base.run.run_id,
      } as EvidenceRecord);
    const { region: _sampleRegion, ...sample } = sampleFinding();
    const template = (TEMPLATE_OF[rule] ?? sample.remediation_template) as Finding["remediation_template"];
    const finding = {
      ...sample,
      finding_id: fid,
      fingerprint,
      rule_id: rule,
      rule_version: "1.0",
      title,
      mode: "state",
      severity: { floor: "info", ceiling: "critical", assigned: sev, reasons: [] },
      state,
      first_seen: at,
      last_seen: at,
      age_days: 0,
      account,
      region: region ?? "global",
      resources: resources.map((r) => ({ handle: r.handle, type: "AWS::IAM::Role", asset_class: "identity" })),
      evidence: [{ ref: EID, fields: ["material.PasswordEnabled"], ahash_at_eval: SHA_A }],
      facts: filed === undefined ? { check: "first-scan", index: k } : { ...filed.facts },
      remediation_template: filed?.remediation_template ?? template,
      ...(filed?.coverage_note === undefined ? {} : { coverage_note: filed.coverage_note }),
    } as Finding;
    // The guidance and the agent brief, as the run's digest attaches them to every row (run/digest.ts).
    const copy = copyFor(finding);
    const row: Row = {
      fid,
      rule_id: rule,
      title,
      severity: sev,
      state,
      age_days: 0,
      first_seen: at,
      last_seen: at,
      account: { id: account },
      ...where,
      resources,
      observed,
      what: copy.what,
      why: copy.why,
      fix: copy.fix,
      agent: buildAgentPrompt({
        finding,
        copy,
        evidence: projectEvidence(finding, { records: [] }),
        resources,
        resources_total: resources.length,
        standing_rules: [],
      }),
      runbook: copy.runbook,
      evidence: [ref],
      ...(cites === undefined ? {} : { cited: [{ ref, fields: [...cites.fields] }] }),
      evidence_cited: 1,
      evidence_joined: 1,
      resources_total: resources.length,
    };
    rows.push(row);
    bundle.push(finding);
    k += 1;
  };
  const specs = SPECS.filter(
    (s) =>
      !(ecs && (s.at === "cluster" || EKS_TITLES.has(s.title) || s.sev === "critical")) &&
      !(v.orgTrail === true && OWN_TRAIL.has(s.title)),
  );
  for (const s of specs) {
    for (let i = 0; i < s.n; i++) {
      const where =
        s.at === "region"
          ? { region: regionOf(i) }
          : s.at === "cluster"
            ? { region: home, cluster }
            : s.at === "home"
              ? { region: home }
              : { region: "global" };
      add(s.rule, s.title, s.sev, where, s.name?.(i));
    }
  }
  for (const o of ecs ? OWN.filter((x) => !EKS_OWN.has(x.code ?? x.title ?? "")) : OWN) {
    add("V-025", o.code === null ? (o.title ?? "") : selfCodeSpec(o.code).title, o.sev, { region: "global" });
  }
  // What the product's own checks filed for the variant's inputs (scenario-checks.ts), each as its rule filed it.
  for (const f of v.filed ?? []) {
    add(
      f.rule_id,
      f.title,
      f.severity.assigned,
      f.region === undefined ? {} : { region: f.region },
      f.resources.length === 0 ? undefined : v.names?.[f.rule_id],
      f,
    );
  }
  const receipts: DashboardInput["coverage"]["receipts"] = [
    ...FIRST_SCAN_REGIONS.flatMap((region) =>
      REGIONAL.map((collector) => ({
        collector,
        account,
        region,
        status: "OK",
        ...(collector === "dataservices" && region === FIRST_SCAN_FACTS.notOffered.region
          ? { unresolved: [FIRST_SCAN_FACTS.notOffered.service] }
          : {}),
      })),
    ),
    ...GLOBAL.map((collector) => ({ collector, account, region: "global", status: "OK" })),
    // On ECS Warden runs in no cluster: there is no cluster to read inside, and no cluster audit log.
    ...(ecs
      ? []
      : [
          { collector: "k8s", account, cluster, status: "OK" },
          // The cluster's audit log, read for its records.
          { collector: "eks-audit", account, region: home, cluster, status: "OK" },
        ]),
    // Identity Center, read once from the home region.
    { collector: "identity-center", account, region: home, status: "OK" },
  ];
  const open = (sev: Sev) => rows.filter((r) => r.severity === sev).length;
  const estateRows = rows.filter((r) => !isOwnFinding(r));
  const estateOpen = (sev: Sev) => estateRows.filter((r) => r.severity === sev).length;
  const summary = base.history.runs.at(-1);
  const runs =
    summary === undefined
      ? []
      : [
          {
            ...summary,
            run_id: base.run.run_id,
            started: base.run.started,
            state: "COMPLETE",
            // The ledger's counts: every row, Warden's own included, with the estate's counts beside them.
            counts: {
              new: rows.length,
              changed: 0,
              reopened: 0,
              resolved: 0,
              open_critical: open("critical"),
              open_high: open("high"),
              unobserved: 0,
              suppressed: 0,
              shadow: 0,
              estate: {
                new: estateRows.length,
                resolved: 0,
                open_critical: estateOpen("critical"),
                open_high: estateOpen("high"),
                open: estateRows.length,
              },
            },
            model: { asked: 0, verified: 0, disputed: 0, unsettled: 0, calls: 0, usd: 0 },
            coverage_line: ecs
              ? "coverage: accounts 1/1 · regions 17/17 · collectors 28/28 OK · controls 387/387 (54 NA on first run)"
              : "coverage: accounts 1/1 · regions 17/17 · clusters 1/1 watched from AWS · Warden runs inside 1/1 · collectors 30/30 OK · controls 387/387 (54 NA on first run)",
          },
        ];
  const input: DashboardInput = {
    ...base,
    run: { ...base.run, state: "COMPLETE", degraded_by: [] },
    consequence_line:
      "Every planned read finished, so a scope with no finding in it is a scope that is clean. The 9 reads Warden declares it does not make are the one exception, stated apart.",
    coverage: {
      ...base.coverage,
      accounts: [1, 1],
      regions: [FIRST_SCAN_REGIONS.length, FIRST_SCAN_REGIONS.length],
      clusters: ecs ? [0, 0] : [1, 1],
      clusters_from_aws: ecs ? [0, 0] : [1, 1],
      collectors: ecs ? [28, 28] : [30, 30],
      controls: { pass: 387, fail: 0, na: 54 },
      receipts,
      ...(ecs ? { cluster_rows: [] } : {}),
    },
    // On ECS the board says, under its own heading, what Warden's runtime does not have there (run/digest.ts).
    ...(ecs ? { declared_lines: declaredLinesOf(base.declared_lines ?? [], "ecs") } : {}),
    accounts: [{ id: account }],
    findings: rows,
    history: { schema_version: 1, runs },
  };
  const accountReads: AccountReads = {
    v: 2,
    generation: 1,
    scope_hash: scopeHash,
    total_accounts: 1,
    rows: [
      {
        account,
        planned: FIRST_SCAN_FACTS.scopes.planned,
        completed: FIRST_SCAN_FACTS.scopes.completed,
        global: true,
        regions: [...FIRST_SCAN_REGIONS],
        result: "partial",
        last_full: null,
      },
    ],
  };
  return { input, bundle, accountReads, evidence };
}

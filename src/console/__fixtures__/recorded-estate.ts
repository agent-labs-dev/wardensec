import { EID, SHA_A, finding as sampleFinding } from "../../model/__fixtures__/samples.js";
import { type Finding, findingIdFor, fingerprintFor } from "../../model/finding.js";
import type { Coverage, EvidenceRecord } from "../../model/index.js";
import { HandleTable } from "../../normalise/handles.js";
import { DASH_ACCT_A, dashboardInput } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { PASS_THROUGH } from "../../rules/pass-through.js";
import { dashboardFinding } from "../../run/digest.js";
import { seededRng } from "../../testing/rng.js";
import { bigBoard } from "./big-board.js";

// The estate the whole-detection harness judges (recorded-estate.test.ts): at least 500 findings as a full scan
// records them (model findings, raw resource names in the run's handle table), each made a board row by the producer
// itself (run/digest.ts dashboardFinding), with another service's alerts passed through beside Warden's own, the
// identifiers AWS gives resources, one value that really is a secret, and three findings whose exposure and attack case
// decide the ranking. Nothing names a real estate: the accounts are the dashboard fixture's own and every name is
// invented in the provider's own grammar.

export const ESTATE_FINDINGS = 620;
const GUARD_DUTY = PASS_THROUGH[0] as (typeof PASS_THROUGH)[number];
export const ESTATE_ACCOUNT = DASH_ACCT_A;

/** The provider types the pass-through rows carry, each the provider's own type grammar. */
export const PROVIDER_TYPES = [
  "UnauthorizedAccess:EC2/SSHBruteForce",
  "Recon:IAMUser/MaliciousIPCaller.Custom",
  "CredentialAccess:IAMUser/AnomalousBehavior",
  "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
  "Discovery:S3/AnomalousBehavior",
  "PrivilegeEscalation:Runtime/ContainerMountsHostDirectory",
] as const;

/** The pass-through rows: 120, of which 3 critical and 40 high, the rest held at info for activity before install. */
export const PROVIDER_ROWS = 120;
export const PROVIDER_CRITICAL = 3;
export const PROVIDER_HIGH = 40;

const hex = (i: number, n: number) => (i * 2654435761).toString(16).padStart(8, "0").repeat(4).slice(0, n);

/** Identifiers the secret check must never withhold, by the resource type a board row carries. */
export const IDENTIFIERS: readonly { readonly type: string; readonly name: string; readonly shown: string }[] = [
  {
    type: "AWS::IAM::Role",
    name: `arn:aws:iam::${ESTATE_ACCOUNT}:role/service-role/AWSCodePipelineServiceRole-us-east-1-prod`,
    shown: "AWSCodePipelineServiceRole-us-east-1-prod",
  },
  {
    type: "AWS::IAM::Role",
    name: "eksctl-prod-cluster-nodegroup-ng-1-NodeInstanceRole-1X2Y3Z4A5B6C7",
    // The cell cuts a long name at the display bound; the rest is on the finding's page.
    shown: "eksctl-prod-cluster-nodegroup-ng-1-NodeInstance",
  },
  { type: "AWS::EC2::Instance", name: "i-0abc123def4567890", shown: "i-0abc123def4567890" },
  {
    type: "AWS::EKS::Cluster",
    name: `arn:aws:eks:us-east-1:${ESTATE_ACCOUNT}:cluster/prod-Cluster-2b7XyZ9aQw1Kd`,
    shown: "prod-Cluster-2b7XyZ9aQw1Kd",
  },
  {
    type: "AWS::EKS::AccessEntry",
    name: `arn:aws:eks:us-east-1:${ESTATE_ACCOUNT}:access-entry/prod/role/${ESTATE_ACCOUNT}/DeployRole/4ec2b1a0-7d3f-11ee-b962-0242ac120002`,
    shown: "DeployRole",
  },
  {
    type: "AWS::Inspector2::Finding",
    name: `arn:aws:inspector2:us-east-1:${ESTATE_ACCOUNT}:finding/0f1e2d3c4b5a69788796a5b4c3d2e1f0`,
    shown: "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
  },
];

/** A token-shaped value in a resource name: the one the secret check must still withhold. */
export const PLANTED_SECRET = ["ghp", "aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"].join("_");

const fingerprintOfRow = (i: number, rule: string) => fingerprintFor(rule, 1, [`recorded-estate:${rule}:${i}`]);

// The board's lowercase kinds, as the AWS types a collector records them under.
const AWS_TYPE: Readonly<Record<string, string>> = {
  iam_role: "AWS::IAM::Role",
  ec2_instance: "AWS::EC2::Instance",
  s3_bucket: "AWS::S3::Bucket",
  iam_policy: "AWS::IAM::Policy",
  launch_template: "AWS::EC2::LaunchTemplate",
};

interface Recorded {
  readonly rule_id: string;
  readonly title: string;
  readonly severity: Finding["severity"]["assigned"];
  readonly state: Finding["state"];
  readonly first_seen: string;
  readonly age_days: number;
  readonly account: string;
  readonly region: string;
  readonly cluster?: string;
  readonly names: readonly { readonly type: string; readonly name: string }[];
  readonly facts?: Finding["facts"];
  readonly exposure?: Finding["exposure"];
  readonly suppression?: Finding["suppression"];
}

/** The ranked findings: the inputs that decide their order, specified here and nowhere else. */
export const RANKED = { internet: 0, outside: 1, attacked: 2 } as const;

export interface RecordedEstate {
  readonly findings: readonly Finding[];
  readonly handles: HandleTable;
  /** The records every finding cites, as the scan saved them. */
  readonly evidence: readonly EvidenceRecord[];
  readonly coverage: Coverage;
  /** The ids of the three ranked findings, by what ranks them. */
  readonly ranked: Readonly<Record<keyof typeof RANKED, string>>;
}

function model(i: number, r: Recorded, handles: HandleTable): Finding {
  const fingerprint = fingerprintOfRow(i, r.rule_id);
  return {
    ...sampleFinding(),
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: r.rule_id,
    rule_version: "1.0",
    title: r.title,
    mode: "state",
    severity: { floor: "info", ceiling: "critical", assigned: r.severity, reasons: [] },
    state: r.state,
    first_seen: r.first_seen,
    last_seen: "2026-09-10T06:00:00Z",
    age_days: r.age_days,
    account: r.account,
    region: r.region,
    ...(r.cluster === undefined ? {} : { cluster: r.cluster }),
    resources: r.names.map((n) => ({ handle: handles.resource(n.name), type: n.type, asset_class: "none" as const })),
    evidence: [{ ref: EID, fields: ["material.PasswordEnabled"], ahash_at_eval: SHA_A }],
    facts: r.facts ?? { check: "generated", index: i },
    exposure: r.exposure ?? { internet: false, external_principal: false },
    ...(r.suppression === undefined ? {} : { suppression: r.suppression }),
  };
}

const provider = (i: number): Recorded => {
  const type = PROVIDER_TYPES[i % PROVIDER_TYPES.length] as string;
  return {
    rule_id: GUARD_DUTY.rule,
    title: GUARD_DUTY.title,
    severity: i < PROVIDER_CRITICAL ? "critical" : i < PROVIDER_CRITICAL + PROVIDER_HIGH ? "high" : "info",
    state: "OPEN",
    first_seen: "2026-09-01T06:00:00Z",
    age_days: 9,
    account: ESTATE_ACCOUNT,
    region: "us-east-1",
    names: [
      {
        type: "AWS::GuardDuty::Finding",
        name: `arn:aws:guardduty:us-east-1:${ESTATE_ACCOUNT}:detector/${hex(7, 32)}/finding/${hex(i + 11, 32)}`,
      },
    ],
    facts: { check: GUARD_DUTY.check, gd_type: type, gd_severity: i < PROVIDER_CRITICAL ? 9.6 : 7.4 },
  };
};

const identifier = (i: number, rule: string, name: { type: string; name: string }): Recorded => ({
  rule_id: rule,
  title: `Recorded identifier row ${i}`,
  severity: "medium",
  state: "OPEN",
  first_seen: "2026-09-01T06:00:00Z",
  age_days: 9,
  account: ESTATE_ACCOUNT,
  region: "us-east-1",
  names: [name],
});

/** The recorded estate: the run's model findings, its handle table and the records they cite. */
export function recordedEstateRun(): RecordedEstate {
  const handles = new HandleTable({ rng: seededRng(11) });
  const planted: Recorded[] = [
    ...Array.from({ length: PROVIDER_ROWS }, (_, i) => provider(i)),
    ...IDENTIFIERS.map((r, i) => identifier(i, i % 2 === 0 ? "V-010" : "V-012", r)),
    identifier(IDENTIFIERS.length, "V-040", { type: "AWS::SSM::Parameter", name: PLANTED_SECRET }),
  ];
  // The rest as the generated board lays them out: its rules, states, Regions, clusters and resource names.
  const filler = bigBoard([], ESTATE_FINDINGS - planted.length, 40).input.findings.map(
    (row): Recorded => ({
      rule_id: row.rule_id,
      title: row.title,
      severity: row.severity,
      state: row.state,
      first_seen: row.first_seen,
      age_days: row.age_days,
      account: row.account.id,
      region: row.region ?? "us-east-1",
      ...(row.cluster === undefined ? {} : { cluster: row.cluster }),
      names: row.resources.flatMap((r) =>
        r.name === undefined ? [] : [{ type: AWS_TYPE[r.type] ?? "AWS::IAM::Role", name: r.name }],
      ),
      ...(row.suppression === undefined
        ? {}
        : { suppression: { id: row.suppression.id, expires: row.suppression.expires } }),
    }),
  );
  // Three open criticals of three rules, the newest of their rules, given the inputs that decide their rank.
  const open = (r: Recorded) => ["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN"].includes(r.state);
  const picks: number[] = [];
  filler.forEach((r, i) => {
    if (
      picks.length < 3 &&
      r.severity === "critical" &&
      open(r) &&
      !picks.some((j) => filler[j]?.rule_id === r.rule_id)
    )
      picks.push(i);
  });
  const [internet, outside, attacked] = picks as [number, number, number];
  const latest = "2026-09-09T06:00:00Z";
  const flagged = (i: number, exposure: Finding["exposure"]) =>
    Object.assign(filler[i] as Recorded, { exposure, first_seen: latest, age_days: 1 });
  flagged(internet, { internet: true, external_principal: false });
  flagged(outside, { internet: false, external_principal: true });
  flagged(attacked, { internet: false, external_principal: false });
  const all = [...planted, ...filler];
  const findings = all.map((r, i) => model(i, r, handles));
  const id = (k: number) => (findings[planted.length + k] as Finding).finding_id;
  const coverage: Coverage = {
    accounts: [...new Set(findings.map((f) => f.account))],
    regions_by_account: {},
    clusters: [],
    receipts: [],
    controls: { pass: 1, fail: 0, na: 0 },
    org_mode: "none",
    planned_collectors: [],
    cluster_reads: {},
  };
  return {
    findings,
    handles,
    evidence: [{ eid: EID, ahash: SHA_A } as EvidenceRecord],
    coverage,
    ranked: { internet: id(internet), outside: id(outside), attacked: id(attacked) },
  };
}

/** The recorded estate's board, each row made by the producer from the recorded finding. */
export function recordedEstate(): DashboardInput {
  const run = recordedEstateRun();
  const base = dashboardInput();
  const accounts = run.coverage.accounts.map((id) => ({ id }));
  const findings = run.findings.map((f) =>
    dashboardFinding(f, { handles: run.handles, verdicts: null, suppressions: [], accounts, coverage: run.coverage }),
  );
  return { ...base, findings };
}

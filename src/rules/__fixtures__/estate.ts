// Builders for rule-engine tests and the generated fixtures/rules/* files. Nothing here names a real estate.
import type {
  CollectorId,
  CollectorReceipt,
  ControlResult,
  DetectorId,
  EventRecord,
  EvidenceRecord,
  Finding,
  KeyedHash,
  ReceiptReason,
  ReceiptStatus,
} from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";

export const ACCOUNT = "123456789012";
export const OTHER_ACCOUNT = "210987654321";
export const REGION = "us-east-1";
export const REGION2 = "us-west-2";
export const CLUSTER = "reference-cluster";
export const RUN_ID = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
export const NOW = "2026-09-08T06:00:00Z";
export const KEY_H: KeyedHash = "0123456789abcdef0123456789abcdef";
export const KEY_H2: KeyedHash = "fedcba9876543210fedcba9876543210";
export const SECRET_H: KeyedHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
export const IMAGE_A: KeyedHash = "11111111111111111111111111111111";
export const IMAGE_B: KeyedHash = "22222222222222222222222222222222";
export const PRINCIPAL_H: KeyedHash = "33333333333333333333333333333333";
export const PRINCIPAL_H2: KeyedHash = "44444444444444444444444444444444";
export const IP_H: KeyedHash = "55555555555555555555555555555555";
export const RES_H: KeyedHash = "66666666666666666666666666666666";

let handleCounter = 0;
export function nextHandle(): `res-${number}` {
  handleCounter += 1;
  return `res-${handleCounter}`;
}

// tools/gen-rule-fixtures.ts resets the per-process counters before each rule's scenario module so its output
// equals what that module's own test process sees (handles are per-run random by design; some rule tests assert
// the on-disk files equal the scenarios).
export function resetCounters(): void {
  handleCounter = 0;
  tidCounter = 0;
}

export interface ReceiptOpts {
  status?: ReceiptStatus;
  reason?: ReceiptReason;
  account?: string;
  region?: string;
  cluster?: string;
  items?: number;
  controls?: ControlResult[];
  expected_actions_denied?: string[];
}

export function receipt(collector: CollectorId, opts: ReceiptOpts = {}): CollectorReceipt {
  const status = opts.status ?? "OK";
  const r: CollectorReceipt = {
    collector,
    account: opts.account ?? ACCOUNT,
    status,
    pages: 1,
    next_token_exhausted: status === "OK",
    items: opts.items ?? 10,
    bytes: 1024,
    api_calls: 1,
    duration_ms: 50,
    errors: [],
    controls: opts.controls ?? [],
    expected_actions_denied: opts.expected_actions_denied ?? [],
  };
  if (opts.cluster !== undefined) r.cluster = opts.cluster;
  else r.region = opts.region ?? (collector === "iam" || collector === "orgs" ? "global" : REGION);
  if (status !== "OK") r.reason = opts.reason ?? (status === "FAILED" ? "AccessDenied" : "Throttled");
  return r;
}

export function control(
  id: ControlResult["control_id"],
  status: ControlResult["status"],
  scope?: ControlResult["scope"],
): ControlResult {
  return { control_id: id, scope: scope ?? { account: ACCOUNT }, status, observed: 0, expected: 1 };
}

export function ahashOf(material: Record<string, unknown>, fingerprints: Record<string, unknown>): string {
  return sha256Hex(JSON.stringify({ material, fingerprints }));
}

export interface EnvSpec {
  inline: boolean;
  name_credential_shaped?: boolean;
  detector?: DetectorId;
  hmac?: KeyedHash;
}

export interface ContainerSpec {
  image_h?: KeyedHash;
  env: EnvSpec[];
}

// A k8s.workload or k8s.pod record shaped as collectors/k8s/podspec.ts emits it and normaliseK8sItem keeps it:
// a pod's reduced spec under `material.spec`, a workload's template under `material.template`; each container
// carries `image_h` and `env[] = {source, name_shape, inline}`; a credential-shaped inline value survives only as
// the fingerprint at `material.<spec|template>.containers[i].env[j].value`.
export function workloadRecord(
  kind: "k8s.workload" | "k8s.pod",
  stableId: string,
  containers: ContainerSpec[],
  opts: { account?: string; cluster?: string } = {},
): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const cluster = opts.cluster ?? CLUSTER;
  const specKey = kind === "k8s.pod" ? "spec" : "template";
  const material = {
    ...(kind === "k8s.pod" ? { controller_kind: "Deployment" } : { workload_kind: "Deployment" }),
    [specKey]: {
      containers: containers.map((c) => ({
        image_h: c.image_h ?? null,
        env: c.env.map((e) => ({
          source: e.inline ? "value" : "secretKeyRef",
          name_shape: e.name_credential_shaped === true ? "credential" : "other",
          inline: e.inline,
        })),
        env_inline_count: c.env.filter((e) => e.inline).length,
      })),
    },
  };
  const fingerprints: EvidenceRecord["fingerprints"] = {};
  containers.forEach((c, ci) => {
    c.env.forEach((e, ei) => {
      if (e.detector !== undefined && e.hmac !== undefined) {
        fingerprints[`material.${specKey}.containers[${ci}].env[${ei}].value`] = { detector: e.detector, hmac: e.hmac };
      }
    });
  });
  return {
    eid: eidFor(kind, account, REGION2, `${cluster}:${stableId}`),
    ahash: ahashOf(material, fingerprints),
    vhash: sha256Hex(`v|${stableId}`),
    kind,
    source: {
      api: kind === "k8s.pod" ? "k8s:core/v1/pods" : "k8s:apps/v1/deployments",
      account,
      region: REGION2,
      cluster,
      page: 1,
      response_sha256: sha256Hex(`page|${stableId}`),
      request: { limit: 500 },
    },
    resource: {
      type: kind === "k8s.pod" ? "v1/Pod" : "apps/v1/Deployment",
      stable_id_h: sha256Hex(stableId).slice(0, 32),
      handle: nextHandle(),
    },
    observed_at: NOW,
    material,
    volatile: { uid: `uid-${stableId}` },
    untrusted: { "material.name": "STR#1" },
    fingerprints,
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function configmapRecord(
  stableId: string,
  entries: { detector: DetectorId; hmac: KeyedHash }[],
  opts: { account?: string; cluster?: string; cluster_ca_data?: number[]; is_self?: boolean; immutable?: boolean } = {},
): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  // `cluster_ca_data` names the entries whose value IS the kubelet-mounted cluster CA (collectors/k8s/
  // configmaps.ts) by their index in `entries`, which is the `i` of their `material.data[i]` fingerprint;
  // absent where the caller says nothing.
  const material = {
    keys: entries.length,
    ...(opts.cluster_ca_data === undefined ? {} : { cluster_ca_data: opts.cluster_ca_data }),
    ...(opts.is_self === undefined ? {} : { is_self: opts.is_self }),
    ...(opts.immutable === undefined ? {} : { immutable: opts.immutable }),
  };
  const fingerprints: EvidenceRecord["fingerprints"] = {};
  entries.forEach((e, i) => {
    fingerprints[`material.data[${i}]`] = { detector: e.detector, hmac: e.hmac };
  });
  return {
    eid: eidFor("k8s.configmap", account, REGION2, stableId),
    ahash: ahashOf(material, fingerprints),
    vhash: sha256Hex(`v|${stableId}`),
    kind: "k8s.configmap",
    source: {
      api: "k8s:core/v1/configmaps",
      account,
      region: REGION2,
      cluster: opts.cluster ?? CLUSTER,
      page: 1,
      response_sha256: sha256Hex(`page|${stableId}`),
      request: { limit: 500 },
    },
    resource: { type: "k8s:ConfigMap", stable_id_h: sha256Hex(stableId).slice(0, 32), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.name": "STR#2" },
    fingerprints,
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

// An iam.access_key record as normalise/kinds.ts emits it: the id field becomes `AccessKeyId_h`, Status stays.
export function accessKeyRecord(
  stableId: string,
  keyH: KeyedHash,
  status: "Active" | "Inactive",
  account = ACCOUNT,
): EvidenceRecord {
  const material = { Status: status, AccessKeyId_h: keyH };
  return {
    eid: eidFor("iam.access_key", account, "global", stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind: "iam.access_key",
    source: {
      api: "iam:ListAccessKeys",
      account,
      region: "global",
      page: 1,
      response_sha256: sha256Hex(`page|${stableId}`),
      request: { MaxItems: 100 },
    },
    resource: { type: "AWS::IAM::AccessKey", stable_id_h: keyH, handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: { last_used: "2026-09-07T00:00:00Z" },
    untrusted: {},
    fingerprints: {},
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

export interface EventOpts {
  tid?: string;
  time?: string;
  name?: string;
  source?: string;
  principal_h?: KeyedHash;
  access_key_h?: KeyedHash;
  session_issuer_h?: KeyedHash;
  source_identity_h?: KeyedHash;
  response_key_h?: KeyedHash;
  is_deployer?: boolean;
  type?: EventRecord["principal"]["type"];
  invoked_by?: string;
  error_code?: string;
  resource_h?: KeyedHash;
  ip_h?: KeyedHash;
  ua_class?: EventRecord["ua_class"];
  account?: string;
  region?: string;
  // V-017a: where the call came from and what stood behind it; a foreign principal's own account.
  principal_account?: string;
  ip_class?: EventRecord["src"]["ip_class"];
  net_h?: KeyedHash;
  mfa?: boolean;
  read_only?: boolean;
  ec2_role_delivery?: boolean;
  in_org?: boolean;
  request?: EventRecord["request"];
}

let tidCounter = 0;
export function nextTid(): string {
  tidCounter += 1;
  return `t/${String(tidCounter).padStart(8, "0")}-1234-4abc-8def-0123456789ab`;
}

export function event(opts: EventOpts = {}): EventRecord {
  const principal: EventRecord["principal"] = {
    arn_h: opts.principal_h ?? PRINCIPAL_H,
    handle: "user-7",
    type: opts.type ?? "IAMUser",
    account: opts.principal_account ?? opts.account ?? ACCOUNT,
    in_org: opts.in_org ?? true,
    mfa: opts.mfa ?? false,
    is_deployer: opts.is_deployer ?? false,
    ec2_role_delivery: opts.ec2_role_delivery ?? false,
  };
  if (opts.access_key_h !== undefined) principal.access_key_h = opts.access_key_h;
  if (opts.session_issuer_h !== undefined) principal.session_issuer_h = opts.session_issuer_h;
  if (opts.source_identity_h !== undefined) principal.source_identity_h = opts.source_identity_h;
  const e: EventRecord = {
    tid: opts.tid ?? nextTid(),
    time: opts.time ?? NOW,
    account: opts.account ?? ACCOUNT,
    region: opts.region ?? REGION,
    event_source: opts.source ?? "iam.amazonaws.com",
    event_name: opts.name ?? "CreateAccessKey",
    read_only: opts.read_only ?? false,
    principal,
    src: {
      ip_class: opts.ip_class ?? "org_egress",
      ip_h: opts.ip_h ?? IP_H,
      ...(opts.net_h === undefined ? {} : { net_h: opts.net_h }),
    },
    ua_class: opts.ua_class ?? "aws_cli",
    ua_flags: { boto3_m_e: false, os_mismatch: false },
    request: opts.request ?? {},
    resources:
      opts.resource_h !== undefined ? [{ type: "AWS::IAM::User", arn_h: opts.resource_h, handle: "res-9" }] : [],
  };
  if (opts.response_key_h !== undefined) e.response_ref = { access_key_h: opts.response_key_h };
  if (opts.invoked_by !== undefined) e.invoked_by = opts.invoked_by;
  if (opts.error_code !== undefined) e.error_code = opts.error_code;
  return e;
}

// Receipts a healthy single-account, single-region, one-cluster estate carries for the phase-1 collectors.
export function healthyReceipts(): CollectorReceipt[] {
  return [
    receipt("iam"),
    receipt("orgs"),
    receipt("cloudtrail-posture"),
    receipt("cloudtrail-events"),
    receipt("kms"),
    receipt("s3"),
    receipt("ec2"),
    receipt("rds"),
    receipt("eks"),
    receipt("guardduty"),
    receipt("k8s", { cluster: CLUSTER }),
    receipt("eks-audit", { cluster: CLUSTER }),
  ];
}

// The receipts of a run that read every cell the run plans: healthyReceipts plus the collectors V-025 files an absent
// cell for since its table named them (per region, and the account's security contact once, at the global scope). Rule
// tests that want a collector's receipt to be missing start from healthyReceipts; a test of V-025 itself and of the
// full registry on a healthy estate starts from this.
export function plannedReceipts(): CollectorReceipt[] {
  return [
    ...healthyReceipts(),
    ...(
      [
        "identity-center",
        "ssm-parameters",
        "secretsmanager",
        "config",
        "lambda",
        "sqs",
        "sns",
        "ecr",
        "backup",
        "cicd-identity",
        "ai-surface",
        "cognito",
        "cloudhsm",
      ] as const
    ).map((c) => receipt(c)),
    receipt("account-contacts", { region: "global" }),
  ];
}

export function baseInput(overrides: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return {
    clock: { now: NOW },
    run: { run_id: RUN_ID, hub_account: ACCOUNT },
    receipts: healthyReceipts(),
    regions_by_account: { [ACCOUNT]: [REGION] },
    clusters: [{ account: ACCOUNT, region: REGION2, name: CLUSTER, resident: true }],
    ...overrides,
  };
}

export function v001Estate(): Pick<RuleCtxInput, "evidence"> {
  return {
    evidence: [
      workloadRecord("k8s.workload", "deploy/api", [
        { image_h: IMAGE_A, env: [{ inline: true, detector: "aws_access_key_id", hmac: KEY_H }, { inline: false }] },
      ]),
      workloadRecord("k8s.pod", "pod/api-1", [
        { image_h: IMAGE_A, env: [{ inline: true, detector: "aws_access_key_id", hmac: KEY_H }] },
      ]),
      accessKeyRecord("AKIA0001", KEY_H, "Active"),
    ],
  };
}

export function findingFrom(findings: readonly Finding[], code: string): Finding | undefined {
  return findings.find((f) => f.facts.code === code);
}

export function regionalInput(overrides: Partial<RuleCtxInput> = {}): RuleCtxInput {
  const input = baseInput(overrides);
  const history = input.aggregates;
  if (!history) return input;
  return { ...input, scoped_history: { [`${ACCOUNT}|${REGION}`]: history, ...input.scoped_history } };
}

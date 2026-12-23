// Valid sample records for every schema. Tests mutate copies of these; nothing here names a real estate.
import type { BehavioralAggregates } from "../aggregates.js";
import type { ChangeRecord } from "../change.js";
import type { ModelsLock } from "../config.js";
import type { ControlResult } from "../control.js";
import type { EventRecord } from "../event.js";
import { type EvidenceRecord, eidFor } from "../evidence.js";
import { type Finding, findingIdFor, fingerprintFor } from "../finding.js";
import type { CandidateGroup, EvidenceProjection } from "../group.js";
import type { LlmCacheEntry, RunLedgerRecord } from "../ledger.js";
import { chainHash, GENESIS_CHAIN_HASH, type SnapshotManifest } from "../manifest.js";
import { sha256Hex } from "../primitives.js";
import type { CollectorReceipt } from "../receipt.js";
import type { Suppression } from "../suppression.js";

export const ACCOUNT = "123456789012";
export const OTHER_ACCOUNT = "210987654321";
export const REGION = "us-east-1";
export const CLUSTER = "reference-cluster";
export const RUN_ID = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
export const PREV_RUN_ID = "01J9Q0AAAAAAAAAAAAAAAAAAAA";
export const T0 = "2026-09-08T06:00:00Z";
export const T1 = "2026-09-08T06:20:00Z";
export const H32 = "0123456789abcdef0123456789abcdef";
export const H32B = "fedcba9876543210fedcba9876543210";
export const SHA_A = sha256Hex("a");
export const SHA_B = sha256Hex("b");
export const EID = eidFor("iam.user", ACCOUNT, "global", "AIDAEXAMPLE0001");
export const EID2 = eidFor("ec2.instance", ACCOUNT, "us-west-2", "i-0123456789abcdef0");
export const TID = "t/4b1c9e0a-1234-4abc-8def-0123456789ab";
export const TID2 = "t/4b1d2f77-1234-4abc-8def-0123456789ab";
export const FINGERPRINT = fingerprintFor("V-004", 1, [EID]);
export const FINDING_ID = findingIdFor(FINGERPRINT);
export const KEY_ID = "0123456789abcdef";

export function evidence(): EvidenceRecord {
  return {
    eid: EID,
    ahash: SHA_A,
    vhash: SHA_B,
    kind: "iam.user",
    source: {
      api: "iam:GetAccountAuthorizationDetails",
      account: ACCOUNT,
      region: "global",
      page: 1,
      response_sha256: SHA_A,
      request: { Filter: "User", MaxItems: 1000 },
    },
    resource: { type: "AWS::IAM::User", stable_id_h: H32, handle: "res-1" },
    observed_at: T0,
    material: { PasswordEnabled: true, AccessKeys: 2, Path: "/" },
    volatile: { PasswordLastUsed: "2026-09-07T12:00:00Z" },
    untrusted: { "material.UserName": "STR#1", "material.Tags.owner": "STR#2" },
    fingerprints: { "material.InlineKey": { detector: "aws_access_key_id", hmac: H32B } },
    asset_class: "identity",
    collector_run_id: RUN_ID,
  };
}

export function event(): EventRecord {
  return {
    tid: TID,
    time: T0,
    account: ACCOUNT,
    region: REGION,
    event_source: "iam.amazonaws.com",
    event_name: "CreateAccessKey",
    read_only: false,
    principal: {
      arn_h: H32,
      handle: "user-7",
      type: "IAMUser",
      account: ACCOUNT,
      in_org: true,
      access_key_h: H32B,
      mfa: false,
      is_deployer: false,
      ec2_role_delivery: false,
    },
    src: { ip_class: "org_egress", ip_h: H32 },
    ua_class: "aws_cli",
    ua_flags: { boto3_m_e: false, os_mismatch: false },
    request: { userName: "user-8", status: "Active" },
    response_ref: { access_key_h: H32B },
    resources: [{ type: "AWS::IAM::User", arn_h: H32, handle: "res-2" }],
  };
}

export function control(): ControlResult {
  return {
    control_id: "C3",
    scope: { account: ACCOUNT },
    status: "PASS",
    observed: { credential_report_users: 12, authorization_details_users: 12 },
    expected: "equal",
  };
}

export function receipt(): CollectorReceipt {
  return {
    collector: "iam",
    account: ACCOUNT,
    region: "global",
    status: "OK",
    pages: 3,
    next_token_exhausted: true,
    items: 120,
    bytes: 48213,
    api_calls: 7,
    duration_ms: 1840,
    errors: [],
    controls: [control()],
    expected_actions_denied: [],
  };
}

export function finding(): Finding {
  return {
    finding_id: FINDING_ID,
    fingerprint: FINGERPRINT,
    rule_id: "V-004",
    rule_version: "1.2",
    title: "Access keys minted across users in a burst",
    mode: "log",
    pack: "core",
    severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: ["freshness"] },
    state: "NEW",
    first_seen: T0,
    last_seen: T0,
    age_days: 0,
    account: ACCOUNT,
    region: "global",
    resources: [{ handle: "user-7", type: "AWS::IAM::User", asset_class: "identity" }],
    evidence: [{ ref: TID, fields: ["event_name", "principal.access_key_h"], ahash_at_eval: SHA_A }],
    facts: { keys_created: 3, users: 3, window_seconds: 8, freshness_sensitive: true },
    attack: { attck: ["T1098.001"], sources: ["aws ID-05", "CIS 1.12"] },
    exposure: { internet: false, external_principal: false },
    remediation_template: "R-04",
  };
}

export function suppression(): Suppression {
  return {
    id: "S-0012",
    rule_id: "V-013a",
    fingerprint: FINGERPRINT,
    ahash_at_suppression: SHA_A,
    reason: "documented_exception",
    note: "Build fleet keeps IMDSv1 until the agent upgrade lands.",
    owner: "platform",
    created: "2026-09-01T00:00:00Z",
    expires: "2026-11-01T00:00:00Z",
    max_severity: "high",
  };
}

export function changeRecord(): ChangeRecord {
  return {
    eid: EID2,
    kind: "CHANGED",
    changed_paths: [{ path: "material.MetadataOptions.HttpTokens", from_hash: SHA_A, to_hash: SHA_B }],
  };
}

export function aggregates(): BehavioralAggregates {
  return {
    fingerprint_key_id: KEY_ID,
    warm_days: 12,
    daily: {
      "2026-09-08": {
        principal_event: { [`${H32}|CreateAccessKey`]: 3 },
        key_signer: { [`${H32}|${H32B}`]: 40 },
        principal_regions: { [`${H32}|us-west-2`]: 9 },
        principal_secret_pairs: { [`${H32}|${H32B}`]: 1 },
        role_secret_pairs: {},
        ecr_puller: { [H32]: 212 },
        denied: { [`${H32}|GetSecretValue`]: 21 },
        first_seen: { [H32]: T0 },
        bedrock_principals: {},
        instance_types: { [`${H32}|p4d.24xlarge|us-west-2`]: 2 },
        write_scope: { [`${ACCOUNT}|us-west-2`]: 18 },
        principal_net: { [`${H32}|${H32B}`]: 12 },
        login_failures: {},
        read_to: {},
        edge: {},
        drained: {},
        days_complete: {},
        principal_family: {},
        principal_ua: {},
        principal_how: {},
        principal_tier_use: {},
        k8s_principal_verb: {},
      },
    },
  };
}

export function group(): CandidateGroup {
  return {
    gid: "g-01",
    key: { kind: "credential_lineage", h: H32B },
    window: [T0, T1],
    fids: [FINDING_ID],
    tids: [TID, TID2],
    chain: [
      { tid: TID, order: 0 },
      { tid: TID2, order: 1 },
    ],
  };
}

export function projection(): EvidenceProjection {
  return {
    ref: TID,
    kind: "ev:key",
    attrs: { event_name: "CreateAccessKey", principal: "user-7", read_only: false },
    time_bucket: "2026-09-08T06",
  };
}

export function manifest(): SnapshotManifest {
  const report_hash = SHA_B;
  return {
    run_id: RUN_ID,
    instance_id: "wardensec",
    profile: "full",
    started: T0,
    finished: T1,
    state: "COMPLETE",
    schema_version: "1.0",
    rulepack_version: "v1.4",
    packs: ["core"],
    image_digest: `sha256:${SHA_A}`,
    git_sha: "c0ffee1234567",
    policy_git_sha: "c0ffee1234567",
    config_hash: SHA_A,
    suppressions_hash: SHA_A,
    allowlists_hash: SHA_A,
    fingerprint_key_id: KEY_ID,
    hub_session_name: "eks-reference-wardensec-abc123",
    sts_region: REGION,
    coverage: {
      accounts: [ACCOUNT, OTHER_ACCOUNT],
      regions_by_account: { [ACCOUNT]: [REGION, "us-west-2"], [OTHER_ACCOUNT]: [REGION] },
      // As a run on the current build writes a cluster row: its mode, whether the AWS side answered,
      // and when the inside read landed.
      clusters: [
        {
          account: ACCOUNT,
          region: "us-west-2",
          name: CLUSTER,
          resident: true,
          observation: "resident" as const,
          observed_from_aws: true,
          inside_read_at: "2026-09-08T06:10:00Z",
        },
      ],
      receipts: [receipt()],
      controls: { pass: 11, fail: 0, na: 0 },
      org_mode: "delegated",
      planned_collectors: ["iam"],
      cluster_reads: { [`${ACCOUNT}/us-west-2/${CLUSTER}`]: { via: "in_process", items: 1 } },
    },
    proxied_hosts: { [`${ACCOUNT}.s3-control.${REGION}.amazonaws.com`]: 1, "iam.amazonaws.com": 3 },
    evidence_index: { [EID]: { ahash: SHA_A, vhash: SHA_B } },
    event_window: { from: "2026-09-07T05:45:00Z", to: "2026-09-08T05:45:00Z", reached_from_by_scope: {} },
    event_count: 1,
    event_ids_sha256: SHA_A,
    aggregates_ref: "wardensec/wardensec/aggregates/current.json",
    baseline_run_id: PREV_RUN_ID,
    baseline_status: "OK",
    repost_next: false,
    prev_chain_hash: SHA_A,
    report_hash,
    chain_hash: chainHash(SHA_A, report_hash, RUN_ID),
  };
}

export function ledgerRecord(): RunLedgerRecord {
  return {
    run_id: RUN_ID,
    instance_id: "wardensec",
    profile: "full",
    state: "COMPLETE",
    started: T0,
    finished: T1,
    image_digest: `sha256:${SHA_A}`,
    git_sha: "c0ffee1234567",
    policy_git_sha: "c0ffee1234567",
    rulepack_version: "v1.4",
    packs: ["core"],
    config_hash: SHA_A,
    suppressions_hash: SHA_A,
    allowlists_hash: SHA_A,
    policy_delta_summary: {
      config_changed: false,
      suppressions: { added: 0, removed: 0, changed: 0 },
      allowlists: { added: 1, removed: 0, changed: 0 },
      demotes_critical: false,
    },
    policy_fingerprints: {
      hub_policy: SHA_A,
      spoke_policies: { [OTHER_ACCOUNT]: SHA_A },
      boundary: SHA_A,
      clusterrole: SHA_A,
      netpol: SHA_A,
      vap: SHA_A,
      proxy_allowlists: { aws: SHA_A, ext: SHA_B },
      sm_resource_policies: { "wardensec/wardensec/scanner": SHA_A },
      vpce_policies: { "vpce-0123456789abcdef0": SHA_A },
    },
    coverage_hash: SHA_A,
    controls: { pass: 11, fail: 0, na: 0 },
    render: {
      demoted: 0,
      dropped_overflow: 0,
      dropped_critical: 0,
      replies_expected: 0,
      refused_replies: 0,
    },
    baseline_status: "NONE",
    report_hash: SHA_B,
    prev_chain_hash: GENESIS_CHAIN_HASH,
    chain_hash: chainHash(GENESIS_CHAIN_HASH, SHA_B, RUN_ID),
    llm: {
      calls: [
        {
          tier: "T2",
          model: "vendor-a/model",
          provider_name: "p1",
          upstream_id: "gen-123",
          input_sha256: SHA_A,
          output_sha256: SHA_B,
          tokens_in: 12000,
          tokens_out: 900,
          usd: 0.21,
          cached: false,
          accepted: true,
        },
      ],
      usd_total: 0.21,
    },
    redaction_stats: { ipv4: 3, email: 1 },
    canary: { seeded: 4, hit: 0 },
    verifier: { seeded_false: 2, refuted: 2 },
    ip_ranges_sync_token: "1757300000",
    threat_feeds_written: "2026-09-25",
    counts: {
      new: 3,
      changed: 1,
      resolved: 2,
      reopened: 0,
      persisting: 41,
      unobserved: 0,
      suppressed: 5,
      learning: 2,
      shadow: 0,
      open_critical: 2,
      open_high: 14,
      by_severity: { info: 0, low: 3, medium: 23, high: 21, critical: 3 },
    },
    digest_sha256: SHA_A,
    push_status: 200,
  };
}

export function llmCache(): LlmCacheEntry {
  return {
    key: SHA_A,
    tier: "T2",
    model: "vendor-a/model",
    provider_name: "p1",
    output: { ranking: [], summary: "" },
    created: T0,
    expires: "2026-10-08T06:00:00Z",
  };
}

// models.lock version 3: one Bedrock allowlist per role. The ids are shaped like Bedrock's but name no real model, so a
// price row exists for none of them and every rung is priced at MAX_PRICE, as an unknown slug was.
export function modelsLock(): ModelsLock {
  return {
    lock_version: 3,
    provider: "bedrock",
    pinned_at: null,
    prompt_version: "p5",
    schema_version: "s2",
    roles: {
      lead: {
        maker: "anthropic",
        class: "opus",
        allow: ["anthropic.model-a-v1:0", "anthropic.model-b-v1:0"],
        max_in: 30000,
        max_out: 4000,
      },
      triage: {
        maker: "anthropic",
        class: "haiku",
        allow: ["anthropic.model-h-v1:0"],
        max_in: 16000,
        max_out: 1500,
        escalate_to: "lead",
      },
      hunt: {
        maker: "anthropic",
        class: "sonnet",
        allow: ["anthropic.model-s-v1:0", "anthropic.model-a-v1:0"],
        max_in: 32000,
        max_out: 2500,
      },
      refuter: {
        maker: "not:anthropic",
        allow: ["openai.model-c-v1:0", "mistral.model-d-v1:0"],
        max_in: 15000,
        max_out: 2000,
      },
    },
    serving: Object.fromEntries(
      [
        "anthropic.model-a-v1:0",
        "anthropic.model-b-v1:0",
        "anthropic.model-h-v1:0",
        "anthropic.model-s-v1:0",
        "openai.model-c-v1:0",
        "mistral.model-d-v1:0",
      ].map((id) => [
        id,
        {
          on_demand: [...SAMPLE_ON_DEMAND],
          reason: "a sample model served on demand",
          profiles: {},
          global: null,
          lifecycle: { state: "active" as const, eol: null },
        },
      ]),
    ),
  };
}

// The regions the sample lock's models are served on demand in.
const SAMPLE_ON_DEMAND = [
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "ca-central-1",
  "eu-central-1",
  "eu-north-1",
  "eu-west-1",
  "eu-west-2",
  "eu-west-3",
  "ap-northeast-1",
  "ap-southeast-1",
  "ap-southeast-2",
  "ap-south-1",
  "sa-east-1",
] as const;

export const MINIMAL_CONFIG_YAML = `state:
  bucket: wardensec-state-${ACCOUNT}-abcdefgh
admission:
  managers: ["system:serviceaccount:gitops:application-controller"]
`;

// The retired Slack bot block as an older config.yaml spelled it. The loader refuses it with exit 65.
export const RETIRED_SLACK_BLOCK_YAML = `slack:
  team_id: T0ABC123
  bot_id: B0ABC123
  channel_id: C0DIGEST01
`;

// Console-only: no push destination, and the run read where it is written. The heartbeat is unaffected: it counts
// runs, not notifications. The same document as MINIMAL_CONFIG_YAML now that no config carries a slack block.
export const CONSOLE_ONLY_CONFIG_YAML = `state:
  bucket: wardensec-state-${ACCOUNT}-abcdefgh
admission:
  managers: ["system:serviceaccount:gitops:application-controller"]
`;

export const HMAC_KEY_B64 = Buffer.alloc(32, 7).toString("base64");
export const EXTERNAL_ID = "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b";
// A bot token a deployment may still mount in the sink's directory: nothing reads it. Assembled rather than written
// out: a literal of this shape is what GitHub push protection blocks, and a fixture that cannot be committed is a
// fixture nobody can run. Obviously synthetic.
export const BOT_TOKEN = ["xoxb", "9".repeat(10), "8".repeat(10), "NOTAREALTOKENfixtureonly"].join("-");

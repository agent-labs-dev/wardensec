// Digest inputs shaped like the layouts. Nothing here names a real estate: accounts are synthetic ids, aliases are
// generic, untrusted strings are invented.

import type { Finding, TemplateId } from "../../model/finding.js";
import { findingIdFor, fingerprintFor } from "../../model/finding.js";
import type { Coverage } from "../../model/manifest.js";
import type { Region } from "../../model/primitives.js";
import { sha256Hex } from "../../model/primitives.js";
import type { CollectorId, CollectorReceipt } from "../../model/receipt.js";
import type { DigestInput, DigestItem } from "../types.js";

export const ACCT_A = "123456789012";
export const ACCT_B = "234567890123";
export const ACCT_C = "345678901234";
export const ACCT_D = "456789012345";
export const RUN_ID = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
export const PREV_RUN_ID = "01J9Q0AAAAAAAAAAAAAAAAAAAA";
export const SHA_A = sha256Hex("prev");
export const SHA_B = sha256Hex("cur");
export const T_EV = "t/4b1c9e0a-1234-4abc-8def-0123456789ab";
export const T_EV2 = "t/4b1d2f77-1234-4abc-8def-0123456789ab";
export const T_EV3 = "t/4b1e0c13-1234-4abc-8def-0123456789ab";
export const T_EV4 = "t/7c0a91be-1234-4abc-8def-0123456789ab";
export const E_EV = "e/9Qa2Ttz7Kx1m";
export const E_EV2 = "e/5tQ1Ab9cDe2f";
export const E_EV3 = "e/2kL9Pw3XyZ4a";
// The console this install serves. An install without one is a supported shape and renders the state-bucket
// links instead; the footer tests cover both.
export const CONSOLE_URL = "https://wardensec.example.test";
// the footer's runbooks link is a page of that console, never a repository.
export const RUNBOOKS_URL = `${CONSOLE_URL}/runbooks`;

const REGIONS: Record<string, Region[]> = {
  [ACCT_A]: ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1", "eu-central-1"],
  [ACCT_B]: ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1"],
  [ACCT_C]: ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1"],
  [ACCT_D]: ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1"],
};

const COLLECTORS: CollectorId[] = [
  "iam",
  "orgs",
  "cloudtrail-posture",
  "cloudtrail-events",
  "kms",
  "s3",
  "ec2",
  "rds",
  "eks",
  "guardduty",
];

export function receipt(
  over: Partial<CollectorReceipt> & Pick<CollectorReceipt, "collector" | "account">,
): CollectorReceipt {
  const base: CollectorReceipt = {
    collector: over.collector,
    account: over.account,
    status: "OK",
    pages: 2,
    next_token_exhausted: true,
    items: 10,
    bytes: 1000,
    api_calls: 3,
    duration_ms: 100,
    errors: [],
    controls: [],
    expected_actions_denied: [],
  };
  const r = { ...base, ...over };
  if (r.region === undefined && r.cluster === undefined) r.region = "us-east-1";
  return r;
}

export function coverage(): Coverage {
  const receipts: CollectorReceipt[] = [];
  // IAM/orgs are global per account (I4); every other collector has one receipt in the home scope and ec2
  // vouches for every region.
  for (const c of COLLECTORS) {
    if (c === "iam" || c === "orgs") continue;
    receipts.push(receipt({ collector: c, account: ACCT_A, region: "us-east-1" }));
  }
  for (const [account, regions] of Object.entries(REGIONS)) {
    receipts.push(receipt({ collector: "iam", account, region: "global" }));
    receipts.push(receipt({ collector: "orgs", account, region: "global" }));
    for (const region of regions) {
      if (account === ACCT_A && region === "us-east-1") continue;
      receipts.push(receipt({ collector: "ec2", account, region }));
    }
  }
  receipts.push(receipt({ collector: "k8s", account: ACCT_A, cluster: "reference-cluster" }));
  return {
    accounts: [ACCT_A, ACCT_B, ACCT_C, ACCT_D],
    regions_by_account: REGIONS,
    // As a run on the current build writes it: the mode, whether the AWS side answered, and when the inside read
    // landed. A row with neither `inside_read_at` nor `inside_reason` is a pre-register manifest.
    clusters: [
      {
        account: ACCT_A,
        region: "us-west-2",
        name: "reference-cluster",
        resident: true,
        observation: "resident" as const,
        observed_from_aws: true,
        inside_read_at: "2026-09-08T06:00:00.000Z",
      },
    ],
    receipts,
    controls: { pass: 11, fail: 0, na: 0 },
    org_mode: "delegated",
    planned_collectors: [...COLLECTORS],
    cluster_reads: { [`${ACCT_A}/us-west-2/reference-cluster`]: { via: "in_process", items: 12 } },
  };
}

// finding_id and fingerprint always derive from `key`; the two are ignored in `over`.
export function finding(rule: Finding["rule_id"], key: string, over: Partial<Finding> = {}): Finding {
  const fingerprint = fingerprintFor(rule, 1, [key]);
  const { finding_id: _id, fingerprint: _fp, ...rest } = over;
  const base: Finding = {
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: rule,
    rule_version: "1.2",
    title: "Access keys minted across users in a burst",
    mode: "log",
    pack: "core",
    severity: { floor: "high", ceiling: "critical", assigned: "critical", reasons: ["freshness"] },
    state: "NEW",
    first_seen: "2026-09-08T03:12:00Z",
    last_seen: "2026-09-08T03:12:00Z",
    age_days: 0,
    account: ACCT_A,
    region: "global",
    resources: [{ handle: "user-7", type: "AWS::IAM::User", asset_class: "identity" }],
    evidence: [
      { ref: T_EV, fields: ["event_name"], ahash_at_eval: SHA_A },
      { ref: T_EV2, fields: ["event_name"], ahash_at_eval: SHA_A },
      { ref: T_EV3, fields: ["event_name"], ahash_at_eval: SHA_A },
      { ref: E_EV, fields: ["material.AccessKeys"], ahash_at_eval: SHA_A },
    ],
    facts: { keys_created: 3, users: 3, window_seconds: 8, freshness_sensitive: true },
    attack: { attck: ["T1098.001"], sources: ["aws ID-05", "CIS 1.12"] },
    exposure: { internet: false, external_principal: false },
    remediation_template: "R-04",
  };
  return { ...base, ...rest };
}

export function keyBurst(): DigestItem {
  return {
    finding: finding("V-004", "burst-1"),
    what: [
      { kind: "n", n: 3 },
      { kind: "text", text: "access keys minted on" },
      { kind: "n", n: 3 },
      { kind: "text", text: "users in 8 s by" },
      { kind: "handle", handle: "user-7" },
    ],
    owner_handle: "STR#12",
  };
}

export function cmkDeletion(): DigestItem {
  return {
    finding: finding("V-002", "cmk-1", {
      title: "Trail CMK scheduled for deletion",
      account: ACCT_B,
      mode: "log",
      resources: [{ handle: "res-412", type: "AWS::KMS::Key", asset_class: "audit_log" }],
      evidence: [
        { ref: T_EV4, fields: ["event_name"], ahash_at_eval: SHA_A },
        { ref: E_EV3, fields: ["material.KeyState"], ahash_at_eval: SHA_A },
      ],
      facts: { pending_days: 7 },
      attack: { attck: ["T1562.008"], sources: ["aws LG-03"] },
      remediation_template: "R-11",
      first_seen: "2026-09-08T04:02:00Z",
      last_seen: "2026-09-08T04:02:00Z",
    }),
    what: [
      { kind: "text", text: "ScheduleKeyDeletion on the org-trail CMK" },
      { kind: "handle", handle: "res-412" },
      { kind: "text", text: "(alias" },
      { kind: "handle", handle: "STR#3" },
      { kind: "text", text: ")" },
    ],
  };
}

export function imdsGrowth(): DigestItem {
  return {
    finding: finding("V-013a", "imds-1", {
      title: "Weak-IMDS instance set grew",
      mode: "diff",
      state: "CHANGED",
      severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
      region: "us-west-2",
      resources: [{ handle: "res-91", type: "AWS::EC2::LaunchTemplate", asset_class: "none" }],
      evidence: [
        { ref: E_EV2, fields: ["material.MetadataOptions.HttpTokens"], ahash_at_eval: SHA_A },
        { ref: "e/5uR2CdXdEf3g", fields: ["material.MetadataOptions.HttpTokens"], ahash_at_eval: SHA_A },
        { ref: "e/5vS3Ef1eGh4h", fields: ["material.MetadataOptions.HttpTokens"], ahash_at_eval: SHA_A },
      ],
      change: [
        {
          path: "material.MetadataOptions.HttpTokens",
          from_hash: SHA_A,
          to_hash: SHA_B,
          from: "required",
          to: "optional",
        },
        {
          path: "material.MetadataOptions.HttpTokens",
          from_hash: SHA_A,
          to_hash: SHA_B,
          from: "required",
          to: "optional",
        },
        {
          path: "material.MetadataOptions.HttpTokens",
          from_hash: SHA_A,
          to_hash: SHA_B,
          from: "required",
          to: "optional",
        },
      ],
      facts: { instances_before: 2, instances_after: 5 },
      attack: { attck: ["T1552.005"], sources: ["aws CP-01"] },
      remediation_template: "R-12",
      first_seen: "2026-09-01T06:00:00Z",
      last_seen: "2026-09-08T06:00:00Z",
      age_days: 7,
    }),
    what: [
      { kind: "text", text: "weak-IMDS instance set grew 2 → 5; new instances outside allowlisted ASG (LT" },
      { kind: "handle", handle: "res-91" },
      { kind: "text", text: ")" },
    ],
  };
}

export function oidcProvider(): DigestItem {
  return {
    finding: finding("V-009", "oidc-1", {
      title: "OIDC provider with no matching EKS cluster issuer",
      mode: "state",
      account: ACCT_C,
      severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
      resources: [{ handle: "res-77", type: "AWS::IAM::OIDCProvider", asset_class: "identity" }],
      evidence: [
        { ref: E_EV3, fields: ["material.Url"], ahash_at_eval: SHA_A },
        { ref: "t/9d2e7b01-1234-4abc-8def-0123456789ab", fields: ["event_name"], ahash_at_eval: SHA_A },
      ],
      facts: { live_issuers: 0 },
      attack: { attck: ["T1098.003"], sources: ["aws ID-17"] },
      remediation_template: "R-07",
      exposure: { internet: false, external_principal: true },
      first_seen: "2026-09-08T02:40:00Z",
      last_seen: "2026-09-08T02:40:00Z",
    }),
    what: [{ kind: "text", text: "new OIDC provider with no matching EKS cluster issuer" }],
  };
}

export function reminderItem(days = 14): DigestItem {
  return {
    finding: finding("V-010", "admin-1", {
      title: "Standing admin policy without condition",
      mode: "state",
      state: "OPEN",
      account: ACCT_B,
      resources: [{ handle: "res-5", type: "AWS::IAM::Policy", asset_class: "identity" }],
      evidence: [{ ref: E_EV, fields: ["material.Statement"], ahash_at_eval: SHA_A }],
      facts: { statements: 1 },
      attack: { attck: ["T1078.004"], sources: ["aws ID-15"] },
      remediation_template: "R-08",
      first_seen: "2026-08-25T06:00:00Z",
      last_seen: "2026-09-08T06:00:00Z",
      age_days: days,
    }),
    what: [
      { kind: "text", text: "wildcard Action and Resource without Condition on" },
      { kind: "handle", handle: "res-5" },
    ],
    reminder_days: days,
  };
}

// The remediation template a rule actually carries: the parent now renders its copy, so a fixture that leaves
// every finding on R-04 renders the wrong sentence for three quarters of them.
const RULE_TEMPLATE: Readonly<Record<string, TemplateId>> = {
  "V-002": "R-03",
  "V-009": "R-07",
  "V-010": "R-08",
  "V-013a": "R-12",
};

export function standing(rule: Finding["rule_id"], key: string, account: string, since: string): Finding {
  return finding(rule, key, {
    state: "OPEN",
    account,
    first_seen: since,
    last_seen: "2026-09-08T06:00:00Z",
    age_days: 9,
    title: "Standing critical finding",
    ...(RULE_TEMPLATE[rule] === undefined ? {} : { remediation_template: RULE_TEMPLATE[rule] }),
  });
}

export function resolvedFinding(rule: Finding["rule_id"], key: string, account: string, title: string): Finding {
  return finding(rule, key, {
    state: "RESOLVED",
    resolved_at: "2026-09-08T06:00:00Z",
    account,
    title,
    severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
    first_seen: "2026-09-01T06:00:00Z",
    last_seen: "2026-09-08T06:00:00Z",
    age_days: 7,
    ...(RULE_TEMPLATE[rule] === undefined ? {} : { remediation_template: RULE_TEMPLATE[rule] }),
  });
}

export function dailyInput(): DigestInput {
  const cov = coverage();
  cov.receipts = cov.receipts.map((r) =>
    r.collector === "cloudtrail-events" ? { ...r, account: ACCT_A, region: "us-west-2" as Region } : r,
  );
  const capped = cov.receipts.find((r) => r.collector === "cloudtrail-events");
  if (capped !== undefined) {
    capped.status = "PARTIAL";
    capped.reason = "HighVolumeSkipped";
    capped.next_token_exhausted = false;
  }
  cov.receipts.push(receipt({ collector: "ec2", account: ACCT_A, region: "us-east-1" }));
  return {
    now: "2026-09-08T06:20:00Z",
    run: {
      run_id: RUN_ID,
      started: "2026-09-08T06:00:00Z",
      state: "COMPLETE",
      instance_id: "wardensec",
      baseline_run_id: PREV_RUN_ID,
      reposted_unconfirmed: false,
      degraded_by: [],
    },
    coverage: cov,
    chain: { prev: SHA_A, cur: SHA_B },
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
    board_total: 41,
    oldest_open_crit_days: 9,
    below_threshold: { new: 0, changed: 0 },
    items: [imdsGrowth(), oidcProvider(), keyBurst(), cmkDeletion()],
    resolved: [
      resolvedFinding("V-002", "trail-1", ACCT_B, "Trail logging restored"),
      resolvedFinding("V-013a", "imds-gone", ACCT_A, "Weak-IMDS instance gone"),
    ],
    // No grounds stated, so the gate applies its coarse rule: every receipt in the finding's scope must be OK.
    // A run states them (DigestInput.resolved_scopes); the fixtures exercise the stricter path.
    resolved_scopes: {},
    standing_crit: [
      standing("V-010", "standing-1", ACCT_B, "2026-08-30T06:00:00Z"),
      standing("V-009", "standing-2", ACCT_A, "2026-09-06T06:00:00Z"),
    ],
    not_measured: [],
    not_read_by_policy: [],
    awaiting_config: 0,
    first_run: [],
    suppressions: {
      active: 5,
      expiring: [{ id: "S-0012", rule_id: "V-013a", owner: "x@example.test", days_left: 6 }],
      changed: false,
    },
    policy: {
      config_changed: false,
      allowlists: [
        {
          key: "known_external_accounts",
          added: 1,
          removed: 0,
          details: [{ handle: "acct-D", expires: "2026-12-01" }],
        },
      ],
      suppressions: { added: 0, removed: 0, changed: 0 },
    },
    analysis: {
      verified: { supported: 3, total: 3 },
      groups: [
        {
          gid: "g-01",
          hypothesis: "credential_theft_chain",
          claims: [
            {
              text: "user-7 CreateAccessKey x3, then ListSecrets in 4 regions incl. one with zero baseline, then GetDownloadUrlForLayer x212",
              ev: [T_EV, "t/5a3f0e9d-1234-4abc-8def-0123456789ab", "t/6b41c2a7-1234-4abc-8def-0123456789ab"],
            },
          ],
        },
      ],
    },
    llm: { status: "verified", calls: 2, usd: 0.31, provider_name: "p1" },
    footer: {
      image_digest: `sha256:${sha256Hex("image")}`,
      rulepack_version: "v1.4",
      policy_git_sha: "c0ffee1234567",
      policy_hash: sha256Hex("policy"),
      region: "us-east-1",
      state_bucket: `wardensec-state-${ACCT_A}-abcdefgh`,
      console_url: CONSOLE_URL,
    },
    handles: {
      "user-7": "ci-deployer-2",
      "res-412": "alias/audit-trail-cmk",
      "STR#3": "audit-trail-cmk-alias-that-is-rather-long-and-keeps-going",
      "STR#12": "team=platform",
      "res-91": "lt-payments-api",
      "res-5": "AdminAccessInline",
      "res-77": "oidc-provider/legacy-ci",
    },
    accounts: {
      [ACCT_A]: { handle: "acct-A", alias: "prod-acct" },
      [ACCT_B]: { handle: "acct-B" },
      [ACCT_C]: { handle: "acct-C" },
      [ACCT_D]: { handle: "acct-D" },
    },
    settings: {
      max_items: 5,
      min_severity: "high",
      critical_reminder_days: 7,
      high_reminder_days: 30,
      board_weekday: "mon",
    },
    canaries: ["AKIA" + "FIREKEEPCANARY01", "xoxb-000000000000-canary"],
    detector_packs: ["core"],
    packs: ["core"],
  };
}

// The weekly board on a board day (2026-09-14 is a Monday): the daily content plus every open CRIT/HIGH.
export function boardInput(): DigestInput {
  const d = dailyInput();
  d.now = "2026-09-14T06:20:00Z";
  d.run.started = "2026-09-14T06:00:00Z";
  d.board = {
    open: [
      {
        finding: reminderItem(20).finding,
        what: [
          { kind: "text", text: "wildcard Action and Resource without Condition on" },
          { kind: "handle", handle: "res-5" },
        ],
        owner_handle: "STR#12",
      },
      {
        finding: finding("V-009", "board-high", {
          title: "OIDC provider with no matching EKS cluster issuer",
          mode: "state",
          state: "PERSISTING",
          account: ACCT_C,
          severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
          resources: [{ handle: "res-77", type: "AWS::IAM::OIDCProvider", asset_class: "identity" }],
          evidence: [{ ref: E_EV3, fields: ["material.Url"], ahash_at_eval: SHA_A }],
          facts: { live_issuers: 0 },
          attack: { attck: ["T1098.003"], sources: ["aws ID-17"] },
          remediation_template: "R-07",
          first_seen: "2026-09-08T02:40:00Z",
          last_seen: "2026-09-14T06:00:00Z",
          age_days: 6,
        }),
        what: [{ kind: "text", text: "OIDC provider with no matching EKS cluster issuer" }],
      },
    ],
    expiring_30d: [{ id: "S-0012", rule_id: "V-013a", owner: "x@example.test", days_left: 21 }],
  };
  return d;
}

export function quietInput(): DigestInput {
  const d = dailyInput();
  d.run.run_id = "01J9Q6M7A2B3C4DEFGHJKMNPQR";
  d.run.started = "2026-09-09T06:00:00Z";
  d.coverage = coverage();
  d.coverage.receipts.push(receipt({ collector: "ec2", account: ACCT_A, region: "us-east-1" }));
  d.items = [];
  d.resolved = [];
  d.analysis = undefined;
  d.policy = null;
  d.llm = { status: "skipped", calls: 0, usd: 0 };
  d.counts = { ...d.counts, new: 1, changed: 0, resolved: 0 };
  d.below_threshold = { new: 1, changed: 0 };
  d.oldest_open_crit_days = 10;
  d.suppressions = { active: 5, expiring: [], changed: false };
  return d;
}

export function baselineInput(): DigestInput {
  const d = quietInput();
  d.run.run_id = "01J8A0B1C2D3E4FGHJKMNPQRST";
  d.run.started = "2026-09-01T06:00:00Z";
  d.run.baseline_run_id = null;
  d.chain = { prev: "0".repeat(64), cur: SHA_B };
  d.coverage.controls = { pass: 8, fail: 0, na: 3 };
  const iam = d.coverage.receipts.find((r) => r.collector === "iam");
  if (iam !== undefined) {
    iam.controls = ["C1", "C1h", "C2"].map((id) => ({
      control_id: id as "C1" | "C1h" | "C2",
      scope: { account: ACCT_A },
      status: "NA",
      observed: null,
      expected: null,
    }));
  }
  d.items = [keyBurst(), cmkDeletion(), oidcProvider()].map((i) => ({
    ...i,
    finding: { ...i.finding, state: "BASELINE" as const },
  }));
  d.baseline = {
    evidence_records: 18422,
    standing: { critical: 3, high: 21, medium: 23 },
    learning: true,
    suggested_deployers: ["STR#40", "STR#41"],
  };
  d.handles = { ...d.handles, "STR#40": "arn:aws:iam::123456789012:role/gitops-deployer", "STR#41": "iac-apply-role" };
  d.counts = { ...d.counts, new: 47, persisting: 0 };
  d.standing_crit = [];
  return d;
}

export function coverageInput(): DigestInput {
  const d = dailyInput();
  d.run.run_id = "01J9Q9P1D5E6F7GHJKMNPQRSTV";
  d.run.started = "2026-09-10T06:03:00Z";
  d.run.state = "PARTIAL";
  const cov = coverage();
  cov.receipts = cov.receipts.map((r) => {
    if (r.account === ACCT_C) {
      return {
        ...r,
        status: "FAILED" as const,
        reason: "AccessDenied" as const,
        next_token_exhausted: false,
        errors: [{ api: "sts:AssumeRole", code: "AccessDenied", count: 1 }],
      };
    }
    return r;
  });
  cov.receipts.push(
    receipt({
      collector: "cloudtrail-events",
      account: ACCT_A,
      region: "eu-west-1",
      status: "PARTIAL",
      reason: "Throttled",
      next_token_exhausted: false,
      pages: 6,
      pages_skipped: 14,
      reached_from: "2026-09-09T11:40:00Z",
    }),
    receipt({
      collector: "iam",
      account: ACCT_A,
      region: "global",
      status: "SUSPECT_ZERO",
      reason: "ControlFailed",
      controls: [{ control_id: "C2", scope: { account: ACCT_A }, status: "FAIL", observed: 0, expected: 1 }],
    }),
  );
  cov.controls = { pass: 10, fail: 1, na: 0 };
  d.coverage = cov;
  d.items = [
    {
      finding: finding("V-025", "spoke-c", {
        title: "Watched account role no longer assumable",
        mode: "meta",
        account: ACCT_C,
        severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
        resources: [],
        evidence: [{ ref: T_EV4, fields: ["error_code"], ahash_at_eval: SHA_A }],
        facts: { collectors_failed: 10 },
        attack: { attck: [], sources: ["H4"] },
        remediation_template: "R-01",
        first_seen: "2026-09-10T06:01:00Z",
        last_seen: "2026-09-10T06:01:00Z",
      }),
      what: [
        { kind: "text", text: "watched account role no longer assumable (hub-trail evidence" },
        { kind: "ref", ref: T_EV4 },
        { kind: "text", text: ")" },
      ],
    },
  ];
  d.resolved = [];
  d.analysis = undefined;
  d.policy = null;
  d.unobserved = { findings: 12, accounts: ["acct-C", "acct-A"] };
  d.counts = { ...d.counts, new: 1, changed: 0, resolved: 0, unobserved: 12 };
  d.llm = { status: "rejected", code: "LLM_REJECTED", violations: 1, calls: 2, usd: 0.2, provider_name: "p1" };
  return d;
}

export function failedInput(): DigestInput {
  const d = quietInput();
  d.run.run_id = "01J9QC4G8H9J0KMNPQRSTVWXYZ";
  d.run.started = "2026-09-11T06:01:00Z";
  d.run.state = "FAILED";
  d.run.baseline_run_id = "01J9Q9P1D5E6F7GHJKMNPQRSTV";
  d.run.failure = {
    step: "collect",
    code: "ASSUME_ROLE_DENIED",
    spoke_role_name: "Wardensec-Spoke-ReadOnly",
    accounts_failed: 3,
    accounts_total: 3,
  };
  d.coverage.receipts = [];
  d.llm = { status: "not_enabled", calls: 0, usd: 0 };
  return d;
}

export const TEMPLATE_IDS: TemplateId[] = ["R-01", "R-04", "R-11", "R-14"];

// The shape that makes this layout necessary: one rule, one cluster, over a hundred findings of two shapes in a single
// message. Shrunk to 40 here; the shape (one rule, one cluster, far more findings than
// replies) is what the parent has to survive.
export function noisyInput(): DigestInput {
  const d = dailyInput();
  d.run.run_id = "01M21KYM50XTBJZRWHPMMCASX4";
  const workloads = ["res-101", "res-102", "res-103", "res-104", "res-105"];
  const items: DigestItem[] = [];
  for (let i = 0; i < 40; i++) {
    const env = i % 2 === 0;
    const workload = workloads[i % workloads.length] as string;
    items.push({
      finding: finding("V-001", `noisy-${i}`, {
        title: "Credential-shaped inline value in workload configuration",
        mode: "state",
        severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
        cluster: "reference-cluster",
        region: "us-west-2",
        resources: [{ handle: workload, type: "AWS::EKS::Workload", asset_class: "none" }],
        evidence: [{ ref: E_EV2, fields: ["material.spec.containers"], ahash_at_eval: SHA_A }],
        facts: { detector: env ? "none" : "high_entropy", secret_material: false },
        attack: { attck: ["T1552.007"], sources: ["aws ID-03"] },
        remediation_template: "R-02",
        first_seen: "2026-09-09T06:00:00Z",
        last_seen: "2026-09-09T06:00:00Z",
      }),
      what: [
        {
          kind: "text",
          text: env
            ? "credential-shaped variable name with an inline value on"
            : "high-entropy value in ConfigMap data on",
        },
        { kind: "handle", handle: workload },
      ],
    });
  }
  d.items = items;
  d.resolved = [];
  d.analysis = undefined;
  d.policy = null;
  d.llm = { status: "skipped", calls: 0, usd: 0 };
  d.counts = { ...d.counts, new: 40, changed: 0, resolved: 0, open_critical: 0, open_high: 40 };
  d.oldest_open_crit_days = undefined;
  d.standing_crit = [];
  d.suppressions = { active: 0, expiring: [], changed: false };
  d.handles = {
    ...d.handles,
    "res-101": "reference-cluster/Pod:Deployment/payments/api",
    "res-102": "reference-cluster/Pod:Deployment/checkout/web",
    "res-103": "reference-cluster/Pod:Deployment/identity/auth",
    "res-104": "reference-cluster/Pod:Deployment/billing/worker",
    "res-105": "reference-cluster/Pod:Deployment/search/indexer",
  };
  return d;
}

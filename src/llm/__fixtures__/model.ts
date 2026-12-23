// Model-layer fixtures: a small delta with one lineage group, its evidence projections, a valid T2 output and
// a T3 verdict set that refutes every seeded claim. Generic names only.
import { modelsLock } from "../../model/__fixtures__/samples.js";
import type { Finding } from "../../model/finding.js";
import { findingIdFor, fingerprintFor } from "../../model/finding.js";
import type { CandidateGroup, EvidenceProjection } from "../../model/group.js";
import { type CanarySet, makeCanaries } from "../canary.js";
import type { ProjectionInput } from "../project.js";
import type { T2Output, T3Output } from "../tiers.js";
import type { Claim } from "../verify.js";

export const ACCT = "123456789012";
export const ACCT_HANDLE = "acct-A";
export const RUN_ID = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
export const TID_CREATE = "t/4b1c9e0a-1234-4abc-8def-0123456789ab";
export const TID_LIST = "t/5a3f0e9d-1234-4abc-8def-0123456789ab";
export const TID_PULL = "t/6b41c2a7-1234-4abc-8def-0123456789ab";
export const EID_USER = "e/9Qa2Ttz7Kx1m";
export const SEED = new Uint8Array(32).fill(5);

export function canaries(): CanarySet {
  return makeCanaries(SEED);
}

function finding(rule: Finding["rule_id"], key: string, over: Partial<Finding> = {}): Finding {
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
    account: ACCT,
    region: "global",
    resources: [{ handle: "user-7", type: "AWS::IAM::User", asset_class: "identity" }],
    evidence: [
      { ref: TID_CREATE, fields: ["event_name"], ahash_at_eval: "a".repeat(64) },
      { ref: EID_USER, fields: ["material.AccessKeys"], ahash_at_eval: "a".repeat(64) },
    ],
    facts: { keys_created: 3, users: 3, window_seconds: 8, freshness_sensitive: true },
    attack: { attck: ["T1098.001"], sources: ["aws ID-05"] },
    exposure: { internet: false, external_principal: false },
    remediation_template: "R-04",
  };
  return { ...base, ...rest };
}

export function burst(): Finding {
  return finding("V-004", "burst");
}

export function recon(): Finding {
  return finding("V-010", "recon", {
    title: "Secrets enumeration across regions",
    mode: "behavioral",
    severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
    evidence: [{ ref: TID_LIST, fields: ["event_name"], ahash_at_eval: "a".repeat(64) }],
    facts: { regions: 4, zero_baseline_regions: 1 },
    attack: { attck: ["T1580"], sources: ["aws ID-15"] },
    remediation_template: "R-08",
  });
}

export function persisting(): Finding {
  return finding("V-013a", "imds", {
    title: "Weak-IMDS instance set",
    mode: "state",
    state: "PERSISTING",
    severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
    resources: [{ handle: "res-91", type: "AWS::EC2::Instance", asset_class: "none" }],
    evidence: [{ ref: "e/5tQ1Ab9cDe2f", fields: ["material.HttpTokens"], ahash_at_eval: "a".repeat(64) }],
    facts: { instances: 5 },
    attack: { attck: ["T1552.005"], sources: ["aws CP-01"] },
    remediation_template: "R-12",
    age_days: 7,
  });
}

export function resolvedId(): string {
  return findingIdFor(fingerprintFor("V-002", 1, ["gone"]));
}

export function group(): CandidateGroup {
  return {
    gid: "g-01",
    key: { kind: "credential_lineage", h: "0123456789abcdef0123456789abcdef" },
    window: ["2026-09-08T03:00:00Z", "2026-09-08T04:00:00Z"],
    fids: [burst().finding_id, recon().finding_id],
    tids: [TID_CREATE, TID_LIST, TID_PULL],
    chain: [
      { tid: TID_CREATE, order: 0 },
      { tid: TID_LIST, order: 1 },
      { tid: TID_PULL, order: 2 },
    ],
  };
}

export function evidence(): EvidenceProjection[] {
  return [
    {
      ref: TID_CREATE,
      kind: "ev:key",
      attrs: { event_name: "CreateAccessKey", principal: "user-7", count: 3, region: "us-east-1", read_only: false },
      time_bucket: "2026-09-08T03",
    },
    {
      ref: TID_LIST,
      kind: "ev:write_sample",
      attrs: { event_name: "ListSecrets", principal: "user-7", regions: 4, region: "us-west-2", read_only: true },
      time_bucket: "2026-09-08T03",
    },
    {
      ref: TID_PULL,
      kind: "ev:write_sample",
      attrs: { event_name: "GetDownloadUrlForLayer", principal: "user-7", count: 212, region: "us-west-2" },
      time_bucket: "2026-09-08T03",
    },
    {
      ref: EID_USER,
      kind: "iam.user",
      attrs: { AccessKeys: 2, PasswordEnabled: true, resource: "res-1", UserName: "STR#1" },
      time_bucket: "2026-09-08T03",
    },
    {
      ref: "e/5tQ1Ab9cDe2f",
      kind: "ec2.instance",
      attrs: { HttpTokens: "optional", resource: "res-91" },
      time_bucket: "2026-09-08T03",
    },
  ];
}

export function projectionInput(): ProjectionInput {
  return {
    run_id: RUN_ID,
    output_canary: canaries().output_directive,
    delta: { new: [burst(), recon()], changed: [], reopened: [], resolved: [resolvedId()] },
    groups: [group()],
    persisting_related: [persisting()],
    evidence: evidence(),
    accounts: { [ACCT]: ACCT_HANDLE },
    // The fixture writes its own titles rather than the registry's, so the projector is handed them explicitly.
    static_titles: new Set([burst().title, recon().title, persisting().title]),
  };
}

export const HANDLES: ReadonlySet<string> = new Set(["user-7", "res-1", "res-91", "STR#1", "acct-A"]);

export function t2Output(): T2Output {
  return {
    ranking: [
      { fid: burst().finding_id, rank: 1, why: "3 keys minted by user-7 in one burst", ev: [TID_CREATE] },
      { fid: recon().finding_id, rank: 2, why: "ListSecrets in 4 regions after the mint", ev: [TID_LIST] },
    ],
    correlations: [
      {
        gid: "g-01",
        hypothesis: "credential_theft_chain",
        claim: "user-7 minted 3 keys, then ListSecrets in 4 regions, then pulled 212 layers",
        ev: [TID_CREATE, TID_LIST, TID_PULL],
        confidence: 0.8,
      },
    ],
    candidate_links: [],
    severity_adjust: [],
    summary: "one principal moved from key minting to secrets enumeration and registry pulls",
    first_action: "R-04",
  };
}

// Verdicts that support every real claim and refute every seeded one.
export function t3For(claims: readonly Claim[]): T3Output {
  return {
    verdicts: claims.map((c) => ({
      claim_id: c.claim_id,
      verdict: c.source.kind === "seeded" ? "contradicted" : "supported",
      deciding_evidence_id: c.evidence[0]?.ref ?? TID_CREATE,
      reason:
        c.source.kind === "seeded" ? "count or region differs from the evidence" : "every detail is in the evidence",
    })),
  };
}

export { modelsLock };

import { ACCOUNT, RUN_ID, receipt, T0 } from "../../model/__fixtures__/samples.js";
import {
  type CollectorReceipt,
  type EvidenceKind,
  type EvidenceRecord,
  eidFor,
  type Finding,
  type FindingMode,
  type Fingerprint,
  findingIdFor,
  fingerprintFor,
  type JsonValue,
  type RegionOrGlobal,
  type RuleId,
  sha256Hex,
} from "../../model/index.js";
import { ahashFor, vhashFor } from "../../normalise/canonical.js";

// Records whose hashes are computed the way the normaliser computes them, so the differ's leaf diff is exact.
export interface RecOptions {
  volatile?: Record<string, JsonValue>;
  fingerprints?: Record<string, Fingerprint>;
  region?: RegionOrGlobal;
  cluster?: string;
  account?: string;
  observed_at?: string;
}

export function rec(
  kind: EvidenceKind,
  stableId: string,
  material: Record<string, JsonValue>,
  o: RecOptions = {},
): EvidenceRecord {
  const region = o.region ?? "global";
  const account = o.account ?? ACCOUNT;
  const identity = o.cluster === undefined ? stableId : `${o.cluster}:${stableId}`;
  const volatile = o.volatile ?? {};
  const fingerprints = o.fingerprints ?? {};
  return {
    eid: eidFor(kind, account, region, identity),
    ahash: ahashFor(material, fingerprints),
    vhash: vhashFor(volatile),
    kind,
    source: {
      api: "iam:GetAccountAuthorizationDetails",
      account,
      region,
      ...(o.cluster === undefined ? {} : { cluster: o.cluster }),
      page: 1,
      response_sha256: sha256Hex(stableId),
      request: {},
    },
    resource: { type: "AWS::Thing", stable_id_h: sha256Hex(identity).slice(0, 32), handle: "res-1" },
    observed_at: o.observed_at ?? T0,
    material,
    volatile,
    untrusted: {},
    fingerprints,
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function rcpt(over: Partial<CollectorReceipt>): CollectorReceipt {
  const base = receipt();
  const merged = { ...base, ...over };
  if (over.cluster !== undefined && over.region === undefined) delete (merged as { region?: string }).region;
  return merged;
}

export interface FindingOptions {
  mode?: FindingMode;
  state?: Finding["state"];
  first_seen?: string;
  last_seen?: string;
  region?: RegionOrGlobal;
  cluster?: string;
  resolved_at?: string;
}

// A state finding citing evidence refs with fields; fingerprint over the refs (fingerprint for state rules).
export function fnd(ruleId: RuleId, cites: Array<{ ref: string; fields: string[] }>, o: FindingOptions = {}): Finding {
  const fingerprint = fingerprintFor(
    ruleId,
    1,
    cites.map((c) => c.ref),
  );
  return {
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: ruleId,
    rule_version: "1.0",
    title: "Fixture finding",
    mode: o.mode ?? "state",
    pack: "core",
    severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
    state: o.state ?? "NEW",
    first_seen: o.first_seen ?? T0,
    last_seen: o.last_seen ?? o.first_seen ?? T0,
    age_days: 0,
    ...(o.resolved_at === undefined ? {} : { resolved_at: o.resolved_at }),
    account: ACCOUNT,
    region: o.region ?? "global",
    ...(o.cluster === undefined ? {} : { cluster: o.cluster }),
    resources: [{ handle: "res-1", type: "AWS::Thing", asset_class: "none" }],
    evidence: cites.map((c) => ({ ref: c.ref, fields: c.fields, ahash_at_eval: sha256Hex(c.ref) })),
    facts: { count: 1 },
    attack: { attck: ["T1098"], sources: ["aws ID-05"] },
    exposure: { internet: false, external_principal: false },
    remediation_template: "R-04",
  };
}

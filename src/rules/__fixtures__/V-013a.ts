import type { z } from "zod";
// Builders for the V-013a tests and the generated fixtures/rules/V-013a files. Nothing here names a real estate.
import type { ChangeRecord, EvidenceRecord, Finding, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, findingIdFor, fingerprintFor, sha256Hex } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, REGION, RUN_ID, receipt } from "./estate.js";

export type RuleFixtureInput = z.input<typeof RuleFixture>;

export const LT_H: KeyedHash = "77777777777777777777777777777777";
export const LT_H2: KeyedHash = "88888888888888888888888888888888";
export const NODE_ROLE_H: KeyedHash = "99999999999999999999999999999999";
export const BUILD_TAG = "fleet=build";

// Own counter: the generated files must not depend on how many handles another scenario minted first.
let handleCounter = 0;
function handle(): `res-${number}` {
  handleCounter += 1;
  return `res-${handleCounter}`;
}

interface ScopeOpts {
  account?: string;
  region?: string;
}

export interface InstanceOpts extends ScopeOpts {
  // "absent" = the API item carried no HttpTokens (kinds.ts drops the field; the rule reads it as undecided).
  http_tokens?: "optional" | "required" | "absent";
  hop_limit?: number | "absent";
  endpoint?: "enabled" | "disabled";
  state?: string;
  launch_template_h?: KeyedHash;
  launch_time?: string;
  // The boundary mark: the policy's asg_or_lt_tag literal the normaliser matched (never the instance's tag).
  allowlist_tag?: string;
  // AWS's EnclaveOptions.Enabled on the instance: a Nitro Enclave host.
  enclave?: boolean;
}

// An ec2.instance record as normalise/kinds.ts emits it: MetadataOptions nested, ids keyed-hashed at <field>_h,
// KeyName and Tags quarantined as side-table handles.
export function instanceRecord(stableId: string, opts: InstanceOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const tokens = opts.http_tokens ?? "required";
  const hop = opts.hop_limit ?? 1;
  const material: Record<string, JsonValue> = {
    InstanceType: "t3.micro",
    State: { Name: opts.state ?? "running" },
    ImageId_h: sha256Hex(`ami|${stableId}`).slice(0, 32),
    MetadataOptions: {
      ...(tokens === "absent" ? {} : { HttpTokens: tokens }),
      ...(hop === "absent" ? {} : { HttpPutResponseHopLimit: hop }),
      HttpEndpoint: opts.endpoint ?? "enabled",
      InstanceMetadataTags: "disabled",
    },
    SubnetId_h: sha256Hex("subnet").slice(0, 32),
    VpcId_h: sha256Hex("vpc").slice(0, 32),
    LaunchTime: opts.launch_time ?? "2026-08-01T00:00:00Z",
    ...(opts.enclave === undefined ? {} : { EnclaveOptions: { Enabled: opts.enclave } }),
    Architecture: "x86_64",
    RootDeviceType: "ebs",
    SourceDestCheck: true,
    EnaSupport: true,
    ...(opts.launch_template_h === undefined
      ? {}
      : { LaunchTemplate: { LaunchTemplateId_h: opts.launch_template_h, Version: "3" } }),
    ...(opts.allowlist_tag === undefined ? {} : { WeakImdsAsgTag: opts.allowlist_tag }),
  };
  return {
    eid: eidFor("ec2.instance", account, region, stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind: "ec2.instance",
    source: {
      api: "ec2:DescribeInstances",
      account,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${stableId}`),
      request: { MaxResults: 1000 },
    },
    resource: { type: "AWS::EC2::Instance", stable_id_h: sha256Hex(stableId).slice(0, 32), handle: handle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {
      "material.KeyName": "STR#11",
      "material.Tags[0].Key": "STR#12",
      "material.Tags[0].Value": "STR#13",
    },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export interface DefaultsOpts extends ScopeOpts {
  http_tokens?: "optional" | "required" | "no-preference" | "absent";
  hop_limit?: number | "absent";
}

// The region's ec2.imds_defaults record (GetInstanceMetadataDefaults AccountLevel lifted by run/pages/ec2.ts).
export function imdsDefaultsRecord(opts: DefaultsOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const tokens = opts.http_tokens ?? "required";
  const hop = opts.hop_limit ?? 1;
  const material: Record<string, JsonValue> = {
    ...(tokens === "absent" ? {} : { HttpTokens: tokens }),
    ...(hop === "absent" ? {} : { HttpPutResponseHopLimit: hop }),
    HttpEndpoint: "enabled",
    InstanceMetadataTags: "disabled",
    ManagedBy: "account",
  };
  return {
    eid: eidFor("ec2.imds_defaults", account, region, "region"),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|defaults|${region}`),
    kind: "ec2.imds_defaults",
    source: {
      api: "ec2:GetInstanceMetadataDefaults",
      account,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|defaults|${region}`),
      request: {},
    },
    resource: {
      type: "AWS::EC2::InstanceMetadataDefaults",
      stable_id_h: sha256Hex("region").slice(0, 32),
      handle: handle(),
    },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export interface NodegroupOpts extends ScopeOpts {
  launch_template_h?: KeyedHash;
}

// An eks.nodegroup record: the launch template travels as id_h/version only (kinds.ts; B3 denies the versions read).
export function nodegroupRecord(stableId: string, opts: NodegroupOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const material: Record<string, JsonValue> = {
    status: "ACTIVE",
    nodeRole_h: NODE_ROLE_H,
    amiType: "AL2023_x86_64_STANDARD",
    capacityType: "ON_DEMAND",
    instanceTypes: ["m6i.large"],
    diskSize: 20,
    version: "1.33",
    scalingConfig: { minSize: 1, maxSize: 3, desiredSize: 2 },
    createdAt: "2026-08-01T00:00:00Z",
    modifiedAt: "2026-08-01T00:00:00Z",
    ...(opts.launch_template_h === undefined ? {} : { launchTemplate: { id_h: opts.launch_template_h, version: "3" } }),
  };
  return {
    eid: eidFor("eks.nodegroup", account, region, stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind: "eks.nodegroup",
    source: {
      api: "eks:DescribeNodegroup",
      account,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${stableId}`),
      request: {},
    },
    resource: { type: "AWS::EKS::Nodegroup", stable_id_h: sha256Hex(stableId).slice(0, 32), handle: handle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: { "material.nodegroupName": "STR#14" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function newChange(eid: EvidenceRecord["eid"]): ChangeRecord {
  return { eid, kind: "NEW", changed_paths: [] };
}

export function flipChange(eid: EvidenceRecord["eid"], path = "material.MetadataOptions.HttpTokens"): ChangeRecord {
  return {
    eid,
    kind: "CHANGED",
    changed_paths: [{ path, from_hash: sha256Hex(`${eid}|from`), to_hash: sha256Hex(`${eid}|to`) }],
  };
}

// The baseline board's V-013a set finding for the scope: what the rule compares today's count against.
export function baselineSetFinding(count: number, cited: readonly EvidenceRecord[], opts: ScopeOpts = {}): Finding {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const fingerprint = fingerprintFor("V-013a", 1, [`set:${account}:${region}`]);
  return {
    finding_id: findingIdFor(fingerprint),
    fingerprint,
    rule_id: "V-013a",
    rule_version: "1.0",
    title: "Weak-IMDS instance set",
    mode: "state",
    pack: "core",
    severity: { floor: "high", ceiling: "high", assigned: "high", reasons: [] },
    state: "PERSISTING",
    first_seen: "2026-09-01T06:00:00Z",
    last_seen: "2026-09-07T06:00:00Z",
    age_days: 6,
    account,
    region,
    resources: cited.map((r) => ({ handle: r.resource.handle, type: r.resource.type, asset_class: r.asset_class })),
    evidence: cited.map((r) => ({
      ref: r.eid,
      fields: ["material.MetadataOptions.HttpPutResponseHopLimit", "material.MetadataOptions.HttpTokens"],
      ahash_at_eval: r.ahash,
    })),
    facts: { subject: "set", weak_instances: count, grew: false },
    attack: { attck: ["T1552.005"], sources: ["aws CP-01"] },
    exposure: { internet: false, external_principal: false },
    remediation_template: "R-12",
  };
}

export function bootstrapRun(): RuleCtxInput["run"] {
  return { run_id: RUN_ID, hub_account: ACCOUNT, bootstrap: true };
}

// Weak defaults, an IMDSv1 instance, a hop-2 node joined to its nodegroup, an instance without MetadataOptions
// and a hardened one; the board already knows a set of two, so no growth is claimed.
export function v013aEstate(): Pick<RuleCtxInput, "evidence" | "history"> {
  const imdsv1 = instanceRecord("i-0000000000000000a", { http_tokens: "optional" });
  const nodeHop = instanceRecord("i-0000000000000000b", { hop_limit: 2, launch_template_h: LT_H });
  return {
    evidence: [
      imdsDefaultsRecord({ http_tokens: "optional", hop_limit: 2 }),
      imdsv1,
      nodeHop,
      instanceRecord("i-0000000000000000c", { http_tokens: "absent", hop_limit: "absent" }),
      instanceRecord("i-0000000000000000d"),
      nodegroupRecord("nodegroup/example/ng-a/00000000-0000-4000-8000-000000000001", { launch_template_h: LT_H }),
    ],
    history: { baseline: [baselineSetFinding(2, [imdsv1, nodeHop])] },
  };
}

// Two weak instances the board knew plus three that flipped required → optional since the baseline.
export function v013aGrowth(): Pick<RuleCtxInput, "evidence" | "changes" | "history"> {
  const known = [1, 2].map((n) => instanceRecord(`i-000000000000000${n}0`, { http_tokens: "optional" }));
  const flipped = [3, 4, 5].map((n) =>
    instanceRecord(`i-000000000000000${n}0`, { http_tokens: "optional", launch_template_h: LT_H2 }),
  );
  return {
    evidence: [imdsDefaultsRecord(), ...known, ...flipped],
    changes: flipped.map((r) => flipChange(r.eid)),
    history: { baseline: [baselineSetFinding(2, known)] },
  };
}

// One allowlisted ASG tag with an allowance of one: the longest-running marked instance is covered, the newer marked
// one is over the allowance, and an unmarked one is outside.
export function v013aAllowance(): Pick<RuleCtxInput, "evidence" | "policy" | "run"> {
  return {
    run: bootstrapRun(),
    evidence: [
      imdsDefaultsRecord(),
      instanceRecord("i-00000000000000old", {
        http_tokens: "optional",
        launch_time: "2026-07-01T00:00:00Z",
        allowlist_tag: BUILD_TAG,
      }),
      instanceRecord("i-00000000000000new", {
        http_tokens: "optional",
        launch_time: "2026-09-01T00:00:00Z",
        allowlist_tag: BUILD_TAG,
      }),
      instanceRecord("i-000000000000000xx", { http_tokens: "optional" }),
    ],
    policy: { allowlists: { weak_imds_asgs: [{ asg_or_lt_tag: BUILD_TAG, max_count: 1 }] } },
  };
}

// Hardened defaults and instances; the weak-looking ones are unreachable (endpoint off, terminated) or covered.
export function v013aHardened(): Pick<RuleCtxInput, "evidence" | "policy"> {
  return {
    evidence: [
      imdsDefaultsRecord(),
      instanceRecord("i-000000000000000h1"),
      instanceRecord("i-000000000000000h2", { hop_limit: 1, launch_template_h: LT_H }),
      instanceRecord("i-000000000000000h3", { http_tokens: "optional", endpoint: "disabled" }),
      instanceRecord("i-000000000000000h4", { http_tokens: "optional", state: "terminated" }),
      instanceRecord("i-000000000000000h5", { http_tokens: "optional", allowlist_tag: BUILD_TAG }),
      nodegroupRecord("nodegroup/example/ng-a/00000000-0000-4000-8000-000000000001", { launch_template_h: LT_H }),
    ],
    policy: { allowlists: { weak_imds_asgs: [{ asg_or_lt_tag: BUILD_TAG, max_count: 1 }] } },
  };
}

export interface V013aFixture {
  path: string;
  fixture: RuleFixtureInput;
}

// What tools/gen-rule-fixtures.ts writes for V-013a.
export function v013aFixtures(): V013aFixture[] {
  return [
    {
      path: "fixtures/rules/V-013a/pos/defaults-and-instances.json",
      fixture: {
        name: "weak account defaults, an IMDSv1 instance, a hop-2 EKS node, an undecided instance, a known set of two",
        rule_id: "V-013a",
        kind: "positive",
        input: baseInput({ ...v013aEstate() }),
        expect: {
          findings: 5,
          severities: { "*": "high" },
          facts: [
            {
              subject: "defaults",
              regions_read: 1,
              regions_weak: 1,
              regions_weak_with_instances: 1,
              regions_tokens_not_required: 1,
              regions_hop_limit_not_one: 1,
            },
            { subject: "instance", posture: "weak", imdsv1: true, hop_limit_gt_1: false, eks_node: false },
            { subject: "instance", posture: "weak", imdsv1: false, hop_limit_gt_1: true, eks_node: true, hop_limit: 2 },
            { subject: "instance", posture: "unobserved" },
            {
              subject: "set",
              instances: 4,
              weak_instances: 2,
              imdsv1_instances: 1,
              hop_limit_gt_1_instances: 1,
              eks_nodes: 1,
              undecided_instances: 1,
              baseline_weak_instances: 2,
              grew: false,
              allowlist_entries: 0,
              allowlist_decidable: true,
            },
          ],
          titles: [
            "Account IMDS defaults do not require IMDSv2 with hop limit 1",
            "EC2 instance accepts IMDSv1",
            "EKS node metadata hop limit above 1",
            "EC2 instance IMDS posture unobserved: MetadataOptions absent",
            "Weak-IMDS instance set",
          ],
        },
      },
    },
    {
      path: "fixtures/rules/V-013a/pos/set-grew-over-baseline.json",
      fixture: {
        name: "the weak-IMDS set grew 2 to 5: three instances flipped required to optional since the baseline",
        rule_id: "V-013a",
        kind: "positive",
        input: baseInput({ ...v013aGrowth() }),
        expect: {
          findings: 7,
          severities: { "*": "high" },
          facts: [
            {
              subject: "set",
              weak_instances: 5,
              baseline_weak_instances: 2,
              grew: true,
              growth: 3,
              weakened_instances: 3,
              new_weak_instances: 0,
              launch_templates: 1,
            },
            { subject: "growth", growth: 3, weakened_instances: 3, grown: 3, baseline_weak_instances: 2 },
            { subject: "instance", posture: "weak", imdsv1: true, http_tokens: "optional" },
          ],
          titles: ["Weak-IMDS instance set", "Weak-IMDS instance set grew", "EC2 instance accepts IMDSv1"],
        },
      },
    },
    {
      path: "fixtures/rules/V-013a/pos/allowance-exceeded.json",
      fixture: {
        name: "an allowlisted ASG covers its oldest weak instance; the newer one and an unmarked one are outside",
        rule_id: "V-013a",
        kind: "positive",
        input: baseInput({ ...v013aAllowance() }),
        expect: {
          findings: 3,
          severities: { "*": "high" },
          facts: [
            {
              subject: "set",
              weak_instances: 2,
              allowlisted_instances: 1,
              over_allowance_instances: 1,
              allowlist_entries: 1,
              allowlist_decidable: true,
              grew: false,
            },
          ],
          titles: ["EC2 instance accepts IMDSv1", "Weak-IMDS instance set"],
        },
      },
    },
    {
      path: "fixtures/rules/V-013a/neg/hardened-estate.json",
      fixture: {
        name: "IMDSv2 with hop limit 1 everywhere; endpoint-off, terminated and covered instances produce nothing",
        rule_id: "V-013a",
        kind: "negative",
        input: baseInput({ ...v013aHardened() }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-013a/empty/ec2-receipt-failed.json",
      fixture: {
        name: "ec2 collector FAILED: the rule is UNOBSERVED, never clean",
        rule_id: "V-013a",
        kind: "empty",
        input: baseInput({
          ...v013aEstate(),
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "ec2"),
            receipt("ec2", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0, unobserved: true, skipped: true },
      },
    },
  ];
}

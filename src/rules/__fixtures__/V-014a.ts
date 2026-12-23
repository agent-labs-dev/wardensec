import type { z } from "zod";
import type { EvidenceRecord, JsonValue, KeyedHash } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import type { RuleFixture } from "../fixtures.js";
import { TITLES } from "../posture/V-014a.js";
import { ACCOUNT, ahashOf, baseInput, healthyReceipts, NOW, nextHandle, REGION, RUN_ID, receipt } from "./estate.js";

// V-014a scenario builders and the fixtures/rules/V-014a/* files they generate: tools/gen-rule-fixtures.ts writes
// each FIXTURES[].path from its fixture. Nothing here names a real estate.
export const RULE_ID = "V-014a";
export const ANY_IPV4 = "0.0.0.0/0";
export const ANY_IPV6 = "::/0";

export interface ClusterOpts {
  account?: string;
  region?: string;
  // "absent" = the page carried no endpointPublicAccess (undecidable); default true.
  endpointPublicAccess?: boolean | "absent";
  endpointPrivateAccess?: boolean;
  // Literal entries as normalise/kinds.ts keeps them: only the two any-address CIDRs survive literally.
  anyCidrs?: readonly string[];
  // How many other CIDRs (a /32 allowlist, an office range) the page listed; each is a keyed hash.
  restrictedCidrs?: number;
  // Their IPv4 prefix lengths (default /32 each): the trusted ints the normaliser leaves beside the hashes.
  restrictedPrefixLens?: readonly number[];
  // Every untrusted string the API returned, as side-table handles by field path.
  untrusted?: Record<string, string>;
}

const keyed = (v: string): KeyedHash => sha256Hex(v).slice(0, 32);

// An eks.cluster record as normalise/kinds.ts emits it from eks:DescribeCluster: ids and ARNs become `<field>_h`,
// 0.0.0.0/0 and ::/0 stay literal in publicAccessCidrs, every other CIDR lands in publicAccessCidrs_h, the name
// and tags are side-table handles. The eks scope is the region: no source.cluster.
export function eksClusterRecord(name: string, opts: ClusterOpts = {}): EvidenceRecord {
  const account = opts.account ?? ACCOUNT;
  const region = opts.region ?? REGION;
  const arn = `arn:aws:eks:${region}:${account}:cluster/${name}`;
  const anyCidrs = [...(opts.anyCidrs ?? [ANY_IPV4])].sort();
  const restricted = opts.restrictedCidrs ?? 0;
  const vpc: Record<string, JsonValue> = {};
  if (opts.endpointPublicAccess !== "absent") vpc.endpointPublicAccess = opts.endpointPublicAccess ?? true;
  vpc.endpointPrivateAccess = opts.endpointPrivateAccess ?? true;
  if (anyCidrs.length > 0) vpc.publicAccessCidrs = anyCidrs;
  if (restricted > 0) {
    vpc.publicAccessCidrs_h = Array.from({ length: restricted }, (_, i) => keyed(`cidr|${arn}|${i}`)).sort();
  }
  const v4 = [
    ...(anyCidrs.includes(ANY_IPV4) ? [0] : []),
    ...Array.from({ length: restricted }, (_, i) => opts.restrictedPrefixLens?.[i] ?? 32),
  ].sort((a, b) => a - b);
  const v6 = anyCidrs.includes(ANY_IPV6) ? [0] : [];
  if (v4.length > 0) vpc.publicAccessCidrs_v4prefixlen = v4;
  if (v6.length > 0) vpc.publicAccessCidrs_v6prefixlen = v6;
  vpc.vpcId_h = keyed(`vpc|${arn}`);
  vpc.subnetIds_h = [keyed(`subnet|${arn}|0`), keyed(`subnet|${arn}|1`)].sort();
  vpc.clusterSecurityGroupId_h = keyed(`sg|${arn}`);
  const material: Record<string, JsonValue> = {
    arn_h: keyed(arn),
    version: "1.33",
    platformVersion: "eks.5",
    status: "ACTIVE",
    roleArn_h: keyed(`role|${account}`),
    createdAt: "2026-01-02T03:04:05.000Z",
    resourcesVpcConfig: vpc,
    logging: { clusterLogging: [{ types: ["api", "audit", "authenticator"], enabled: true }] },
    identity: { oidc: { issuer_h: keyed(`issuer|${arn}`) } },
    accessConfig: { authenticationMode: "API", bootstrapClusterCreatorAdminPermissions: false },
    kubernetesNetworkConfig: { ipFamily: "ipv4" },
    upgradePolicy: { supportType: "STANDARD" },
  };
  return {
    eid: eidFor("eks.cluster", account, region, arn),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${arn}`),
    kind: "eks.cluster",
    source: {
      api: "eks:DescribeCluster",
      account,
      region,
      page: 1,
      response_sha256: sha256Hex(`page|${arn}`),
      request: {},
    },
    resource: { type: "AWS::EKS::Cluster", stable_id_h: keyed(arn), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: {},
    untrusted: opts.untrusted ?? {
      "material.name": "STR#0001",
      "material.tags[0].Key": "STR#0002",
      "material.tags[0].Value": "STR#0003",
    },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export interface FixtureFile {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export function v014aFixtures(): FixtureFile[] {
  return [
    {
      path: "fixtures/rules/V-014a/pos/public-endpoint-any-ipv4.json",
      fixture: {
        name: "public endpoint open to 0.0.0.0/0 beside a /32; a sibling behind two specific CIDRs is fine",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput({
          evidence: [
            eksClusterRecord("open-cluster", { anyCidrs: [ANY_IPV4], restrictedCidrs: 1 }),
            eksClusterRecord("restricted-cluster", { anyCidrs: [], restrictedCidrs: 2 }),
          ],
        }),
        expect: {
          findings: 1,
          severities: { "*": "high" },
          facts: [
            {
              decidable: true,
              endpoint_public_access: true,
              public_access_cidrs_any: true,
              any_ipv4: true,
              any_ipv6: false,
              public_access_cidrs: 2,
              restricted_cidrs: 1,
              endpoint_private_access: true,
            },
          ],
          titles: [TITLES.open],
        },
      },
    },
    {
      path: "fixtures/rules/V-014a/pos/public-endpoint-any-ipv6.json",
      fixture: {
        name: "public endpoint open to ::/0 with private access off",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput({
          evidence: [eksClusterRecord("dual-stack-cluster", { anyCidrs: [ANY_IPV6], endpointPrivateAccess: false })],
        }),
        expect: {
          findings: 1,
          severities: { "*": "high" },
          facts: [
            {
              any_ipv4: false,
              any_ipv6: true,
              public_access_cidrs: 1,
              restricted_cidrs: 0,
              endpoint_private_access: false,
            },
          ],
          titles: [TITLES.open],
        },
      },
    },
    {
      path: "fixtures/rules/V-014a/pos/public-endpoint-two-halves.json",
      fixture: {
        name: "the internet in two /1s, and a single /8, are public without the any-address literal",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput({
          evidence: [
            eksClusterRecord("split-cluster", { anyCidrs: [], restrictedCidrs: 2, restrictedPrefixLens: [1, 1] }),
            eksClusterRecord("slash-eight-cluster", {
              anyCidrs: [],
              restrictedCidrs: 2,
              restrictedPrefixLens: [8, 32],
            }),
            eksClusterRecord("office-cluster", { anyCidrs: [], restrictedCidrs: 2, restrictedPrefixLens: [16, 24] }),
          ],
        }),
        expect: {
          findings: 2,
          severities: { "*": "high" },
          facts: [
            { public_access_cidrs_wide: true, any_ipv4: false, ipv4_share: 1, min_v4_prefix: 1, restricted_cidrs: 2 },
            { public_access_cidrs_wide: true, any_ipv4: false, min_v4_prefix: 8 },
          ],
          titles: [TITLES.wide],
        },
      },
    },
    {
      path: "fixtures/rules/V-014a/pos/endpoint-fields-absent-unobserved.json",
      fixture: {
        name: "pages answering neither clause are UNOBSERVED findings naming the eks collector, never clean",
        rule_id: RULE_ID,
        kind: "positive",
        input: baseInput({
          evidence: [
            eksClusterRecord("no-endpoint-answer", { endpointPublicAccess: "absent" }),
            eksClusterRecord("no-cidr-list", { anyCidrs: [], restrictedCidrs: 0 }),
          ],
        }),
        expect: {
          findings: 2,
          severities: { "decidable=false": "high" },
          facts: [
            { decidable: false, undecided_check: "endpoint_public_access", collector: "eks" },
            { decidable: false, undecided_check: "public_access_cidrs_any", collector: "eks" },
          ],
          titles: [TITLES.undecidable],
        },
      },
    },
    {
      path: "fixtures/rules/V-014a/neg/restricted-cidrs-and-public-off.json",
      fixture: {
        name: "a /32 allowlist, a public endpoint turned off with 0.0.0.0/0 still listed, and a private-only cluster",
        rule_id: RULE_ID,
        kind: "negative",
        input: baseInput({
          evidence: [
            eksClusterRecord("allowlisted-cluster", { anyCidrs: [], restrictedCidrs: 3 }),
            eksClusterRecord("public-off-cluster", { endpointPublicAccess: false, anyCidrs: [ANY_IPV4] }),
            eksClusterRecord("private-cluster", { endpointPublicAccess: false, anyCidrs: [], restrictedCidrs: 0 }),
          ],
        }),
        expect: { findings: 0 },
      },
    },
    {
      path: "fixtures/rules/V-014a/empty/eks-receipt-failed.json",
      fixture: {
        name: "eks collector FAILED: the rule is UNOBSERVED, never clean, even with an open cluster page in hand",
        rule_id: RULE_ID,
        kind: "empty",
        input: baseInput({
          evidence: [eksClusterRecord("open-cluster", { anyCidrs: [ANY_IPV4] })],
          receipts: [
            ...healthyReceipts().filter((r) => r.collector !== "eks"),
            receipt("eks", { status: "FAILED", reason: "AccessDenied" }),
          ],
        }),
        expect: { findings: 0, unobserved: true, skipped: true },
      },
    },
  ];
}

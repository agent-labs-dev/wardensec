import { describe, expect, it } from "vitest";
import { ENI_DESCRIPTION_PREFIXES } from "../collectors/aws/ec2.js";
import { recordScopeKey } from "../diff/evidence.js";
import { ACCOUNT, RUN_ID, T0 } from "../model/__fixtures__/samples.js";
import { EvidenceRecord, sha256Hex } from "../model/index.js";
import { loadRuleFixture } from "../rules/fixtures.js";
import { keyedHasher, seededRng } from "./__fixtures__/ctx.js";
import { CONTROL_PLANE_ENI_PREFIX, clusterAttributionOf } from "./cluster.js";
import { type NormaliseContext, normaliseEvidence } from "./evidence.js";
import { HandleTable } from "./handles.js";

const CLUSTER = "example-cluster";
const OTHER = "other-cluster";
const REGION = "us-west-2";
const KNOWN = [CLUSTER, OTHER];
const keyed = keyedHasher();

function ctx(over: Partial<NormaliseContext> = {}): NormaliseContext {
  return {
    run_id: RUN_ID,
    account: ACCOUNT,
    region: REGION,
    observed_at: T0,
    source: {
      api: "ec2:DescribeInstances",
      page: 1,
      response_sha256: sha256Hex("page"),
      request: { MaxResults: 1000 },
    },
    keyed,
    handles: new HandleTable({ rng: seededRng(5) }),
    ...over,
  };
}

const tag = (key: string, value: string) => ({ key, value });

function instance(tags: { Key: string; Value: string }[]): Record<string, unknown> {
  return {
    InstanceId: "i-0123456789abcdef0",
    InstanceType: "t3.micro",
    State: { Name: "running" },
    LaunchTime: "2026-08-01T00:00:00Z",
    MetadataOptions: { HttpTokens: "required", HttpPutResponseHopLimit: 1, HttpEndpoint: "enabled" },
    Tags: tags,
  };
}

describe("clusterAttributionOf — what the item itself says", () => {
  it("takes the cluster the EKS control plane stamped on its own objects", () => {
    expect(clusterAttributionOf("eks.cluster", { name: CLUSTER }, [], KNOWN)).toEqual({
      cluster: CLUSTER,
      basis: "eks_api",
    });
    for (const kind of ["eks.nodegroup", "eks.addon", "eks.access_entry", "eks.pod_identity_assoc"] as const) {
      expect(clusterAttributionOf(kind, { clusterName: OTHER }, [], KNOWN)).toEqual({
        cluster: OTHER,
        basis: "eks_api",
      });
    }
  });

  it("takes the EKS cluster GuardDuty named on a finding", () => {
    const raw = { Id: "f1", Resource: { ResourceType: "EKSCluster", EksClusterDetails: { Name: CLUSTER } } };
    expect(clusterAttributionOf("guardduty.finding", raw, [], KNOWN)).toEqual({
      cluster: CLUSTER,
      basis: "guardduty_resource",
    });
    const other = { Id: "f2", Resource: { ResourceType: "AccessKey" } };
    expect(clusterAttributionOf("guardduty.finding", other, [], KNOWN)).toBeUndefined();
  });

  it("reads a control-plane ENI only when AWS says AWS created it: the description alone is a color anyone can paint", () => {
    const description = `${CONTROL_PLANE_ENI_PREFIX}${CLUSTER}`;
    expect(clusterAttributionOf("ec2.eni", { Description: description, RequesterManaged: true }, [], KNOWN)).toEqual({
      cluster: CLUSTER,
      basis: "control_plane_eni",
    });
    expect(
      clusterAttributionOf("ec2.eni", { Description: description, RequesterManaged: false }, [], KNOWN),
    ).toBeUndefined();
    expect(clusterAttributionOf("ec2.eni", { Description: description }, [], KNOWN)).toBeUndefined();
    // An endpoint ENI is service-managed too and names no cluster.
    const endpoint = `${ENI_DESCRIPTION_PREFIXES.endpoint}vpce-0123456789abcdef0`;
    expect(
      clusterAttributionOf("ec2.eni", { Description: endpoint, RequesterManaged: true }, [], KNOWN),
    ).toBeUndefined();
  });

  it("keeps the ENI prefix identical to the collector's, so the filter and the attribution can never drift apart", () => {
    expect(CONTROL_PLANE_ENI_PREFIX).toBe(ENI_DESCRIPTION_PREFIXES.control_plane);
  });

  it("reads an instance's own cluster tags, owned only — `shared` declares a resource no one cluster owns", () => {
    const owned = [tag(`kubernetes.io/cluster/${CLUSTER}`, "owned")];
    expect(clusterAttributionOf("ec2.instance", instance([]), owned, KNOWN)).toEqual({
      cluster: CLUSTER,
      basis: "cluster_tag",
    });
    const eksTag = [tag("eks:cluster-name", OTHER)];
    expect(clusterAttributionOf("ec2.instance", instance([]), eksTag, KNOWN)).toEqual({
      cluster: OTHER,
      basis: "cluster_tag",
    });
    const shared = [tag(`kubernetes.io/cluster/${CLUSTER}`, "shared")];
    expect(clusterAttributionOf("ec2.instance", instance([]), shared, KNOWN)).toBeUndefined();
  });

  it("refuses a name discovery never returned: attribution points at a cluster in coverage or at nothing", () => {
    const forged = [tag("kubernetes.io/cluster/prod-does-not-exist", "owned")];
    expect(clusterAttributionOf("ec2.instance", instance([]), forged, KNOWN)).toBeUndefined();
    expect(clusterAttributionOf("eks.cluster", { name: "unlisted-cluster" }, [], KNOWN)).toBeUndefined();
  });

  it("attributes nothing when the vocabulary is absent or empty: a caller that does not know the estate fails closed", () => {
    const owned = [tag(`kubernetes.io/cluster/${CLUSTER}`, "owned")];
    expect(clusterAttributionOf("ec2.instance", instance([]), owned, undefined)).toBeUndefined();
    expect(clusterAttributionOf("ec2.instance", instance([]), owned, [])).toBeUndefined();
  });

  it("leaves an item that names two clusters unattributed: a contradiction is not a tie to break", () => {
    const both = [tag(`kubernetes.io/cluster/${CLUSTER}`, "owned"), tag("eks:cluster-name", OTHER)];
    expect(clusterAttributionOf("ec2.instance", instance([]), both, KNOWN)).toBeUndefined();
    const twoOwned = [tag(`kubernetes.io/cluster/${CLUSTER}`, "owned"), tag(`kubernetes.io/cluster/${OTHER}`, "owned")];
    expect(clusterAttributionOf("ec2.instance", instance([]), twoOwned, KNOWN)).toBeUndefined();
  });

  it("attributes nothing for a kind that belongs to no cluster", () => {
    expect(clusterAttributionOf("s3.bucket", { Name: CLUSTER }, [tag("Name", CLUSTER)], KNOWN)).toBeUndefined();
  });
});

describe("attribution on the record — outside every key and every hash", () => {
  const tags = [{ Key: `kubernetes.io/cluster/${CLUSTER}`, Value: "owned" }];

  function normalised(clusters: readonly string[] | undefined) {
    const r = normaliseEvidence("ec2.instance", instance(tags), ctx({ clusters }));
    if (!r.ok) throw new Error(`${r.reason}: ${r.detail}`);
    return r.record;
  }

  it("stamps the cluster and moves nothing else: same eid, same ahash, same vhash, same material", () => {
    const before = normalised(undefined);
    const after = normalised(KNOWN);
    expect(before.cluster_attribution).toBeUndefined();
    expect(after.cluster_attribution).toEqual({ cluster: CLUSTER, basis: "cluster_tag" });
    expect(after.eid).toBe(before.eid);
    expect(after.ahash).toBe(before.ahash);
    expect(after.vhash).toBe(before.vhash);
    expect(after.material).toEqual(before.material);
    expect(after.resource).toEqual(before.resource);
    // The cluster tag stays a side-table handle: the value the rule reads is the attribution, never the tag.
    expect(JSON.stringify(after.material).includes(CLUSTER)).toBe(false);
  });

  it("leaves source.cluster alone, so the differ's scope key and the ec2 receipt join are untouched", () => {
    const after = normalised(KNOWN);
    expect(after.source.cluster).toBeUndefined();
    expect(recordScopeKey(after)).toBe(`ec2|${ACCOUNT}|${REGION}`);
    expect(recordScopeKey(after)).toBe(recordScopeKey(normalised(undefined)));
  });

  it("parses a record a run before this change wrote, and re-parses the attributed one", () => {
    const fixture = loadRuleFixture("fixtures/rules/V-013a/pos/defaults-and-instances.json");
    const records = fixture.input.evidence ?? [];
    expect(records.length).toBeGreaterThan(0);
    for (const r of records) {
      const parsed = EvidenceRecord.safeParse(r);
      expect(parsed.success).toBe(true);
      expect(parsed.success && parsed.data.cluster_attribution).toBeUndefined();
    }
    expect(EvidenceRecord.safeParse(normalised(KNOWN)).success).toBe(true);
  });
});

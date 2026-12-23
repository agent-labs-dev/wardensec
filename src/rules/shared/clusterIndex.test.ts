import { describe, expect, it } from "vitest";
import {
  type ClusterAttribution,
  type ClusterName,
  type ClusterRef,
  type EvidenceKind,
  EvidenceRecord,
  eidFor,
  type JsonValue,
  type KeyedHash,
  sha256Hex,
} from "../../model/index.js";
import { buildClusterIndex, CLUSTER_SHADOW_SUBJECTS, shadowLanded } from "./clusterIndex.js";

const ACCOUNT = "123456789012";
const REGION = "us-west-2";
const A: ClusterName = "cluster-a";
const B: ClusterName = "cluster-b";
const DARK: ClusterName = "cluster-dark";
const RUN_ID = "01J9Q3ZK2M7HX8ABCDEFGHJKMN";
const NOW = "2026-09-08T06:00:00Z";

const LT_A: KeyedHash = "11111111111111111111111111111111";
const LT_B: KeyedHash = "22222222222222222222222222222222";
const SG_A: KeyedHash = "33333333333333333333333333333333";
const SG_B: KeyedHash = "44444444444444444444444444444444";
const SG_SHARED: KeyedHash = "55555555555555555555555555555555";

function refs(...names: ClusterName[]): ClusterRef[] {
  return names.map((name) => ({ account: ACCOUNT, region: REGION, name, resident: name === A }));
}

// Every lookup takes the cluster's full scope, never a bare name: two accounts — or two regions of one account —
// may hold clusters of the same name, and a name-keyed table answered for the wrong one.
function ref(name: ClusterName, account: string = ACCOUNT, region: string = REGION) {
  return { account, region, name };
}

let n = 0;
function record(
  kind: EvidenceKind,
  stableId: string,
  material: Record<string, JsonValue>,
  over: { cluster_attribution?: ClusterAttribution; cluster?: ClusterName } = {},
): EvidenceRecord {
  n += 1;
  const identity = over.cluster === undefined ? stableId : `${over.cluster}:${stableId}`;
  return EvidenceRecord.parse({
    eid: eidFor(kind, ACCOUNT, REGION, identity),
    ahash: sha256Hex(`a|${identity}`),
    vhash: sha256Hex(`v|${identity}`),
    kind,
    source: {
      api: kind.startsWith("k8s.") ? "k8s:core/v1/pods" : "ec2:DescribeInstances",
      account: ACCOUNT,
      region: REGION,
      ...(over.cluster === undefined ? {} : { cluster: over.cluster }),
      page: 1,
      response_sha256: sha256Hex(`page|${identity}`),
      request: {},
    },
    resource: { type: "Test::Resource", stable_id_h: sha256Hex(identity).slice(0, 32), handle: `res-${n}` },
    observed_at: NOW,
    ...(over.cluster_attribution === undefined ? {} : { cluster_attribution: over.cluster_attribution }),
    material,
    volatile: {},
    untrusted: {},
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  });
}

const eksApi = (cluster: ClusterName): ClusterAttribution => ({ cluster, basis: "eks_api" });

function clusterRecord(cluster: ClusterName, own: KeyedHash, shared?: KeyedHash): EvidenceRecord {
  return record(
    "eks.cluster",
    `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/${cluster}`,
    {
      version: "1.34",
      resourcesVpcConfig: {
        clusterSecurityGroupId_h: own,
        ...(shared === undefined ? {} : { securityGroupIds_h: [shared] }),
      },
    },
    { cluster_attribution: eksApi(cluster) },
  );
}

function nodegroupRecord(cluster: ClusterName, name: string, lt: KeyedHash): EvidenceRecord {
  return record(
    "eks.nodegroup",
    `nodegroup/${cluster}/${name}`,
    { status: "ACTIVE", launchTemplate: { id_h: lt, version: "3" } },
    { cluster_attribution: eksApi(cluster) },
  );
}

function instanceRecord(
  id: string,
  opts: { lt?: KeyedHash; sgs?: KeyedHash[]; tag?: ClusterName } = {},
): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    InstanceType: "m6i.large",
    State: { Name: "running" },
    ...(opts.lt === undefined ? {} : { LaunchTemplate: { LaunchTemplateId_h: opts.lt, Version: "3" } }),
    ...(opts.sgs === undefined ? {} : { SecurityGroups: opts.sgs.map((h) => ({ GroupId_h: h })) }),
  };
  return record("ec2.instance", id, material, {
    ...(opts.tag === undefined ? {} : { cluster_attribution: { cluster: opts.tag, basis: "cluster_tag" } }),
  });
}

function eniRecord(id: string, opts: { cluster?: ClusterName; sgs?: KeyedHash[] } = {}): EvidenceRecord {
  const material: Record<string, JsonValue> = {
    InterfaceType: "interface",
    RequesterManaged: true,
    ...(opts.sgs === undefined ? {} : { Groups: opts.sgs.map((h) => ({ GroupId_h: h })) }),
  };
  return record("ec2.eni", id, material, {
    ...(opts.cluster === undefined
      ? {}
      : { cluster_attribution: { cluster: opts.cluster, basis: "control_plane_eni" } }),
  });
}

const findingRecord = (id: string, cluster: ClusterName): EvidenceRecord =>
  record(
    "guardduty.finding",
    id,
    { Type: "Discovery", Severity: 8 },
    {
      cluster_attribution: { cluster, basis: "guardduty_resource" },
    },
  );

const podRecord = (name: string, cluster: ClusterName): EvidenceRecord =>
  record("k8s.pod", `${cluster}/Pod/default/${name}`, { "status.phase": "Running" }, { cluster });

describe("buildClusterIndex — the denominator is discovery", () => {
  it("gives every discovered cluster a row, including one nothing was attributed to", () => {
    const index = buildClusterIndex({
      records: [clusterRecord(A, SG_A), instanceRecord("i-1", { tag: A })],
      clusters: refs(A, B, DARK),
    });
    expect(index.views().map((v) => v.cluster.name)).toEqual([A, B, DARK]);
    expect(index.viewOf(ref(DARK))?.records).toBe(0);
    expect(index.viewOf(ref(B))?.records).toBe(0);
    expect(index.viewOf(ref(A))?.records).toBe(2);
  });

  it("attributes to no cluster discovery did not return", () => {
    const stray = instanceRecord("i-stray", { tag: A });
    const index = buildClusterIndex({ records: [stray], clusters: refs(B) });
    expect(index.clusterOf(stray.eid)).toBeUndefined();
    expect(index.unattributed["ec2.instance"]).toBe(1);
  });

  // EKS cluster names are unique per region, not per estate. A name-keyed table gave a three-cluster estate two
  // rows and filed one account's records on the other's — the strongest basis there is, `in_cluster_read`,
  // pointing at the wrong cluster. Both halves are asserted: the count, and where a record lands.
  it("gives two same-named clusters in two accounts a row each, and never crosses a record between them", () => {
    const OTHER = "210987654321";
    const clusters: ClusterRef[] = [
      { account: ACCOUNT, region: REGION, name: A, resident: true },
      { account: ACCOUNT, region: REGION, name: B, resident: false },
      { account: OTHER, region: REGION, name: B, resident: false },
    ];
    const mine = podRecord("api-0", B);
    const theirs = EvidenceRecord.parse({
      ...podRecord("api-1", B),
      eid: eidFor("k8s.pod", OTHER, REGION, `${B}:${B}/Pod/default/api-1`),
      source: { ...podRecord("api-1", B).source, account: OTHER },
    });
    const index = buildClusterIndex({ records: [mine, theirs], clusters });
    expect(index.views()).toHaveLength(clusters.length);
    expect(index.views().map((v) => `${v.cluster.account}/${v.cluster.name}`)).toEqual([
      `${ACCOUNT}/${A}`,
      `${ACCOUNT}/${B}`,
      `${OTHER}/${B}`,
    ]);
    expect(index.clusterOf(theirs.eid)).toMatchObject({ account: OTHER, cluster: B });
    expect(index.viewOf({ account: OTHER, region: REGION, name: B })?.records).toBe(1);
    expect(index.viewOf({ account: ACCOUNT, region: REGION, name: B })?.records).toBe(1);
    expect(index.eidsFor({ account: ACCOUNT, region: REGION, name: B })).toEqual([mine.eid]);
  });

  // The same collapse one level down: one account, one name, two regions.
  it("gives two same-named clusters in two regions of one account a row each", () => {
    const clusters: ClusterRef[] = [
      { account: ACCOUNT, region: REGION, name: A, resident: true },
      { account: ACCOUNT, region: REGION, name: B, resident: false },
      { account: ACCOUNT, region: "us-east-1", name: B, resident: false },
    ];
    const index = buildClusterIndex({ records: [], clusters });
    expect(index.views()).toHaveLength(3);
    expect(index.viewOf({ account: ACCOUNT, region: "us-east-1", name: B })).toBeDefined();
  });
});

describe("buildClusterIndex — the joins, made from evidence already in hand", () => {
  it("joins an instance to its cluster through the node group that owns its launch template", () => {
    const instance = instanceRecord("i-node", { lt: LT_A });
    const index = buildClusterIndex({
      records: [clusterRecord(A, SG_A), nodegroupRecord(A, "ng-a", LT_A), instance],
      clusters: refs(A, B),
    });
    expect(index.clusterOf(instance.eid)).toEqual({
      cluster: A,
      scope: `${ACCOUNT}/${REGION}/${A}`,
      account: ACCOUNT,
      region: REGION,
      basis: "nodegroup",
      source: "joined",
      attested: true,
    });
    expect(index.eidsFor(ref(A))).toContain(instance.eid);
  });

  it("joins nothing through a launch template two clusters' node groups share", () => {
    const instance = instanceRecord("i-shared-lt", { lt: LT_A });
    const index = buildClusterIndex({
      records: [nodegroupRecord(A, "ng-a", LT_A), nodegroupRecord(B, "ng-b", LT_A), instance],
      clusters: refs(A, B),
    });
    expect(index.clusterOf(instance.eid)).toBeUndefined();
    expect(index.unattributed["ec2.instance"]).toBe(1);
  });

  it("joins an interface and an instance through a security group exactly one cluster owns", () => {
    const eni = eniRecord("eni-1", { sgs: [SG_B] });
    const instance = instanceRecord("i-sg", { sgs: [SG_B] });
    const index = buildClusterIndex({
      records: [clusterRecord(A, SG_A), clusterRecord(B, SG_B), eni, instance],
      clusters: refs(A, B),
    });
    expect(index.clusterOf(eni.eid)).toMatchObject({ cluster: B, basis: "security_group", attested: false });
    expect(index.clusterOf(instance.eid)).toMatchObject({ cluster: B, basis: "security_group" });
  });

  it("joins nothing through a security group two clusters list", () => {
    const eni = eniRecord("eni-shared", { sgs: [SG_SHARED] });
    const index = buildClusterIndex({
      records: [clusterRecord(A, SG_A, SG_SHARED), clusterRecord(B, SG_B, SG_SHARED), eni],
      clusters: refs(A, B),
    });
    expect(index.clusterOf(eni.eid)).toBeUndefined();
  });

  it("takes source.cluster as the strongest statement there is: a record read inside a cluster is that cluster's", () => {
    const pod = podRecord("api-0", A);
    const index = buildClusterIndex({ records: [pod], clusters: refs(A, B) });
    expect(index.clusterOf(pod.eid)).toEqual({
      cluster: A,
      scope: `${ACCOUNT}/${REGION}/${A}`,
      account: ACCOUNT,
      region: REGION,
      basis: "in_cluster_read",
      source: "declared",
      attested: true,
    });
  });
});

describe("buildClusterIndex — never guessed", () => {
  it("lets what AWS wrote decide alone: a tag naming another cluster cannot outvote the node-group join, and is kept", () => {
    const instance = instanceRecord("i-mislabelled", { lt: LT_A, tag: B });
    const index = buildClusterIndex({
      records: [nodegroupRecord(A, "ng-a", LT_A), instance],
      clusters: refs(A, B),
    });
    expect(index.clusterOf(instance.eid)).toMatchObject({ cluster: A, basis: "nodegroup" });
    expect(index.conflicts).toEqual([]);
    // Overruled, not discarded: "the tag says B, the node group says A" stays sayable.
    expect(index.contested).toEqual([
      {
        eid: instance.eid,
        kind: "ec2.instance",
        cluster: A,
        basis: "nodegroup",
        claimed: [B],
        claimed_bases: ["cluster_tag"],
      },
    ]);
  });

  it("leaves a record unattributed when only the estate-written bases speak and they disagree", () => {
    const instance = instanceRecord("i-tag-vs-group", { sgs: [SG_B], tag: A });
    const index = buildClusterIndex({
      records: [clusterRecord(B, SG_B), instance],
      clusters: refs(A, B),
    });
    expect(index.clusterOf(instance.eid)).toBeUndefined();
    expect(index.conflicts).toEqual([
      { eid: instance.eid, kind: "ec2.instance", clusters: [A, B], bases: ["security_group", "cluster_tag"] },
    ]);
    expect(index.contested).toEqual([]);
  });

  it("reports rather than resolves two attested bases that disagree, and attributes the record to neither", () => {
    const eni = eniRecord("eni-contested", { cluster: A, sgs: [SG_B] });
    const index = buildClusterIndex({
      records: [clusterRecord(A, SG_A), clusterRecord(B, SG_B), eni],
      clusters: refs(A, B),
    });
    // control_plane_eni (attested) says A; security_group is advisory, so it does not contest: A stands.
    expect(index.clusterOf(eni.eid)).toMatchObject({ cluster: A, basis: "control_plane_eni" });

    const instance = instanceRecord("i-two-groups", { lt: LT_B });
    const contested = buildClusterIndex({
      records: [
        nodegroupRecord(A, "ng-a", LT_B),
        { ...instance, cluster_attribution: { cluster: B, basis: "control_plane_eni" } },
      ],
      clusters: refs(A, B),
    });
    expect(contested.clusterOf(instance.eid)).toBeUndefined();
    expect(contested.conflicts).toEqual([
      { eid: instance.eid, kind: "ec2.instance", clusters: [A, B], bases: ["control_plane_eni", "nodegroup"] },
    ]);
  });

  it("counts the unplaced by kind rather than implying the attributed set is everything", () => {
    const index = buildClusterIndex({
      records: [instanceRecord("i-lone"), eniRecord("eni-lone"), findingRecord("f-1", A)],
      clusters: refs(A),
    });
    expect(index.unattributed).toEqual({ "ec2.instance": 1, "ec2.eni": 1 });
    expect(index.viewOf(ref(A))?.by_kind).toEqual({ "guardduty.finding": 1 });
  });
});

describe("buildClusterIndex — the shadow list says what is unread", () => {
  it("lists every shadow, each from a collector that has landed its kinds", () => {
    const index = buildClusterIndex({
      records: [clusterRecord(A, SG_A), instanceRecord("i-1", { tag: A }), findingRecord("f-1", A)],
      clusters: refs(A, DARK),
    });
    const shadows = index.viewOf(ref(A))?.shadows ?? [];
    expect(shadows.map((s) => s.subject)).toEqual([...CLUSTER_SHADOW_SUBJECTS]);
    for (const subject of CLUSTER_SHADOW_SUBJECTS) expect(shadowLanded(subject), subject).toBe(true);
    expect(shadows.find((s) => s.subject === "node")).toMatchObject({ status: "observed", records: 1 });
    expect(shadows.find((s) => s.subject === "control_plane_network")).toMatchObject({ status: "no_records" });
    // A cluster nothing was attributed to still carries the full shadow list, each one saying so.
    const dark = index.viewOf(ref(DARK))?.shadows ?? [];
    expect(dark.map((s) => s.status)).toEqual(["no_records", "no_records", "no_records", "no_records"]);
  });

  it("counts the attested share of a cluster's evidence, so a row can say how much rests on a tag", () => {
    const index = buildClusterIndex({
      records: [clusterRecord(A, SG_A), instanceRecord("i-tagged", { tag: A })],
      clusters: refs(A),
    });
    expect(index.viewOf(ref(A))).toMatchObject({
      records: 2,
      attested: 1,
      by_basis: { eks_api: 1, cluster_tag: 1 },
    });
  });
});

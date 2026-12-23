import { EKSClient } from "@aws-sdk/client-eks";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ACCOUNT, makeCtx, RUN_ID } from "../../collectors/aws/__fixtures__/context.js";
import {
  ADMIN_PRINCIPAL,
  CLUSTER_ADMIN_POLICY_ARN,
  clusterArn,
  DEPLOYER_PRINCIPAL,
  EKS_REGION,
  installEksMocks,
  KMS_KEY_ARN,
  NODE_ROLE_ARN,
  offlineEksClients,
  PRIVATE_CLUSTER,
  PUBLIC_ASSOCIATIONS,
  PUBLIC_CLUSTER,
  PUBLIC_OIDC_ISSUER,
  VIEW_POLICY_ARN,
} from "../../collectors/aws/__fixtures__/eks.js";
import { collectEks } from "../../collectors/aws/eks.js";
import type { RawPage } from "../../collectors/aws/types.js";
import type { EvidenceRecord } from "../../model/index.js";
import { keyedHasher, seededRng } from "../../normalise/__fixtures__/ctx.js";
import { type NormaliseContext, normaliseEvidence } from "../../normalise/evidence.js";
import { HandleTable } from "../../normalise/handles.js";
import type { KindItem } from "../pages.js";
import { EksJoin, isEksPage } from "./eks.js";

const SHA = "a".repeat(64);
const AT = "2026-09-08T06:00:00.000Z";
const ENTRY_ARN = `arn:aws:eks:${EKS_REGION}:${ACCOUNT}:access-entry/${PUBLIC_CLUSTER}/role/${ACCOUNT}/platform-admin/0`;

function page(api: string, body: RawPage["body"], cluster?: string, pageNo = 1): RawPage {
  return {
    collector: "eks",
    source: {
      api,
      account: ACCOUNT,
      region: EKS_REGION,
      ...(cluster === undefined ? {} : { cluster }),
      page: pageNo,
      response_sha256: SHA,
      request: {},
    },
    observed_at: AT,
    items: 1,
    body,
  };
}

describe("EksJoin", () => {
  it("describe pages leave at once as their kind, with the cluster on the source", () => {
    const join = new EksJoin();
    expect(isEksPage(page("eks:DescribeCluster", {}))).toBe(true);
    expect(isEksPage(page("iam:GetAccountSummary", {}))).toBe(false);
    const cluster = { name: PUBLIC_CLUSTER, arn: clusterArn(PUBLIC_CLUSTER) };
    expect(join.absorb(page("eks:DescribeCluster", { cluster }, PUBLIC_CLUSTER))).toEqual([
      {
        kind: "eks.cluster",
        raw: cluster,
        source: expect.objectContaining({ cluster: PUBLIC_CLUSTER }),
        observed_at: AT,
      },
    ]);
    const nodegroup = { nodegroupArn: "arn:aws:eks:x", nodegroupName: "ng-a" };
    expect(join.absorb(page("eks:DescribeNodegroup", { nodegroup }, PUBLIC_CLUSTER))).toEqual([
      expect.objectContaining({ kind: "eks.nodegroup", raw: nodegroup }),
    ]);
    const association = { associationArn: "arn:aws:eks:y", namespace: "apps" };
    expect(join.absorb(page("eks:DescribePodIdentityAssociation", { association }, PUBLIC_CLUSTER))).toEqual([
      expect.objectContaining({ kind: "eks.pod_identity_assoc", raw: association }),
    ]);
    const addon = { addonArn: "arn:aws:eks:z", addonName: "vpc-cni" };
    expect(join.absorb(page("eks:DescribeAddon", { addon }, PUBLIC_CLUSTER))).toEqual([
      expect.objectContaining({ kind: "eks.addon", raw: addon }),
    ]);
    // A describe without its resource, a page without a body: nothing to emit, nothing invented.
    expect(join.absorb(page("eks:DescribeCluster", { cluster: null }, PUBLIC_CLUSTER))).toEqual([]);
    expect(join.absorb(page("eks:DescribeAddon", null, PUBLIC_CLUSTER))).toEqual([]);
    expect(join.finish()).toEqual([]);
  });

  it("list pages map to no kind and are counted per API", () => {
    const join = new EksJoin();
    expect(join.absorb(page("eks:ListClusters", { clusters: [PUBLIC_CLUSTER] }))).toEqual([]);
    expect(join.absorb(page("eks:ListNodegroups", { nodegroups: ["ng-a"] }, PUBLIC_CLUSTER))).toEqual([]);
    expect(join.absorb(page("eks:ListNodegroups", { nodegroups: ["ng-b"] }, PUBLIC_CLUSTER, 2))).toEqual([]);
    expect(join.absorb(page("eks:ListAccessEntries", { accessEntries: [] }, PUBLIC_CLUSTER))).toEqual([]);
    expect(join.absorb(page("eks:ListPodIdentityAssociations", { associations: [] }, PUBLIC_CLUSTER))).toEqual([]);
    expect(join.absorb(page("eks:ListAddons", { addons: [] }, PUBLIC_CLUSTER))).toEqual([]);
    expect(join.unmapped).toEqual({
      "eks:ListClusters": 1,
      "eks:ListNodegroups": 2,
      "eks:ListAccessEntries": 1,
      "eks:ListPodIdentityAssociations": 1,
      "eks:ListAddons": 1,
    });
  });

  it("joins an access entry with its policy pages by cluster × principal and leaves it once at finish", () => {
    const join = new EksJoin();
    const entry = {
      accessEntryArn: ENTRY_ARN,
      clusterName: PUBLIC_CLUSTER,
      principalArn: ADMIN_PRINCIPAL,
      type: "STANDARD",
    };
    expect(join.absorb(page("eks:DescribeAccessEntry", { accessEntry: entry }, PUBLIC_CLUSTER))).toEqual([]);
    join.absorb(
      page(
        "eks:ListAssociatedAccessPolicies",
        {
          clusterName: PUBLIC_CLUSTER,
          principalArn: ADMIN_PRINCIPAL,
          associatedAccessPolicies: [{ policyArn: CLUSTER_ADMIN_POLICY_ARN, accessScope: { type: "cluster" } }],
          nextToken: "p2",
        },
        PUBLIC_CLUSTER,
      ),
    );
    join.absorb(
      page(
        "eks:ListAssociatedAccessPolicies",
        {
          clusterName: PUBLIC_CLUSTER,
          principalArn: ADMIN_PRINCIPAL,
          associatedAccessPolicies: [
            { policyArn: VIEW_POLICY_ARN, accessScope: { type: "namespace", namespaces: ["a"] } },
          ],
        },
        PUBLIC_CLUSTER,
        2,
      ),
    );
    // An entry with no policy page at all, and a policy page whose entry was never described (denied). The
    // collector writes clusterName into every entry body; the join never reads source.cluster.
    const bare = { accessEntryArn: `${ENTRY_ARN}1`, clusterName: PUBLIC_CLUSTER, principalArn: DEPLOYER_PRINCIPAL };
    join.absorb(page("eks:DescribeAccessEntry", { accessEntry: bare }, PUBLIC_CLUSTER));
    join.absorb(
      page(
        "eks:ListAssociatedAccessPolicies",
        { clusterName: PUBLIC_CLUSTER, principalArn: NODE_ROLE_ARN, associatedAccessPolicies: [{ policyArn: "x" }] },
        PUBLIC_CLUSTER,
      ),
    );
    const joined = join.finish();
    expect(joined).toEqual([
      expect.objectContaining({
        kind: "eks.access_entry",
        raw: {
          ...entry,
          // A set, in canonical order rather than page order (namespaces sorts before type).
          accessPolicies: [
            { policyArn: VIEW_POLICY_ARN, accessScope: { type: "namespace", namespaces: ["a"] } },
            { policyArn: CLUSTER_ADMIN_POLICY_ARN, accessScope: { type: "cluster" } },
          ],
        },
      }),
      expect.objectContaining({ kind: "eks.access_entry", raw: { ...bare, accessPolicies: [] } }),
    ]);
    expect(joined[0]?.source.cluster).toBe(PUBLIC_CLUSTER);
    expect(join.finish()).toEqual([]);
    expect(join.unmapped).toEqual({});
  });
});

describe("eks pages → kind items → evidence records", () => {
  const eks = mockClient(EKSClient);
  beforeEach(() => eks.reset());
  afterEach(() => eks.reset());

  const keyed = keyedHasher();

  // The context run/collect.ts normaliseKindItem builds for a kind item (no cluster: the ARN is the identity).
  function nctx(item: KindItem, handles: HandleTable): NormaliseContext {
    return {
      run_id: RUN_ID,
      account: item.source.account,
      region: item.source.region,
      observed_at: item.observed_at,
      source: {
        api: item.source.api,
        page: item.source.page,
        response_sha256: item.source.response_sha256,
        request: item.source.request,
      },
      keyed,
      handles,
    };
  }

  it("every page the collector emits normalises to its kind spec", async () => {
    installEksMocks(eks);
    const { ctx, sink, pages } = makeCtx({ region: EKS_REGION });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(r.receipt.status).toBe("OK");
    const join = new EksJoin();
    const items: KindItem[] = [];
    for (const p of pages) {
      expect(isEksPage(p)).toBe(true);
      items.push(...join.absorb(p));
    }
    items.push(...join.finish());
    const handles = new HandleTable({ rng: seededRng(7) });
    const records: EvidenceRecord[] = [];
    for (const item of items) {
      const out = normaliseEvidence(item.kind, item.raw, nctx(item, handles));
      expect(out.ok, `${item.kind} ${JSON.stringify(out)}`).toBe(true);
      if (out.ok) records.push(out.record);
    }
    const byKind: Record<string, number> = {};
    for (const rec of records) byKind[rec.kind] = (byKind[rec.kind] ?? 0) + 1;
    expect(byKind).toEqual({
      "eks.cluster": 2,
      "eks.nodegroup": 4,
      "eks.access_entry": 3,
      "eks.pod_identity_assoc": 2,
      "eks.addon": 4,
    });
    expect(new Set(records.map((x) => x.eid)).size).toBe(records.length);
    // The version, compatibility and insight pages carry no kind: their facts leave through the collector's result not
    // as evidence records.
    expect(Object.keys(join.unmapped).sort()).toEqual([
      "eks:DescribeAddonVersions",
      "eks:DescribeClusterVersions",
      "eks:DescribeInsight",
      "eks:ListAccessEntries",
      "eks:ListAddons",
      "eks:ListClusters",
      "eks:ListInsights",
      "eks:ListNodegroups",
      "eks:ListPodIdentityAssociations",
    ]);

    const clusterOf = (name: string): EvidenceRecord => {
      const rec = records.find((x) => x.kind === "eks.cluster" && x.material.arn_h === keyed(clusterArn(name)));
      if (rec === undefined) throw new Error(`no eks.cluster record for ${name}`);
      return rec;
    };
    // V-014a: the open endpoint stays literal, every other CIDR hashes. V-002: audit logging structure survives.
    const pub = clusterOf(PUBLIC_CLUSTER);
    expect(pub.resource.type).toBe("AWS::EKS::Cluster");
    expect(pub.source).toMatchObject({ api: "eks:DescribeCluster", account: ACCOUNT, region: EKS_REGION });
    expect(pub.material.resourcesVpcConfig).toMatchObject({
      endpointPublicAccess: true,
      publicAccessCidrs: ["0.0.0.0/0"],
    });
    expect(pub.material.logging).toEqual({
      clusterLogging: [
        { types: ["api", "authenticator"], enabled: true },
        { types: ["audit", "controllerManager", "scheduler"], enabled: false },
      ],
    });
    // V-009 (-07): the issuer hashes to the value iam.oidc_provider's Url (no scheme) hashes to.
    expect(pub.material.identity).toEqual({
      oidc: { issuer_h: keyed(PUBLIC_OIDC_ISSUER.replace(/^https:\/\//, "")) },
    });
    expect(pub.material.accessConfig).toEqual({
      authenticationMode: "API_AND_CONFIG_MAP",
      bootstrapClusterCreatorAdminPermissions: true,
    });
    expect(pub.material.encryptionConfig).toEqual([
      { provider: { keyArn_h: keyed(KMS_KEY_ARN) }, resources: ["secrets"] },
    ]);
    expect(pub.untrusted["material.name"]).toMatch(/^STR#/);
    expect(JSON.stringify(pub)).not.toContain("certificateAuthority");
    const priv = clusterOf(PRIVATE_CLUSTER);
    expect(priv.material.resourcesVpcConfig).toMatchObject({
      endpointPublicAccess: false,
      publicAccessCidrs_h: [keyed("203.0.113.0/24")],
    });
    expect((priv.material.resourcesVpcConfig as Record<string, unknown>).publicAccessCidrs).toBeUndefined();

    // V-012: the cluster-admin policy and system:masters stay literal; other groups hash with a handle.
    const entries = records.filter((x) => x.kind === "eks.access_entry");
    const admin = entries.find((x) => x.material.principalArn_h === keyed(ADMIN_PRINCIPAL));
    expect(admin?.material).toMatchObject({
      type: "STANDARD",
      kubernetesGroups: ["system:masters"],
      accessPolicies: [
        { policyArn: VIEW_POLICY_ARN, accessScope: { type: "namespace", namespaces: ["kube-system"] } },
        { policyArn: CLUSTER_ADMIN_POLICY_ARN, accessScope: { type: "cluster" } },
      ],
    });
    expect(admin?.material.username_h).toMatch(/^[0-9a-f]{32}$/);
    expect(admin?.untrusted["material.username"]).toMatch(/^STR#/);
    const deployer = entries.find((x) => x.material.principalArn_h === keyed(DEPLOYER_PRINCIPAL));
    expect(deployer?.material.kubernetesGroups_h).toEqual([keyed("deployers")]);
    expect(deployer?.untrusted["material.kubernetesGroups[0]"]).toMatch(/^STR#/);
    const node = entries.find((x) => x.material.principalArn_h === keyed(NODE_ROLE_ARN));
    // An empty policy list resolves to no path: the spec keeps only what was observed.
    expect(node?.material).toMatchObject({ type: "EC2_LINUX", kubernetesGroups: ["system:nodes"] });
    expect(node?.material.accessPolicies).toBeUndefined();

    // V-009: a `default` service account carrying an association stays literal; the role and cluster hash.
    const apps = PUBLIC_ASSOCIATIONS[0];
    const assoc = records.find(
      (x) => x.kind === "eks.pod_identity_assoc" && x.material.roleArn_h === keyed(apps?.roleArn ?? ""),
    );
    expect(assoc?.material).toMatchObject({
      serviceAccount: "default",
      namespace_h: keyed("apps"),
      clusterName_h: keyed(PUBLIC_CLUSTER),
    });
    expect(assoc?.untrusted["material.namespace"]).toMatch(/^STR#/);

    const addons = records.filter((x) => x.kind === "eks.addon");
    expect(addons.map((x) => x.material.addonName).sort()).toEqual([
      "aws-ebs-csi-driver",
      "coredns",
      "eks-pod-identity-agent",
      "vpc-cni",
    ]);
    expect(addons.find((x) => x.material.addonName === "eks-pod-identity-agent")?.material.addonVersion).toBe(
      "v1.3.8-eksbuild.2",
    );
    expect(addons.find((x) => x.material.addonName === "aws-ebs-csi-driver")?.material.serviceAccountRoleArn_h).toMatch(
      /^[0-9a-f]{32}$/,
    );

    const ngA = records.find(
      (x) => x.kind === "eks.nodegroup" && x.untrusted["material.remoteAccess.ec2SshKey"] !== undefined,
    );
    expect(ngA?.material).toMatchObject({
      launchTemplate: { id_h: keyed("lt-0123456789abcdef0"), version: "3" },
      remoteAccess: { sourceSecurityGroups_h: [keyed("sg-0123456789abcdef2")] },
      taints: [{ effect: "NO_SCHEDULE" }],
      nodeRole_h: keyed(NODE_ROLE_ARN),
      amiType: "AL2023_x86_64_STANDARD",
    });
  });
});

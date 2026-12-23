import {
  DescribeAddonCommand,
  DescribeClusterCommand,
  DescribeNodegroupCommand,
  EKSClient,
  ListAccessEntriesCommand,
  ListClustersCommand,
  ListNodegroupsCommand,
} from "@aws-sdk/client-eks";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EvidenceSource } from "../../model/evidence.js";
import { CollectorReceipt } from "../../model/receipt.js";
import { ACCOUNT, accessDenied, invalidRequest, makeCtx, notFound, throttled } from "./__fixtures__/context.js";
import {
  ACTIVATION_CODE,
  ADDON_CONFIGURATION_VALUES,
  ADMIN_PRINCIPAL,
  CA_DATA,
  CLUSTER_ADMIN_POLICY_ARN,
  clusterArn,
  clusterFixture,
  EKS_REGION,
  installEksMocks,
  NODEGROUPS_PAGE_TOKEN,
  offlineEksClients,
  POLICIES_PAGE_TOKEN,
  PRIVATE_CLUSTER,
  PRIVATE_OIDC_ISSUER,
  PUBLIC_CLUSTER,
  PUBLIC_OIDC_ISSUER,
} from "./__fixtures__/eks.js";
import { collectEks, LIST_MAX_RESULTS } from "./eks.js";
import { ApiCallBudget, type RawPage } from "./types.js";

const eks = mockClient(EKSClient);

function apisOf(pages: RawPage[]): string[] {
  return pages.map((p) => p.source.api);
}

function tally(pages: RawPage[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const api of apisOf(pages)) out[api] = (out[api] ?? 0) + 1;
  return out;
}

// The cluster a page belongs to, as the body carries it (DescribeCluster nests it under cluster.name).
function clusterOfBody(body: RawPage["body"]): string | undefined {
  const o = body as { clusterName?: string; cluster?: { name?: string } } | null;
  return o?.clusterName ?? o?.cluster?.name;
}

function bodyOf(pages: RawPage[], api: string, cluster?: string): Record<string, unknown> | undefined {
  const page = pages.find((p) => p.source.api === api && (cluster === undefined || clusterOfBody(p.body) === cluster));
  return page?.body as Record<string, unknown> | undefined;
}

describe("eks collector", () => {
  beforeEach(() => eks.reset());
  afterEach(() => eks.reset());

  it("refuses the global scope", async () => {
    const { ctx, sink } = makeCtx();
    await expect(collectEks(ctx, { clients: offlineEksClients() }, sink)).rejects.toThrow(/per region/);
  });

  it("reads every catalog API per cluster, drains nodegroup and policy pagination, names the cluster in each body", async () => {
    installEksMocks(eks);
    const { ctx, sink, pages } = makeCtx({ region: EKS_REGION });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(CollectorReceipt.parse(r.receipt)).toEqual(r.receipt);
    expect(r.receipt).toMatchObject({
      collector: "eks",
      account: ACCOUNT,
      region: EKS_REGION,
      status: "OK",
      next_token_exhausted: true,
      errors: [],
      expected_actions_denied: [],
    });
    expect(r.counts).toEqual({
      clusters: 2,
      nodegroups: 4,
      access_entries: 3,
      pod_identity_associations: 2,
      addons: 4,
      cluster_versions: 3,
      addon_version_reads: 3,
      insights: 3,
    });
    expect(tally(pages)).toEqual({
      "eks:ListClusters": 1,
      "eks:DescribeClusterVersions": 2,
      "eks:DescribeAddonVersions": 3,
      "eks:ListInsights": 1,
      "eks:DescribeInsight": 2,
      "eks:DescribeCluster": 2,
      "eks:ListNodegroups": 3,
      "eks:DescribeNodegroup": 4,
      "eks:ListAccessEntries": 2,
      "eks:DescribeAccessEntry": 3,
      "eks:ListAssociatedAccessPolicies": 4,
      "eks:ListPodIdentityAssociations": 2,
      "eks:DescribePodIdentityAssociation": 2,
      "eks:ListAddons": 2,
      "eks:DescribeAddon": 4,
    });
    // One call per page; clusters are read in name order, the private one first.
    expect(r.receipt.api_calls).toBe(pages.length);
    expect(r.receipt.pages).toBe(pages.length);
    expect(apisOf(pages).slice(0, 10)).toEqual([
      "eks:ListClusters",
      "eks:DescribeClusterVersions",
      "eks:DescribeClusterVersions",
      "eks:DescribeCluster",
      "eks:ListNodegroups",
      "eks:DescribeNodegroup",
      "eks:ListAccessEntries",
      "eks:ListPodIdentityAssociations",
      "eks:ListAddons",
      "eks:DescribeAddon",
    ]);
    // The scope is the region: no page names a cluster on its source (that would key records off the receipt);
    // every cluster-scoped page carries its cluster in the body instead.
    for (const p of pages) {
      expect(EvidenceSource.parse(p.source)).toEqual(p.source);
      expect(p.collector).toBe("eks");
      expect(p.source.region).toBe(EKS_REGION);
      expect(p.source.cluster).toBeUndefined();
      // The two regional listings name no cluster.
      if (p.source.api === "eks:ListClusters" || p.source.api === "eks:DescribeClusterVersions") continue;
      const body = p.body as { clusterName?: string; cluster?: { name?: string } } & Record<string, unknown>;
      const named =
        body.clusterName ??
        body.cluster?.name ??
        (body.nodegroup as { clusterName?: string } | undefined)?.clusterName ??
        (body.accessEntry as { clusterName?: string } | undefined)?.clusterName ??
        (body.association as { clusterName?: string } | undefined)?.clusterName ??
        (body.addon as { clusterName?: string } | undefined)?.clusterName;
      expect([PRIVATE_CLUSTER, PUBLIC_CLUSTER], p.source.api).toContain(named);
    }
    expect(pages[0]?.source.request).toEqual({ maxResults: LIST_MAX_RESULTS });
    expect(pages[1]?.source.request).toEqual({ includeAll: true, maxResults: LIST_MAX_RESULTS });
    expect(pages[3]?.source.request).toEqual({});

    // Nodegroup pagination: the second public page carries the token back; pages are numbered per API.
    expect(eks.commandCalls(ListNodegroupsCommand).map((c) => c.args[0].input)).toEqual([
      { clusterName: PRIVATE_CLUSTER, maxResults: LIST_MAX_RESULTS, nextToken: undefined },
      { clusterName: PUBLIC_CLUSTER, maxResults: LIST_MAX_RESULTS, nextToken: undefined },
      { clusterName: PUBLIC_CLUSTER, maxResults: LIST_MAX_RESULTS, nextToken: NODEGROUPS_PAGE_TOKEN },
    ]);
    expect(pages.filter((p) => p.source.api === "eks:ListNodegroups").map((p) => p.source.page)).toEqual([1, 2, 3]);
    expect(pages.filter((p) => p.source.api === "eks:DescribeNodegroup").map((p) => p.source.page)).toEqual([
      1, 2, 3, 4,
    ]);
    const policyPages = pages.filter((p) => p.source.api === "eks:ListAssociatedAccessPolicies");
    expect(policyPages.map((p) => p.body)).toContainEqual(
      expect.objectContaining({
        clusterName: PUBLIC_CLUSTER,
        principalArn: ADMIN_PRINCIPAL,
        nextToken: POLICIES_PAGE_TOKEN,
      }),
    );
    const firstPolicies = policyPages[0]?.body as { associatedAccessPolicies: { policyArn: string }[] } | undefined;
    expect(firstPolicies?.associatedAccessPolicies[0]?.policyArn).toBe(CLUSTER_ADMIN_POLICY_ARN);

    expect(r.clusters).toEqual([
      expect.objectContaining({
        name: PRIVATE_CLUSTER,
        arn: clusterArn(PRIVATE_CLUSTER),
        described: true,
        endpoint_public_access: false,
        public_endpoint_open: false,
        audit_logging: true,
        oidc_issuer: PRIVATE_OIDC_ISSUER,
        nodegroups: 1,
        access_entries: 0,
        pod_identity_associations: 0,
        addons: 1,
        complete: true,
        errors: [],
      }),
      expect.objectContaining({
        name: PUBLIC_CLUSTER,
        arn: clusterArn(PUBLIC_CLUSTER),
        described: true,
        endpoint_public_access: true,
        public_endpoint_open: true,
        audit_logging: false,
        oidc_issuer: PUBLIC_OIDC_ISSUER,
        nodegroups: 3,
        access_entries: 3,
        pod_identity_associations: 2,
        addons: 3,
        complete: true,
        errors: [],
      }),
    ]);
  });

  it("scrubs the Connector activation fields, the CA body and addon configuration values at the boundary", async () => {
    installEksMocks(eks);
    const { ctx, sink, pages } = makeCtx({ region: EKS_REGION });
    await collectEks(ctx, { clients: offlineEksClients() }, sink);
    const all = JSON.stringify(pages.map((p) => p.body));
    expect(all).not.toContain(ACTIVATION_CODE);
    expect(all).not.toContain("activationId");
    expect(all).not.toContain(CA_DATA);
    expect(all).not.toContain(ADDON_CONFIGURATION_VALUES);
    expect(all).not.toContain('configurationValues"');
    const privateCluster = bodyOf(pages, "eks:DescribeCluster", PRIVATE_CLUSTER)?.cluster as Record<string, unknown>;
    expect(privateCluster.connectorConfig).toEqual({
      activationExpiry: "2026-09-10T00:00:00.000Z",
      provider: "OTHER",
      roleArn: `arn:aws:iam::${ACCOUNT}:role/eks-connector`,
    });
    expect(privateCluster.certificateAuthority).toEqual({
      dataSha256: expect.stringMatching(/^[0-9a-f]{64}$/),
      dataBytes: CA_DATA.length,
    });
    expect(privateCluster.identity).toEqual({ oidc: { issuer: PRIVATE_OIDC_ISSUER } });
    const publicCluster = bodyOf(pages, "eks:DescribeCluster", PUBLIC_CLUSTER)?.cluster as Record<string, unknown>;
    expect(publicCluster.resourcesVpcConfig).toMatchObject({
      endpointPublicAccess: true,
      publicAccessCidrs: ["0.0.0.0/0"],
    });
    expect(publicCluster.accessConfig).toEqual({
      authenticationMode: "API_AND_CONFIG_MAP",
      bootstrapClusterCreatorAdminPermissions: true,
    });
    const agent = pages
      .map((p) => p.body as { addon?: Record<string, unknown> })
      .find((b) => b.addon?.addonName === "eks-pod-identity-agent")?.addon;
    expect(agent).toMatchObject({
      addonVersion: "v1.3.8-eksbuild.2",
      configurationValuesSha256: expect.stringMatching(/^[0-9a-f]{64}$/),
      configurationValuesBytes: ADDON_CONFIGURATION_VALUES.length,
    });
    const ngA = pages
      .map((p) => p.body as { nodegroup?: Record<string, unknown> })
      .find((b) => b.nodegroup?.nodegroupName === "ng-a")?.nodegroup;
    expect(ngA).toMatchObject({
      launchTemplate: { id: "lt-0123456789abcdef0", version: "3" },
      remoteAccess: { ec2SshKey: "ops-keypair" },
      amiType: "AL2023_x86_64_STANDARD",
    });
  });

  it("FAILS with AccessDenied when ListClusters is denied and calls nothing else", async () => {
    installEksMocks(eks);
    eks.on(ListClustersCommand).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ region: EKS_REGION });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "FAILED",
      reason: "AccessDenied",
      pages: 0,
      api_calls: 1,
      next_token_exhausted: false,
      expected_actions_denied: ["eks:ListClusters"],
      errors: [{ api: "eks:ListClusters", code: "AccessDeniedException", count: 1 }],
    });
    expect(pages).toHaveLength(0);
    expect(r.clusters).toEqual([]);
    expect(r.counts.clusters).toBe(0);
    expect(eks.commandCalls(DescribeClusterCommand)).toHaveLength(0);
  });

  it("a denied DescribeCluster is PARTIAL(AccessDenied) on the receipt and an error on that cluster; the rest is read", async () => {
    installEksMocks(eks);
    eks.on(DescribeClusterCommand, { name: PUBLIC_CLUSTER }).rejects(accessDenied());
    const { ctx, sink, pages } = makeCtx({ region: EKS_REGION });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "AccessDenied",
      next_token_exhausted: false,
      expected_actions_denied: ["eks:DescribeCluster"],
      errors: [{ api: "eks:DescribeCluster", code: "AccessDeniedException", count: 1 }],
    });
    const denied = r.clusters.find((c) => c.name === PUBLIC_CLUSTER);
    expect(denied).toMatchObject({
      described: false,
      arn: null,
      public_endpoint_open: null,
      complete: false,
      errors: [{ api: "eks:DescribeCluster", code: "AccessDeniedException" }],
      // The other reads of the denied cluster still ran: a resource-scoped denial hides one read, not the cluster.
      nodegroups: 3,
      access_entries: 3,
      addons: 3,
    });
    expect(r.clusters.find((c) => c.name === PRIVATE_CLUSTER)).toMatchObject({ described: true, complete: true });
    expect(
      pages
        .filter((p) => p.source.api === "eks:DescribeCluster")
        .map((p) => (p.body as { cluster: { name: string } }).cluster.name),
    ).toEqual([PRIVATE_CLUSTER]);
    expect(r.counts).toEqual({
      clusters: 2,
      nodegroups: 4,
      access_entries: 3,
      pod_identity_associations: 2,
      addons: 4,
      cluster_versions: 3,
      addon_version_reads: 0,
      insights: 3,
    });
  });

  it("a cluster deleted between the listing and its describe is an error entry on an OK receipt, read no further", async () => {
    installEksMocks(eks);
    eks.on(DescribeClusterCommand, { name: PRIVATE_CLUSTER }).rejects(notFound("ResourceNotFoundException"));
    const { ctx, sink } = makeCtx({ region: EKS_REGION });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "OK",
      next_token_exhausted: true,
      expected_actions_denied: [],
      errors: [{ api: "eks:DescribeCluster", code: "ResourceNotFoundException", count: 1 }],
    });
    expect(r.receipt.pages_skipped).toBeUndefined();
    expect(r.clusters.find((c) => c.name === PRIVATE_CLUSTER)).toMatchObject({
      described: false,
      complete: false,
      nodegroups: 0,
      addons: 0,
      errors: [{ api: "eks:DescribeCluster", code: "ResourceNotFoundException" }],
    });
    // Only the surviving cluster is listed further (its nodegroups span two pages).
    expect(eks.commandCalls(ListNodegroupsCommand).map((c) => c.args[0].input.clusterName)).toEqual([
      PUBLIC_CLUSTER,
      PUBLIC_CLUSTER,
    ]);
    expect(eks.commandCalls(ListAccessEntriesCommand).map((c) => c.args[0].input.clusterName)).toEqual([
      PUBLIC_CLUSTER,
    ]);
  });

  it("a nodegroup deleted between the listing and its describe is an error entry on an OK receipt; the rest is read", async () => {
    installEksMocks(eks);
    eks.on(DescribeNodegroupCommand, { nodegroupName: "ng-b" }).rejects(notFound("ResourceNotFoundException"));
    const { ctx, sink } = makeCtx({ region: EKS_REGION });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "OK",
      next_token_exhausted: true,
      errors: [{ api: "eks:DescribeNodegroup", code: "ResourceNotFoundException", count: 1 }],
    });
    expect(r.receipt.pages_skipped).toBeUndefined();
    expect(r.counts).toMatchObject({ nodegroups: 3, access_entries: 3, addons: 4 });
    expect(r.clusters.find((c) => c.name === PUBLIC_CLUSTER)).toMatchObject({
      nodegroups: 2,
      complete: false,
      errors: [{ api: "eks:DescribeNodegroup", code: "ResourceNotFoundException" }],
    });
  });

  it("persistent throttling on one describe is PARTIAL(Throttled) with the bucket slowed; the remaining per-entity reads halt", async () => {
    installEksMocks(eks);
    eks.on(DescribeAddonCommand, { addonName: "vpc-cni" }).rejects(throttled());
    const { ctx, sink, clock } = makeCtx({ region: EKS_REGION });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "Throttled",
      next_token_exhausted: false,
      // vpc-cni (refused) and the two addons after it in the public cluster.
      pages_skipped: 3,
    });
    expect(r.receipt.errors).toEqual([{ api: "eks:DescribeAddon", code: "ThrottlingException", count: 3 }]);
    expect(clock.sleeps.length).toBeGreaterThanOrEqual(2);
    expect(ctx.limiters.bucket(`eks/${ACCOUNT}/${EKS_REGION}`).currentRate).toBe(0.625);
    // The private cluster (read first) is complete; the public one stops at the throttle.
    expect(r.clusters.find((c) => c.name === PRIVATE_CLUSTER)).toMatchObject({ complete: true, addons: 1 });
    expect(r.clusters.find((c) => c.name === PUBLIC_CLUSTER)).toMatchObject({
      complete: false,
      nodegroups: 3,
      access_entries: 3,
      addons: 0,
      errors: [{ api: "eks:DescribeAddon", code: "ThrottlingException" }],
    });
    expect(r.counts.addons).toBe(1);
    expect(eks.commandCalls(DescribeAddonCommand).map((c) => c.args[0].input.addonName)).toEqual([
      "coredns",
      "vpc-cni",
      "vpc-cni",
      "vpc-cni",
    ]);
  });

  it("stops with BudgetExhausted when the account's call budget runs out", async () => {
    installEksMocks(eks);
    const { ctx, sink } = makeCtx({ region: EKS_REGION, budget: { api_calls: new ApiCallBudget(3) } });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "BudgetExhausted",
      api_calls: 3,
      pages: 3,
      next_token_exhausted: false,
      errors: [],
    });
    expect(eks.commandCalls(DescribeNodegroupCommand)).toHaveLength(0);
    expect(r.clusters.every((c) => !c.complete)).toBe(true);
  });

  it("a region without clusters is OK with one empty page", async () => {
    installEksMocks(eks);
    eks.on(ListClustersCommand).resolves({ clusters: [] });
    const { ctx, sink, pages } = makeCtx({ region: EKS_REGION });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(r.receipt).toMatchObject({ status: "OK", pages: 1, items: 0, api_calls: 1 });
    expect(r.clusters).toEqual([]);
    expect(pages.map((p) => p.body)).toEqual([{ clusters: [] }]);
  });

  it("a listed name outside the cluster-name format is counted, never described", async () => {
    installEksMocks(eks);
    eks.on(ListClustersCommand).resolves({ clusters: [PRIVATE_CLUSTER, "bad name with spaces"] });
    const { ctx, sink } = makeCtx({ region: EKS_REGION });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(r.receipt).toMatchObject({
      status: "PARTIAL",
      reason: "PaginationIncomplete",
      errors: [{ api: "eks:ListClusters", code: "ClusterNameRejected", count: 1 }],
    });
    expect(r.clusters.map((c) => c.name)).toEqual([PRIVATE_CLUSTER]);
    expect(eks.commandCalls(DescribeClusterCommand)).toHaveLength(1);
  });
});

describe("eks: a CONFIG_MAP cluster has no access-entry API", () => {
  beforeEach(() => eks.reset());
  afterEach(() => eks.reset());

  // The estate's four CONFIG_MAP clusters answered ListAccessEntries with 400 InvalidRequestException every run.
  // Unclassified, that became PaginationIncomplete: a receipt claiming a truncated read of data that cannot exist,
  // which also blocked every RESOLVED transition in the scope (rolls aggregates from exhausted receipts only).
  function configMapEstate(): void {
    installEksMocks(eks);
    eks.on(ListClustersCommand).resolves({ clusters: [PRIVATE_CLUSTER] });
    eks.on(DescribeClusterCommand).callsFake(() => ({
      cluster: {
        ...clusterFixture(PRIVATE_CLUSTER),
        accessConfig: { authenticationMode: "CONFIG_MAP", bootstrapClusterCreatorAdminPermissions: true },
      },
    }));
    eks.on(ListAccessEntriesCommand).rejects(invalidRequest());
  }

  it("does not make the call, and the receipt is OK and exhausted", async () => {
    configMapEstate();
    const { ctx, sink, pages } = makeCtx({ region: EKS_REGION });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(eks.commandCalls(ListAccessEntriesCommand)).toHaveLength(0);
    expect(apisOf(pages)).not.toContain("eks:ListAccessEntries");
    expect(r.receipt).toMatchObject({ status: "OK", next_token_exhausted: true });
    expect(r.receipt.errors).toEqual([]);
    expect(r.clusters[0]).toMatchObject({ authentication_mode: "CONFIG_MAP", access_entries: 0, complete: true });
  });

  it("still calls when the mode was not read, so a real failure is still reported", async () => {
    installEksMocks(eks);
    eks.on(ListClustersCommand).resolves({ clusters: [PRIVATE_CLUSTER] });
    // The field absent, not the value CONFIG_MAP: an older API version, a partial answer, anything. The skip is
    // for a mode Warden positively read; everything else still makes the call and still reports what it gets.
    eks.on(DescribeClusterCommand).callsFake(() => {
      const { accessConfig: _absent, ...rest } = clusterFixture(PRIVATE_CLUSTER) ?? {};
      return { cluster: rest };
    });
    eks.on(ListAccessEntriesCommand).rejects(invalidRequest());
    const { ctx, sink } = makeCtx({ region: EKS_REGION });
    const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(eks.commandCalls(ListAccessEntriesCommand).length).toBeGreaterThanOrEqual(1);
    expect(r.clusters[0]?.authentication_mode).toBeNull();
    expect(r.receipt.status).not.toBe("OK");
  });

  it("keeps calling on an API cluster", async () => {
    installEksMocks(eks);
    eks.on(ListClustersCommand).resolves({ clusters: [PUBLIC_CLUSTER] });
    const { ctx, sink } = makeCtx({ region: EKS_REGION });
    await collectEks(ctx, { clients: offlineEksClients() }, sink);
    expect(eks.commandCalls(ListAccessEntriesCommand).length).toBeGreaterThanOrEqual(1);
  });
});

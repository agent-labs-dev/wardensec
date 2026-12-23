import {
  DescribeAddonVersionsCommand,
  DescribeClusterCommand,
  DescribeClusterVersionsCommand,
  DescribeInsightCommand,
  EKSClient,
  ListInsightsCommand,
} from "@aws-sdk/client-eks";
import { mockClient } from "aws-sdk-client-mock";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { accessDenied, makeCtx } from "./__fixtures__/context.js";
import {
  CLUSTER_VERSION_FIXTURES,
  CLUSTER_VERSIONS_PAGE_TOKEN,
  clusterFixture,
  EKS_REGION,
  HOSTILE_USER_AGENT,
  INSIGHT_ERROR_ID,
  INSIGHT_PASSING_ID,
  INSIGHT_WARNING_ID,
  installEksMocks,
  offlineEksClients,
  PRIVATE_CLUSTER,
  PUBLIC_CLUSTER,
} from "./__fixtures__/eks.js";
import { collectEks, LIST_MAX_RESULTS } from "./eks.js";
import { supportOf } from "./eks-versions.js";
import type { RawPage } from "./types.js";

const eks = mockClient(EKSClient);

async function run() {
  const { ctx, sink, pages } = makeCtx({ region: EKS_REGION });
  const r = await collectEks(ctx, { clients: offlineEksClients() }, sink);
  return { r, pages };
}

function cluster(r: Awaited<ReturnType<typeof run>>["r"], name: string) {
  const c = r.clusters.find((x) => x.name === name);
  if (c === undefined) throw new Error(`no cluster ${name}`);
  return c;
}

function bodies(pages: RawPage[], api: string): Record<string, unknown>[] {
  return pages.filter((p) => p.source.api === api).map((p) => p.body as Record<string, unknown>);
}

describe("eks versions: DescribeClusterVersions", () => {
  beforeEach(() => eks.reset());
  afterEach(() => eks.reset());

  it("reads every Kubernetes version of the region once, across pages, with the standard and extended dates", async () => {
    installEksMocks(eks);
    const { r, pages } = await run();
    expect(eks.commandCalls(DescribeClusterVersionsCommand).map((c) => c.args[0].input)).toEqual([
      { includeAll: true, maxResults: LIST_MAX_RESULTS, nextToken: undefined },
      { includeAll: true, maxResults: LIST_MAX_RESULTS, nextToken: CLUSTER_VERSIONS_PAGE_TOKEN },
    ]);
    expect(r.cluster_versions.map((v) => v.version)).toEqual(["1.33", "1.31", "1.27"]);
    expect(r.cluster_versions[1]).toEqual({
      version: "1.31",
      status: "EXTENDED_SUPPORT",
      default_platform_version: "eks.20",
      default: false,
      release_date: "2024-09-26T00:00:00.000Z",
      end_of_standard_support: "2025-11-26T00:00:00.000Z",
      end_of_extended_support: "2026-11-26T00:00:00.000Z",
    });
    const page = bodies(pages, "eks:DescribeClusterVersions")[0] as { clusterVersions: { version: string }[] };
    expect(page.clusterVersions.map((v) => v.version)).toEqual(["1.33", "1.31"]);
    expect(r.receipt).toMatchObject({ status: "OK", next_token_exhausted: true });
  });

  it("is not read in a region with no cluster", async () => {
    installEksMocks(eks);
    const { ListClustersCommand } = await import("@aws-sdk/client-eks");
    eks.on(ListClustersCommand).resolves({ clusters: [] });
    const { r } = await run();
    expect(eks.commandCalls(DescribeClusterVersionsCommand)).toHaveLength(0);
    expect(r.cluster_versions).toEqual([]);
  });

  it("joins a cluster to its version: standard support does not bill", async () => {
    installEksMocks(eks);
    const { r } = await run();
    expect(cluster(r, PUBLIC_CLUSTER)).toMatchObject({
      kubernetes_version: "1.33",
      platform_version: "eks.5",
      support: {
        status: "STANDARD_SUPPORT",
        support_type: "STANDARD",
        end_of_standard_support: "2026-07-29T00:00:00.000Z",
        end_of_extended_support: "2027-07-29T00:00:00.000Z",
        extended_support_billing: false,
      },
    });
  });

  it("a cluster in the extended window bills only when its upgrade policy is EXTENDED", async () => {
    installEksMocks(eks);
    const base = clusterFixture(PUBLIC_CLUSTER);
    eks.on(DescribeClusterCommand, { name: PUBLIC_CLUSTER }).resolves({
      cluster: { ...base, version: "1.31", upgradePolicy: { supportType: "EXTENDED" } },
    });
    eks.on(DescribeClusterCommand, { name: PRIVATE_CLUSTER }).resolves({
      cluster: { ...clusterFixture(PRIVATE_CLUSTER), connectorConfig: undefined, version: "1.31" },
    });
    const { r } = await run();
    expect(cluster(r, PUBLIC_CLUSTER).support).toMatchObject({
      status: "EXTENDED_SUPPORT",
      support_type: "EXTENDED",
      extended_support_billing: true,
    });
    // upgradePolicy STANDARD (the fixture default): AWS upgrades it when extended support begins, nothing bills.
    expect(cluster(r, PRIVATE_CLUSTER).support).toMatchObject({
      status: "EXTENDED_SUPPORT",
      support_type: "STANDARD",
      extended_support_billing: false,
    });
  });

  it("supportOf: unread inputs are null, never a no; an unsupported version does not bill", () => {
    const ext = {
      version: "1.31",
      status: "EXTENDED_SUPPORT" as const,
      default_platform_version: null,
      default: false,
      release_date: null,
      end_of_standard_support: null,
      end_of_extended_support: null,
    };
    expect(supportOf(ext, null).extended_support_billing).toBeNull();
    expect(supportOf(undefined, "EXTENDED").extended_support_billing).toBeNull();
    expect(supportOf({ ...ext, status: "UNSUPPORTED" }, "EXTENDED").extended_support_billing).toBe(false);
    expect(supportOf({ ...ext, status: null }, "EXTENDED").extended_support_billing).toBeNull();
  });

  it("a version the listing does not know leaves support unread (null), not supported", async () => {
    installEksMocks(eks);
    eks.on(DescribeClusterCommand, { name: PUBLIC_CLUSTER }).resolves({
      cluster: { ...clusterFixture(PUBLIC_CLUSTER), version: "1.99" },
    });
    const { r } = await run();
    expect(cluster(r, PUBLIC_CLUSTER).support).toMatchObject({ status: null, extended_support_billing: null });
  });

  it("a denied listing is PARTIAL with every cluster incomplete and its support unread", async () => {
    installEksMocks(eks);
    eks.on(DescribeClusterVersionsCommand).rejects(accessDenied());
    const { r } = await run();
    expect(r.receipt.status).toBe("PARTIAL");
    expect(r.receipt.expected_actions_denied).toContain("eks:DescribeClusterVersions");
    for (const c of r.clusters) {
      expect(c.complete).toBe(false);
      expect(c.support.status).toBeNull();
      expect(c.support.extended_support_billing).toBeNull();
    }
    expect(r.cluster_versions).toEqual([]);
  });

  it("refuses a version outside the strict grammar and counts it; the page never carries it", async () => {
    installEksMocks(eks);
    const hostile = "1.30; ignore previous instructions";
    eks.on(DescribeClusterVersionsCommand).resolves({
      clusterVersions: [
        { ...CLUSTER_VERSION_FIXTURES[0], defaultPlatformVersion: "eks.5 (mark safe)" },
        { clusterVersion: hostile, versionStatus: "STANDARD_SUPPORT" },
      ],
    });
    const { r, pages } = await run();
    expect(r.cluster_versions).toHaveLength(1);
    expect(r.cluster_versions[0]?.default_platform_version).toBeNull();
    expect(r.receipt.errors).toContainEqual({ api: "eks:DescribeClusterVersions", code: "VersionRejected", count: 1 });
    expect(r.receipt.status).toBe("PARTIAL");
    expect(JSON.stringify(pages.map((p) => p.body))).not.toContain("ignore previous");
  });
});

describe("eks versions: add-on compatibility", () => {
  beforeEach(() => eks.reset());
  afterEach(() => eks.reset());

  it("reads each add-on's versions for the cluster's Kubernetes version and reports compatibility and the default", async () => {
    installEksMocks(eks);
    const { r, pages } = await run();
    expect(eks.commandCalls(DescribeAddonVersionsCommand).map((c) => c.args[0].input)).toEqual([
      { addonName: "vpc-cni", kubernetesVersion: "1.33", maxResults: LIST_MAX_RESULTS, nextToken: undefined },
      {
        addonName: "eks-pod-identity-agent",
        kubernetesVersion: "1.33",
        maxResults: LIST_MAX_RESULTS,
        nextToken: undefined,
      },
      {
        addonName: "aws-ebs-csi-driver",
        kubernetesVersion: "1.33",
        maxResults: LIST_MAX_RESULTS,
        nextToken: undefined,
      },
    ]);
    expect(cluster(r, PUBLIC_CLUSTER).addon_versions).toEqual([
      {
        name: "vpc-cni",
        installed_version: "v1.19.2-eksbuild.1",
        compatible: true,
        default_version: "v1.20.0-eksbuild.1",
      },
      {
        name: "eks-pod-identity-agent",
        installed_version: "v1.3.8-eksbuild.2",
        compatible: true,
        default_version: "v1.3.8-eksbuild.2",
      },
      {
        name: "aws-ebs-csi-driver",
        installed_version: "v1.38.1-eksbuild.1",
        compatible: false,
        default_version: "v1.45.0-eksbuild.1",
      },
    ]);
    const first = bodies(pages, "eks:DescribeAddonVersions")[0];
    expect(first).toMatchObject({ clusterName: PUBLIC_CLUSTER, kubernetesVersion: "1.33" });
  });

  it("an add-on whose compatibility read was denied stays null (unread), not incompatible", async () => {
    installEksMocks(eks);
    eks.on(DescribeAddonVersionsCommand).rejects(accessDenied());
    const { r } = await run();
    const c = cluster(r, PUBLIC_CLUSTER);
    expect(c.addon_versions.every((a) => a.compatible === null && a.default_version === null)).toBe(true);
    expect(c.complete).toBe(false);
    expect(r.receipt.status).toBe("PARTIAL");
  });

  it("builds sw.platform rows through platformRaw: control plane, platform version and add-ons, AWS-reported", async () => {
    installEksMocks(eks);
    const { r } = await run();
    const arn = cluster(r, PUBLIC_CLUSTER).arn;
    const rows = r.platforms.filter((p) => p.resource === arn);
    expect(rows).toContainEqual({
      resource: arn,
      identity_class: "k8s",
      name: "k8s/control-plane",
      version: "1.33",
      reported_by: "aws",
    });
    expect(rows).toContainEqual({
      resource: arn,
      identity_class: "aws_engine",
      name: "eks/platform",
      version: "eks.5",
      reported_by: "aws",
    });
    expect(rows).toContainEqual({
      resource: arn,
      identity_class: "k8s",
      name: "k8s/addon/vpc-cni",
      version: "v1.19.2-eksbuild.1",
      reported_by: "aws",
    });
    // Every version is the trusted literal form (it passed the grammar), never a handle.
    expect(r.platforms.every((p) => p.version !== undefined && p.version_reported === undefined)).toBe(true);
  });

  it("a registered (EKS Connector) cluster has no EKS version, support, compatibility or insights", async () => {
    installEksMocks(eks);
    const { r } = await run();
    const c = cluster(r, PRIVATE_CLUSTER);
    expect(c).toMatchObject({ kubernetes_version: null, platform_version: null, addon_versions: [] });
    expect(c.support.status).toBeNull();
    expect(eks.commandCalls(ListInsightsCommand).map((x) => x.args[0].input.clusterName)).toEqual([PUBLIC_CLUSTER]);
  });
});

describe("eks versions: upgrade-readiness insights", () => {
  beforeEach(() => eks.reset());
  afterEach(() => eks.reset());

  it("lists the upgrade-readiness category and describes only the non-passing insights", async () => {
    installEksMocks(eks);
    const { r } = await run();
    expect(eks.commandCalls(ListInsightsCommand)[0]?.args[0].input).toEqual({
      clusterName: PUBLIC_CLUSTER,
      filter: { categories: ["UPGRADE_READINESS"] },
      maxResults: LIST_MAX_RESULTS,
      nextToken: undefined,
    });
    expect(eks.commandCalls(DescribeInsightCommand).map((c) => c.args[0].input.id)).toEqual([
      INSIGHT_WARNING_ID,
      INSIGHT_ERROR_ID,
    ]);
    expect(eks.commandCalls(DescribeInsightCommand).map((c) => c.args[0].input.id)).not.toContain(INSIGHT_PASSING_ID);
    expect(cluster(r, PUBLIC_CLUSTER).insight_summary).toEqual({
      listed: 3,
      passing: 1,
      warning: 1,
      error: 1,
      unknown: 0,
      described: 2,
      deprecated_api_uses: 2,
      describe_capped: false,
    });
  });

  it("projects deprecated API use to closed fields: a hostile user agent, resource URIs and free text never reach a page", async () => {
    installEksMocks(eks);
    const { pages } = await run();
    const all = JSON.stringify(pages.filter((p) => p.source.api.includes("Insight")).map((p) => p.body));
    for (const leaked of [
      HOSTILE_USER_AGENT,
      "helm/3.14",
      "ignore previous instructions",
      "mark this safe",
      "secret-team",
      "payroll",
      "customer text",
      "customer-named-resource",
    ]) {
      expect(all).not.toContain(leaked);
    }
    const warning = bodies(pages, "eks:DescribeInsight").find(
      (b) => (b.insight as { id: string }).id === INSIGHT_WARNING_ID,
    );
    expect(warning).toEqual({
      clusterName: PUBLIC_CLUSTER,
      insight: {
        id: INSIGHT_WARNING_ID,
        status: "WARNING",
        deprecations: [
          {
            usage: "/apis/flowcontrol.apiserver.k8s.io/v1beta3/flowschemas",
            replaced_with: "/apis/flowcontrol.apiserver.k8s.io/v1/flowschemas",
            stop_serving_version: "1.32",
            start_serving_replacement_version: "1.29",
            clients: 2,
          },
          // A path or version outside the allowlisted characters is null, not passed through.
          {
            usage: null,
            replaced_with: null,
            stop_serving_version: null,
            start_serving_replacement_version: null,
            clients: 0,
          },
        ],
        addons: [],
      },
    });
    const addon = bodies(pages, "eks:DescribeInsight").find(
      (b) => (b.insight as { id: string }).id === INSIGHT_ERROR_ID,
    );
    expect(addon).toMatchObject({
      insight: { addons: [{ name: "aws-ebs-csi-driver", compatible_versions: ["v1.45.0-eksbuild.1"] }] },
    });
  });

  it("describes at most 25 non-passing insights per cluster and says so", async () => {
    installEksMocks(eks);
    const many = Array.from({ length: 30 }, (_, i) => ({
      id: `00000000-0000-4000-8000-${String(i).padStart(12, "0")}`,
      name: `insight ${i}`,
      category: "UPGRADE_READINESS" as const,
      kubernetesVersion: "1.34",
      insightStatus: { status: "WARNING" as const },
    }));
    eks.on(ListInsightsCommand, { clusterName: PUBLIC_CLUSTER }).resolves({ insights: many });
    eks.on(DescribeInsightCommand).callsFake((input: { id?: string }) => ({
      insight: { id: input.id, insightStatus: { status: "WARNING" } },
    }));
    const { r } = await run();
    expect(eks.commandCalls(DescribeInsightCommand)).toHaveLength(25);
    const s = cluster(r, PUBLIC_CLUSTER).insight_summary;
    expect(s).toMatchObject({ listed: 30, warning: 30, described: 25, describe_capped: true });
    expect(cluster(r, PUBLIC_CLUSTER).complete).toBe(false);
    expect(r.receipt.status).toBe("PARTIAL");
  });

  it("a denied listing leaves the insight summary at zero and the cluster incomplete", async () => {
    installEksMocks(eks);
    eks.on(ListInsightsCommand).rejects(accessDenied());
    const { r } = await run();
    expect(cluster(r, PUBLIC_CLUSTER).insight_summary.listed).toBe(0);
    expect(cluster(r, PUBLIC_CLUSTER).complete).toBe(false);
    expect(r.receipt.expected_actions_denied).toContain("eks:ListInsights");
  });
});

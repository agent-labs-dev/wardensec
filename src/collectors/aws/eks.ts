import {
  DescribeAccessEntryCommand,
  DescribeAddonCommand,
  DescribeAddonVersionsCommand,
  DescribeClusterCommand,
  DescribeClusterVersionsCommand,
  DescribeInsightCommand,
  DescribeNodegroupCommand,
  DescribePodIdentityAssociationCommand,
  type EKSClient,
  ListAccessEntriesCommand,
  ListAddonsCommand,
  ListAssociatedAccessPoliciesCommand,
  ListClustersCommand,
  ListInsightsCommand,
  ListNodegroupsCommand,
  ListPodIdentityAssociationsCommand,
} from "@aws-sdk/client-eks";
import { z } from "zod";
import {
  type AccountId,
  type ApiName,
  ClusterName,
  type IamAction,
  type Region,
  sha256Hex,
  type Token,
} from "../../model/primitives.js";
import { type PlatformRaw, platformRaw } from "../../vulns/inventory.js";
import { ReceiptBuilder } from "../receipt.js";
import {
  AddonVersionsPage,
  addonCompat,
  awsVersionOrNull,
  ClusterVersionsPage,
  clusterVersionOf,
  type EksAddonVersion,
  type EksClusterVersion,
  type EksInsights,
  type EksSupport,
  emptyInsights,
  INSIGHT_CATEGORY,
  INSIGHT_DESCRIBE_MAX,
  InsightOut,
  InsightsPage,
  insightDetailOf,
  insightEntryOf,
  SUPPORT_TYPES,
  supportOf,
} from "./eks-versions.js";
import { withoutMetadata } from "./json.js";
import {
  absorb,
  absorbSingle,
  callOnce,
  FANOUT_HALTING,
  type PageEnvelope,
  type PageSpec,
  type PaginateOutcome,
  paginate,
  type RequestParams,
  rawPage,
  type SingleOutcome,
  type SingleSpec,
  type StopReason,
} from "./paginate.js";
import type { CollectorResult, PageSink, ScopeContext } from "./types.js";

// eks collector (catalog, per account × region): ListClusters, DescribeCluster (endpoint, publicAccessCidrs, logging,
// encryptionConfig, accessConfig, identity.oidc.issuer), nodegroups, access entries with their associated policies, Pod
// Identity associations, addons with versions.

export const LIST_MAX_RESULTS = 100;

// The one client this collector needs, named structurally; run/collect.ts awsClientsFor supplies it.
export interface EksClientFactory {
  eks(account: AccountId, region: Region): EKSClient;
}

export interface EksDeps {
  clients: EksClientFactory;
}

export interface EksCounts {
  // Listed by ListClusters; the rest count described resources (what became evidence).
  clusters: number;
  nodegroups: number;
  access_entries: number;
  pod_identity_associations: number;
  addons: number;
  // DescribeClusterVersions entries kept, DescribeAddonVersions reads that answered, insights listed.
  cluster_versions: number;
  addon_version_reads: number;
  insights: number;
}

export interface ClusterReadError {
  api: ApiName;
  code: Token;
}

export interface EksClusterSummary {
  name: ClusterName;
  arn: string | null;
  described: boolean;
  endpoint_public_access: boolean | null;
  // The public endpoint is on and 0.0.0.0/0 or ::/0 is among publicAccessCidrs (V-014a's predicate).
  public_endpoint_open: boolean | null;
  audit_logging: boolean | null;
  oidc_issuer: string | null;
  // `API`, `API_AND_CONFIG_MAP`, `CONFIG_MAP`, or null when DescribeCluster did not answer.
  authentication_mode: string | null;
  nodegroups: number;
  access_entries: number;
  pod_identity_associations: number;
  addons: number;
  // The control plane's Kubernetes version ("1.33") and platform version ("eks.5") as DescribeCluster reports them.
  kubernetes_version: string | null;
  platform_version: string | null;
  // Standard and extended support, and whether extended support is billing (DescribeClusterVersions joined to the
  // cluster's version and upgrade policy).
  support: EksSupport;
  // One entry per add-on read: installed version and compatibility with the cluster's Kubernetes version.
  addon_versions: EksAddonVersion[];
  // Upgrade-readiness insights (deprecated API use, add-on compatibility).
  insight_summary: EksInsights;
  // Every read of this cluster drained; false after a denial, a cap, a throttle or a NotFound.
  complete: boolean;
  // Failed reads by (api, code); the receipt's errors[] carries the same codes summed across clusters.
  errors: ClusterReadError[];
}

export interface EksResult extends CollectorResult {
  counts: EksCounts;
  clusters: EksClusterSummary[];
  // The region's Kubernetes versions with their support dates (DescribeClusterVersions).
  cluster_versions: EksClusterVersion[];
  // sw.platform rows for the control plane, its platform version and each add-on, built by platformRaw.
  platforms: PlatformRaw[];
}

// Boundary schemas: loose so the page keeps every field, typed where the collector reads.
const Paged = { nextToken: z.string().optional() };
const ClustersPage = z.looseObject({ clusters: z.array(z.string()).optional(), ...Paged });
type ClustersPage = z.infer<typeof ClustersPage>;
const LogSetup = z.looseObject({ types: z.array(z.string()).optional(), enabled: z.boolean().optional() });
const ClusterShape = z.looseObject({
  arn: z.string().optional(),
  resourcesVpcConfig: z
    .looseObject({ endpointPublicAccess: z.boolean().optional(), publicAccessCidrs: z.array(z.string()).optional() })
    .optional(),
  logging: z.looseObject({ clusterLogging: z.array(LogSetup).optional() }).optional(),
  identity: z.looseObject({ oidc: z.looseObject({ issuer: z.string().optional() }).optional() }).optional(),
  certificateAuthority: z.looseObject({ data: z.string().optional() }).optional(),
  accessConfig: z.looseObject({ authenticationMode: z.string().optional() }).optional(),
  version: z.string().optional(),
  platformVersion: z.string().optional(),
  upgradePolicy: z.looseObject({ supportType: z.string().optional() }).optional(),
  connectorConfig: z
    .looseObject({ activationId: z.string().optional(), activationCode: z.string().optional() })
    .optional(),
});
type ClusterShape = z.infer<typeof ClusterShape>;
const ClusterOut = z.looseObject({ cluster: ClusterShape.optional() });
const NodegroupsPage = z.looseObject({ nodegroups: z.array(z.string()).optional(), ...Paged });
type NodegroupsPage = z.infer<typeof NodegroupsPage>;
const NodegroupOut = z.looseObject({ nodegroup: z.looseObject({}).optional() });
const AccessEntriesPage = z.looseObject({ accessEntries: z.array(z.string()).optional(), ...Paged });
type AccessEntriesPage = z.infer<typeof AccessEntriesPage>;
const AccessEntryOut = z.looseObject({ accessEntry: z.looseObject({}).optional() });
const AccessPoliciesPage = z.looseObject({
  associatedAccessPolicies: z.array(z.looseObject({})).optional(),
  ...Paged,
});
type AccessPoliciesPage = z.infer<typeof AccessPoliciesPage>;
const AssociationsPage = z.looseObject({
  associations: z.array(z.looseObject({ associationId: z.string().optional() })).optional(),
  ...Paged,
});
type AssociationsPage = z.infer<typeof AssociationsPage>;
const AssociationOut = z.looseObject({ association: z.looseObject({}).optional() });
const AddonsPage = z.looseObject({ addons: z.array(z.string()).optional(), ...Paged });
type AddonsPage = z.infer<typeof AddonsPage>;
const AddonShape = z.looseObject({ configurationValues: z.string().optional(), addonVersion: z.string().optional() });
type AddonShape = z.infer<typeof AddonShape>;
const AddonOut = z.looseObject({ addon: AddonShape.optional() });

const ANY_CIDR = new Set(["0.0.0.0/0", "::/0"]);

// The CA certificate is public but bulky and no kind reads it: digest and size, like a SAML document. The EKS Connector
// activation id/code register an external cluster and never leave the boundary.
function scrubCluster(c: ClusterShape): Record<string, unknown> {
  const { certificateAuthority, connectorConfig, ...rest } = c;
  const out: Record<string, unknown> = rest;
  if (certificateAuthority !== undefined) {
    const { data, ...ca } = certificateAuthority;
    out.certificateAuthority = {
      ...ca,
      dataSha256: data === undefined ? null : sha256Hex(data),
      dataBytes: data === undefined ? 0 : Buffer.byteLength(data),
    };
  }
  if (connectorConfig !== undefined) {
    const { activationId: _id, activationCode: _code, ...connector } = connectorConfig;
    out.connectorConfig = connector;
  }
  return out;
}

// configurationValues is operator-authored YAML/JSON (content-bearing): digest and size only.
function scrubAddon(a: AddonShape): Record<string, unknown> {
  const { configurationValues, ...rest } = a;
  if (configurationValues === undefined) return rest;
  return {
    ...rest,
    configurationValuesSha256: sha256Hex(configurationValues),
    configurationValuesBytes: Buffer.byteLength(configurationValues),
  };
}

function logTypeEnabled(c: ClusterShape | undefined, type: string): boolean | null {
  const setup = c?.logging?.clusterLogging?.find((s) => s.types?.includes(type));
  return setup?.enabled ?? null;
}

function summaryOf(name: ClusterName): EksClusterSummary {
  return {
    name,
    arn: null,
    described: false,
    endpoint_public_access: null,
    public_endpoint_open: null,
    audit_logging: null,
    oidc_issuer: null,
    authentication_mode: null,
    nodegroups: 0,
    access_entries: 0,
    pod_identity_associations: 0,
    addons: 0,
    kubernetes_version: null,
    platform_version: null,
    support: supportOf(undefined, null),
    addon_versions: [],
    insight_summary: emptyInsights(),
    complete: true,
    errors: [],
  };
}

function noteStop(summary: EksClusterSummary, api: ApiName, outcome: { stop?: StopReason; code?: Token }): void {
  summary.complete = false;
  if (outcome.code !== undefined) summary.errors.push({ api, code: outcome.code });
}

export async function collectEks(ctx: ScopeContext, deps: EksDeps, sink: PageSink): Promise<EksResult> {
  if (ctx.region === "global") throw new RangeError("eks collector runs per region, never on the global scope");
  const region: Region = ctx.region;
  const client = deps.clients.eks(ctx.account, region);
  const receipt = new ReceiptBuilder("eks", { account: ctx.account, region }, ctx.clock);
  const bucket = `eks/${ctx.account}/${region}`;
  const pageNo = new Map<ApiName, number>();
  const counts: EksCounts = {
    clusters: 0,
    nodegroups: 0,
    access_entries: 0,
    pod_identity_associations: 0,
    addons: 0,
    cluster_versions: 0,
    addon_version_reads: 0,
    insights: 0,
  };
  const clusters: EksClusterSummary[] = [];
  const clusterVersions: EksClusterVersion[] = [];
  const platforms: PlatformRaw[] = [];

  // Pages are numbered per API within the scope.
  const emit = async <O>(api: ApiName, request: RequestParams, env: PageEnvelope<O>): Promise<void> => {
    const n = (pageNo.get(api) ?? 0) + 1;
    pageNo.set(api, n);
    await sink(rawPage("eks", ctx, { api, request }, { ...env, page: n }));
  };
  // A halt (the budget, or a persistent throttle — FANOUT_HALTING) ends every later per-entity read of the scope; what
  // a loop leaves unread is counted in pages_skipped.
  let halted: StopReason | undefined;
  const budgetLeft = (): boolean => {
    if (ctx.budget.api_calls.remaining > 0) return true;
    receipt.partial("BudgetExhausted");
    receipt.undrained();
    halted = "ApiBudget";
    return false;
  };
  // An entity gone between its listing and this read is an error entry on that entity alone (the receipt stays OK); any
  // other stop is folded into the receipt.
  const settle = (summary: EksClusterSummary, api: ApiName, action: IamAction, r: SingleOutcome<object>): void => {
    if (r.ok) return;
    if (r.stop === "NotFound") receipt.error(api, r.code ?? "NotFound");
    else absorbSingle(receipt, r, { action });
    noteStop(summary, api, r);
    if (FANOUT_HALTING.has(r.stop)) halted = r.stop;
  };
  const single = async <O extends object>(
    spec: SingleSpec<O>,
    action: IamAction,
    summary: EksClusterSummary,
  ): Promise<SingleOutcome<O>> => {
    if (halted !== undefined || !budgetLeft()) {
      summary.complete = false;
      return { ok: false, stop: halted ?? "ApiBudget" };
    }
    const r = await callOnce(ctx, receipt, { ...spec, expectNotFound: true });
    settle(summary, spec.api, action, r);
    return r;
  };
  const drain = async <O extends object>(
    spec: PageSpec<O>,
    action: IamAction,
    summary: EksClusterSummary,
    onPage: (env: PageEnvelope<O>) => void | Promise<void>,
  ): Promise<PaginateOutcome | null> => {
    if (halted !== undefined || !budgetLeft()) {
      summary.complete = false;
      return null;
    }
    const outcome = await paginate(ctx, receipt, { ...spec, expectNotFound: true }, onPage);
    if (outcome.stop === "NotFound") receipt.error(spec.api, outcome.code ?? "NotFound");
    else absorb(receipt, outcome, { action });
    if (outcome.stop !== undefined) {
      noteStop(summary, spec.api, outcome);
      if (FANOUT_HALTING.has(outcome.stop)) halted = outcome.stop;
    }
    return outcome;
  };
  // One per-entity read per listed name; a halt leaves the remainder (the halting read included) counted.
  const eachEntity = async (names: readonly string[], read: (name: string) => Promise<void>): Promise<void> => {
    for (const [i, name] of names.entries()) {
      if (halted === undefined) await read(name);
      if (halted !== undefined) {
        receipt.pagesSkipped(names.length - i);
        return;
      }
    }
  };
  const listRequest: RequestParams = { maxResults: LIST_MAX_RESULTS };

  // 1. ListClusters: the primary read; denied ⇒ FAILED(AccessDenied).
  const names: ClusterName[] = [];
  const listed = await paginate<ClustersPage>(
    ctx,
    receipt,
    {
      api: "eks:ListClusters",
      bucket,
      request: listRequest,
      send: async (t) =>
        ClustersPage.parse(await client.send(new ListClustersCommand({ maxResults: LIST_MAX_RESULTS, nextToken: t }))),
      nextToken: (o) => o.nextToken,
      items: (o) => o.clusters?.length ?? 0,
    },
    async (env) => {
      for (const raw of env.out.clusters ?? []) {
        const parsed = ClusterName.safeParse(raw);
        if (parsed.success) names.push(parsed.data);
        else {
          // A name outside the ClusterName format cannot be described or named in a source: counted, not hidden.
          receipt.error("eks:ListClusters", "ClusterNameRejected");
          receipt.undrained();
        }
      }
      await emit("eks:ListClusters", listRequest, env);
    },
  );
  absorb(receipt, listed, { primary: true, action: "eks:ListClusters" });
  if (receipt.isFailed)
    return { receipt: receipt.finish(), counts, clusters, cluster_versions: clusterVersions, platforms };
  names.sort();
  counts.clusters = names.length;
  for (const name of names) clusters.push(summaryOf(name));

  const addPlatform = (row: Parameters<typeof platformRaw>[0]): void => {
    const raw = platformRaw(row);
    if (raw === null) {
      receipt.error("eks:DescribeCluster", "PlatformRejected");
      receipt.undrained();
    } else platforms.push(raw);
  };

  // 1b. The region's Kubernetes versions and their support dates, once per region and only when a cluster exists.
  //     A listing that cannot be read leaves every cluster's support unread (null), never "supported".
  const regional = summaryOf(names[0] ?? ("regional" as ClusterName));
  if (names.length > 0) {
    await drain<ClusterVersionsPage>(
      {
        api: "eks:DescribeClusterVersions",
        bucket,
        request: { includeAll: true, maxResults: LIST_MAX_RESULTS },
        send: async (t) =>
          ClusterVersionsPage.parse(
            await client.send(
              new DescribeClusterVersionsCommand({ includeAll: true, maxResults: LIST_MAX_RESULTS, nextToken: t }),
            ),
          ),
        nextToken: (o) => o.nextToken,
        items: (o) => o.clusterVersions?.length ?? 0,
        body: (o) => ({ clusterVersions: (o.clusterVersions ?? []).flatMap((v) => clusterVersionOf(v) ?? []) }),
      },
      "eks:DescribeClusterVersions",
      regional,
      async (env) => {
        for (const raw of env.out.clusterVersions ?? []) {
          const v = clusterVersionOf(raw);
          if (v === null) {
            receipt.error("eks:DescribeClusterVersions", "VersionRejected");
            receipt.undrained();
          } else {
            clusterVersions.push(v);
            counts.cluster_versions += 1;
          }
        }
        await emit("eks:DescribeClusterVersions", { includeAll: true, maxResults: LIST_MAX_RESULTS }, env);
      },
    );
    // The listing is regional: a stop leaves every cluster's support dates unread, so none is complete.
    if (!regional.complete) {
      for (const c of clusters) {
        c.complete = false;
        c.errors.push(...regional.errors);
      }
    }
  }
  const versionByNumber = new Map(clusterVersions.map((v) => [v.version, v] as const));

  const readCluster = async (name: ClusterName, summary: EksClusterSummary): Promise<void> => {
    let external = false;
    // a. DescribeCluster. A cluster gone between the listing and here has nothing left to read.
    const described = await single<z.infer<typeof ClusterOut>>(
      {
        api: "eks:DescribeCluster",
        bucket,
        request: {},
        send: async () => ClusterOut.parse(await client.send(new DescribeClusterCommand({ name }))),
        body: (o) => (o.cluster === undefined ? withoutMetadata(o) : { cluster: scrubCluster(o.cluster) }),
      },
      "eks:DescribeCluster",
      summary,
    );
    if (described.ok) {
      const c = described.env.out.cluster;
      const vpc = c?.resourcesVpcConfig;
      summary.described = true;
      summary.arn = c?.arn ?? null;
      summary.endpoint_public_access = vpc?.endpointPublicAccess ?? null;
      summary.public_endpoint_open =
        vpc?.endpointPublicAccess === undefined
          ? null
          : vpc.endpointPublicAccess && (vpc.publicAccessCidrs ?? []).some((cidr) => ANY_CIDR.has(cidr));
      summary.audit_logging = logTypeEnabled(c, "audit");
      summary.oidc_issuer = c?.identity?.oidc?.issuer ?? null;
      summary.authentication_mode = c?.accessConfig?.authenticationMode ?? null;
      // An EKS Connector cluster is registered, not run by EKS: it has no EKS version, support or insights.
      external = c?.connectorConfig !== undefined;
      const k8s = external ? null : awsVersionOrNull(c?.version);
      summary.kubernetes_version = k8s;
      summary.platform_version = external ? null : awsVersionOrNull(c?.platformVersion);
      const supportType = SUPPORT_TYPES.find((t) => t === c?.upgradePolicy?.supportType) ?? null;
      summary.support = supportOf(k8s === null ? undefined : versionByNumber.get(k8s), supportType);
      const resource = summary.arn ?? `eks:cluster/${name}`;
      if (k8s !== null) {
        addPlatform({ resource, identity_class: "k8s", name: "k8s/control-plane", version: k8s, reported_by: "aws" });
      }
      if (summary.platform_version !== null) {
        addPlatform({
          resource,
          identity_class: "aws_engine",
          name: "eks/platform",
          version: summary.platform_version,
          reported_by: "aws",
        });
      }
      await emit("eks:DescribeCluster", {}, described.env);
    } else if (described.stop === "NotFound") return;

    // b. Nodegroups.
    const nodegroups: string[] = [];
    await drain<NodegroupsPage>(
      {
        api: "eks:ListNodegroups",
        bucket,
        request: listRequest,
        send: async (t) =>
          NodegroupsPage.parse(
            await client.send(
              new ListNodegroupsCommand({ clusterName: name, maxResults: LIST_MAX_RESULTS, nextToken: t }),
            ),
          ),
        nextToken: (o) => o.nextToken,
        items: (o) => o.nodegroups?.length ?? 0,
        body: (o) => ({ ...withoutMetadata(o), clusterName: name }),
      },
      "eks:ListNodegroups",
      summary,
      async (env) => {
        nodegroups.push(...(env.out.nodegroups ?? []));
        await emit("eks:ListNodegroups", listRequest, env);
      },
    );
    await eachEntity(nodegroups, async (nodegroupName) => {
      const r = await single<z.infer<typeof NodegroupOut>>(
        {
          api: "eks:DescribeNodegroup",
          bucket,
          request: {},
          send: async () =>
            NodegroupOut.parse(await client.send(new DescribeNodegroupCommand({ clusterName: name, nodegroupName }))),
        },
        "eks:DescribeNodegroup",
        summary,
      );
      if (!r.ok) return;
      counts.nodegroups += 1;
      summary.nodegroups += 1;
      await emit("eks:DescribeNodegroup", {}, r.env);
    });

    // c. Access entries, each with its associated policies (kinds.ts joins the two by cluster × principal).
    const principals: string[] = [];
    if (summary.authentication_mode !== "CONFIG_MAP") {
      await drain<AccessEntriesPage>(
        {
          api: "eks:ListAccessEntries",
          bucket,
          request: listRequest,
          send: async (t) =>
            AccessEntriesPage.parse(
              await client.send(
                new ListAccessEntriesCommand({ clusterName: name, maxResults: LIST_MAX_RESULTS, nextToken: t }),
              ),
            ),
          nextToken: (o) => o.nextToken,
          items: (o) => o.accessEntries?.length ?? 0,
          body: (o) => ({ ...withoutMetadata(o), clusterName: name }),
        },
        "eks:ListAccessEntries",
        summary,
        async (env) => {
          principals.push(...(env.out.accessEntries ?? []));
          await emit("eks:ListAccessEntries", listRequest, env);
        },
      );
      await eachEntity(principals, async (principalArn) => {
        const entry = await single<z.infer<typeof AccessEntryOut>>(
          {
            api: "eks:DescribeAccessEntry",
            bucket,
            request: {},
            send: async () =>
              AccessEntryOut.parse(
                await client.send(new DescribeAccessEntryCommand({ clusterName: name, principalArn })),
              ),
            body: (o) => ({
              ...withoutMetadata(o),
              accessEntry: { clusterName: name, principalArn, ...(o.accessEntry ?? {}) },
            }),
          },
          "eks:DescribeAccessEntry",
          summary,
        );
        if (entry.ok) {
          counts.access_entries += 1;
          summary.access_entries += 1;
          await emit("eks:DescribeAccessEntry", {}, entry.env);
        }
        await drain<AccessPoliciesPage>(
          {
            api: "eks:ListAssociatedAccessPolicies",
            bucket,
            request: listRequest,
            send: async (t) =>
              AccessPoliciesPage.parse(
                await client.send(
                  new ListAssociatedAccessPoliciesCommand({
                    clusterName: name,
                    principalArn,
                    maxResults: LIST_MAX_RESULTS,
                    nextToken: t,
                  }),
                ),
              ),
            nextToken: (o) => o.nextToken,
            items: (o) => o.associatedAccessPolicies?.length ?? 0,
            body: (o) => ({ ...withoutMetadata(o), clusterName: name, principalArn }),
          },
          "eks:ListAssociatedAccessPolicies",
          summary,
          (env) => emit("eks:ListAssociatedAccessPolicies", listRequest, env),
        );
      });
    }

    // d. Pod Identity associations.
    const associationIds: string[] = [];
    await drain<AssociationsPage>(
      {
        api: "eks:ListPodIdentityAssociations",
        bucket,
        request: listRequest,
        send: async (t) =>
          AssociationsPage.parse(
            await client.send(
              new ListPodIdentityAssociationsCommand({ clusterName: name, maxResults: LIST_MAX_RESULTS, nextToken: t }),
            ),
          ),
        nextToken: (o) => o.nextToken,
        items: (o) => o.associations?.length ?? 0,
        body: (o) => ({ ...withoutMetadata(o), clusterName: name }),
      },
      "eks:ListPodIdentityAssociations",
      summary,
      async (env) => {
        for (const a of env.out.associations ?? []) {
          if (a.associationId !== undefined) associationIds.push(a.associationId);
          else {
            receipt.error("eks:ListPodIdentityAssociations", "AssociationIdMissing");
            receipt.undrained();
          }
        }
        await emit("eks:ListPodIdentityAssociations", listRequest, env);
      },
    );
    await eachEntity(associationIds, async (associationId) => {
      const r = await single<z.infer<typeof AssociationOut>>(
        {
          api: "eks:DescribePodIdentityAssociation",
          bucket,
          request: {},
          send: async () =>
            AssociationOut.parse(
              await client.send(new DescribePodIdentityAssociationCommand({ clusterName: name, associationId })),
            ),
        },
        "eks:DescribePodIdentityAssociation",
        summary,
      );
      if (!r.ok) return;
      counts.pod_identity_associations += 1;
      summary.pod_identity_associations += 1;
      await emit("eks:DescribePodIdentityAssociation", {}, r.env);
    });

    // e. Addons with versions.
    const addons: string[] = [];
    await drain<AddonsPage>(
      {
        api: "eks:ListAddons",
        bucket,
        request: listRequest,
        send: async (t) =>
          AddonsPage.parse(
            await client.send(new ListAddonsCommand({ clusterName: name, maxResults: LIST_MAX_RESULTS, nextToken: t })),
          ),
        nextToken: (o) => o.nextToken,
        items: (o) => o.addons?.length ?? 0,
        body: (o) => ({ ...withoutMetadata(o), clusterName: name }),
      },
      "eks:ListAddons",
      summary,
      async (env) => {
        addons.push(...(env.out.addons ?? []));
        await emit("eks:ListAddons", listRequest, env);
      },
    );
    await eachEntity(addons, async (addonName) => {
      const r = await single<z.infer<typeof AddonOut>>(
        {
          api: "eks:DescribeAddon",
          bucket,
          request: {},
          send: async () =>
            AddonOut.parse(await client.send(new DescribeAddonCommand({ clusterName: name, addonName }))),
          body: (o) => (o.addon === undefined ? withoutMetadata(o) : { addon: scrubAddon(o.addon) }),
        },
        "eks:DescribeAddon",
        summary,
      );
      if (!r.ok) return;
      counts.addons += 1;
      summary.addons += 1;
      await emit("eks:DescribeAddon", {}, r.env);
      if (external) return;
      const installed = awsVersionOrNull(r.env.out.addon?.addonVersion);
      const k8s = summary.kubernetes_version;
      const entry: EksAddonVersion = {
        name: addonName,
        installed_version: installed,
        compatible: null,
        default_version: null,
      };
      summary.addon_versions.push(entry);
      const resource = summary.arn ?? `eks:cluster/${name}`;
      if (installed !== null) {
        addPlatform({
          resource,
          identity_class: "k8s",
          name: `k8s/addon/${addonName}`,
          version: installed,
          reported_by: "aws",
        });
      }
      if (k8s === null) return;
      // c. Compatibility with the cluster's Kubernetes version (DescribeAddonVersions filtered to it).
      const pages: AddonVersionsPage[] = [];
      const compatRequest: RequestParams = { maxResults: LIST_MAX_RESULTS };
      const out = await drain<AddonVersionsPage>(
        {
          api: "eks:DescribeAddonVersions",
          bucket,
          request: compatRequest,
          send: async (t) =>
            AddonVersionsPage.parse(
              await client.send(
                new DescribeAddonVersionsCommand({
                  addonName,
                  kubernetesVersion: k8s,
                  maxResults: LIST_MAX_RESULTS,
                  nextToken: t,
                }),
              ),
            ),
          nextToken: (o) => o.nextToken,
          items: (o) => (o.addons ?? []).reduce((n, a) => n + (a.addonVersions?.length ?? 0), 0),
          body: (o) => ({
            clusterName: name,
            kubernetesVersion: k8s,
            addons: (o.addons ?? []).map((a) => ({
              addonName,
              addonVersions: addonCompat([o], a.addonName ?? "", k8s).map((v) => ({
                addonVersion: v.version,
                defaultVersion: v.default,
              })),
            })),
          }),
        },
        "eks:DescribeAddonVersions",
        summary,
        async (env) => {
          pages.push(env.out);
          await emit("eks:DescribeAddonVersions", compatRequest, env);
        },
      );
      if (out === null || out.stop !== undefined) return;
      counts.addon_version_reads += 1;
      const compat = addonCompat(pages, addonName, k8s);
      entry.compatible = installed === null ? null : compat.some((v) => v.version === installed);
      entry.default_version = compat.find((v) => v.default)?.version ?? null;
    });

    // f. Upgrade-readiness insights: the listing, then each non-passing insight described (bounded).
    if (external) return;
    const toDescribe: string[] = [];
    const insights = summary.insight_summary;
    const insightRequest: RequestParams = { maxResults: LIST_MAX_RESULTS };
    await drain<InsightsPage>(
      {
        api: "eks:ListInsights",
        bucket,
        request: insightRequest,
        send: async (t) =>
          InsightsPage.parse(
            await client.send(
              new ListInsightsCommand({
                clusterName: name,
                filter: { categories: [INSIGHT_CATEGORY] },
                maxResults: LIST_MAX_RESULTS,
                nextToken: t,
              }),
            ),
          ),
        nextToken: (o) => o.nextToken,
        items: (o) => o.insights?.length ?? 0,
        body: (o) => ({ clusterName: name, insights: (o.insights ?? []).map(insightEntryOf) }),
      },
      "eks:ListInsights",
      summary,
      async (env) => {
        for (const raw of env.out.insights ?? []) {
          const e = insightEntryOf(raw);
          insights.listed += 1;
          counts.insights += 1;
          if (e.status === "PASSING") insights.passing += 1;
          else {
            if (e.status === "WARNING") insights.warning += 1;
            else if (e.status === "ERROR") insights.error += 1;
            else insights.unknown += 1;
            if (e.id !== null) {
              if (toDescribe.length < INSIGHT_DESCRIBE_MAX) toDescribe.push(e.id);
              else insights.describe_capped = true;
            }
          }
        }
        await emit("eks:ListInsights", insightRequest, env);
      },
    );
    if (insights.describe_capped) {
      receipt.error("eks:ListInsights", "InsightDescribeCapped");
      receipt.undrained();
      summary.complete = false;
    }
    await eachEntity(toDescribe, async (id) => {
      const r = await single<z.infer<typeof InsightOut>>(
        {
          api: "eks:DescribeInsight",
          bucket,
          request: {},
          send: async () => InsightOut.parse(await client.send(new DescribeInsightCommand({ clusterName: name, id }))),
          body: (o) => ({ clusterName: name, insight: insightDetailOf(o) }),
        },
        "eks:DescribeInsight",
        summary,
      );
      if (!r.ok) return;
      insights.described += 1;
      insights.deprecated_api_uses += insightDetailOf(r.env.out).deprecations.length;
      await emit("eks:DescribeInsight", {}, r.env);
    });
  };

  for (const summary of clusters) {
    if (halted !== undefined) {
      summary.complete = false;
      continue;
    }
    await readCluster(summary.name, summary);
  }
  return { receipt: receipt.finish(), counts, clusters, cluster_versions: clusterVersions, platforms };
}

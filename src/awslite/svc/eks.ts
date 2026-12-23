import type { AccessEntry, AssociatedAccessPolicy, EksReaderWriter } from "./eks-access-types.js";

export type { AccessEntry, AssociatedAccessPolicy, EksReaderWriter } from "./eks-access-types.js";

import { AwsError } from "../http.js";
import type { Page } from "../protocol.js";
import { restJsonClient, restPath } from "../restjson.js";
import { blob, bool, list, map, opt, req, str, struct, time } from "../shape.js";
import { sha256Hex } from "../sigv4.js";
import { ARN, checkPattern, checkToken, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// EKS (REST-JSON): the reads of the reader role's `Plane` statement on the hub cluster, which also carry the endpoint
// discovery the Kubernetes client needs (DescribeCluster: endpoint, CA, authentication mode): DescribeCluster, the pod
// identity associations, the access entries and the access policies associated with each.

const SERVICE = "eks";

const CLUSTER = /^[0-9A-Za-z][A-Za-z0-9_-]{0,99}$/;
const ASSOCIATION_ID = /^a-[0-9a-z]{1,64}$/;
const NAMESPACE = /^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$/;
const SERVICE_ACCOUNT = /^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$/;
const WORD = /^[A-Za-z0-9_.-]{1,64}$/;
const HTTPS_URL = /^https:\/\/[A-Za-z0-9.-]{1,253}(:\d{1,5})?(\/[\x21-\x7e]{0,1024})?$/;
const CIDR = /^[0-9a-fA-F:.]{2,45}\/\d{1,3}$/;

export interface Cluster {
  readonly name: string;
  readonly arn: string;
  readonly version: string | null;
  readonly platformVersion: string | null;
  readonly status: string;
  // Null while the cluster is being created.
  readonly endpoint: string | null;
  readonly certificateAuthority: Buffer | null;
  readonly roleArn: string;
  readonly authenticationMode: string | null;
  readonly oidcIssuer: string | null;
  readonly endpointPublicAccess: boolean;
  readonly endpointPrivateAccess: boolean;
  readonly publicAccessCidrs: readonly string[];
  readonly vpcId: string | null;
  /** The subnets the control plane places its network interfaces in (resourcesVpcConfig.subnetIds). */
  readonly subnetIds: readonly string[];
  readonly clusterSecurityGroupId: string | null;
  readonly enabledLogTypes: readonly string[];
  readonly createdAt: Date | null;
  readonly tags: Readonly<Record<string, string>>;
}

export interface PodIdentityAssociationSummary {
  readonly associationId: string;
  readonly associationArn: string;
  readonly namespace: string;
  readonly serviceAccount: string;
  readonly ownerArn: string | null;
}

export interface PodIdentityAssociation extends PodIdentityAssociationSummary {
  readonly roleArn: string;
  readonly targetRoleArn: string | null;
  readonly disableSessionTags: boolean;
  readonly createdAt: Date | null;
  readonly modifiedAt: Date | null;
  readonly tags: Readonly<Record<string, string>>;
}

export interface EksClient {
  describeCluster(name: string): Promise<Cluster>;
  listPodIdentityAssociations(
    cluster: string,
    filter: { readonly namespace?: string; readonly serviceAccount?: string },
    token: string | null,
  ): Promise<Page<PodIdentityAssociationSummary>>;
  describePodIdentityAssociation(cluster: string, associationId: string): Promise<PodIdentityAssociation>;
  listAccessEntries(cluster: string, token: string | null): Promise<Page<string>>;
  describeAccessEntry(cluster: string, principalArn: string): Promise<AccessEntry>;
  listAssociatedAccessPolicies(
    cluster: string,
    principalArn: string,
    token: string | null,
  ): Promise<Page<AssociatedAccessPolicy>>;
  /** Proof-Stop's one EKS write: removes the access entry of `principalArn`; false when there was none. */
  deleteAccessEntry(cluster: string, principalArn: string): Promise<boolean>;
}

const Arn = str({ pattern: ARN });
const Tags = opt(map(str({ maxLength: 256 }), { maxEntries: 50 }));
const Token = opt(str({ maxLength: 4096 }));
const Word = str({ pattern: WORD });

const emptyTags = (): Record<string, string> => Object.create(null) as Record<string, string>;

const cluster = (v: string): string => checkPattern(v, CLUSTER, "cluster name");
const principal = (v: string): string => checkPattern(v, ARN, "principal ARN");
const paging = (token: string | null): Array<readonly [string, string]> => {
  const t = checkToken(token, 4096);
  return t === undefined ? [] : [["nextToken", t]];
};

async function policyPage(
  client: ReturnType<typeof restJsonClient>,
  name: string,
  principalArn: string,
  token: string | null,
) {
  const r = await client.call(
    "ListAssociatedAccessPolicies",
    {
      method: "GET",
      path: restPath("/clusters/{name}/access-entries/{principalArn}/access-policies", {
        name: cluster(name),
        principalArn: principal(principalArn),
      }),
      query: paging(token),
    },
    struct({
      clusterName: opt(str({ pattern: CLUSTER })),
      principalArn: opt(Arn),
      associatedAccessPolicies: opt(
        list(
          struct({
            policyArn: req(Arn),
            accessScope: req(
              struct({
                type: req(str({ pattern: /^(cluster|namespace)$/ })),
                namespaces: opt(list(str({ maxLength: 63 }), { maxItems: 100 })),
              }),
            ),
            associatedAt: opt(time()),
            modifiedAt: opt(time()),
          }),
          { maxItems: 100 },
        ),
      ),
      nextToken: Token,
    }),
  );
  const v = r.value;
  if (
    (v.clusterName !== null && v.clusterName !== name) ||
    (v.principalArn !== null && v.principalArn !== principalArn)
  ) {
    throw malformedAnswer(SERVICE, "ListAssociatedAccessPolicies", r);
  }
  if (v.associatedAccessPolicies === null) return { items: null, next: v.nextToken };
  const items = v.associatedAccessPolicies.map((p) => {
    const namespaces = [...(p.accessScope.namespaces ?? [])];
    // A namespace scope with no namespace names nothing; it is not read as the whole cluster.
    if (p.accessScope.type === "namespace" && namespaces.length === 0) {
      throw malformedAnswer(SERVICE, "ListAssociatedAccessPolicies", r);
    }
    return {
      policyArn: p.policyArn,
      scopeType: p.accessScope.type as "cluster" | "namespace",
      namespaces,
      associatedAt: p.associatedAt,
      modifiedAt: p.modifiedAt,
    };
  });
  return { items, next: v.nextToken };
}

export function eksClient(opts: ServiceOptions): EksClient & EksReaderWriter {
  const client = restJsonClient(clientOptions("eks", opts));
  async function readAccessEntry(
    operation: "DescribeAccessEntry" | "CreateAccessEntry",
    request: Parameters<typeof client.call>[1],
    name: string,
    principalArn: string,
  ): Promise<AccessEntry> {
    const r = await client.call(
      operation,
      request,
      struct({
        accessEntry: req(
          struct({
            clusterName: req(str({ pattern: CLUSTER })),
            principalArn: req(Arn),
            accessEntryArn: req(Arn),
            kubernetesGroups: opt(list(str({ maxLength: 256 }), { maxItems: 100 })),
            username: opt(str({ maxLength: 256 })),
            type: opt(Word),
            createdAt: opt(time()),
            modifiedAt: opt(time()),
            tags: Tags,
          }),
        ),
      }),
    );
    const e = r.value.accessEntry;
    if (e.clusterName !== name || e.principalArn !== principalArn) {
      throw malformedAnswer(SERVICE, operation, r);
    }
    return {
      principalArn: e.principalArn,
      accessEntryArn: e.accessEntryArn,
      kubernetesGroups: [...(e.kubernetesGroups ?? [])],
      username: e.username,
      type: e.type,
      createdAt: e.createdAt,
      modifiedAt: e.modifiedAt,
      tags: e.tags ?? emptyTags(),
    };
  }

  return {
    async describeCluster(name) {
      const r = await client.call(
        "DescribeCluster",
        { method: "GET", path: restPath("/clusters/{name}", { name: cluster(name) }) },
        struct({
          cluster: req(
            struct({
              name: req(str({ pattern: CLUSTER })),
              arn: req(Arn),
              version: opt(Word),
              platformVersion: opt(Word),
              status: req(Word),
              endpoint: opt(str({ pattern: HTTPS_URL })),
              certificateAuthority: opt(struct({ data: opt(blob({ maxBytes: 16_384 })) })),
              roleArn: req(Arn),
              accessConfig: opt(struct({ authenticationMode: opt(Word) })),
              identity: opt(struct({ oidc: opt(struct({ issuer: opt(str({ pattern: HTTPS_URL })) })) })),
              resourcesVpcConfig: opt(
                struct({
                  endpointPublicAccess: opt(bool()),
                  endpointPrivateAccess: opt(bool()),
                  publicAccessCidrs: opt(list(str({ pattern: CIDR }), { maxItems: 100 })),
                  vpcId: opt(str({ pattern: /^vpc-[0-9a-f]{1,64}$/ })),
                  subnetIds: opt(list(str({ pattern: /^subnet-[0-9a-z]{1,64}$/ }), { maxItems: 64 })),
                  clusterSecurityGroupId: opt(str({ pattern: /^sg-[0-9a-f]{1,64}$/ })),
                }),
              ),
              logging: opt(
                struct({
                  clusterLogging: opt(
                    list(struct({ types: opt(list(Word, { maxItems: 16 })), enabled: opt(bool()) }), { maxItems: 16 }),
                  ),
                }),
              ),
              createdAt: opt(time()),
              tags: Tags,
            }),
          ),
        }),
      );
      const c = r.value.cluster;
      if (c.name !== name) throw malformedAnswer(SERVICE, "DescribeCluster", r);
      const vpc = c.resourcesVpcConfig;
      const enabled = new Set<string>();
      for (const l of c.logging?.clusterLogging ?? []) {
        if (l.enabled === true) for (const t of l.types ?? []) enabled.add(t);
      }
      return {
        name: c.name,
        arn: c.arn,
        version: c.version,
        platformVersion: c.platformVersion,
        status: c.status,
        endpoint: c.endpoint,
        certificateAuthority: c.certificateAuthority?.data ?? null,
        roleArn: c.roleArn,
        authenticationMode: c.accessConfig?.authenticationMode ?? null,
        oidcIssuer: c.identity?.oidc?.issuer ?? null,
        // AWS's defaults when the field is absent: public on, private off.
        endpointPublicAccess: vpc?.endpointPublicAccess ?? true,
        endpointPrivateAccess: vpc?.endpointPrivateAccess ?? false,
        publicAccessCidrs: [...(vpc?.publicAccessCidrs ?? [])],
        vpcId: vpc?.vpcId ?? null,
        subnetIds: [...(vpc?.subnetIds ?? [])],
        clusterSecurityGroupId: vpc?.clusterSecurityGroupId ?? null,
        enabledLogTypes: [...enabled].sort(),
        createdAt: c.createdAt,
        tags: c.tags ?? emptyTags(),
      };
    },

    async listPodIdentityAssociations(name, filter, token) {
      const query: Array<readonly [string, string]> = [];
      if (filter.namespace !== undefined)
        query.push(["namespace", checkPattern(filter.namespace, NAMESPACE, "namespace")]);
      if (filter.serviceAccount !== undefined) {
        query.push(["serviceAccount", checkPattern(filter.serviceAccount, SERVICE_ACCOUNT, "service account")]);
      }
      query.push(...paging(token));
      const r = await client.call(
        "ListPodIdentityAssociations",
        {
          method: "GET",
          path: restPath("/clusters/{clusterName}/pod-identity-associations", { clusterName: cluster(name) }),
          query,
        },
        struct({
          associations: opt(
            list(
              struct({
                clusterName: req(str({ pattern: CLUSTER })),
                namespace: req(str({ pattern: NAMESPACE })),
                serviceAccount: req(str({ pattern: SERVICE_ACCOUNT })),
                associationArn: req(Arn),
                associationId: req(str({ pattern: ASSOCIATION_ID })),
                ownerArn: opt(Arn),
              }),
              { maxItems: 100 },
            ),
          ),
          nextToken: Token,
        }),
      );
      const items = (r.value.associations ?? []).map((a) => {
        if (a.clusterName !== name) throw malformedAnswer(SERVICE, "ListPodIdentityAssociations", r);
        return {
          associationId: a.associationId,
          associationArn: a.associationArn,
          namespace: a.namespace,
          serviceAccount: a.serviceAccount,
          ownerArn: a.ownerArn,
        };
      });
      return { items, next: r.value.nextToken };
    },

    async describePodIdentityAssociation(name, associationId) {
      const r = await client.call(
        "DescribePodIdentityAssociation",
        {
          method: "GET",
          path: restPath("/clusters/{clusterName}/pod-identity-associations/{associationId}", {
            clusterName: cluster(name),
            associationId: checkPattern(associationId, ASSOCIATION_ID, "association id"),
          }),
        },
        struct({
          association: req(
            struct({
              clusterName: req(str({ pattern: CLUSTER })),
              namespace: req(str({ pattern: NAMESPACE })),
              serviceAccount: req(str({ pattern: SERVICE_ACCOUNT })),
              roleArn: req(Arn),
              associationArn: req(Arn),
              associationId: req(str({ pattern: ASSOCIATION_ID })),
              ownerArn: opt(Arn),
              targetRoleArn: opt(Arn),
              disableSessionTags: opt(bool()),
              createdAt: opt(time()),
              modifiedAt: opt(time()),
              tags: Tags,
            }),
          ),
        }),
      );
      const a = r.value.association;
      if (a.clusterName !== name || a.associationId !== associationId) {
        throw malformedAnswer(SERVICE, "DescribePodIdentityAssociation", r);
      }
      return {
        associationId: a.associationId,
        associationArn: a.associationArn,
        namespace: a.namespace,
        serviceAccount: a.serviceAccount,
        ownerArn: a.ownerArn,
        roleArn: a.roleArn,
        targetRoleArn: a.targetRoleArn,
        disableSessionTags: a.disableSessionTags ?? false,
        createdAt: a.createdAt,
        modifiedAt: a.modifiedAt,
        tags: a.tags ?? emptyTags(),
      };
    },

    async listAccessEntries(name, token) {
      const r = await client.call(
        "ListAccessEntries",
        {
          method: "GET",
          path: restPath("/clusters/{name}/access-entries", { name: cluster(name) }),
          query: paging(token),
        },
        struct({ accessEntries: opt(list(Arn, { maxItems: 100 })), nextToken: Token }),
      );
      return { items: [...(r.value.accessEntries ?? [])], next: r.value.nextToken };
    },

    async describeAccessEntry(name, principalArn) {
      return await readAccessEntry(
        "DescribeAccessEntry",
        {
          method: "GET",
          path: restPath("/clusters/{name}/access-entries/{principalArn}", {
            name: cluster(name),
            principalArn: principal(principalArn),
          }),
        },
        name,
        principalArn,
      );
    },

    async createReaderAccessEntry(name, principalArn, installId) {
      const caller = checkPattern(
        principalArn,
        /^arn:(aws|aws-cn|aws-us-gov):iam::[0-9]{12}:role\/Wardensec-Hub-ReadOnly$/,
        "scanner principal",
      );
      const install = checkPattern(installId, /^[a-z2-7]{8}$/, "install id");
      return await readAccessEntry(
        "CreateAccessEntry",
        {
          method: "POST",
          path: restPath("/clusters/{name}/access-entries", { name: cluster(name) }),
          body: {
            principalArn: caller,
            type: "STANDARD",
            kubernetesGroups: [`wardensec-reader-${install}`],
            tags: { "wardensec:install": install },
            clientRequestToken: sha256Hex(`${name}:${caller}:${install}`),
          },
        },
        name,
        caller,
      );
    },

    async deleteAccessEntry(name, principalArn) {
      try {
        await client.call(
          "DeleteAccessEntry",
          {
            method: "DELETE",
            path: restPath("/clusters/{name}/access-entries/{principalArn}", {
              name: cluster(name),
              principalArn: principal(principalArn),
            }),
          },
          struct({}),
        );
        return true;
      } catch (e) {
        if (e instanceof AwsError && e.kind === "not_found") return false;
        throw e;
      }
    },

    async listAssociatedAccessPolicies(name, principalArn, token) {
      const page = await policyPage(client, name, principalArn, token);
      return { items: page.items ?? [], next: page.next };
    },
  };
}

/** The Defend session's writes. Every path is built from the signed entry, never a returned link. */
export function accessEntryClient(opts: ServiceOptions, name: string, principalArn: string, entryArn: string) {
  const reader = eksClient(opts);
  const api = restJsonClient(clientOptions("eks", opts));
  const labels = {
    name: checkPattern(name, CLUSTER, "cluster name"),
    principalArn: checkPattern(principalArn, ARN, "principal ARN"),
  };
  const path = restPath("/clusters/{name}/access-entries/{principalArn}", labels);
  const tagPath = restPath("/tags/{arn}", { arn: checkPattern(entryArn, ARN, "entry ARN") });
  const key = "wardensec:suspended";
  return {
    describeEntry: () => reader.describeAccessEntry(name, principalArn),
    listPolicies: (token: string | null) => policyPage(api, name, principalArn, token),
    async tagEntry(value: string | null) {
      if (value === null)
        await api.call("UntagResource", { method: "DELETE", path: tagPath, query: [["tagKeys", key]] }, struct({}));
      else
        await api.call("TagResource", { method: "POST", path: tagPath, body: { tags: { [key]: value } } }, struct({}));
    },
    async updateEntry(username: string, kubernetesGroups: readonly string[]) {
      // The suspend grant requires the eks:kubernetesGroups condition key to be absent.
      const body = kubernetesGroups.length === 0 ? { username } : { username, kubernetesGroups };
      await api.call("UpdateAccessEntry", { method: "POST", path, body }, struct({}));
    },
    async changePolicy(policyArn: string, scope: { type: string; namespaces: readonly string[] } | null) {
      if (scope === null) {
        await api.call(
          "DisassociateAccessPolicy",
          {
            method: "DELETE",
            path: restPath("/clusters/{name}/access-entries/{principalArn}/access-policies/{policyArn}", {
              ...labels,
              policyArn,
            }),
          },
          struct({}),
        );
      } else {
        const accessScope = scope.type === "cluster" ? { type: "cluster" } : scope;
        await api.call(
          "AssociateAccessPolicy",
          { method: "POST", path: `${path}/access-policies`, body: { policyArn, accessScope } },
          struct({}),
        );
      }
    },
  };
}

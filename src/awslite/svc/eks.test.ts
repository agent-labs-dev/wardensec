import { rootCertificates } from "node:tls";
import {
  DescribeAccessEntryCommand,
  DescribeClusterCommand,
  DescribePodIdentityAssociationCommand,
  EKSClient,
  ListAccessEntriesCommand,
  ListAssociatedAccessPoliciesCommand,
  ListPodIdentityAssociationsCommand,
} from "@aws-sdk/client-eks";
import { describe, expect, it } from "vitest";
import {
  AT,
  answer,
  awsliteRequest,
  CREDS,
  Fake,
  holdRequests,
  jsonAnswer,
  rejection,
  sdkConfig,
  sdkRequest,
  sdkSend,
  serviceOptions,
} from "../../testing/__fixtures__/awslite-fake.js";
import { readEcsCredentials } from "../ecs-credentials.js";
import type { Transport } from "../http.js";
import { collectPages, ProtocolInputError } from "../protocol.js";
import { eksClient } from "./eks.js";
import { kubeApi } from "./eks-kube.js";
import { clusterOfArn, eksToken, KubeTokenError, TOKEN_PREFIX } from "./eks-token.js";

// EKS (`Plane` on the hub cluster; the Kubernetes client's endpoint discovery): six reads. Run against a local fake;
// request bytes held to recordings the SDK is proved to send.

const CLUSTER = "wardensec-hub";
const PRINCIPAL = "arn:aws:iam::111122223333:role/Wardensec-Witness-Reader";
const ASSOC = "a-abcdefghij1234567";
const ADMIN = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy";
const REST = "application/json";

const eks = (t: Transport) => eksClient(serviceOptions(t));
const sdk = () => new EKSClient(sdkConfig());

describe("EKS request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  await holdRequests(new URL("./__fixtures__/eks.requests.json", import.meta.url), [
    {
      name: "DescribeCluster",
      sdk: () => sdkRequest(sdk(), new DescribeClusterCommand({ name: CLUSTER })),
      awslite: () => awsliteRequest((t) => eks(t).describeCluster(CLUSTER)),
    },
    {
      name: "ListPodIdentityAssociations in a namespace, for one service account, second page",
      sdk: () =>
        sdkRequest(
          sdk(),
          new ListPodIdentityAssociationsCommand({
            clusterName: CLUSTER,
            namespace: "wardensec",
            serviceAccount: "wardensec-reader",
            nextToken: "t/2+=",
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          eks(t).listPodIdentityAssociations(
            CLUSTER,
            { namespace: "wardensec", serviceAccount: "wardensec-reader" },
            "t/2+=",
          ),
        ),
    },
    {
      name: "DescribePodIdentityAssociation",
      sdk: () =>
        sdkRequest(sdk(), new DescribePodIdentityAssociationCommand({ clusterName: CLUSTER, associationId: ASSOC })),
      awslite: () => awsliteRequest((t) => eks(t).describePodIdentityAssociation(CLUSTER, ASSOC)),
    },
    {
      name: "ListAccessEntries",
      sdk: () => sdkRequest(sdk(), new ListAccessEntriesCommand({ clusterName: CLUSTER })),
      awslite: () => awsliteRequest((t) => eks(t).listAccessEntries(CLUSTER, null)),
    },
    {
      name: "DescribeAccessEntry: the principal ARN encoded as one path label",
      sdk: () => sdkRequest(sdk(), new DescribeAccessEntryCommand({ clusterName: CLUSTER, principalArn: PRINCIPAL })),
      awslite: () => awsliteRequest((t) => eks(t).describeAccessEntry(CLUSTER, PRINCIPAL)),
    },
    {
      name: "ListAssociatedAccessPolicies",
      sdk: () =>
        sdkRequest(
          sdk(),
          new ListAssociatedAccessPoliciesCommand({ clusterName: CLUSTER, principalArn: PRINCIPAL, nextToken: "p2" }),
        ),
      awslite: () => awsliteRequest((t) => eks(t).listAssociatedAccessPolicies(CLUSTER, PRINCIPAL, "p2")),
    },
  ]);
});

const CLUSTER_ANSWER = {
  cluster: {
    name: CLUSTER,
    arn: `arn:aws:eks:eu-west-1:111122223333:cluster/${CLUSTER}`,
    createdAt: 1790000000.25,
    version: "1.33",
    endpoint: "https://0123456789ABCDEF.gr7.eu-west-1.eks.amazonaws.com",
    roleArn: "arn:aws:iam::111122223333:role/eks-cluster",
    resourcesVpcConfig: {
      subnetIds: ["subnet-1"],
      vpcId: "vpc-0abc",
      clusterSecurityGroupId: "sg-0abc",
      endpointPublicAccess: true,
      endpointPrivateAccess: true,
      publicAccessCidrs: ["203.0.113.7/32"],
    },
    logging: {
      clusterLogging: [
        { types: ["audit", "authenticator"], enabled: true },
        { types: ["api"], enabled: false },
      ],
    },
    identity: { oidc: { issuer: "https://oidc.eks.eu-west-1.amazonaws.com/id/0123456789ABCDEF" } },
    status: "ACTIVE",
    certificateAuthority: { data: Buffer.from("-----BEGIN CERTIFICATE-----").toString("base64") },
    platformVersion: "eks.9",
    tags: { "wardensec-role": "hub" },
    accessConfig: { authenticationMode: "API" },
  },
};

describe("session credentials at the Kubernetes API", () => {
  const cluster = clusterOfArn(CLUSTER_ANSWER.cluster.arn);
  const taskCredentials = (Token: string) =>
    readEcsCredentials({ AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: "/v2/credentials/task" }, async () => ({
      ok: true,
      json: async () => ({
        AccessKeyId: CREDS.accessKeyId,
        SecretAccessKey: CREDS.secretAccessKey,
        Token,
        Expiration: new Date(AT.getTime() + 3600_000).toISOString(),
      }),
    }));

  it.each([16 * 1024, 32 * 1024])(
    "preserves all %i bytes through task credentials and EKS presigning",
    async (size) => {
      const sessionToken = "a+/=".repeat(size / 4);
      const creds = await taskCredentials(sessionToken);
      expect(creds.sessionToken).toBe(sessionToken);
      const { token } = eksToken(creds, cluster, AT);
      const url = new URL(Buffer.from(token.slice(TOKEN_PREFIX.length), "base64url").toString());
      expect(url.searchParams.get("X-Amz-Security-Token")).toBe(sessionToken);
    },
  );

  it("refuses longer and malformed session tokens at both boundaries", async () => {
    for (const sessionToken of ["x".repeat(32 * 1024 + 1), `${"x".repeat(16)}\n`, `${"x".repeat(16)} `]) {
      await expect(taskCredentials(sessionToken)).rejects.toThrow("malformed");
      expect(() => eksToken({ ...CREDS, sessionToken }, cluster, AT)).toThrow(KubeTokenError);
    }
    await expect(taskCredentials("x".repeat(15))).rejects.toThrow("malformed");
  });
});

describe("private control-plane interfaces", () => {
  const cluster = {
    ...CLUSTER_ANSWER.cluster,
    certificateAuthority: { data: Buffer.from(rootCertificates[0] as string).toString("base64") },
  };
  const { vpcId, clusterSecurityGroupId } = cluster.resourcesVpcConfig;
  const options = serviceOptions(async () => jsonAnswer({ cluster }, 200, REST));
  function api(privateIpAddress: string, dialed: string[], subnetId = "subnet-1") {
    const eni = {
      networkInterfaceId: "eni-01234567",
      ownerId: "111122223333",
      vpcId,
      subnetId,
      description: `Amazon EKS ${CLUSTER}`,
      privateIpAddress,
      requesterManaged: true,
      status: "in-use",
      interfaceType: "interface",
      groups: [{ groupId: clusterSecurityGroupId, groupName: null }],
      attachment: null,
      sourceDestCheck: null,
      tags: [],
    };
    return kubeApi(
      cluster.arn,
      options,
      { describeNetworkInterfaces: async () => ({ items: [eni], next: null }) },
      (req) => {
        dialed.push(String(req.host));
        expect(req.servername).toBe(new URL(cluster.endpoint).hostname);
        expect(req.rejectUnauthorized).toBe(true);
        return Promise.resolve({ status: 200, text: "{}" });
      },
    );
  }

  it("dials verified RFC 1918 and RFC 6598 addresses", async () => {
    const ips = ["10.0.0.1", "172.16.1.2", "192.168.0.1", "100.64.1.2", "100.99.0.1", "100.110.1.2", "100.127.255.254"];
    const dialed: string[] = [];
    for (const ip of ips) await api(ip, dialed).getObject("/version");
    expect(dialed).toEqual(ips);
  });

  it("rejects adjacent ranges, invalid addresses and shared addresses outside the cluster subnets", async () => {
    const dialed: string[] = [];
    for (const ip of ["100.63.255.254", "100.128.0.1", "100.64.1.256", "169.254.169.254", "8.8.8.8"]) {
      await expect(api(ip, dialed).getObject("/version")).rejects.toThrow("PrivateEndpointUnread");
    }
    await expect(api("100.64.1.2", dialed, "subnet-2").getObject("/version")).rejects.toThrow("PrivateEndpointUnread");
    expect(dialed).toEqual([]);
  });
});

describe("DescribeCluster: endpoint discovery and the plane's cluster facts", () => {
  it("reads the endpoint, CA, authentication mode, endpoint access and enabled log types", async () => {
    const res = jsonAnswer(CLUSTER_ANSWER, 200, REST);
    const fake = new Fake(() => res);
    const c = await eks(fake.transport).describeCluster(CLUSTER);
    expect(c).toMatchObject({
      name: CLUSTER,
      version: "1.33",
      status: "ACTIVE",
      endpoint: CLUSTER_ANSWER.cluster.endpoint,
      authenticationMode: "API",
      endpointPublicAccess: true,
      endpointPrivateAccess: true,
      publicAccessCidrs: ["203.0.113.7/32"],
      enabledLogTypes: ["audit", "authenticator"],
      oidcIssuer: CLUSTER_ANSWER.cluster.identity.oidc.issuer,
    });
    expect(c.certificateAuthority?.toString()).toBe("-----BEGIN CERTIFICATE-----");
    expect(fake.requests[0]?.host).toBe("eks.eu-west-1.amazonaws.com");
    const theirs = (await sdkSend(new EKSClient(sdkConfig(res)), new DescribeClusterCommand({ name: CLUSTER }))) as {
      cluster: { createdAt: Date };
    };
    expect(c.createdAt).toEqual(theirs.cluster.createdAt);
  });

  it("an endpoint that is not https, or another cluster's answer, is malformed", async () => {
    for (const bad of [
      { cluster: { ...CLUSTER_ANSWER.cluster, endpoint: "http://evil.example" } },
      { cluster: { ...CLUSTER_ANSWER.cluster, name: "other" } },
    ]) {
      const e = await rejection(eks(new Fake(() => jsonAnswer(bad, 200, REST)).transport).describeCluster(CLUSTER));
      expect(e).toMatchObject({ kind: "malformed", operation: "DescribeCluster" });
    }
  });
});

describe("pod identities and access entries: read whole, about the cluster asked", () => {
  it("lists and describes pod identity associations", async () => {
    const summary = {
      clusterName: CLUSTER,
      namespace: "wardensec",
      serviceAccount: "wardensec-reader",
      associationArn: `arn:aws:eks:eu-west-1:111122223333:podidentityassociation/${CLUSTER}/${ASSOC}`,
      associationId: ASSOC,
    };
    const fake = new Fake((req) =>
      req.path.endsWith(ASSOC)
        ? jsonAnswer({ association: { ...summary, roleArn: PRINCIPAL, createdAt: 1790000000 } }, 200, REST)
        : jsonAnswer({ associations: [summary] }, 200, REST),
    );
    const c = eks(fake.transport);
    expect((await c.listPodIdentityAssociations(CLUSTER, {}, null)).items).toEqual([
      {
        associationId: ASSOC,
        associationArn: summary.associationArn,
        namespace: "wardensec",
        serviceAccount: "wardensec-reader",
        ownerArn: null,
      },
    ]);
    expect(await c.describePodIdentityAssociation(CLUSTER, ASSOC)).toMatchObject({
      roleArn: PRINCIPAL,
      disableSessionTags: false,
      targetRoleArn: null,
    });
    const other = new Fake(() => jsonAnswer({ associations: [{ ...summary, clusterName: "other" }] }, 200, REST));
    expect(await rejection(eks(other.transport).listPodIdentityAssociations(CLUSTER, {}, null))).toMatchObject({
      kind: "malformed",
    });
  });

  it("access entries page to the end; a throttle fails the whole listing", async () => {
    const fake = new Fake((_r, n) =>
      n === 0
        ? jsonAnswer({ accessEntries: [PRINCIPAL], nextToken: "n1" }, 200, REST)
        : jsonAnswer({ accessEntries: ["arn:aws:iam::111122223333:role/admin"] }, 200, REST),
    );
    const c = eks(fake.transport);
    expect(await collectPages((t) => c.listAccessEntries(CLUSTER, t), { maxPages: 3, maxItems: 10 })).toEqual([
      PRINCIPAL,
      "arn:aws:iam::111122223333:role/admin",
    ]);
    expect(fake.requests[1]?.queryString).toBe("nextToken=n1");
    const throttled = new Fake(() =>
      answer(429, JSON.stringify({ message: "slow down" }), {
        "content-type": REST,
        "x-amzn-errortype": "ThrottlingException",
      }),
    );
    expect(
      await rejection(
        collectPages((t) => eks(throttled.transport).listAccessEntries(CLUSTER, t), { maxPages: 3, maxItems: 10 }),
      ),
    ).toMatchObject({ kind: "throttled" });
  });

  it("describes an access entry, and refuses an answer about another principal", async () => {
    const entry = {
      clusterName: CLUSTER,
      principalArn: PRINCIPAL,
      accessEntryArn: `arn:aws:eks:eu-west-1:111122223333:access-entry/${CLUSTER}/role/111122223333/x/abc`,
      kubernetesGroups: ["system:masters"],
      username: "arn:aws:sts::111122223333:assumed-role/Wardensec-Witness-Reader/{{SessionName}}",
      type: "STANDARD",
    };
    const ok = await eks(new Fake(() => jsonAnswer({ accessEntry: entry }, 200, REST)).transport).describeAccessEntry(
      CLUSTER,
      PRINCIPAL,
    );
    expect(ok).toMatchObject({ kubernetesGroups: ["system:masters"], type: "STANDARD" });
    const other = new Fake(() =>
      jsonAnswer({ accessEntry: { ...entry, principalArn: "arn:aws:iam::111122223333:role/admin" } }, 200, REST),
    );
    expect(await rejection(eks(other.transport).describeAccessEntry(CLUSTER, PRINCIPAL))).toMatchObject({
      kind: "malformed",
    });
  });

  it("associated access policies: cluster and namespace scopes; a namespace scope naming no namespace is malformed", async () => {
    const page = {
      clusterName: CLUSTER,
      principalArn: PRINCIPAL,
      associatedAccessPolicies: [
        { policyArn: ADMIN, accessScope: { type: "namespace", namespaces: ["wardensec"] }, associatedAt: 1790000000 },
        { policyArn: ADMIN, accessScope: { type: "cluster" } },
      ],
    };
    const got = await eks(new Fake(() => jsonAnswer(page, 200, REST)).transport).listAssociatedAccessPolicies(
      CLUSTER,
      PRINCIPAL,
      null,
    );
    expect(got.items.map((p) => [p.scopeType, p.namespaces])).toEqual([
      ["namespace", ["wardensec"]],
      ["cluster", []],
    ]);
    for (const bad of [
      { ...page, associatedAccessPolicies: [{ policyArn: ADMIN, accessScope: { type: "namespace" } }] },
      { ...page, principalArn: "arn:aws:iam::111122223333:role/admin" },
      { ...page, associatedAccessPolicies: [{ policyArn: ADMIN, accessScope: { type: "everything" } }] },
    ]) {
      expect(
        await rejection(
          eks(new Fake(() => jsonAnswer(bad, 200, REST)).transport).listAssociatedAccessPolicies(
            CLUSTER,
            PRINCIPAL,
            null,
          ),
        ),
      ).toMatchObject({ kind: "malformed" });
    }
  });

  it("refuses malformed names, ids, filters and principals before any request", async () => {
    const fake = new Fake(() => jsonAnswer({}, 200, REST));
    const c = eks(fake.transport);
    for (const p of [
      c.describeCluster("-bad"),
      c.describeCluster("a/b"),
      c.listPodIdentityAssociations(CLUSTER, { namespace: "Upper" }, null),
      c.listPodIdentityAssociations(CLUSTER, { serviceAccount: "-x" }, null),
      c.describePodIdentityAssociation(CLUSTER, "assoc"),
      c.describeAccessEntry(CLUSTER, "role/admin"),
      c.listAssociatedAccessPolicies(CLUSTER, PRINCIPAL, ""),
    ]) {
      expect(await rejection(p)).toBeInstanceOf(ProtocolInputError);
    }
    expect(fake.requests).toHaveLength(0);
  });
});

describe("DeleteAccessEntry", () => {
  it("deletes the entry of one principal by path, and reads a missing entry as already gone", async () => {
    const fake = new Fake(() => jsonAnswer({}, 200, REST));
    expect(await eks(fake.transport).deleteAccessEntry(CLUSTER, PRINCIPAL)).toBe(true);
    expect(fake.requests[0]?.method).toBe("DELETE");
    expect(fake.requests[0]?.path).toBe(`/clusters/${CLUSTER}/access-entries/${encodeURIComponent(PRINCIPAL)}`);
    const gone = new Fake(() =>
      answer(404, JSON.stringify({ message: "no entry" }), {
        "content-type": REST,
        "x-amzn-errortype": "ResourceNotFoundException",
      }),
    );
    expect(await eks(gone.transport).deleteAccessEntry(CLUSTER, PRINCIPAL)).toBe(false);
  });

  it("does not swallow a refusal", async () => {
    const fake = new Fake(() =>
      answer(403, JSON.stringify({ message: "no" }), {
        "content-type": REST,
        "x-amzn-errortype": "AccessDeniedException",
      }),
    );
    expect(await rejection(eks(fake.transport).deleteAccessEntry(CLUSTER, PRINCIPAL))).toMatchObject({
      kind: "denied",
    });
  });
});

it("creates only a STANDARD, group-only access entry for the scanner role", async () => {
  const principal = "arn:aws:iam::111122223333:role/Wardensec-Hub-ReadOnly";
  const accessEntryArn = `arn:aws:eks:eu-west-1:111122223333:access-entry/${CLUSTER}/role/111122223333/Wardensec-Hub-ReadOnly/1234`;
  const fake = new Fake((request) => {
    expect(request.method).toBe("POST");
    expect(request.path).toBe(`/clusters/${CLUSTER}/access-entries`);
    expect(JSON.parse(request.body.toString("utf8"))).toEqual({
      principalArn: principal,
      type: "STANDARD",
      tags: { "wardensec:install": "abcd2345" },
      kubernetesGroups: ["wardensec-reader-abcd2345"],
      clientRequestToken: expect.stringMatching(/^[a-f0-9]{64}$/),
    });
    return jsonAnswer({ accessEntry: { clusterName: CLUSTER, principalArn: principal, accessEntryArn } });
  });
  const entry = await eks(fake.transport).createReaderAccessEntry(CLUSTER, principal, "abcd2345");
  expect(entry.accessEntryArn).toBe(accessEntryArn);
});

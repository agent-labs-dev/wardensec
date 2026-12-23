import { rootCertificates } from "node:tls";
import { expect, it, vi } from "vitest";
import type { HttpRequest, Transport } from "../../awslite/http.js";
import { publicBlockClient } from "../../awslite/s3.js";
import { accessEntryClient, eksClient } from "../../awslite/svc/eks.js";
import { kubeApi } from "../../awslite/svc/eks-kube.js";
import { clusterOfArn, eksToken } from "../../install/kube/token.js";
import { blockAll, scoped } from "./containment.js";
import { observeEntry } from "./entry.js";

const region = "eu-west-1";
const account = "444455556666";
const arn = `arn:aws:eks:${region}:${account}:cluster/prod`;
const ca = Buffer.from(rootCertificates[0] as string);
const servername = `cluster.${region}.eks.amazonaws.com`;
const now = () => new Date("2026-10-20T10:00:00Z");
const credentials = () => ({
  accessKeyId: "ASIAEXAMPLE000000000",
  secretAccessKey: "example",
  sessionToken: "example",
  expiration: new Date(now().getTime() + 900000),
});
const opts = { region, credentials, now };
const answer = (body: string, status = 200, headers: Record<string, string> = {}) =>
  Promise.resolve({ body: Buffer.from(body), status, headers });
const eni = {
  networkInterfaceId: "eni-12345678",
  ownerId: account,
  description: "Amazon EKS prod",
  vpcId: "vpc-0123abcd",
  subnetId: "subnet-12345678",
  requesterManaged: true,
  interfaceType: "interface",
  status: "in-use",
  sourceDestCheck: null,
  attachment: null,
  tags: [],
  privateIpAddress: "10.1.2.3",
  groups: [{ groupId: "sg-01234567", groupName: null }],
};
function cluster(override: Record<string, unknown> = {}): Transport {
  return (req) => {
    expect(req.host).toBe(`eks.${region}.amazonaws.com`);
    expect(req.path).toBe("/clusters/prod");
    return answer(
      JSON.stringify({
        cluster: {
          name: "prod",
          arn,
          status: "ACTIVE",
          roleArn: `arn:aws:iam::${account}:role/test`,
          endpoint: `https://${servername}`,
          certificateAuthority: { data: ca.toString("base64") },
          resourcesVpcConfig: {
            vpcId: eni.vpcId,
            subnetIds: [eni.subnetId],
            clusterSecurityGroupId: "sg-01234567",
            endpointPrivateAccess: true,
          },
          ...override,
        },
      }),
    );
  };
}
it("dials only the peered ENI with pinned TLS and a regional STS token signed for this cluster", async () => {
  const describeNetworkInterfaces = vi
    .fn()
    .mockResolvedValueOnce({ items: [], next: "p2" })
    .mockResolvedValueOnce({ items: [eni], next: null });
  const guard = vi.fn().mockResolvedValue(undefined);
  const api = kubeApi(
    arn,
    { ...opts, transport: cluster() },
    { describeNetworkInterfaces },
    (options, body) => {
      expect(guard).toHaveBeenCalledOnce();
      expect(options).toMatchObject({
        host: eni.privateIpAddress,
        port: 443,
        servername,
        ca,
        rejectUnauthorized: true,
        agent: false,
        method: "PATCH",
      });
      const headers = options.headers as Record<string, string>;
      expect(headers.host).toBe(servername);
      const value = String(headers.authorization).split(" ")[1] as string;
      expect(value === eksToken(credentials(), clusterOfArn(arn), now()).token).toBe(true);
      const url = new URL(Buffer.from(value.slice("k8s-aws-v1.".length), "base64url").toString());
      expect(url.hostname).toBe("sts.eu-west-1.amazonaws.com");
      expect(url.searchParams.get("Action")).toBe("GetCallerIdentity");
      expect(url.searchParams.get("X-Amz-SignedHeaders")).toBe("host;x-k8s-aws-id");
      expect(body).toBe('{"spec":{"unschedulable":true}}');
      return Promise.resolve({ status: 200, text: "{}" });
    },
    guard,
  );
  await api.write("PATCH", "/api/v1/nodes/work", { spec: { unschedulable: true } });
  expect(describeNetworkInterfaces).toHaveBeenLastCalledWith(
    {
      filters: expect.arrayContaining([
        { name: "description", values: [eni.description] },
        { name: "vpc-id", values: [eni.vpcId] },
      ]),
    },
    "p2",
  );
});
it.each([
  { vpcId: "vpc-00000000" },
  { description: "Amazon EKS other" },
  { privateIpAddress: "203.0.113.8" },
  { requesterManaged: false },
  { groups: [] },
  { subnetId: "subnet-00000000" },
])("never dials an unverified ENI %j", async (change) => {
  const send = vi.fn();
  const api = kubeApi(
    arn,
    { ...opts, transport: cluster() },
    { describeNetworkInterfaces: vi.fn().mockResolvedValue({ items: [{ ...eni, ...change }], next: null }) },
    send,
  );
  await expect(api.getObject("/api/v1/nodes/work")).rejects.toThrow("PrivateEndpointUnread");
  expect(send).not.toHaveBeenCalled();
});
it.each([{ arn: `${arn}other` }, { endpoint: "https://example.invalid" }, { certificateAuthority: null }])(
  "rejects cluster substitution before discovery %j",
  async (change) => {
    const describeNetworkInterfaces = vi.fn();
    const api = kubeApi(arn, { ...opts, transport: cluster(change) }, { describeNetworkInterfaces }, vi.fn());
    await expect(api.getObject("/api/v1/nodes/work")).rejects.toThrow();
    expect(describeNetworkInterfaces).not.toHaveBeenCalled();
  },
);
it("requires both the signed account and cluster scope", () => {
  const target = { cloud: "k8s", cluster_arn: arn };
  expect(scoped(target, new Set([account]), [arn])).toBe(true);
  expect(scoped(target, new Set(), [arn])).toBe(false);
  expect(scoped(target, new Set([account]), [`${arn}other`])).toBe(false);
});
it("binds bucket reads, writes and deletes to the owner and the observed region", async () => {
  const sent: HttpRequest[] = [];
  const transport: Transport = (req) => {
    sent.push(req);
    expect(req.path).toBe("/shop.example.test");
    expect(req.headers["x-amz-expected-bucket-owner"]).toBe(account);
    expect(req.queryString).toBe("publicAccessBlock=");
    if (req.host === "s3.us-east-1.amazonaws.com")
      return answer("", 301, { "x-amz-bucket-region": region, location: "https://example.invalid" });
    expect(req.host).toBe(`s3.${region}.amazonaws.com`);
    if (req.method === "PUT") {
      expect(req.headers["content-md5"]).toBeTruthy();
      for (const k of Object.keys(blockAll)) expect(req.body.toString()).toContain(`<${k}>true</${k}>`);
    }
    if (sent.length === 5) return answer(sent[2]?.body.toString() ?? "");
    if (req.method === "GET") return answer("<Error><Code>NoSuchPublicAccessBlockConfiguration</Code></Error>", 404);
    return answer("", 204);
  };
  const api = publicBlockClient({ ...opts, region: "us-east-1", transport }, "shop.example.test", account);
  expect(await api.getBlock()).toEqual({ region, block: null });
  await api.setBlock(region, blockAll);
  expect(await api.getBlock()).toEqual({ region, block: blockAll });
  await api.setBlock(region, null);
  expect(sent.map((s) => s.method)).toEqual(["GET", "GET", "PUT", "GET", "GET", "DELETE"]);
});
it.each([403, 404, 500, 200])("a failed or malformed S3 read is never absence (%i)", async (status) => {
  const api = publicBlockClient(
    { ...opts, transport: () => answer("<Error><Code>AccessDenied</Code></Error>", status) },
    "shop-assets",
    account,
  );
  await expect(api.getBlock()).rejects.toThrow();
});
it("encodes the entry and policy ARNs and sends the original namespace scope", async () => {
  const principal = `arn:aws:iam::${account}:role/app`;
  const entry = `arn:aws:eks:${region}:${account}:access-entry/prod/role/${account}/app/1`;
  const policy = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy";
  const sent: HttpRequest[] = [];
  const client = accessEntryClient(
    {
      ...opts,
      transport: (req) => {
        sent.push(req);
        return answer("{}");
      },
    },
    "prod",
    principal,
    entry,
  );
  await client.tagEntry("abcdef012345");
  await client.updateEntry("wardensec-suspended:abcdef012345", []);
  await client.changePolicy(policy, null);
  await client.changePolicy(policy, { type: "namespace", namespaces: ["api"] });
  await client.updateEntry("operator", ["ops"]);
  await client.tagEntry(null);
  expect(sent.map((s) => s.method)).toEqual(["POST", "POST", "DELETE", "POST", "POST", "DELETE"]);
  expect(sent[0]?.path).toBe(`/tags/${encodeURIComponent(entry)}`);
  expect(sent[1]?.body.toString()).toBe(JSON.stringify({ username: "wardensec-suspended:abcdef012345" }));
  expect(sent[2]?.path).toBe(
    `/clusters/prod/access-entries/${encodeURIComponent(principal)}/access-policies/${encodeURIComponent(policy)}`,
  );
  expect(sent[3]?.body.toString()).toBe(
    JSON.stringify({ policyArn: policy, accessScope: { type: "namespace", namespaces: ["api"] } }),
  );
  expect(sent[4]?.body.toString()).toBe(JSON.stringify({ username: "operator", kubernetesGroups: ["ops"] }));
  expect(sent[5]?.queryString).toBe("tagKeys=wardensec%3Asuspended");
});

it("accepts an omitted policy list only for shared EKS readers", async () => {
  const principalArn = `arn:aws:iam::${account}:role/app`;
  const accessEntryArn = `arn:aws:eks:${region}:${account}:access-entry/prod/role/${account}/app/1`;
  const target = {
    cloud: "aws",
    type: "eks.access_entry",
    account,
    region,
    arn: accessEntryArn,
    cluster: "prod",
    principal_arn: principalArn,
  };
  const accessEntry = {
    accessEntryArn,
    principalArn,
    clusterName: "prod",
    username: "ops",
    type: "STANDARD",
    kubernetesGroups: [],
    tags: {},
  };
  let page = "{}";
  const transport: Transport = (req) =>
    answer(req.path.endsWith("/access-policies") ? page : JSON.stringify({ accessEntry }));
  const shared = eksClient({ ...opts, transport });
  await expect(shared.listAssociatedAccessPolicies("prod", principalArn, null)).resolves.toEqual({
    items: [],
    next: null,
  });
  const client = accessEntryClient({ ...opts, transport }, "prod", principalArn, accessEntryArn);
  await expect(observeEntry(client, target)).rejects.toThrow("EntryPoliciesUnread");
  page = JSON.stringify({ associatedAccessPolicies: [] });
  await expect(observeEntry(client, target)).resolves.toMatchObject({ policies: [] });
});

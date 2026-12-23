import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, it, vi } from "vitest";
import type { Cluster } from "../../awslite/svc/eks.js";
import { eksK8sTransport, httpsK8sTransport, probeEksEndpoint } from "../../run/k8s/eks.js";

const ARN = "arn:aws:eks:us-east-1:123456789012:cluster/test";
function cluster(overrides: Partial<Cluster> = {}): Cluster {
  return {
    arn: ARN,
    name: "test",
    version: null,
    platformVersion: null,
    status: "ACTIVE",
    endpoint: "https://test.gr7.us-east-1.eks.amazonaws.com",
    certificateAuthority: Buffer.from("fixture-ca"),
    roleArn: "arn:aws:iam::123456789012:role/cluster",
    authenticationMode: "API",
    oidcIssuer: null,
    endpointPublicAccess: true,
    endpointPrivateAccess: false,
    publicAccessCidrs: ["0.0.0.0/0"],
    vpcId: null,
    subnetIds: [],
    clusterSecurityGroupId: null,
    enabledLogTypes: [],
    createdAt: null,
    tags: {},
    ...overrides,
  };
}

it("refuses a mismatched cluster or a hostname outside the cluster's regional DNS suffix", () => {
  const credentials = vi.fn();
  expect(() => eksK8sTransport(ARN, cluster({ name: "other" }), credentials, {})).toThrow("no verified");
  expect(() => eksK8sTransport(ARN, cluster({ endpoint: "https://other.example" }), credentials, {})).toThrow(
    "unexpected",
  );
  expect(credentials).not.toHaveBeenCalled();
});

it("records an unreachable cluster when the existing proxy refuses the selected endpoint", async () => {
  const targets: string[] = [];
  const proxy = createServer();
  proxy.on("connect", (request, socket) => {
    targets.push(request.url ?? "");
    socket.end("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
  });
  await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
  try {
    const env = { HTTPS_PROXY: `http://127.0.0.1:${(proxy.address() as AddressInfo).port}` };
    const reading = await probeEksEndpoint(ARN, cluster(), env);
    expect(reading.reachable).toBe(false);
    expect(Number.isFinite(Date.parse(reading.observed_at))).toBe(true);
    expect(targets).toEqual(["test.gr7.us-east-1.eks.amazonaws.com:443"]);
  } finally {
    await new Promise<void>((resolve, reject) => proxy.close((error) => (error ? reject(error) : resolve())));
  }
});

it("refuses a reader connection without HTTPS or its cluster CA", () => {
  const credentials = vi.fn();
  expect(() => httpsK8sTransport({ url: new URL("http://test.example"), ca: "test" }, credentials, {})).toThrow(
    "requires HTTPS",
  );
  expect(() => httpsK8sTransport({ url: new URL("https://test.example"), ca: "" }, credentials, {})).toThrow(
    "requires HTTPS",
  );
  expect(credentials).not.toHaveBeenCalled();
});

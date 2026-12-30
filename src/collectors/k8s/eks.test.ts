import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { createServer as createTlsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { expect, it, vi } from "vitest";
import type { Cluster } from "../../awslite/svc/eks.js";
import { eksK8sTransport, httpsK8sTransport, probeEksEndpoint } from "../../run/k8s/eks.js";
import { getWithRetry } from "./client.js";
import { ByteBudget } from "./types.js";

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

it("sends nothing and counts nothing when the token is refused or the read has ended", async () => {
  const onDispatch = vi.fn();
  const token = vi.fn(async () => "token");
  const reader = httpsK8sTransport({ url: new URL("https://127.0.0.1:1"), ca: "test" }, token, {});
  const signal = AbortSignal.abort(new RangeError("wall"));
  await expect(reader.get("/api", undefined, { signal, onDispatch })).rejects.toMatchObject({ name: "AbortError" });
  expect(token).not.toHaveBeenCalled();
  token.mockRejectedValueOnce(new Error("no session"));
  await expect(reader.get("/api", undefined, { onDispatch })).rejects.toThrow("no session");
  expect(onDispatch).not.toHaveBeenCalled();
  await expect(reader.get("/api", undefined, { onDispatch })).rejects.toThrow();
  expect(onDispatch).toHaveBeenCalledTimes(1);
});

it("charges the shared budget for what arrived of an answer that broke off", async () => {
  const pem = (name: string) =>
    readFileSync(new URL(`../../awslite/__fixtures__/tls/${name}.pem`, import.meta.url), "utf8");
  const server = createTlsServer({ cert: pem("localhost"), key: pem("localhost.key") }, (req, res) => {
    if (req.url === "/api") res.end("x".repeat(13));
    else if (req.url === "/version") {
      res.writeHead(200, { "content-length": "1000" });
      res.write("x".repeat(400), () => res.destroy());
    } else res.end("x".repeat(1_000));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const url = new URL(`https://localhost:${(server.address() as AddressInfo).port}`);
    const reader = httpsK8sTransport({ url, ca: pem("ca") }, async () => "token", {});
    const budget = new ByteBudget(1_013);
    const charged: number[] = [];
    const read = (path: string) =>
      getWithRetry(reader, path, undefined, {}, { budget, onBytes: (bytes) => void charged.push(bytes) });
    expect((await read("/api")).bytes).toBe(13);
    await expect(read("/version")).rejects.toMatchObject({ code: "Network" });
    expect(charged).toEqual([13, 400]);
    expect(budget.used).toBe(413);
    // The 600 bytes left are all the next answer may take.
    await expect(read("/api/v1/pods")).rejects.toMatchObject({ name: "K8sByteBudgetError" });
    expect(charged).toEqual([13, 400, 600]);
    expect(budget).toMatchObject({ used: 1_013, spent: true, exhausted: false });
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

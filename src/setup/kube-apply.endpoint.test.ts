import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { CLUSTER_ENDPOINT } from "../install/__fixtures__/estate.js";
import type { InstallContext } from "../install/checks/types.js";
import { readWorkloads } from "../install/checks/workloads-read.js";
import type { RowDeps } from "../install/context.js";
import { readServedApis } from "../install/kube/prerequisites.js";
import { TOKEN_EXPIRY_SKEW_MS } from "../install/kube/token.js";
import { judgeWorkloads, kubeWorkloads } from "../install/kube/workloads.js";
import { sdkLoader } from "./__fixtures__/sdk.js";
import { CREDENTIALS_PKG } from "./credentials.js";
import { setupCredentialSource } from "./gate-client.js";
import { administratorKubeDeleter, installerKubeClient } from "./kube-apply.js";
import { stoppedDepsOf, type UninstallEntryDeps } from "./uninstall-entry.js";

// DescribeCluster names the endpoint's host in uppercase hex. The installer's client (A00/R9's API read, R11's
// and R13's pod read) takes it as EKS returns it, and reads through the real TLS transport against a loopback server.

const TLS = join(fileURLToPath(new URL(".", import.meta.url)), "../awslite/__fixtures__/tls");
const CA = Buffer.from(readFileSync(join(TLS, "ca.pem"))).toString("base64");
const ARN = "arn:aws:eks:eu-west-1:111122223333:cluster/demo";
const credentials = async () => ({ accessKeyId: "ASIAEXAMPLEEXAMPLE01", secretAccessKey: "secret" });

let server: Server | undefined;
afterEach(() => server?.close());

/** Lists answer empty, discovery answers not served; records each request's path and token kind. */
async function cluster(seen: string[]): Promise<number> {
  server = createServer(
    { cert: readFileSync(join(TLS, "localhost.pem")), key: readFileSync(join(TLS, "localhost.key.pem")) },
    (req, res) => {
      const auth = req.headers.authorization ?? "";
      seen.push(`${req.url?.split("?")[0]} ${auth.startsWith("Bearer k8s-aws-v1.") ? "eks-token" : "no-token"}`);
      res.setHeader("content-type", "application/json");
      if (req.url?.includes("limit=")) {
        res.end(JSON.stringify({ apiVersion: "v1", kind: "List", metadata: {}, items: [] }));
      } else {
        res.statusCode = 404;
        res.end(JSON.stringify({ kind: "Status", code: 404 }));
      }
    },
  );
  await new Promise<void>((r) => server?.listen(0, "127.0.0.1", r));
  return (server.address() as AddressInfo).port;
}

const client = (endpoint: string) => installerKubeClient({ clusterArn: ARN, endpoint, caBase64: CA, credentials });

describe("the installer's client on EKS's own endpoint", () => {
  it("takes the fixture's uppercase-hex endpoint without KUBE_BAD_ENDPOINT", () => {
    expect(CLUSTER_ENDPOINT).toMatch(/^https:\/\/[0-9A-F]{32}\./);
    expect(() => client(CLUSTER_ENDPOINT)).not.toThrow();
  });

  it("reads the install's pods (R11, R13) with the endpoint as DescribeCluster returns it", async () => {
    const seen: string[] = [];
    const endpoint = `https://LOCALHOST:${await cluster(seen)}`;
    const ctx = {
      aws: {
        call: async () => ({ cluster: { arn: ARN, endpoint, certificateAuthority: { data: CA } } }),
      },
    } as unknown as InstallContext;
    const deps = {
      settings: { clusterName: "demo" },
      // The same reader chain as the workloads row: judgeWorkloads over kubeWorkloads on this client.
      workloads: async (c: { arn: string; endpoint: string; caBase64: string }) =>
        judgeWorkloads(kubeWorkloads(client(c.endpoint))),
    } as unknown as RowDeps;
    const read = await readWorkloads(deps.workloads as NonNullable<RowDeps["workloads"]>, deps, ctx);
    expect(read).toMatchObject({ read: true, lane: "absent", scan: "none" });
    expect(seen.length).toBeGreaterThan(0);
    expect(seen.every((s) => s.endsWith(" eks-token"))).toBe(true);
  });

  it("reads the served APIs (A00, R9) with the endpoint as DescribeCluster returns it", async () => {
    const seen: string[] = [];
    const endpoint = `https://LOCALHOST:${await cluster(seen)}`;
    expect(await readServedApis(client(endpoint))).toEqual({
      "external-secrets": false,
      "load-balancer-controller": false,
    });
    expect(seen.length).toBe(2);
  });

  it("carries setupCredentialSource expiration so kube-apply and uninstall-entry never reuse a token past expiry minus skew", async () => {
    const tokens: string[] = [];
    server = createServer(
      { cert: readFileSync(join(TLS, "localhost.pem")), key: readFileSync(join(TLS, "localhost.key.pem")) },
      (req, res) => {
        tokens.push(req.headers.authorization ?? "");
        res.setHeader("content-type", "application/json");
        const path = req.url?.split("?")[0];
        if (path === "/api/v1/namespaces/wardensec") {
          res.end(
            JSON.stringify({
              apiVersion: "v1",
              kind: "Namespace",
              metadata: {
                name: "wardensec",
                uid: "00000000-0000-4000-8000-000000000001",
                resourceVersion: "1",
                labels: { "app.kubernetes.io/part-of": "wardensec", "wardensec.ai/install-id": "abcd2345" },
              },
            }),
          );
          return;
        }
        if (path === "/apis") {
          res.end(
            JSON.stringify({
              groups: [
                { name: "apps", versions: [{ groupVersion: "apps/v1", version: "v1" }] },
                { name: "batch", versions: [{ groupVersion: "batch/v1", version: "v1" }] },
              ],
            }),
          );
          return;
        }
        if (path === "/api/v1") {
          res.end(JSON.stringify({ resources: [] }));
          return;
        }
        if (path === "/apis/apps/v1") {
          res.end(JSON.stringify({ resources: [{ name: "deployments", namespaced: true, verbs: ["list"] }] }));
          return;
        }
        if (path === "/apis/batch/v1") {
          res.end(JSON.stringify({ resources: [{ name: "cronjobs", namespaced: true, verbs: ["list"] }] }));
          return;
        }
        res.end(
          JSON.stringify({ apiVersion: "meta.k8s.io/v1", kind: "PartialObjectMetadataList", metadata: {}, items: [] }),
        );
      },
    );
    await new Promise<void>((r) => server?.listen(0, "127.0.0.1", r));
    const endpoint = `https://LOCALHOST:${(server.address() as AddressInfo).port}`;

    const expiringLoader = () => {
      let providerCalls = 0;
      const base = sdkLoader({
        "eks:DescribeCluster": () => ({
          cluster: { arn: ARN, endpoint, certificateAuthority: { data: CA } },
        }),
      });
      return {
        calls: () => providerCalls,
        loader: (pkg: string): Promise<unknown> => {
          if (pkg !== CREDENTIALS_PKG) return base.loader(pkg);
          return Promise.resolve({
            fromNodeProviderChain: () => () => {
              providerCalls += 1;
              return Promise.resolve({
                accessKeyId: `ASIAEXAMPLE0000000${providerCalls}`,
                secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                sessionToken: `session-${providerCalls}`,
                expiration: new Date(
                  Date.now() + (providerCalls === 1 ? Math.floor(TOKEN_EXPIRY_SKEW_MS / 2) : 60 * 60_000),
                ),
              });
            },
          });
        },
      };
    };

    // Direct setupCredentialSource check: expiration is carried onto Credentials.
    const direct = expiringLoader();
    const resolved = await setupCredentialSource(direct.loader)();
    expect(resolved.expiration).toBeInstanceOf(Date);

    // Through kube-apply (installerKubeClient and administratorKubeDeleter): a session expiring within 60s gets a fresh
    // token on the next call rather than unknown-expiry reuse, then reuses the refreshed session's token.
    const apply = expiringLoader();
    const kube = installerKubeClient({
      clusterArn: ARN,
      endpoint,
      caBase64: CA,
      credentials: setupCredentialSource(apply.loader),
    });
    const nsRef = { apiVersion: "v1", kind: "Namespace", namespace: null, name: "wardensec" } as const;
    await kube.get(nsRef);
    await kube.get(nsRef);
    await kube.get(nsRef);
    expect(apply.calls()).toBe(2);
    expect(tokens[0]).toMatch(/^Bearer k8s-aws-v1\./);
    expect(tokens[1]).not.toBe(tokens[0]);
    expect(tokens[2]).toBe(tokens[1]);

    tokens.length = 0;
    const deleter = expiringLoader();
    const kubeDeleter = administratorKubeDeleter({
      clusterArn: ARN,
      endpoint,
      caBase64: CA,
      credentials: setupCredentialSource(deleter.loader),
    });
    await kubeDeleter.get(nsRef);
    await kubeDeleter.get(nsRef);
    expect(deleter.calls()).toBe(2);
    expect(tokens[1]).not.toBe(tokens[0]);

    // Through uninstall-entry (verifyFrozenCluster over uninstallCredentials -> setupCredentialSource):
    tokens.length = 0;
    const uninstall = expiringLoader();
    const deps = stoppedDepsOf(
      {
        region: "eu-west-1",
        account: "111122223333",
        partition: "aws",
        loader: uninstall.loader,
        sleep: () => Promise.resolve(),
        ask: async () => "stop",
        print: () => undefined,
      } as unknown as UninstallEntryDeps,
      null,
    );
    await deps.verifyFrozenCluster?.(
      "demo",
      { partition: "aws", region: "eu-west-1", account: "111122223333", install: "abcd2345" },
      { deadline: Date.now() + 60_000 },
    );
    expect(uninstall.calls()).toBe(2);
    expect(tokens.length).toBeGreaterThanOrEqual(3);
    expect(tokens[1]).not.toBe(tokens[0]);
    expect(tokens.slice(1).every((t) => t === tokens[1])).toBe(true);
  });
});

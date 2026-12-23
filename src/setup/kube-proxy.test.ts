import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:https";
import { type AddressInfo, type Server as TcpServer, connect as tcpConnect, createServer as tcpServer } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { kubeWorkloads } from "../install/kube/workloads.js";
import { installerKubeClient } from "./kube-apply.js";

// R11's pod read is setup's own kube client, which takes its proxy from setup's process
// environment, the one the launcher hands the container. Behind a CONNECT proxy it tunnels, with the cluster CA the only
// root; the AWS calls beside it are unchanged.

const TLS = join(fileURLToPath(new URL(".", import.meta.url)), "../awslite/__fixtures__/tls");
const CA = Buffer.from(readFileSync(join(TLS, "ca.pem"))).toString("base64");
const credentials = async () => ({ accessKeyId: "AKIDEXAMPLE", secretAccessKey: "secret", sessionToken: "token" });

let server: Server | undefined;
let proxy: TcpServer | undefined;
afterEach(() => {
  vi.unstubAllEnvs();
  server?.close();
  proxy?.close();
});

async function cluster(paths: string[]): Promise<number> {
  server = createServer(
    { cert: readFileSync(join(TLS, "localhost.pem")), key: readFileSync(join(TLS, "localhost.key.pem")) },
    (req, res) => {
      paths.push(req.url ?? "");
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ apiVersion: "v1", kind: "List", metadata: {}, items: [] }));
    },
  );
  await new Promise<void>((r) => server?.listen(0, "127.0.0.1", r));
  return (server.address() as AddressInfo).port;
}

async function connectProxy(lines: string[]): Promise<string> {
  proxy = tcpServer((s) => {
    s.on("error", () => undefined);
    s.once("data", (d) => {
      const head = d.toString("latin1");
      lines.push(head.split("\r\n")[0] ?? "");
      const m = /^CONNECT [^:]+:(\d+) /.exec(head);
      if (m === null) return void s.end("HTTP/1.1 400 Bad Request\r\n\r\n");
      const up = tcpConnect(Number(m[1]), "127.0.0.1", () => {
        s.write("HTTP/1.1 200 Connection established\r\n\r\n");
        s.pipe(up).pipe(s);
      });
      up.on("error", () => s.destroy());
    });
  });
  await new Promise<void>((r) => proxy?.listen(0, "127.0.0.1", r));
  return `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`;
}

describe("setup's pod read behind the proxy the launcher hands it", () => {
  it("reads the install's workloads through a CONNECT tunnel named by the process environment", async () => {
    const lines: string[] = [];
    const paths: string[] = [];
    const url = await connectProxy(lines);
    const port = await cluster(paths);
    // As the container has them: this proxy alone, and nothing this machine's own shell set.
    vi.stubEnv("HTTPS_PROXY", url);
    for (const k of ["https_proxy", "NO_PROXY", "no_proxy"]) vi.stubEnv(k, undefined);
    const client = installerKubeClient({
      clusterArn: "arn:aws:eks:us-east-1:123456789012:cluster/demo",
      endpoint: `https://localhost:${port}`,
      caBase64: CA,
      credentials,
    });
    const read = await kubeWorkloads(client).objects("wardensec");
    expect(read).toMatchObject({ deployments: [], jobs: [], pods: [] });
    expect(paths.length).toBeGreaterThan(0);
    expect(new Set(lines)).toEqual(new Set([`CONNECT localhost:${port} HTTP/1.1`]));
  });
});

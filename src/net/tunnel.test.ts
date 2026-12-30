import { createServer, type Server, type Socket } from "node:net";
import { GetPublicAccessBlockCommand, S3ControlClient } from "@aws-sdk/client-s3-control";
import { afterEach, describe, expect, it } from "vitest";
import { createAgents, createRequestHandler, request } from "./http.js";

// A CONNECT the egress proxy denies must not be able to hang a collector past its step deadline.
// Squid answers a blocked CONNECT with a 403 whose headers and body arrive in
// separate writes and whose socket stays open; https-proxy-agent replays what it buffered onto a fake socket for
// the HTTP parser, so the SDK waits on a body that never ends, no socket timeout applies and the abort reaches
// nothing. Every variant below is a shape squid produces; each must settle inside the connection timeout.

const CREDS = { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" };
const DENIAL_BODY = `<html><body>${"x".repeat(3000)}</body></html>`;
const CONNECT_TIMEOUT_MS = 100;
const SETTLE_BUDGET_MS = 1_000;

type Variant =
  | "deny-close" // headers + body, then FIN
  | "deny-open" // headers + body in one write, socket left open
  | "deny-split-open" // headers, then the body 20 ms later, socket left open (what squid does)
  | "deny-truncated-close" // Content-Length promises more than the body carries
  | "half-open" // the proxy accepts the connection and never answers
  | "tunnel-silent"; // the tunnel opens and nothing answers the TLS handshake

const servers: Server[] = [];
const sockets: Socket[] = [];

afterEach(async () => {
  for (const s of sockets.splice(0)) s.destroy();
  await Promise.all(servers.splice(0).map((s) => new Promise<void>((r) => s.close(() => r()))));
});

function fakeProxy(variant: Variant): Promise<string> {
  const server = createServer((socket: Socket) => {
    sockets.push(socket);
    let buf = "";
    socket.on("data", (c: Buffer) => {
      buf += c.toString("latin1");
      if (!buf.includes("\r\n\r\n")) return;
      if (variant === "half-open") return;
      if (variant === "tunnel-silent") {
        socket.write("HTTP/1.1 200 Connection established\r\n\r\n");
        buf = "";
        return;
      }
      const head =
        "HTTP/1.1 403 Forbidden\r\nServer: squid/6.10\r\nX-Squid-Error: ERR_ACCESS_DENIED 0\r\n" +
        `Content-Type: text/html\r\nContent-Length: ${DENIAL_BODY.length}\r\n\r\n`;
      if (variant === "deny-close") socket.end(head + DENIAL_BODY);
      else if (variant === "deny-open") socket.write(head + DENIAL_BODY);
      else if (variant === "deny-split-open") {
        socket.write(head);
        setTimeout(() => socket.write(DENIAL_BODY), 20);
      } else socket.end(head + DENIAL_BODY.slice(0, 100));
    });
    socket.on("error", () => undefined);
  });
  servers.push(server);
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const a = server.address();
      resolve(`http://127.0.0.1:${typeof a === "object" && a !== null ? a.port : 0}`);
    });
  });
}

interface Attempt {
  settled: boolean;
  ms: number;
  error?: Error & { code?: string; status?: number; $metadata?: { httpStatusCode?: number } };
}

// One S3 Control read through the routing handler, exactly as the s3 collector makes it.
async function readThroughProxy(proxy: string, signal?: AbortSignal): Promise<Attempt> {
  const handler = createRequestHandler(
    { HTTPS_PROXY: proxy, NO_PROXY: "127.0.0.1" },
    { connectionTimeoutMs: CONNECT_TIMEOUT_MS, requestTimeoutMs: 200 },
  );
  const client = new S3ControlClient({
    region: "us-west-1",
    credentials: CREDS,
    requestHandler: handler,
    maxAttempts: 1,
  });
  const started = Date.now();
  const send = client.send(new GetPublicAccessBlockCommand({ AccountId: "123456789012" }), {
    ...(signal === undefined ? {} : { abortSignal: signal }),
  });
  try {
    const outcome = await Promise.race([
      send.then(
        () => ({ settled: true, error: undefined }),
        (error: Attempt["error"]) => ({ settled: true, error }),
      ),
      new Promise<{ settled: false; error: undefined }>((r) =>
        setTimeout(() => r({ settled: false, error: undefined }), SETTLE_BUDGET_MS),
      ),
    ]);
    return { ...outcome, ms: Date.now() - started };
  } finally {
    handler.destroy();
    client.destroy();
  }
}

describe("proxy tunnel failures are bounded", () => {
  for (const variant of [
    "deny-close",
    "deny-open",
    "deny-split-open",
    "deny-truncated-close",
  ] as const satisfies readonly Variant[]) {
    it(`a denied CONNECT (${variant}) fails as ProxyDenied, not as an AWS 403`, async () => {
      const r = await readThroughProxy(await fakeProxy(variant));
      expect(r.settled).toBe(true);
      expect(r.ms).toBeLessThan(SETTLE_BUDGET_MS);
      const e = r.error;
      expect(e).toBeDefined();
      // The proxy's answer, named as such: a policy decision the SDK must not retry and must not read as the
      // target service's own 403 (that would land as AccessDenied against AWS in the receipt).
      expect(`${e?.name}${e?.message}`).toContain("ProxyDenied");
      expect(e?.$metadata?.httpStatusCode).toBeUndefined();
      // Not one byte of the proxy's HTML error page reaches the caller.
      expect(e?.message ?? "").not.toContain("<html>");
    });
  }

  it("a proxy that never answers fails at the connection timeout", async () => {
    const r = await readThroughProxy(await fakeProxy("half-open"));
    expect(r.settled).toBe(true);
    expect(r.ms).toBeLessThan(SETTLE_BUDGET_MS);
    // Whichever clock wins — the handler's connection timeout or the tunnel's own — the wait ends. Both are
    // bounded failures the collector turns into a receipt; the defect was that neither fired.
    expect(`${r.error?.name}${r.error?.message}`).toMatch(/TunnelFailed|did not establish a connection/);
  });

  it("a TLS handshake that stalls behind the tunnel fails at the connection timeout", async () => {
    const agents = createAgents({ HTTPS_PROXY: await fakeProxy("tunnel-silent") }, { connectTimeoutMs: 100 });
    const started = Date.now();
    const e = await request(
      "https://sts.us-east-1.amazonaws.com/",
      { agents, timeoutMs: 3_000 },
      {
        HTTPS_PROXY: "http://127.0.0.1",
      },
    ).catch((error: unknown) => error);
    expect(e).toMatchObject({ code: "Network", cause: { name: "TunnelFailed" } });
    expect(Date.now() - started).toBeLessThan(SETTLE_BUDGET_MS);
  });

  it("an abort tears down a tunnel that is still waiting for the proxy", async () => {
    const controller = new AbortController();
    const proxy = await fakeProxy("half-open");
    setTimeout(() => controller.abort(), 10);
    const r = await readThroughProxy(proxy, controller.signal);
    expect(r.settled).toBe(true);
    // Sooner than the connection timeout would have ended it: the signal, not the clock, closed this one.
    expect(r.ms).toBeLessThan(CONNECT_TIMEOUT_MS);
  });
});

import { readFileSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer, type Server as HttpServer } from "node:http";
import { connect, type Socket } from "node:net";
import { dirname, join } from "node:path";
import {
  createServer as createTlsServer,
  getCACertificates,
  setDefaultCACertificates,
  type TLSSocket,
  type Server as TlsServer,
} from "node:tls";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { ProxyRefusedError } from "../awslite/http.js";
import { SigningError } from "../awslite/sigv4.js";
import { decideAuthority, SignOutcomes, type Unreached } from "../console/authority/decide.js";
import { type EgressConfig, formatEgressConfig, parseEgressConfig } from "../egress/config.js";
import { createEgressProxy, type EgressProxy } from "../egress/proxy.js";
import { type LogTarget, obsLog } from "../obs/log.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { notaryInvoker } from "./authority.js";

// The console's notary invoke as the pod makes it, through the product's OWN egress proxy (src/egress, the
// `warden egress` code: its CONNECT reply, its allowlist and its refusal codes), not a hand-rolled CONNECT peer. The
// egress is addressed by a DNS name with the port as a URL string, under the chart's NO_PROXY; credentials come from a
// Pod Identity-shaped container endpoint through the SDK's own chain; the record is a genesis-sized 35 KB body and a
// 1 KB one; Lambda is a local TLS peer holding the endpoint's name (a test CA), answering as the notary does. The
// egress resolves the Lambda name to a public address and its dial lands on the peer, so the allowlist and the
// address rule are the code under test.

const TLS_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "awslite", "__fixtures__", "tls");
const pem = (name: string): string => readFileSync(join(TLS_DIR, name), "utf8");
const LAMBDA = "lambda.us-east-1.amazonaws.com";
const CHART_NO_PROXY = "169.254.170.23,.svc,.cluster.local";
const HASH = "ab".repeat(32);
const quiet = { warn: () => undefined, info: () => undefined, debug: () => undefined, error: () => undefined } as never;

function egressLog(lines: { event: string; fields: Record<string, unknown> }[]) {
  const target = (): LogTarget => {
    const at = () => (obj: object, msg: string) => lines.push({ event: msg, fields: obj as Record<string, unknown> });
    return { debug: at(), info: at(), warn: at(), error: at(), fatal: at(), child: () => target() };
  };
  return obsLog(target());
}

function egressConfig(hosts: readonly string[]): EgressConfig {
  const p = parseEgressConfig(
    formatEgressConfig([
      { host: "sts.us-east-1.amazonaws.com", class: "sts" },
      ...hosts.map((host) => ({ host, class: "regional_api" as const })),
    ]),
  );
  if (!p.ok) throw new Error(p.reason);
  return p.config;
}

// A genesis-shaped record of `n` characters: canonical JSON with escapes, so the serialised body grows past `n`.
function recordOf(n: number): string {
  const head = '{"body_c14n":"{\\"kind\\":\\"genesis\\",\\"pad\\":\\"';
  const tail = '\\"}","sig":{"alg":-7},"v":2}';
  return head + "x".repeat(Math.max(0, n - head.length - tail.length)) + tail;
}

const KEYS = [
  "HTTPS_PROXY",
  "https_proxy",
  "HTTP_PROXY",
  "http_proxy",
  "NO_PROXY",
  "no_proxy",
  "AWS_REGION",
  "AWS_CONTAINER_CREDENTIALS_FULL_URI",
  "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
  "AWS_ACCESS_KEY_ID",
  "AWS_SECRET_ACCESS_KEY",
  "AWS_SESSION_TOKEN",
  "AWS_PROFILE",
];
const saved: Record<string, string | undefined> = {};
let savedCas: string[] = [];
let peer: TlsServer;
let creds: HttpServer;
let tokenLength = 1400;
const bodies: number[] = [];
const sockets = new Set<Socket>();
const proxies: EgressProxy[] = [];
const egressLines: { event: string; fields: Record<string, unknown> }[] = [];

async function startEgress(hosts: readonly string[]): Promise<void> {
  const peerPort = (peer.address() as { port: number }).port;
  const egress = createEgressProxy({
    config: egressConfig(hosts),
    log: egressLog(egressLines),
    resolve: async () => ["93.184.216.34"],
    dial: () => {
      const s = connect(peerPort, "127.0.0.1");
      sockets.add(s);
      return s;
    },
  });
  proxies.push(egress);
  await new Promise<void>((r) => egress.server.listen(0, "127.0.0.1", () => r()));
  process.env.HTTPS_PROXY = `http://localhost:${String((egress.server.address() as { port: number }).port)}`;
}

beforeAll(async () => {
  for (const k of KEYS) saved[k] = process.env[k];
  for (const k of KEYS) delete process.env[k];
  savedCas = getCACertificates("default");
  setDefaultCACertificates([...savedCas, pem("lambda.pem")]);
  peer = createTlsServer({ key: pem("lambda.key.pem"), cert: pem("lambda.pem") });
  peer.on("tlsClientError", () => undefined);
  peer.on("secureConnection", (sock: TLSSocket) => {
    sockets.add(sock);
    sock.on("error", () => undefined);
    let buf = Buffer.alloc(0);
    sock.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      const end = buf.indexOf("\r\n\r\n");
      if (end < 0) return;
      const len = Number(/\r\ncontent-length: *(\d+)/i.exec(buf.subarray(0, end).toString("latin1"))?.[1] ?? "0");
      if (buf.length < end + 4 + len) return;
      bodies.push(len);
      buf = Buffer.alloc(0);
      const body = JSON.stringify({ status: 200, outcome: "landed", seq: 0, record_hash: HASH });
      sock.write(
        `HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nx-amzn-RequestId: 11111111-2222-3333-4444-555555555555\r\ncontent-length: ${String(body.length)}\r\n\r\n${body}`,
      );
    });
  });
  await new Promise<void>((r) => peer.listen(0, "127.0.0.1", () => r()));
  creds = createHttpServer((_req, res) => {
    res.setHeader("content-type", "application/json");
    res.end(
      JSON.stringify({
        AccessKeyId: "ASIAEXAMPLEEXAMPLE00",
        SecretAccessKey: "secretsecretsecretsecretsecretsecret0000",
        Token: "T".repeat(tokenLength),
        AccountId: "000000000000",
        Expiration: new Date(Date.now() + 3600_000).toISOString(),
      }),
    );
  });
  await new Promise<void>((r) => creds.listen(0, "127.0.0.1", () => r()));
  const dir = makeTempDir("f96-egress-");
  writeFileSync(join(dir, "token"), "eyJpodidentitytoken");
  process.env.NO_PROXY = CHART_NO_PROXY;
  process.env.AWS_REGION = "us-east-1";
  process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI = `http://127.0.0.1:${String((creds.address() as { port: number }).port)}/v1/credentials`;
  process.env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE = join(dir, "token");
});

afterAll(async () => {
  setDefaultCACertificates(savedCas);
  for (const s of sockets) s.destroy();
  await Promise.all(proxies.map((p) => p.close(0)));
  await new Promise((r) => peer.close(() => r(null)));
  await new Promise((r) => creds.close(() => r(null)));
  for (const k of KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
});

beforeEach(() => {
  tokenLength = 1400;
  egressLines.length = 0;
});

async function decide(size: number): Promise<{ answer: unknown; u: Unreached[] }> {
  const u: Unreached[] = [];
  const answer = await decideAuthority(recordOf(size), { kindClass: "special" } as never, {
    invoke: async (payload) => (await notaryInvoker(process.env, quiet))(payload),
    outcomes: new SignOutcomes(),
    unreached: (x) => u.push(x),
  });
  return { answer, u };
}

describe("the notary invoke through the product's own egress proxy", () => {
  describe("with Lambda on the egress allowlist", () => {
    beforeAll(() => startEgress([LAMBDA]));

    for (const size of [1024, 35_119]) {
      it(`a ${String(size)}-character record lands through the tunnel, from the decide route down`, async () => {
        const { answer, u } = await decide(size);
        expect(u).toEqual([]);
        expect(answer).toEqual({ outcome: "landed", seq: 0, record_hash: HASH });
        expect(bodies.at(-1)).toBeGreaterThan(size);
        expect(egressLines.filter((l) => l.event === "egress.refused")).toEqual([]);
      });
    }

    // A Pod Identity session token is longer than an STS one and AWS documents no maximum. The signer and the transport
    // carry up to 32 KiB; past that the signer refuses before a byte leaves (host null, other, not reached).
    it("a 20 KB session token signs and the record lands through the tunnel", async () => {
      tokenLength = 20_000;
      const { answer, u } = await decide(35_119);
      expect(u).toEqual([]);
      expect(answer).toEqual({ outcome: "landed", seq: 0, record_hash: HASH });
    });

    it("a session token past 32 KiB is a SigningError before a byte leaves: host null, other, not reached", async () => {
      tokenLength = 40_000;
      const before = bodies.length;
      const { answer, u } = await decide(35_119);
      expect(bodies.length).toBe(before);
      expect(answer).toMatchObject({ outcome: "refused", reason: "unavailable", reach: "not_reached" });
      expect(u).toHaveLength(1);
      expect(u[0]).toMatchObject({ host: null, errorClass: "other", failure: null, errorName: "SigningError" });
      await expect(
        notaryInvoker(process.env, quiet).then((inv) => inv({ op: "submit", record: "R" })),
      ).rejects.toBeInstanceOf(SigningError);
    });
  });

  describe("with Lambda refused by the egress allowlist", () => {
    beforeAll(() => startEgress([]));

    for (const size of [1024, 35_119]) {
      it(`a ${String(size)}-character record is a ProxyRefusedError naming the host and the code`, async () => {
        const { answer, u } = await decide(size);
        expect(answer).toMatchObject({ outcome: "refused", reason: "unavailable", reach: "not_reached" });
        expect(u[0]).toMatchObject({ host: LAMBDA, errorClass: "ProxyRefusedError", proxyStatus: 403 });
        // The proxy says its refusals once a window; flush it to read this one.
        for (const p of proxies) p.flushRefusals();
        expect(egressLines.some((l) => l.event === "egress.refused" && l.fields.code === "EGRESS_HOST_REFUSED")).toBe(
          true,
        );
        await expect(
          notaryInvoker(process.env, quiet).then((inv) => inv({ op: "submit", record: recordOf(size) })),
        ).rejects.toBeInstanceOf(ProxyRefusedError);
      });
    }
  });
});

import { readFileSync, writeFileSync } from "node:fs";
import { createServer as createHttpServer, type Server as HttpServer } from "node:http";
import { connect, createServer, type Server, type Socket } from "node:net";
import { dirname, join } from "node:path";
import {
  createServer as createTlsServer,
  getCACertificates,
  setDefaultCACertificates,
  type TLSSocket,
  type Server as TlsServer,
} from "node:tls";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { AwsError, TransportError } from "../awslite/http.js";
import { decideAuthority, SignOutcomes, type Unreached } from "../console/authority/decide.js";
import { WardenError } from "../model/errors.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { notaryInvoker } from "./authority.js";

const TLS_DIR = join(dirname(fileURLToPath(import.meta.url)), "..", "awslite", "__fixtures__", "tls");
const pem = (name: string): string => readFileSync(join(TLS_DIR, name), "utf8");

// the console's notary invoke, as the pod makes it: the egress proxy named by a DNS name with the port as a URL
// string, the chart's NO_PROXY, credentials from a Pod Identity-shaped container endpoint, Lambda through the tunnel.
const NO_PROXY =
  "169.254.170.23,172.20.0.1,access-analyzer.us-east-1.amazonaws.com,cloudtrail.us-east-1.amazonaws.com,ec2.us-east-1.amazonaws.com,eks.us-east-1.amazonaws.com,events.us-east-1.amazonaws.com,guardduty.us-east-1.amazonaws.com,kms.us-east-1.amazonaws.com,logs.us-east-1.amazonaws.com,monitoring.us-east-1.amazonaws.com,rds.us-east-1.amazonaws.com,secretsmanager.us-east-1.amazonaws.com,sns.us-east-1.amazonaws.com,sts.us-east-1.amazonaws.com,s3.us-east-1.amazonaws.com,.s3.us-east-1.amazonaws.com";

const heads: string[] = [];
let proxy: Server;
let creds: HttpServer;
const saved: Record<string, string | undefined> = {};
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

beforeAll(async () => {
  for (const k of KEYS) saved[k] = process.env[k];
  for (const k of KEYS) delete process.env[k];
  proxy = createServer((s: Socket) => {
    s.on("error", () => undefined);
    s.once("data", (d) => {
      heads.push(d.toString("latin1"));
      // A tunnel that opens and then ends: the request reached the proxy; what follows is a transport failure.
      s.write("HTTP/1.1 200 Connection established\r\n\r\n");
      setTimeout(() => s.destroy(), 10);
    });
  });
  await new Promise<void>((r) => proxy.listen(0, "127.0.0.1", () => r()));
  creds = createHttpServer((_req, res) => {
    res.setHeader("content-type", "application/json");
    res.end(
      JSON.stringify({
        AccessKeyId: "ASIAEXAMPLEEXAMPLE00",
        SecretAccessKey: "secretsecretsecretsecretsecretsecret0000",
        Token: "T".repeat(1400),
        AccountId: "000000000000",
        Expiration: new Date(Date.now() + 3600_000).toISOString(),
      }),
    );
  });
  await new Promise<void>((r) => creds.listen(0, "127.0.0.1", () => r()));
  const dir = makeTempDir("f96-");
  writeFileSync(join(dir, "token"), "eyJpodidentitytoken");
  const port = (proxy.address() as { port: number }).port;
  process.env.HTTPS_PROXY = `http://localhost:${String(port)}`;
  process.env.NO_PROXY = NO_PROXY;
  process.env.AWS_REGION = "us-east-1";
  process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI = `http://127.0.0.1:${String((creds.address() as { port: number }).port)}/v1/credentials`;
  process.env.AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE = join(dir, "token");
});

afterAll(async () => {
  for (const k of KEYS) {
    if (saved[k] === undefined) delete process.env[k];
    else process.env[k] = saved[k];
  }
  await new Promise((r) => proxy.close(() => r(null)));
  await new Promise((r) => creds.close(() => r(null)));
});

describe("notaryInvoker through a DNS-named egress proxy", () => {
  it("reaches the proxy with a CONNECT to Lambda, and a failure after it is a TransportError with the host", async () => {
    const log = { warn: () => undefined, info: () => undefined, debug: () => undefined, error: () => undefined };
    let thrown: unknown;
    const started = Date.now();
    try {
      const invoke = await notaryInvoker(process.env, log as never);
      await invoke({ op: "submit", record: "R" });
    } catch (e) {
      thrown = e;
    }
    const ms = Date.now() - started;
    // biome-ignore lint/suspicious/noConsole: the reproduction prints what was thrown
    console.log(
      "F96",
      ms,
      "ms",
      (thrown as Error)?.constructor?.name,
      (thrown as Error)?.message,
      (thrown as Error)?.stack,
    );
    expect(heads[0]?.startsWith("CONNECT lambda.us-east-1.amazonaws.com:443 HTTP/1.1")).toBe(true);
    expect(thrown).toBeInstanceOf(TransportError);
    expect((thrown as TransportError).host).toBe("lambda.us-east-1.amazonaws.com");
  });
});

// The same call with a real tunnel: a CONNECT proxy that pipes to a TLS peer which holds the Lambda endpoint's name,
// so TLS through the tunnel, the signed request, Lambda's reply and the AwsError path all run, from the decide route
// down (the log fields and the page's reach).
describe("notaryInvoker through a working tunnel to a Lambda-shaped peer", () => {
  let tunnel: Server;
  let peer: TlsServer;
  let peerPort = 0;
  let savedCas: string[] = [];
  const seen: string[] = [];
  const open = new Set<Socket>();
  let reply = { status: 200, type: "", body: "{}" };
  const unreachedLog = { warn: () => undefined, info: () => undefined, debug: () => undefined, error: () => undefined };

  beforeAll(async () => {
    savedCas = getCACertificates("default");
    setDefaultCACertificates([...savedCas, pem("lambda.pem")]);
    peer = createTlsServer({ key: pem("lambda.key.pem"), cert: pem("lambda.pem") });
    peer.on("tlsClientError", () => undefined);
    peer.on("secureConnection", (sock: TLSSocket) => {
      open.add(sock);
      sock.on("close", () => open.delete(sock));
      sock.on("error", () => undefined);
      let buf = Buffer.alloc(0);
      sock.on("data", (d: Buffer) => {
        buf = Buffer.concat([buf, d]);
        const end = buf.indexOf("\r\n\r\n");
        if (end < 0) return;
        const head = buf.subarray(0, end).toString("latin1");
        const len = Number(/\r\ncontent-length: *(\d+)/i.exec(head)?.[1] ?? "0");
        if (buf.length < end + 4 + len) return;
        seen.push(head);
        buf = Buffer.alloc(0);
        const body = Buffer.from(reply.body);
        sock.write(
          `HTTP/1.1 ${String(reply.status)} X\r\ncontent-type: application/json\r\n${
            reply.type === "" ? "" : `x-amzn-ErrorType: ${reply.type}\r\n`
          }x-amzn-RequestId: 11111111-2222-3333-4444-555555555555\r\ncontent-length: ${String(body.length)}\r\n\r\n`,
        );
        sock.write(body);
      });
    });
    await new Promise<void>((r) => peer.listen(0, "127.0.0.1", () => r()));
    peerPort = (peer.address() as { port: number }).port;
    tunnel = createServer((c: Socket) => {
      open.add(c);
      c.on("close", () => open.delete(c));
      c.on("error", () => undefined);
      c.once("data", () => {
        const up = connect(peerPort, "127.0.0.1");
        open.add(up);
        up.on("close", () => open.delete(up));
        up.on("error", () => c.destroy());
        up.once("connect", () => {
          c.write("HTTP/1.1 200 Connection established\r\n\r\n");
          c.pipe(up);
          up.pipe(c);
        });
      });
    });
    await new Promise<void>((r) => tunnel.listen(0, "127.0.0.1", () => r()));
    process.env.HTTPS_PROXY = `http://localhost:${String((tunnel.address() as { port: number }).port)}`;
  });

  afterAll(async () => {
    setDefaultCACertificates(savedCas);
    for (const s of open) s.destroy();
    await new Promise((r) => tunnel.close(() => r(null)));
    await new Promise((r) => peer.close(() => r(null)));
  });

  async function decideWith(): Promise<{ answer: Awaited<ReturnType<typeof decideAuthority>>; u: Unreached }> {
    const seenU: Unreached[] = [];
    const answer = await decideAuthority("{}", { kindClass: "special" } as never, {
      invoke: await notaryInvoker(process.env, unreachedLog as never),
      outcomes: new SignOutcomes(),
      unreached: (u) => seenU.push(u),
    });
    expect(seenU).toHaveLength(1);
    return { answer, u: seenU[0] as Unreached };
  }

  it("403 AccessDeniedException is an AwsError denied: not reached, with kind, status, code and request id", async () => {
    reply = { status: 403, type: "AccessDeniedException", body: '{"Message":"not allowed"}' };
    const { answer, u } = await decideWith();
    expect(seen.at(-1)?.startsWith("POST /2015-03-31/functions/")).toBe(true);
    expect(answer).toMatchObject({ outcome: "refused", reason: "unavailable", reach: "not_reached" });
    expect(u).toMatchObject({
      errorClass: "other",
      errorName: "AwsError",
      awsKind: "denied",
      awsStatus: 403,
      awsCode: "AccessDeniedException",
      awsRequestId: "11111111-2222-3333-4444-555555555555",
    });
  });

  it("409 ResourceConflictException (a version still Pending) is an AwsError conflict and proves not reached", async () => {
    reply = { status: 409, type: "ResourceConflictException", body: '{"Message":"pending"}' };
    const { answer, u } = await decideWith();
    expect(answer).toMatchObject({ reach: "not_reached" });
    expect(u).toMatchObject({
      errorName: "AwsError",
      awsKind: "conflict",
      awsStatus: 409,
      awsCode: "ResourceConflictException",
    });
  });

  it("502 ResourceNotReadyException proves not reached; another 5xx stays no_answer", async () => {
    reply = { status: 502, type: "ResourceNotReadyException", body: "{}" };
    expect((await decideWith()).answer).toMatchObject({ reach: "not_reached" });
    reply = { status: 500, type: "ServiceException", body: "{}" };
    const { answer, u } = await decideWith();
    expect(answer).toMatchObject({ reach: "no_answer" });
    expect(u).toMatchObject({ awsKind: "server", awsStatus: 500 });
  });

  it("a credential failure carries the SDK's error as the cause and the line names its class from the closed list", async () => {
    const saved = process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI;
    // A port nothing listens on: the container credential fetch is refused.
    const dead = createServer();
    await new Promise<void>((r) => dead.listen(0, "127.0.0.1", () => r()));
    const deadPort = (dead.address() as { port: number }).port;
    await new Promise((r) => dead.close(() => r(null)));
    process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI = `http://127.0.0.1:${String(deadPort)}/v1/credentials`;
    try {
      let thrown: unknown;
      try {
        await notaryInvoker(process.env, unreachedLog as never);
      } catch (e) {
        thrown = e;
      }
      expect(thrown).toBeInstanceOf(WardenError);
      expect((thrown as WardenError).code).toBe("AWS_CREDENTIALS_MISSING");
      expect((thrown as WardenError).cause).toBeDefined();
      const seenU: Unreached[] = [];
      const answer = await decideAuthority("{}", { kindClass: "special" } as never, {
        invoke: () => Promise.reject(thrown),
        outcomes: new SignOutcomes(),
        unreached: (x) => seenU.push(x),
      });
      expect(answer).toMatchObject({ reach: "not_reached" });
      expect(seenU[0]).toMatchObject({ errorName: "WardenError", wardenCode: "AWS_CREDENTIALS_MISSING" });
      expect(["CredentialsProviderError", "ECONNREFUSED", "other"]).toContain(seenU[0]?.causeName);
    } finally {
      process.env.AWS_CONTAINER_CREDENTIALS_FULL_URI = saved;
    }
  }, 30_000);

  it("keeps AwsError in the thrown path of the invoker", async () => {
    reply = { status: 403, type: "AccessDeniedException", body: "{}" };
    const invoke = await notaryInvoker(process.env, unreachedLog as never);
    await expect(invoke({ op: "submit", record: "R" })).rejects.toBeInstanceOf(AwsError);
  });
});

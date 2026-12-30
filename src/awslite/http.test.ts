// biome-ignore lint/style/noRestrictedImports: test only. NODE_USE_ENV_PROXY and NODE_OPTIONS are read when Node starts, so a fresh Node process is the only way to hold the transport against them; nothing under src/ spawns at run time
import { spawn } from "node:child_process";
import { getEventListeners, once } from "node:events";
import { readFileSync } from "node:fs";
import { createServer as createHttpServer, type Server as HttpServer } from "node:http";
import type { AddressInfo, Socket } from "node:net";
import { createServer as createNetServer, type Server as NetServer, Socket as NetSocket } from "node:net";
import { dirname, join } from "node:path";
import { Readable } from "node:stream";
import {
  createServer as createTlsServer,
  getCACertificates,
  setDefaultCACertificates,
  type TLSSocket,
  type Server as TlsServer,
} from "node:tls";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import { shouldProxy } from "../net/http.js";
import { caseSeedOf, Rand } from "../testing/rng.js";
import {
  AwsError,
  checkHttpRequest,
  DEFAULT_DEADLINE_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  errorKind,
  type HttpRequest,
  headerObject,
  httpsTransport,
  KEEPALIVE_IDLE_MS,
  LIST_PAGE_MAX_RESPONSE_BYTES,
  MAX_DEADLINE_MS,
  MAX_RESPONSE_CEILING,
  negotiatedGroup,
  ProxyRefusedError,
  parseHttpDate,
  readBounded,
  safeErrorCode,
  safeRequestId,
  type Transport,
  TransportError,
} from "./http.js";
import { isRefusal } from "./svc/service.js";

// The one HTTPS exchange every awslite call makes, held to the bounds the Defend design set for its own client and that
// moved here with: a size cap on every response, one deadline over the whole exchange, no redirect,
// TLS always verified, the egress proxy from the environment honoured as the scanner honours it, and nothing a peer sends that reaches a message, a prototype or a
// format string.
//
// Two kinds of test. Property tests over the pure parts (body reading, header objects, HTTP dates, error codes and
// request checks) with seeded generators, so a failure names its seed. And exchanges with real local TLS peers that
// misbehave on purpose: they write raw HTTP bytes, so a truncated body, a slow drip, a header flood or a framing
// conflict is exactly what the transport sees. The test CA (tools/gen-awslite-tls-fixtures.sh) is added to this
// process's default trust store, so the production transport runs unchanged: there is no trust-root seam in it.

const HERE = dirname(fileURLToPath(import.meta.url));
const TLS_DIR = join(HERE, "__fixtures__", "tls");
const pem = (name: string): string => readFileSync(join(TLS_DIR, name), "utf8");

const SEED = 0x18_a5_1e;

async function rejection(p: Promise<unknown>): Promise<unknown> {
  try {
    await p;
  } catch (e) {
    return e;
  }
  throw new Error("expected a rejection");
}

async function failureOf(p: Promise<unknown>): Promise<string> {
  const e = await rejection(p);
  if (!(e instanceof TransportError)) throw new Error(`expected a TransportError, got ${String(e)}`);
  return e.failure;
}

function request(over: Partial<HttpRequest> = {}): HttpRequest {
  return {
    method: "GET",
    host: "localhost",
    path: "/",
    queryString: "",
    headers: {},
    body: Buffer.alloc(0),
    maxResponseBytes: 1024,
    deadlineMs: 2000,
    ...over,
  };
}

// A stream that yields the given chunks and records whether it was destroyed.
function chunks(parts: readonly Buffer[]): Readable {
  return Readable.from(parts, { objectMode: true });
}

describe("the caps the Defend client set", () => {
  it("are 1 MiB per response, 4 MiB per list page, and a deadline on every call", () => {
    expect(DEFAULT_MAX_RESPONSE_BYTES).toBe(1024 * 1024);
    expect(LIST_PAGE_MAX_RESPONSE_BYTES).toBe(4 * 1024 * 1024);
    expect(DEFAULT_DEADLINE_MS).toBeGreaterThan(0);
    expect(DEFAULT_DEADLINE_MS).toBeLessThanOrEqual(MAX_DEADLINE_MS);
    expect(MAX_RESPONSE_CEILING).toBeGreaterThanOrEqual(LIST_PAGE_MAX_RESPONSE_BYTES);
  });
});

describe("readBounded (property)", () => {
  it("returns the whole body when it fits, refuses it when it does not, and never holds more than the cap", async () => {
    for (let i = 0; i < 2000; i++) {
      const rand = new Rand(caseSeedOf(SEED, i));
      const cap = rand.int(1, 4096);
      const parts: Buffer[] = [];
      const n = rand.int(0, 12);
      for (let j = 0; j < n; j++) {
        const b = Buffer.alloc(rand.int(0, rand.chance(0.2) ? 2048 : 400));
        for (let k = 0; k < b.length; k++) b[k] = rand.int(0, 255);
        parts.push(b);
      }
      const whole = Buffer.concat(parts);
      const declareMode = rand.int(0, 3);
      // 0: no length; 1: the true length; 2: a length over the cap; 3: a malformed length.
      const declared =
        declareMode === 0
          ? undefined
          : declareMode === 1
            ? String(whole.length)
            : declareMode === 2
              ? String(cap + rand.int(1, 10_000))
              : rand.pick(["", "-1", "1e3", " 12", "0x10", "12345678901234567", "1.5"]);
      const stream = chunks(parts);
      const where = `case ${i} (seed ${caseSeedOf(SEED, i)})`;
      try {
        const got = await readBounded(stream, cap, declared);
        expect(declareMode === 0 || declareMode === 1, where).toBe(true);
        expect(whole.length <= cap, where).toBe(true);
        expect(got.equals(whole), where).toBe(true);
      } catch (e) {
        expect(e, where).toBeInstanceOf(TransportError);
        const f = (e as TransportError).failure;
        if (declareMode === 3) expect(f, where).toBe("network");
        else if (declareMode === 2) expect(f, where).toBe("too_large");
        else {
          expect(f, where).toBe("too_large");
          expect(whole.length > cap, where).toBe(true);
        }
        expect(stream.destroyed, where).toBe(true);
      }
    }
  });

  it("refuses a declared length over the cap before reading a byte", async () => {
    let pulled = 0;
    const stream = new Readable({
      read() {
        pulled++;
        this.push(Buffer.alloc(1));
        this.push(null);
      },
    });
    await expect(readBounded(stream, 10, "11")).rejects.toMatchObject({ failure: "too_large" });
    expect(pulled).toBe(0);
    expect(stream.destroyed).toBe(true);
  });
});

describe("headerObject (property)", () => {
  const HOSTILE = [
    "__proto__",
    "constructor",
    "prototype",
    "hasOwnProperty",
    "toString",
    "valueOf",
    "__defineGetter__",
  ];

  it("keeps every name a peer sends as plain data, lower-cased and joined, in a frozen object with no prototype", () => {
    for (let i = 0; i < 2000; i++) {
      const rand = new Rand(caseSeedOf(SEED + 1, i));
      const raw: string[] = [];
      const expected = new Map<string, string>();
      const n = rand.int(0, 16);
      for (let j = 0; j < n; j++) {
        const base = rand.chance(0.4) ? rand.pick(HOSTILE) : rand.pick(["x-amz-id", "etag", "date", "a", "b-c"]);
        const name = rand.chance(0.5) ? base.toUpperCase() : base;
        const value = rand.pick(["", "v", "1, 2", "{}", "%s%n", "x".repeat(rand.int(0, 40))]);
        raw.push(name, value);
        const lower = name.toLowerCase();
        const prior = expected.get(lower);
        expected.set(lower, prior === undefined ? value : `${prior}, ${value}`);
      }
      const h = headerObject(raw);
      expect(Object.getPrototypeOf(h)).toBeNull();
      expect(Object.isFrozen(h)).toBe(true);
      expect(Object.keys(h).sort()).toEqual([...expected.keys()].sort());
      for (const [k, v] of expected) expect(Object.getOwnPropertyDescriptor(h, k)?.value).toBe(v);
    }
    // Nothing leaked onto the shared prototype.
    expect(({} as Record<string, unknown>)["x-amz-id"]).toBeUndefined();
    expect(Object.getPrototypeOf({})).toBe(Object.prototype);
  });
});

describe("parseHttpDate (property)", () => {
  it("reads every IMF-fixdate back to the same second, and nothing else", () => {
    for (let i = 0; i < 5000; i++) {
      const rand = new Rand(caseSeedOf(SEED + 2, i));
      const ms = rand.int(0, Date.UTC(9999, 11, 31, 23, 59, 59) / 1000) * 1000;
      const d = new Date(ms);
      const text = d.toUTCString();
      if (d.getUTCFullYear() < 1000) continue; // toUTCString pads years below 1000 differently; AWS never sends them.
      expect(parseHttpDate(text)?.getTime(), text).toBe(ms);
      // Every other form AWS does not send, and every rolled-over day, is null.
      expect(parseHttpDate(d.toISOString())).toBeNull();
      expect(parseHttpDate(text.replace(" GMT", " UTC"))).toBeNull();
      expect(parseHttpDate(text.toLowerCase())).toBeNull();
      expect(parseHttpDate(` ${text}`)).toBeNull();
    }
    for (const rolled of [
      "Mon, 31 Apr 2026 00:00:00 GMT",
      "Thu, 29 Feb 2027 00:00:00 GMT",
      "Thu, 01 Oct 2026 24:00:00 GMT",
    ]) {
      expect(parseHttpDate(rolled)).toBeNull();
    }
    expect(parseHttpDate("Thu, 01 Oct 2026 12:00:60 GMT")).toBeNull();
  });
});

describe("error codes and kinds (property)", () => {
  it("keeps a code only when it has the shape of one, and a request id only when it has the shape of one", () => {
    for (let i = 0; i < 5000; i++) {
      const rand = new Rand(caseSeedOf(SEED + 3, i));
      const len = rand.int(0, 80);
      let s = "";
      for (let j = 0; j < len; j++)
        s += String.fromCharCode(rand.chance(0.9) ? rand.int(0x20, 0x7e) : rand.int(0, 0x2fff));
      const code = safeErrorCode(s);
      expect(code === s || code === "Unrecognised").toBe(true);
      expect(code).toMatch(/^[A-Za-z][A-Za-z0-9.]{0,63}$/);
      const id = safeRequestId(s);
      if (id !== null) expect(id).toMatch(/^[A-Za-z0-9+/=_-]{1,128}$/);
    }
  });

  it("never reads throttling as anything but throttled, at any status", () => {
    for (const code of [
      "SlowDown",
      "Throttling",
      "ThrottlingException",
      "RequestLimitExceeded",
      "TooManyRequestsException",
    ]) {
      for (const status of [400, 403, 404, 409, 412, 429, 500, 503]) expect(errorKind(status, code)).toBe("throttled");
    }
    expect(errorKind(429, "Unrecognised")).toBe("throttled");
  });

  it("tells a session or clock problem apart from a missing permission", () => {
    for (const [code, problem, words] of [
      ["ExpiredToken", "expired", "the session has expired"],
      ["ExpiredTokenException", "expired", "the session has expired"],
      ["RequestExpired", "expired", "the session has expired"],
      ["TokenRefreshRequired", "expired", "the session has expired"],
      ["RequestTimeTooSkewed", "clock", "this machine's clock differs from AWS's"],
      ["RequestInTheFuture", "clock", "this machine's clock differs from AWS's"],
      ["InvalidClientTokenId", "credentials", "AWS did not accept the credentials"],
      ["UnrecognizedClientException", "credentials", "AWS did not accept the credentials"],
      ["SignatureDoesNotMatch", "credentials", "AWS did not accept the credentials"],
      ["InvalidSignatureException", "credentials", "AWS did not accept the credentials"],
    ] as const) {
      for (const status of [400, 401, 403]) {
        const kind = errorKind(status, code);
        expect(kind, `${status} ${code}`).toBe("client");
        const e = new AwsError("ecs", "ListClusters", kind, status, code, null);
        expect(e.sessionProblem).toBe(problem);
        expect(e.message).toBe(`ecs ListClusters failed: ${words} (HTTP ${status}, ${code})`);
        expect(isRefusal(e)).toBe(false);
      }
    }
    for (const code of ["AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Unrecognised"]) {
      const e = new AwsError("ecs", "ListClusters", errorKind(403, code), 403, code, null);
      expect([e.kind, e.sessionProblem, isRefusal(e)]).toEqual(["denied", null, true]);
    }
    expect(errorKind(503, "ExpiredToken")).toBe("server");
    expect(errorKind(429, "ExpiredToken")).toBe("throttled");
  });

  it("formats no text a peer chose into an error message", () => {
    const e = new AwsError("s3", "GetObject", "client", 400, safeErrorCode("Bad %s {{x}} <b>\r\nInjected"), null);
    expect(e.message).toBe("s3 GetObject failed: client (HTTP 400, Unrecognised)");
  });
});

describe("checkHttpRequest: what the transport will put on the wire", () => {
  it("accepts a signed request as the signer builds it", () => {
    expect(() =>
      checkHttpRequest(
        request({
          headers: { host: "localhost", "x-amz-date": "20261001T120000Z", authorization: "AWS4-HMAC-SHA256 x" },
        }),
      ),
    ).not.toThrow();
  });

  it("carries x-amz-security-token up to 32 KiB, refuses a malformed or longer one, and holds other headers to 8192", () => {
    const h = (v: string): Record<string, string> => ({ "x-amz-security-token": v });
    expect(() => checkHttpRequest(request({ headers: h("T".repeat(20_000)) }))).not.toThrow();
    expect(() => checkHttpRequest(request({ headers: h("T".repeat(32 * 1024)) }))).not.toThrow();
    expect(() => checkHttpRequest(request({ headers: h("T".repeat(32 * 1024 + 1)) }))).toThrow(TransportError);
    expect(() => checkHttpRequest(request({ headers: h(`${"T".repeat(20_000)}\r\nx-injected: 1`) }))).toThrow(
      TransportError,
    );
    expect(() => checkHttpRequest(request({ headers: h(`${"T".repeat(20_000)}\u00e9`) }))).toThrow(TransportError);
    expect(() => checkHttpRequest(request({ headers: { "x-a": "x".repeat(8193) } }))).toThrow(TransportError);
  });

  it("refuses framing, hop-by-hop and proxy headers, a host header for another host, and any unsafe name or value", () => {
    const bad: Array<Record<string, string>> = [
      { "content-length": "0" },
      { "Content-Length": "0" },
      { "transfer-encoding": "chunked" },
      { connection: "close" },
      { "keep-alive": "timeout=5" },
      { te: "trailers" },
      { trailer: "x" },
      { upgrade: "h2c" },
      { expect: "100-continue" },
      { "proxy-authorization": "Basic x" },
      { "proxy-connection": "keep-alive" },
      { host: "elsewhere.invalid" },
      { host: "localhost:443" },
      { "x-a": "a\r\nx-injected: 1" },
      { "x-a": "a\nb" },
      { "x-a": "a\u0000b" },
      { "x-a": "é" },
      { "x-a": "x".repeat(8193) },
      { "x a": "v" },
      { "x:a": "v" },
      { "": "v" },
      { "x-é": "v" },
    ];
    for (const headers of bad) {
      let caught: unknown;
      try {
        checkHttpRequest(request({ headers }));
      } catch (e) {
        caught = e;
      }
      expect(caught, JSON.stringify(headers)).toBeInstanceOf(TransportError);
      expect((caught as TransportError).failure).toBe("bad_request");
      // The message names the rule, never the value.
      for (const v of Object.values(headers)) if (v.length > 2) expect((caught as Error).message).not.toContain(v);
    }
    const many: Record<string, string> = {};
    for (let i = 0; i < 65; i++) many[`x-h${i}`] = "v";
    expect(() => checkHttpRequest(request({ headers: many }))).toThrow(TransportError);
    expect(() => checkHttpRequest(request({ body: "text" as unknown as Buffer }))).toThrow(TransportError);
  });

  it("refuses a path or query that is not already encoded, an out-of-range cap or deadline", () => {
    for (const over of [
      { path: "/a b" },
      { path: "/é" },
      { path: "/a?b" },
      { path: "/a#b" },
      { path: "relative" },
      { queryString: "a=b c" },
      { queryString: "a=b#c" },
      { host: "Example.com" },
      { host: "127.0.0.1:80" },
      { method: "get" },
      { maxResponseBytes: 0 },
      { maxResponseBytes: 1.5 },
      { maxResponseBytes: MAX_RESPONSE_CEILING + 1 },
      { deadlineMs: 0 },
      { deadlineMs: MAX_DEADLINE_MS + 1 },
      { connectDeadlineMs: 0 },
      { connectDeadlineMs: 2001 },
      { connectDeadlineMs: 1.5 },
    ] as Partial<HttpRequest>[]) {
      expect(() => checkHttpRequest(request(over)), JSON.stringify(over)).toThrow(TransportError);
    }
  });
});

// ---- exchanges with real local TLS peers -------------------------------------------------------------------------

interface Exchange {
  readonly head: string;
  readonly body: Buffer;
}

interface Peer {
  readonly port: number;
  readonly seen: Exchange[];
  connections: number;
}

type Answer = (socket: TLSSocket, ex: Exchange) => void;

const tlsServers: TlsServer[] = [];
const otherServers: Array<NetServer | HttpServer> = [];
const openSockets = new Set<Socket>();

// Every local address, so "localhost" connects whichever family it resolves to first.
async function listen(server: TlsServer | NetServer | HttpServer): Promise<number> {
  await new Promise<void>((r) => server.listen(0, r));
  return (server.address() as AddressInfo).port;
}

// Peers that say nothing, and errors a test provokes on purpose, are ignored.
const ignore = (): void => undefined;

// A TLS peer that reads one request at a time and lets the test write whatever bytes it likes back.
async function tlsPeer(
  cert: "localhost" | "elsewhere" | "stranger",
  answer: Answer,
  ecdhCurve?: string,
): Promise<Peer> {
  const server = createTlsServer({ key: pem(`${cert}.key.pem`), cert: pem(`${cert}.pem`), ecdhCurve });
  tlsServers.push(server);
  const peer: Peer = { port: 0, seen: [], connections: 0 };
  server.on("tlsClientError", ignore);
  server.on("secureConnection", (socket: TLSSocket) => {
    peer.connections++;
    openSockets.add(socket);
    socket.on("close", () => openSockets.delete(socket));
    socket.on("error", ignore);
    let buf = Buffer.alloc(0);
    socket.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      for (;;) {
        const end = buf.indexOf("\r\n\r\n");
        if (end < 0) return;
        const head = buf.subarray(0, end).toString("latin1");
        const len = Number(/\r\ncontent-length: *(\d+)/i.exec(head)?.[1] ?? "0");
        if (buf.length < end + 4 + len) return;
        const ex = { head, body: Buffer.from(buf.subarray(end + 4, end + 4 + len)) };
        buf = buf.subarray(end + 4 + len);
        peer.seen.push(ex);
        answer(socket, ex);
      }
    });
  });
  (peer as { port: number }).port = await listen(server);
  return peer;
}

function raw(status: number, headers: ReadonlyArray<readonly [string, string]>, body = ""): string {
  return `HTTP/1.1 ${status} X\r\n${headers.map(([k, v]) => `${k}: ${v}\r\n`).join("")}\r\n${body}`;
}

// Runs a module script in a fresh Node process with tsx, trusting the test CA, and returns what it printed. Used for
// the settings Node reads only at start-up (NODE_USE_ENV_PROXY, NODE_OPTIONS).
async function runNode(
  script: string,
  env: Readonly<Record<string, string>>,
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return await new Promise((resolve) => {
    const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
      env: { ...process.env, NODE_EXTRA_CA_CERTS: join(TLS_DIR, "ca.pem"), ...env },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString();
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString();
    });
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

// Node's own warnings (an experimental feature, a flag in use) are the only thing a child may print to stderr.
function unexpectedStderr(stderr: string): string[] {
  return stderr.split("\n").filter((l) => l.trim() !== "" && !/^\(node:\d+\) |^\(Use `node/.test(l));
}

const HTTP_MODULE = pathToFileURL(join(HERE, "http.ts")).href;

describe("the transport against real TLS peers", () => {
  let savedDefaults: string[] = [];
  beforeAll(() => {
    savedDefaults = getCACertificates("default");
    setDefaultCACertificates([...savedDefaults, pem("ca.pem")]);
  });
  afterAll(() => {
    setDefaultCACertificates(savedDefaults);
  });
  afterEach(async () => {
    for (const s of openSockets) s.destroy();
    openSockets.clear();
    await Promise.all(
      [...tlsServers.splice(0), ...otherServers.splice(0)].map((s) => new Promise((r) => s.close(() => r(null)))),
    );
  });

  it("sends exactly the request it was given and reads a whole response", async () => {
    const peer = await tlsPeer("localhost", (s, ex) => {
      s.write(
        raw(
          200,
          [
            ["Content-Length", "5"],
            ["X-Amz-Request-Id", "ABC"],
            ["__proto__", "p"],
            ["Date", "Thu, 01 Oct 2026 12:00:00 GMT"],
          ],
          `hello`,
        ),
      );
      expect(ex.body.toString()).toBe("{}");
    });
    const res = await httpsTransport({ port: peer.port })(
      request({
        method: "PUT",
        path: "/a%20b/c",
        queryString: "x=1&y=%2F",
        headers: { host: "localhost", "x-amz-date": "20261001T120000Z", "content-type": "application/json" },
        body: Buffer.from("{}"),
      }),
    );
    expect(res.status).toBe(200);
    expect(res.body.toString()).toBe("hello");
    expect(Object.getPrototypeOf(res.headers)).toBeNull();
    expect(res.headers["x-amz-request-id"]).toBe("ABC");
    expect(Object.getOwnPropertyDescriptor(res.headers, "__proto__")?.value).toBe("p");
    expect(peer.seen).toHaveLength(1);
    const head = peer.seen[0]?.head ?? "";
    expect(head.split("\r\n")[0]).toBe("PUT /a%20b/c?x=1&y=%2F HTTP/1.1");
    const names = head
      .split("\r\n")
      .slice(1)
      .map((l) => l.slice(0, l.indexOf(":")).toLowerCase())
      .sort();
    // What was given, the length the transport computed, and the connection header the agent owns. Nothing else.
    expect(names).toEqual(["connection", "content-length", "content-type", "host", "x-amz-date"]);
    expect(head).toMatch(/\r\nhost: localhost(\r\n|$)/i);
    expect(head).toMatch(/\r\ncontent-length: 2(\r\n|$)/i);
  });

  it("accepts a body exactly at the cap and refuses one byte more, declared or streamed", async () => {
    const peer = await tlsPeer("localhost", (s, ex) => {
      const n = Number(/^GET \/(\d+)/.exec(ex.head)?.[1]);
      const chunked = ex.head.includes("/chunked");
      if (chunked) {
        s.write(raw(200, [["Transfer-Encoding", "chunked"]]));
        s.write(`${n.toString(16)}\r\n${"x".repeat(n)}\r\n0\r\n\r\n`);
      } else {
        s.write(raw(200, [["Content-Length", String(n)]], "x".repeat(n)));
      }
    });
    const t = httpsTransport({ port: peer.port });
    expect((await t(request({ path: "/1024", maxResponseBytes: 1024 }))).body).toHaveLength(1024);
    expect((await t(request({ path: "/1024/chunked", maxResponseBytes: 1024 }))).body).toHaveLength(1024);
    expect(await failureOf(t(request({ path: "/1025", maxResponseBytes: 1024 })))).toBe("too_large");
    expect(await failureOf(t(request({ path: "/1025/chunked", maxResponseBytes: 1024 })))).toBe("too_large");
  });

  it.each([
    ["HEAD", 200],
    ["GET", 204],
    ["GET", 304],
  ] as const)("keeps the declared length on a bodyless %s response with status %i", async (method, status) => {
    const length = String(64 * 1024 * 1024);
    const peer = await tlsPeer("localhost", (s) => s.write(raw(status, [["Content-Length", length]])));
    const res = await httpsTransport({ port: peer.port })(request({ method }));
    expect(res.status).toBe(status);
    expect(res.headers["content-length"]).toBe(length);
    expect(res.body).toHaveLength(0);
  });

  it("refuses a declared length over the cap at once, without waiting for the body", async () => {
    const peer = await tlsPeer("localhost", (s) => {
      // Declares far more than the cap and then sends nothing: only reading the declared length can end this early.
      s.write(raw(200, [["Content-Length", String(64 * 1024 * 1024)]]));
    });
    const started = Date.now();
    expect(await failureOf(httpsTransport({ port: peer.port })(request({ deadlineMs: 5000 })))).toBe("too_large");
    expect(Date.now() - started).toBeLessThan(2500);
  });

  it("refuses a body cut short: a response is whole or it is an error", async () => {
    const peer = await tlsPeer("localhost", (s) => {
      s.write(raw(200, [["Content-Length", "100"]], "x".repeat(10)));
      setTimeout(() => s.destroy(), 20);
    });
    expect(await failureOf(httpsTransport({ port: peer.port })(request()))).toBe("network");
    const chunked = await tlsPeer("localhost", (s) => {
      s.write(raw(200, [["Transfer-Encoding", "chunked"]]));
      s.write("a\r\n0123456789\r\n");
      setTimeout(() => s.destroy(), 20);
    });
    expect(await failureOf(httpsTransport({ port: chunked.port })(request()))).toBe("network");
  });

  it("holds one deadline over the whole exchange: a peer that drips its body slowly is cut off", async () => {
    const peer = await tlsPeer("localhost", (s) => {
      s.write(raw(200, [["Content-Length", "100"]]));
      const drip = setInterval(() => {
        if (s.destroyed) clearInterval(drip);
        else s.write("x");
      }, 50);
      s.on("close", () => clearInterval(drip));
    });
    const started = Date.now();
    expect(await failureOf(httpsTransport({ port: peer.port })(request({ deadlineMs: 400 })))).toBe("deadline");
    const took = Date.now() - started;
    expect(took).toBeGreaterThanOrEqual(350);
    expect(took).toBeLessThan(3000);
  });

  it("gives up at the deadline on a TLS peer that never answers", async () => {
    const peer = await tlsPeer("localhost", ignore);
    expect(await failureOf(httpsTransport({ port: peer.port })(request({ deadlineMs: 300 })))).toBe("deadline");
  });

  it("gives up at the deadline on a peer that accepts the connection and never starts TLS", async () => {
    const server = createNetServer((s) => {
      openSockets.add(s);
    });
    otherServers.push(server);
    const port = await listen(server);
    expect(await failureOf(httpsTransport({ port })(request({ deadlineMs: 300 })))).toBe("deadline");
  });

  it("holds a shorter connect deadline: a peer that never finishes TLS is cut off long before the whole deadline", async () => {
    const server = createNetServer((s) => {
      openSockets.add(s);
    });
    otherServers.push(server);
    const port = await listen(server);
    const started = Date.now();
    const req = request({ deadlineMs: 20_000, connectDeadlineMs: 300 });
    expect(await failureOf(httpsTransport({ port })(req))).toBe("deadline");
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it("ends a request its caller stops: unanswered, or cut off within its body", async () => {
    const quiet = await tlsPeer("localhost", ignore);
    const partial = await tlsPeer("localhost", (s) => void s.write("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\nhe"));
    const reason = new Error("stopped by its caller");
    for (const peer of [quiet, partial]) {
      const stop = new AbortController();
      const send = httpsTransport({ port: peer.port });
      const started = Date.now();
      const outcome = rejection(send(request({ deadlineMs: 20_000, signal: stop.signal })));
      await vi.waitFor(() => expect(peer.seen).toHaveLength(1), { timeout: 5000 });
      await new Promise((resolve) => setTimeout(resolve, 50));
      stop.abort(reason);
      expect(await outcome).toBe(reason);
      expect(Date.now() - started).toBeLessThan(10_000);
      expect(getEventListeners(stop.signal, "abort")).toHaveLength(0);
      expect(await rejection(send(request({ signal: stop.signal })))).toBe(reason);
      expect(peer.seen).toHaveLength(1);
    }
  });

  it("keeps a long wait's connection alive through NAT and firewall idle limits (350 s at a NAT gateway)", async () => {
    const keep = vi.spyOn(NetSocket.prototype, "setKeepAlive");
    try {
      const peer = await tlsPeer("localhost", (sock) => {
        setTimeout(() => sock.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"), 200);
      });
      const res = await httpsTransport({ port: peer.port })(request({ deadlineMs: 5000 }));
      expect(res.body.toString()).toBe("ok");
      expect(keep).toHaveBeenCalledWith(true, KEEPALIVE_IDLE_MS);
      expect(KEEPALIVE_IDLE_MS).toBeLessThan(350_000);
    } finally {
      keep.mockRestore();
    }
  });

  it("a connect deadline does not cut short a connected peer that answers within the whole deadline", async () => {
    const peer = await tlsPeer("localhost", (sock) => {
      setTimeout(() => sock.end("HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok"), 500);
    });
    const res = await httpsTransport({ port: peer.port })(request({ deadlineMs: 5000, connectDeadlineMs: 300 }));
    expect(res.body.toString()).toBe("ok");
  });

  it("never follows a redirect: the 3xx is the answer, and nothing else is asked", async () => {
    const other = await tlsPeer("localhost", (s) => s.write(raw(200, [["Content-Length", "0"]])));
    const peer = await tlsPeer("localhost", (s) => {
      s.write(
        raw(301, [
          ["Location", `https://localhost:${other.port}/stolen`],
          ["Content-Length", "0"],
        ]),
      );
    });
    const res = await httpsTransport({ port: peer.port })(
      request({ headers: { authorization: "AWS4-HMAC-SHA256 x" } }),
    );
    expect(res.status).toBe(301);
    expect(peer.seen).toHaveLength(1);
    expect(other.connections).toBe(0);
  });

  it("verifies the peer's certificate whatever NODE_TLS_REJECT_UNAUTHORIZED says", async () => {
    const stranger = await tlsPeer("stranger", (s) => s.write(raw(200, [["Content-Length", "0"]])));
    const elsewhere = await tlsPeer("elsewhere", (s) => s.write(raw(200, [["Content-Length", "0"]])));
    const saved = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
    try {
      // Self-signed, trusted by nobody.
      expect(await failureOf(httpsTransport({ port: stranger.port })(request()))).toBe("network");
      // Issued by a trusted CA, for another name.
      expect(await failureOf(httpsTransport({ port: elsewhere.port })(request()))).toBe("network");
    } finally {
      if (saved === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
      else process.env.NODE_TLS_REJECT_UNAUTHORIZED = saved;
    }
    expect(stranger.seen).toHaveLength(0);
    expect(elsewhere.seen).toHaveLength(0);
  });

  it("refuses response headers past the header cap, and a response framed two ways", async () => {
    const flood = await tlsPeer("localhost", (s) => {
      const many: Array<[string, string]> = [];
      for (let i = 0; i < 400; i++) many.push([`x-h${i}`, "y".repeat(64)]);
      s.write(raw(200, [...many, ["Content-Length", "0"]]));
    });
    expect(await failureOf(httpsTransport({ port: flood.port })(request()))).toBe("network");
    const smuggle = await tlsPeer("localhost", (s) => {
      s.write(
        raw(
          200,
          [
            ["Content-Length", "3"],
            ["Transfer-Encoding", "chunked"],
          ],
          "0\r\n\r\n",
        ),
      );
    });
    expect(await failureOf(httpsTransport({ port: smuggle.port })(request()))).toBe("network");
    const twoLengths = await tlsPeer("localhost", (s) => {
      s.write(
        raw(
          200,
          [
            ["Content-Length", "1"],
            ["Content-Length", "2"],
          ],
          "ab",
        ),
      );
    });
    expect(await failureOf(httpsTransport({ port: twoLengths.port })(request()))).toBe("network");
  });

  it("never puts a path, query, header value or body into an error message", async () => {
    const secret = "SECRETVALUE0123456789";
    const peer = await tlsPeer("localhost", (s) => s.write(raw(200, [["Content-Length", "99999999"]])));
    const quiet = await tlsPeer("localhost", ignore);
    const stranger = await tlsPeer("stranger", ignore);
    const req = (port: number, deadlineMs = 300) =>
      httpsTransport({ port })(
        request({
          method: "POST",
          path: `/${secret}`,
          queryString: `q=${secret}`,
          headers: { "x-amz-security-token": secret },
          body: Buffer.from(secret),
          deadlineMs,
        }),
      );
    for (const port of [peer.port, quiet.port, stranger.port, 1]) {
      const e = await rejection(req(port));
      expect(e).toBeInstanceOf(TransportError);
      expect(String((e as Error).message)).not.toContain(secret);
      expect(String((e as Error).stack)).not.toContain(secret);
    }
  });

  it("refuses an unsafe request before opening any connection", async () => {
    const peer = await tlsPeer("localhost", (s) => s.write(raw(200, [["Content-Length", "0"]])));
    const t = httpsTransport({ port: peer.port });
    expect(await failureOf(t(request({ headers: { "x-a": "a\r\nx-b: c" } })))).toBe("bad_request");
    expect(await failureOf(t(request({ headers: { "transfer-encoding": "chunked" } })))).toBe("bad_request");
    expect(peer.connections).toBe(0);
  });

  describe("the egress proxy", () => {
    // A CONNECT proxy: records each CONNECT target and, when it allows, splices the socket to a local peer.
    // It opens a tunnel once its `gate` has resolved.
    async function connectProxy(allowTo: number | null, status = 403) {
      const targets: string[] = [];
      const made = { url: "", targets, gate: Promise.resolve() };
      const proxy = createHttpServer((_req, res) => res.end());
      proxy.on("connect", (req, socket: Socket) => {
        targets.push(req.url ?? "");
        openSockets.add(socket);
        socket.on("error", ignore);
        if (allowTo === null) {
          socket.end(
            `HTTP/1.1 ${status} Forbidden\r\nX-Wardensec-Egress: EGRESS_HOST_REFUSED\r\nContent-Length: 0\r\n\r\n`,
          );
          return;
        }
        const upstream = new NetSocket();
        openSockets.add(upstream);
        upstream.on("error", () => socket.destroy());
        upstream.connect(allowTo, "127.0.0.1", async () => {
          await made.gate;
          socket.write("HTTP/1.1 200 Connection established\r\n\r\n");
          socket.pipe(upstream);
          upstream.pipe(socket);
        });
      });
      otherServers.push(proxy);
      made.url = `http://127.0.0.1:${await listen(proxy)}`;
      return made;
    }
    const okPeer = () => tlsPeer("localhost", (s) => s.write(raw(200, [["Content-Length", "2"]], "ok")));
    const get = (port: number, env: Record<string, string>, over: Partial<HttpRequest> = {}) =>
      httpsTransport({ port, env })(request({ deadlineMs: 5000, ...over }));

    it("uses a four-second free socket timeout by default", async () => {
      const keep = vi.spyOn(NetSocket.prototype, "setKeepAlive");
      const peer = await okPeer();
      expect((await get(peer.port, {})).status).toBe(200);
      const client = keep.mock.contexts.at(-1);
      expect(client instanceof NetSocket && client.timeout).toBe(4000);
    });

    it.each(["direct", "tunnel"])("evicts only idle sockets on the %s route", async (route) => {
      const idleMs = 75;
      const keep = vi.spyOn(NetSocket.prototype, "setKeepAlive");
      const unref = vi.spyOn(NetSocket.prototype, "unref");
      const reply = raw(200, [["Content-Length", "2"]], "ok");
      const activeTimeouts: (number | undefined)[] = [];
      const peer = await tlsPeer("localhost", (socket, ex) => {
        if (ex.head.startsWith("GET /slow ")) {
          const client = keep.mock.contexts.at(-1);
          activeTimeouts.push(client instanceof NetSocket ? client.timeout : undefined);
          setTimeout(() => socket.write(reply), idleMs + 10);
        } else socket.write(reply);
      });
      const env = route === "tunnel" ? { HTTPS_PROXY: (await connectProxy(peer.port)).url } : {};
      const send = httpsTransport({ port: peer.port, env, freeSocketTimeoutMs: idleMs });
      const slow = request({ path: "/slow" });
      expect((await send(slow)).status).toBe(200);
      const client = keep.mock.contexts.at(-1);
      if (!(client instanceof NetSocket)) throw new Error("missing client socket");
      expect(client.timeout).toBe(idleMs);
      expect(unref.mock.contexts).toContain(client);
      const closed = once(client, "close");
      expect((await send(slow)).status).toBe(200);
      expect(activeTimeouts).toEqual([0, 0]);
      expect(peer.connections).toBe(1);
      await closed;
      expect(client.destroyed).toBe(true);
      expect((await send(request())).status).toBe(200);
      expect(peer.connections).toBe(2);
    });

    it("tunnels through HTTPS_PROXY with CONNECT when the host is not in NO_PROXY, TLS end to end", async () => {
      const peer = await okPeer();
      const proxy = await connectProxy(peer.port);
      const res = await get(peer.port, { HTTPS_PROXY: proxy.url, NO_PROXY: "kms.us-east-1.amazonaws.com" });
      expect(res.status).toBe(200);
      expect(res.body.toString()).toBe("ok");
      expect(proxy.targets).toEqual([`localhost:${peer.port}`]);
      expect(peer.seen).toHaveLength(1);
    });

    it.each(["direct", "tunnel"])("reaches a TLS peer that requires X25519MLKEM768 through %s", async (route) => {
      const peer = await tlsPeer(
        "localhost",
        (s) => s.write(raw(200, [["Content-Length", "2"]], "ok")),
        "X25519MLKEM768",
      );
      const env: Record<string, string> =
        route === "tunnel" ? { HTTPS_PROXY: (await connectProxy(peer.port)).url } : {};
      const response = await get(peer.port, env);
      expect(response.body.toString()).toBe("ok");
      expect([null, "X25519MLKEM768"]).toContain(response.tlsGroup);
      expect(peer.connections).toBe(1);
    });

    it.each(["direct", "tunnel"])("reports the negotiated classical fallback through %s", async (route) => {
      const peer = await tlsPeer("localhost", (s) => s.write(raw(200, [["Content-Length", "2"]], "ok")), "X25519");
      const env: Record<string, string> =
        route === "tunnel" ? { HTTPS_PROXY: (await connectProxy(peer.port)).url } : {};
      const response = await get(peer.port, env);
      expect(response.tlsGroup).toBe("X25519");
      expect(response.body.toString()).toBe("ok");
    });

    it("reports only observed groups on task and function runtimes", () => {
      for (const info of [{ name: "X25519MLKEM768" }, {}, null]) {
        expect(negotiatedGroup({ getEphemeralKeyInfo: () => info })).toBe(info?.name ?? null);
      }
      expect(
        negotiatedGroup({
          getEphemeralKeyInfo: () => {
            throw Error();
          },
        }),
      ).toBeNull();
    });

    it("reads the lower-case variables too", async () => {
      const peer = await okPeer();
      const proxy = await connectProxy(peer.port);
      await get(peer.port, { https_proxy: proxy.url });
      expect(proxy.targets).toHaveLength(1);
    });

    for (const [form, noProxy] of [
      ["an exact host", "localhost"],
      ["a host:port entry", "LOCALHOST:PORT"],
      ["a wildcard", "*"],
    ] as const) {
      it(`goes direct when NO_PROXY names the host as ${form}`, async () => {
        const peer = await okPeer();
        const proxy = await connectProxy(peer.port);
        const entry = noProxy.replace("PORT", String(peer.port));
        const res = await get(peer.port, { HTTPS_PROXY: proxy.url, NO_PROXY: `kms.x.amazonaws.com,${entry}` });
        expect(res.status).toBe(200);
        expect(proxy.targets).toEqual([]);
        expect(peer.seen).toHaveLength(1);
      });
    }

    it("honours IP entries in NO_PROXY, the Pod Identity address included", async () => {
      const peer = await okPeer();
      const proxy = await connectProxy(peer.port);
      await get(peer.port, { HTTPS_PROXY: proxy.url, NO_PROXY: "169.254.170.23,127.0.0.1" }, { host: "localhost" });
      // localhost is not listed: it was proxied. The same env with the IP host goes direct (checked via the resolver).
      expect(proxy.targets).toHaveLength(1);
      // The resolver is the scanner's own (src/net/http.ts): IP entries, and suffix entries with a leading dot.
      const env = { NO_PROXY: "169.254.170.23,127.0.0.1,.internal.example" };
      expect(shouldProxy("169.254.170.23", 443, env)).toBe(false);
      expect(shouldProxy("169.254.169.254", 443, env)).toBe(true);
      expect(shouldProxy("kms.internal.example", 443, env)).toBe(false);
      expect(shouldProxy("lambda.us-east-1.amazonaws.com", 443, env)).toBe(true);
    });

    it("goes direct with no proxy in the environment, as before", async () => {
      const peer = await okPeer();
      expect((await get(peer.port, {})).status).toBe(200);
      expect(peer.seen).toHaveLength(1);
    });

    it("applies the deadline through the proxy", async () => {
      const quiet = await tlsPeer("localhost", ignore);
      const proxy = await connectProxy(quiet.port);
      const started = Date.now();
      expect(await failureOf(get(quiet.port, { HTTPS_PROXY: proxy.url }, { deadlineMs: 400 }))).toBe("deadline");
      expect(Date.now() - started).toBeLessThan(2000);
    });

    it("applies the connect deadline to a proxy that never answers", async () => {
      const hung = createNetServer((s) => {
        openSockets.add(s);
        s.on("error", ignore);
      });
      otherServers.push(hung);
      const hungPort = await listen(hung);
      const dial = vi.spyOn(NetSocket.prototype, "connect");
      const started = Date.now();
      const failure = await failureOf(
        get(443, { HTTPS_PROXY: `http://127.0.0.1:${hungPort}` }, { deadlineMs: 3000, connectDeadlineMs: 300 }),
      );
      expect(dial.mock.contexts.map((socket) => (socket as Socket).destroyed)).toEqual([true]);
      dial.mockRestore();
      expect(failure).toBe("deadline");
      expect(Date.now() - started).toBeLessThan(2000);
    });

    it("applies the connect deadline to a TLS handshake that stalls behind an open tunnel", async () => {
      const silent = createNetServer((s) => {
        openSockets.add(s);
        s.on("error", ignore);
      });
      otherServers.push(silent);
      const proxy = await connectProxy(await listen(silent));
      const started = Date.now();
      const e = await rejection(get(443, { HTTPS_PROXY: proxy.url }, { deadlineMs: 5000, connectDeadlineMs: 300 }));
      expect(e).toMatchObject({ failure: "deadline", beforeConnection: true });
      expect(Date.now() - started).toBeLessThan(2000);
      expect(proxy.targets).toHaveLength(1);
    });

    it("does not count the answer, or a wait for a free socket, against the connect deadline", async () => {
      const peer = await tlsPeer("localhost", (s) => {
        setTimeout(() => s.write(raw(200, [["Content-Length", "2"]], "ok")), 500);
      });
      const proxy = await connectProxy(peer.port);
      const send = httpsTransport({ port: peer.port, env: { HTTPS_PROXY: proxy.url }, maxSockets: 1 });
      const req = request({ deadlineMs: 5000, connectDeadlineMs: 300 });
      const first = send(req);
      // The agent counts a tunnel once it is open: from then on the second request waits for it.
      await vi.waitFor(() => expect(peer.seen).toHaveLength(1));
      const answers = await Promise.all([first, send(req)]);
      expect(peer.connections).toBe(1);
      expect(answers.map((r) => r.status)).toEqual([200, 200]);
    });

    it("reaches AWS through a proxy address without a scheme, and keeps an unusable one out of the error", async () => {
      const peer = await okPeer();
      const proxy = await connectProxy(peer.port);
      const { host } = new URL(proxy.url);
      expect((await get(peer.port, { HTTPS_PROXY: `us:50%off@${host}` })).status).toBe(200);
      expect(proxy.targets).toEqual([`localhost:${peer.port}`]);
      const e = await rejection(get(peer.port, { HTTPS_PROXY: "socks5://us:hunter2@proxy:1080" }));
      expect(e).toMatchObject({ failure: "bad_request", host: "localhost" });
      expect((e as Error).message).toContain("http://host:port");
      expect(`${(e as Error).message}${(e as Error).stack}`).not.toContain("hunter2");
    });

    it("raises a typed error naming the host and the proxy's status when the proxy refuses the CONNECT", async () => {
      const peer = await okPeer();
      const proxy = await connectProxy(null, 403);
      const secret = "SECRETVALUE0123456789";
      const e = await rejection(
        get(peer.port, { HTTPS_PROXY: proxy.url }, { headers: { "x-amz-security-token": secret }, path: `/${secret}` }),
      );
      expect(e).toBeInstanceOf(ProxyRefusedError);
      const err = e as ProxyRefusedError;
      expect(err).toBeInstanceOf(TransportError);
      expect(err.failure).toBe("network");
      expect(err.host).toBe("localhost");
      expect(err.proxyStatus).toBe(403);
      expect(err.refusal).toBe("EGRESS_HOST_REFUSED");
      expect(err.message).toContain("localhost");
      expect(err.message).toContain("403");
      expect(`${err.message}${err.stack}`).not.toContain(secret);
      expect(peer.connections).toBe(0);
    });

    it("raises the same typed error when the proxy cannot be reached", async () => {
      const e = await rejection(
        get(443, { HTTPS_PROXY: "http://127.0.0.1:1" }, { host: "lambda.us-east-1.amazonaws.com" }),
      );
      expect(e).toBeInstanceOf(ProxyRefusedError);
      expect((e as ProxyRefusedError).host).toBe("lambda.us-east-1.amazonaws.com");
      expect((e as ProxyRefusedError).proxyStatus).toBeUndefined();
    });

    it("uses the process environment when no env is given", async () => {
      const peer = await okPeer();
      const proxy = await connectProxy(peer.port);
      vi.stubEnv("HTTPS_PROXY", proxy.url);
      vi.stubEnv("NO_PROXY", "");
      vi.stubEnv("no_proxy", "");
      vi.stubEnv("https_proxy", proxy.url);
      try {
        expect((await httpsTransport({ port: peer.port })(request({ deadlineMs: 5000 }))).status).toBe(200);
      } finally {
        vi.unstubAllEnvs();
      }
      expect(proxy.targets).toHaveLength(1);
    });

    describe("a request its caller stops before it has a socket", () => {
      const reason = new Error("stopped by its caller");
      const turn = () => new Promise((resolve) => setImmediate(resolve));
      beforeEach(() => {
        vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      });
      afterEach(() => {
        vi.useRealTimers();
        vi.restoreAllMocks();
      });

      /** Sends a request that can be stopped. `answer` or `ended` is set once it settles. */
      function stoppable(send: Transport, path: string) {
        const stop = new AbortController();
        const sent = { stop, answer: undefined as unknown, ended: undefined as unknown };
        send(request({ path, deadlineMs: 20_000, signal: stop.signal })).then(
          (answer) => {
            sent.answer = answer;
          },
          (e: unknown) => {
            sent.ended = e;
          },
        );
        return sent;
      }

      /** A peer that leaves /held unanswered, and a transport whose one socket is held by that request. */
      async function busy(route: string) {
        let held: TLSSocket | undefined;
        const peer = await tlsPeer("localhost", (socket, ex) => {
          if (ex.head.startsWith("GET /held ")) held = socket;
          else socket.write(raw(200, [["Content-Length", "2"]], "ok"));
        });
        const proxy = await connectProxy(peer.port);
        const env = route === "tunnel" ? { HTTPS_PROXY: proxy.url } : {};
        const send = httpsTransport({ port: peer.port, env, maxSockets: 1 });
        const first = rejection(send(request({ path: "/held", deadlineMs: 20_000 })));
        await vi.waitFor(() => expect(held).toBeDefined());
        const lose = async () => {
          held?.destroy();
          expect(await first).toMatchObject({ failure: "network" });
        };
        return { peer, proxy, send, lose };
      }

      it.each(["direct", "tunnel"])(
        "ends it at once in the queue of the %s route, and serves the next",
        async (route) => {
          const { peer, send, lose } = await busy(route);
          const stopped = stoppable(send, "/stopped");
          const next = send(request({ path: "/next", deadlineMs: 20_000 }));
          expect(vi.getTimerCount()).toBe(3);
          stopped.stop.abort(reason);
          await turn();
          expect(stopped.ended).toBe(reason);
          expect(vi.getTimerCount()).toBe(2);
          expect(getEventListeners(stopped.stop.signal, "abort")).toHaveLength(0);
          await lose();
          expect((await next).status).toBe(200);
          expect(peer.seen.map(({ head }) => head.split(" ")[1])).toEqual(["/held", "/next"]);
          expect(vi.getTimerCount()).toBe(0);
        },
      );

      it.each(["direct", "tunnel"])("opens no connection for it once the %s route has room", async (route) => {
        const { peer, proxy, send, lose } = await busy(route);
        const stopped = stoppable(send, "/stopped");
        stopped.stop.abort(reason);
        const connect = vi.spyOn(NetSocket.prototype, "connect");
        await lose();
        for (let i = 0; i < 20; i++) await turn();
        expect(connect).not.toHaveBeenCalled();
        expect(peer.connections).toBe(1);
        expect(proxy.targets).toHaveLength(route === "tunnel" ? 1 : 0);
        expect((await send(request({ path: "/later" }))).status).toBe(200);
      });

      /** A proxy that answers a CONNECT only when the test says so. It keeps the bytes each connection sent. */
      async function heldProxy() {
        const connections: { socket: Socket; bytes: string }[] = [];
        const server = createNetServer((socket) => {
          const connection = { socket, bytes: "" };
          connections.push(connection);
          openSockets.add(socket);
          socket.on("error", ignore);
          socket.on("data", (d) => {
            connection.bytes += d.toString("latin1");
          });
        });
        otherServers.push(server);
        return { url: `http://127.0.0.1:${await listen(server)}`, connections };
      }
      const CONNECT = /^CONNECT localhost:443 HTTP\/1\.1\r\n(?:[^\r]+\r\n)+\r\n$/;
      const ESTABLISHED = "HTTP/1.1 200 Connection established\r\n\r\n";

      it.each([
        ["before the proxy is reached", 0],
        ["before the proxy answers the CONNECT", 1],
        ["within the TLS handshake", 2],
      ] as const)("closes its tunnel at once %s, and starts nothing more", async (_, reached) => {
        const { url, connections } = await heldProxy();
        const dial = vi.spyOn(NetSocket.prototype, "connect");
        const stopped = stoppable(httpsTransport({ port: 443, env: { HTTPS_PROXY: url } }), "/stopped");
        if (reached > 0) await vi.waitFor(() => expect(connections[0]?.bytes).toMatch(CONNECT));
        if (reached > 1) {
          connections[0]?.socket.write(ESTABLISHED);
          await vi.waitFor(() => expect(connections[0]?.bytes).not.toMatch(CONNECT));
        }
        expect(vi.getTimerCount()).toBe(2);
        const before = connections[0]?.bytes ?? "";
        stopped.stop.abort(reason);
        expect(vi.getTimerCount()).toBe(0);
        expect(dial.mock.contexts.map((socket) => (socket as Socket).destroyed)).toEqual([true]);
        await turn();
        expect(stopped.ended).toBe(reason);
        expect(getEventListeners(stopped.stop.signal, "abort")).toHaveLength(0);
        if (reached === 1) connections[0]?.socket.write(ESTABLISHED);
        for (let i = 0; i < 20; i++) await turn();
        expect(connections[0]?.bytes ?? "").toBe(before);
        expect(dial).toHaveBeenCalledOnce();
      });

      it.each(["the next request takes it", "the last one is stopped too"])(
        "keeps a tunnel that opens for the queue until %s",
        async (end) => {
          const { proxy, send, lose } = await busy("tunnel");
          const [first, last] = [stoppable(send, "/first"), stoppable(send, "/last")];
          let open = ignore;
          proxy.gate = new Promise((resolve) => {
            open = resolve;
          });
          const dial = vi.spyOn(NetSocket.prototype, "connect");
          await lose();
          await vi.waitFor(() => expect(proxy.targets).toHaveLength(2));
          const tunnel = dial.mock.contexts[0] as Socket;
          first.stop.abort(reason);
          await turn();
          expect(first.ended).toBe(reason);
          expect(tunnel.destroyed).toBe(false);
          if (end === "the next request takes it") {
            open();
            await vi.waitFor(() => expect(last.answer).toMatchObject({ status: 200 }));
          } else {
            last.stop.abort(reason);
            expect(tunnel.destroyed).toBe(true);
            await turn();
            expect(last.ended).toBe(reason);
          }
          expect(vi.getTimerCount()).toBe(0);
          expect(proxy.targets).toHaveLength(2);
        },
      );
    });
  });

  it("keeps its strict reader when NODE_OPTIONS asks Node for a loose one", async () => {
    const flood = await tlsPeer("localhost", (s) => {
      const many: Array<[string, string]> = [];
      for (let i = 0; i < 400; i++) many.push([`x-h${i}`, "y".repeat(64)]);
      s.write(raw(200, [...many, ["Content-Length", "0"]]));
    });
    const smuggle = await tlsPeer("localhost", (s) => {
      s.write(
        raw(
          200,
          [
            ["Content-Length", "3"],
            ["Transfer-Encoding", "chunked"],
          ],
          "0\r\n\r\n",
        ),
      );
    });
    const script = `
      const { httpsTransport } = await import(${JSON.stringify(HTTP_MODULE)});
      const out = [];
      for (const port of [${flood.port}, ${smuggle.port}]) {
        try {
          const res = await httpsTransport({ port })({
            method: "GET", host: "localhost", path: "/", queryString: "", headers: {}, body: Buffer.alloc(0),
            maxResponseBytes: 1024, deadlineMs: 5000,
          });
          out.push("answered " + res.status);
        } catch (e) {
          out.push(e.name + " " + e.failure);
        }
      }
      process.stdout.write(out.join(","));
    `;
    const out = await runNode(script, {
      NODE_OPTIONS: "--insecure-http-parser --max-http-header-size=1048576",
    });
    expect(unexpectedStderr(out.stderr), out.stderr).toEqual([]);
    expect(out.code, out.stderr).toBe(0);
    expect(out.stdout).toBe("TransportError network,TransportError network");
  }, 30_000);
});

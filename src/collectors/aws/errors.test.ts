import { once } from "node:events";
import { type AddressInfo, connect, createServer } from "node:net";
import { GetPublicAccessBlockCommand, S3ControlClient } from "@aws-sdk/client-s3-control";
import { afterEach, describe, expect, it } from "vitest";
import { formatEgressConfig, parseEgressConfig } from "../../egress/config.js";
import {
  createEgressProxy,
  EGRESS_REFUSAL_CODES,
  EGRESS_REFUSALS,
  type EgressLimits,
  type EgressRefusal,
} from "../../egress/proxy.js";
import { createRequestHandler, HttpError, ProxyTunnelError, request } from "../../net/http.js";
import { type LogTarget, obsLog } from "../../obs/log.js";
import { accessDenied, notFound, serverError, throttled } from "./__fixtures__/context.js";
import { classifyAwsError, tokenOf } from "./errors.js";
import { outsideAllowSet } from "./paginate.js";

describe("classifyAwsError", () => {
  it("recognizes throttling by name, retryable trait and HTTP 429", () => {
    expect(classifyAwsError(throttled())).toMatchObject({
      code: "ThrottlingException",
      cls: "Throttled",
      retryable: true,
    });
    expect(classifyAwsError(throttled("Throttling")).cls).toBe("Throttled");
    const e = Object.assign(new Error("x"), { name: "Weird", $metadata: { httpStatusCode: 429 } });
    expect(classifyAwsError(e).cls).toBe("Throttled");
  });

  it("recognizes access denied, not found, timeouts and transient server errors", () => {
    expect(classifyAwsError(accessDenied())).toMatchObject({ cls: "AccessDenied", retryable: false, status: 403 });
    expect(classifyAwsError(accessDenied("UnauthorizedOperation")).cls).toBe("AccessDenied");
    expect(classifyAwsError(notFound())).toMatchObject({ cls: "NotFound", retryable: false });
    expect(classifyAwsError(Object.assign(new Error("t"), { name: "TimeoutError" }))).toMatchObject({
      cls: "Timeout",
      retryable: true,
    });
    expect(classifyAwsError(Object.assign(new Error("t"), { name: "Error", code: "ECONNRESET" }))).toMatchObject({
      code: "ECONNRESET",
      cls: "Transient",
      retryable: true,
    });
    expect(classifyAwsError(serverError())).toMatchObject({ cls: "Transient", retryable: true, status: 500 });
  });

  it("a tunnel that never came up is transient and retried; the proxy's own refusal is not", () => {
    const failed = new ProxyTunnelError("TunnelFailed", "CONNECT kms.us-west-2.amazonaws.com:443: no reply");
    expect(classifyAwsError(failed)).toEqual({
      code: "TunnelFailed",
      cls: "Transient",
      retryable: true,
      status: undefined,
    });
    const denied = new ProxyTunnelError("ProxyDenied", "CONNECT example: 403", 403);
    expect(classifyAwsError(denied).retryable).toBe(false);
  });

  // The egress pod runs the in-house proxy (src/egress/proxy.ts), so the subject of this case moved from squid's
  // X-Squid-Error to the proxy's own X-Wardensec-Egress header and its closed codes.
  it("names the egress proxy's CONNECT refusal ProxyDenied, never AccessDenied", () => {
    const replayed = Object.assign(new Error(""), {
      name: "403",
      $metadata: { httpStatusCode: 403 },
      $response: { headers: { "x-wardensec-egress": "EGRESS_HOST_REFUSED" } },
    });
    expect(classifyAwsError(replayed)).toEqual({
      code: "ProxyDenied",
      cls: "Other",
      retryable: false,
      status: 403,
      hostRefused: true,
    });
    const codeless = Object.assign(new Error("x"), { $metadata: { httpStatusCode: 403 } });
    expect(classifyAwsError(codeless).code).toBe("ProxyDenied");
    // A 403 that carries an AWS error code is the service's denial.
    expect(classifyAwsError(accessDenied("AccessDenied")).cls).toBe("AccessDenied");
    // squid's header is not a signal: a service 403 that carries it stays the service's.
    const coded = Object.assign(accessDenied("AccessDenied"), { $response: { headers: { "x-squid-error": "E" } } });
    expect(classifyAwsError(coded).cls).toBe("AccessDenied");
  });

  // Each closed refusal, as TunnelAgent raises it (net/http.ts ProxyTunnelError, the code read off the header) and as
  // a replayed answer carries it: a policy refusal is never retried; a busy proxy, a head timeout and a failed
  // resolve or upstream dial are the proxy's transient state, retried as the proxy intends.
  const EXPECTED: Record<EgressRefusal, { cls: string; retryable: boolean }> = {
    EGRESS_NOT_CONNECT: { cls: "Other", retryable: false },
    EGRESS_BAD_REQUEST: { cls: "Other", retryable: false },
    EGRESS_PORT_REFUSED: { cls: "Other", retryable: false },
    EGRESS_HOST_REFUSED: { cls: "Other", retryable: false },
    EGRESS_ADDRESS_REFUSED: { cls: "Other", retryable: false },
    EGRESS_HEAD_TIMEOUT: { cls: "Timeout", retryable: true },
    EGRESS_RESOLVE_FAILED: { cls: "Transient", retryable: true },
    EGRESS_UPSTREAM_FAILED: { cls: "Transient", retryable: true },
    EGRESS_BUSY: { cls: "Transient", retryable: true },
  };

  it("classifies every closed refusal the proxy can answer, in both shapes", () => {
    expect(Object.keys(EXPECTED).sort()).toEqual([...EGRESS_REFUSAL_CODES].sort());
    for (const refusal of EGRESS_REFUSAL_CODES) {
      const status = EGRESS_REFUSALS[refusal];
      const want = EXPECTED[refusal];
      const code = want.retryable ? refusal : "ProxyDenied";
      const host = refusal === "EGRESS_HOST_REFUSED" ? { hostRefused: true } : {};
      const tunnel = new ProxyTunnelError("ProxyDenied", `CONNECT h:443: proxy answered ${status}`, status, {
        refusal,
      });
      expect(classifyAwsError(tunnel), refusal).toEqual({ code, ...want, status, ...host });
      const replayed = Object.assign(new Error(""), {
        name: String(status),
        $metadata: { httpStatusCode: status },
        $response: { headers: { "X-Wardensec-Egress": refusal } },
      });
      expect(classifyAwsError(replayed), refusal).toEqual({ code, ...want, status, ...host });
    }
  });

  it("reads a header-less refusal by its status, and never takes a header value outside the closed set", () => {
    const bare = (status: number) => new ProxyTunnelError("ProxyDenied", `proxy answered ${status}`, status);
    expect(classifyAwsError(bare(403))).toEqual({ code: "ProxyDenied", cls: "Other", retryable: false, status: 403 });
    expect(classifyAwsError(bare(405)).retryable).toBe(false);
    expect(classifyAwsError(bare(503))).toEqual({
      code: "ProxyDenied",
      cls: "Transient",
      retryable: true,
      status: 503,
    });
    expect(classifyAwsError(bare(502))).toMatchObject({ cls: "Transient", retryable: true });
    expect(classifyAwsError(bare(408))).toMatchObject({ cls: "Timeout", retryable: true });
    // A status the proxy never answers stays a refusal: nothing is retried on a guess.
    expect(classifyAwsError(bare(407))).toEqual({ code: "ProxyDenied", cls: "Other", retryable: false, status: 407 });
    expect(classifyAwsError(new ProxyTunnelError("ProxyDenied", "no status")).retryable).toBe(false);
    // A header value that is not one of the closed codes, or names a code whose status is not the answer's, is not
    // the proxy's: the status decides, and the value never becomes the code.
    for (const value of ["EGRESS_BUSY<script>", "egress_busy", "EGRESS_HOST_REFUSED"]) {
      const e = Object.assign(new Error(""), {
        name: "503",
        $metadata: { httpStatusCode: 503 },
        $response: { headers: { "x-wardensec-egress": value } },
      });
      expect(classifyAwsError(e), value).toEqual({ code: "503", cls: "Transient", retryable: true, status: 503 });
    }
  });

  it("treats anything else as a non-retryable Other and never quotes messages", () => {
    const e = new Error("secret AKIAIOSFODNN7EXAMPLE leaked");
    e.name = "ValidationError";
    expect(classifyAwsError(e)).toEqual({ code: "ValidationError", cls: "Other", retryable: false, status: undefined });
    expect(classifyAwsError("boom")).toMatchObject({ code: "UnknownError", cls: "Other" });
    expect(classifyAwsError(Object.assign(new Error("x"), { $metadata: { httpStatusCode: 418 } })).code).toBe(
      "Http418",
    );
  });

  it.each([
    ["with an explicit deny in a service control policy", "ScpDeny", true],
    ["because no service control policy allows the ec2:DescribeVpcs action", "ScpDeny", true],
    ["with an explicit deny in a VPC endpoint policy", "VpceDeny", true],
    ["because no VPC endpoint policy allows the ec2:DescribeVpcs action", "VpceDeny", true],
    ["because no identity-based policy allows the ec2:DescribeVpcs action", "IdentityPolicy", false],
  ])("reads the layer that refused from %j", (message, cause, outside) => {
    const denied = classifyAwsError(accessDenied("AccessDeniedException", `User is not authorized ${message}`));
    expect(denied).toMatchObject({ cls: "AccessDenied", cause });
    expect(outsideAllowSet({ stop: "AccessDenied", cause: denied.cause })).toBe(outside);
  });

  it("tokenOf keeps the Token charset and caps the length", () => {
    expect(tokenOf("Bad Name<script>")).toBe("Bad_Name_script_");
    expect(tokenOf("a".repeat(200))).toHaveLength(128);
    expect(tokenOf("")).toBe("UnknownError");
    expect(tokenOf(42, "Fallback")).toBe("Fallback");
  });
});

// The refused CONNECT end to end: the SDK through the request handler's TunnelAgent to the real in-house proxy on a
// loopback port. Nothing leaves the machine: the proxy's resolve and dial are injected.
const HOST = "123456789012.s3-control.us-west-1.amazonaws.com";
const closers: (() => void)[] = [];
afterEach(() => {
  for (const c of closers.splice(0)) c();
});

const silent: LogTarget = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
  fatal: () => undefined,
  child: () => silent,
};

interface ProxyUnderTest {
  hosts: readonly string[];
  resolve?: () => Promise<readonly string[]>;
  dialPort?: number;
  limits?: Partial<EgressLimits>;
}

async function startProxy(o: ProxyUnderTest): Promise<number> {
  const parsed = parseEgressConfig(formatEgressConfig(o.hosts.map((host) => ({ host, class: "regional_api" }))));
  if (!parsed.ok) throw new Error(parsed.reason);
  const proxy = createEgressProxy({
    config: parsed.config,
    log: obsLog(silent),
    resolve: o.resolve ?? (async () => ["93.184.216.34"]),
    dial: (_ip, _port) => connect({ host: "127.0.0.1", port: o.dialPort ?? 9 }),
    upstreamPort: 443,
    ...(o.limits === undefined ? {} : { limits: o.limits }),
  });
  proxy.server.listen(0, "127.0.0.1");
  await once(proxy.server, "listening");
  closers.push(() => void proxy.close(0));
  return (proxy.server.address() as AddressInfo).port;
}

async function refusedThroughProxy(o: ProxyUnderTest): Promise<unknown> {
  const port = await startProxy(o);
  const handler = createRequestHandler(
    { HTTPS_PROXY: `http://127.0.0.1:${port}`, NO_PROXY: "127.0.0.1" },
    { connectionTimeoutMs: 2_000, requestTimeoutMs: 2_000 },
  );
  const client = new S3ControlClient({
    region: "us-west-1",
    credentials: { accessKeyId: "AKIAIOSFODNN7EXAMPLE", secretAccessKey: "example-secret-not-a-real-key" },
    requestHandler: handler,
    maxAttempts: 1,
  });
  closers.push(() => {
    handler.destroy();
    client.destroy();
  });
  return client.send(new GetPublicAccessBlockCommand({ AccountId: "123456789012" })).then(
    () => {
      throw new Error("the proxy let the CONNECT through");
    },
    (e: unknown) => e,
  );
}

// The same refusal through the plain client (net/http.ts request), which reports it as HttpError("ProxyDenied").
async function refusedThroughRequest(o: ProxyUnderTest): Promise<unknown> {
  const port = await startProxy(o);
  const host = o.hosts[0] ?? HOST;
  return request(`https://${host}/`, { timeoutMs: 2_000 }, { HTTPS_PROXY: `http://127.0.0.1:${port}` }).then(
    () => {
      throw new Error("the proxy let the CONNECT through");
    },
    (e: unknown) => e,
  );
}

async function closedPort(): Promise<number> {
  const s = createServer();
  s.listen(0, "127.0.0.1");
  await once(s, "listening");
  const port = (s.address() as AddressInfo).port;
  await new Promise<void>((r) => s.close(() => r()));
  return port;
}

describe("classifyAwsError over the in-house proxy's real refusals", () => {
  it("a host off the allowlist is a policy refusal, never retried and never AccessDenied", async () => {
    const e = await refusedThroughProxy({ hosts: ["sts.us-west-1.amazonaws.com"] });
    expect(e).toBeInstanceOf(ProxyTunnelError);
    expect((e as ProxyTunnelError).refusal).toBe("EGRESS_HOST_REFUSED");
    expect(classifyAwsError(e)).toEqual({
      code: "ProxyDenied",
      cls: "Other",
      retryable: false,
      status: 403,
      hostRefused: true,
    });
  });

  it("a host that resolves only inward is a policy refusal", async () => {
    const e = await refusedThroughProxy({ hosts: [HOST], resolve: async () => ["10.0.0.1"] });
    expect(classifyAwsError(e)).toEqual({ code: "ProxyDenied", cls: "Other", retryable: false, status: 403 });
  });

  // The plain client's error carries the proxy's closed code too, so a busy proxy reads as busy whichever client met
  // it, and a policy refusal stays a refusal.
  it("tells a busy proxy from a policy refusal through the plain client", async () => {
    const busy = await refusedThroughRequest({ hosts: [HOST], limits: { maxConnections: 0 } });
    expect(busy).toBeInstanceOf(HttpError);
    expect(busy).toMatchObject({ code: "ProxyDenied", status: 503, refusal: "EGRESS_BUSY" });
    expect(classifyAwsError(busy)).toEqual({ code: "EGRESS_BUSY", cls: "Transient", retryable: true, status: 503 });
    const refused = await refusedThroughRequest({ hosts: [HOST], resolve: async () => ["10.0.0.1"] });
    expect(refused).toMatchObject({ code: "ProxyDenied", status: 403, refusal: "EGRESS_ADDRESS_REFUSED" });
    expect(classifyAwsError(refused)).toEqual({ code: "ProxyDenied", cls: "Other", retryable: false, status: 403 });
  });

  it("a busy proxy, a failed resolve and a failed upstream dial are retried", async () => {
    const busy = await refusedThroughProxy({ hosts: [HOST], limits: { maxConnections: 0 } });
    expect(classifyAwsError(busy)).toEqual({ code: "EGRESS_BUSY", cls: "Transient", retryable: true, status: 503 });
    const unresolved = await refusedThroughProxy({
      hosts: [HOST],
      resolve: () => Promise.reject(Object.assign(new Error("no such host"), { code: "ENOTFOUND" })),
    });
    expect(classifyAwsError(unresolved)).toEqual({
      code: "EGRESS_RESOLVE_FAILED",
      cls: "Transient",
      retryable: true,
      status: 502,
    });
    const undialled = await refusedThroughProxy({ hosts: [HOST], dialPort: await closedPort() });
    expect(classifyAwsError(undialled)).toEqual({
      code: "EGRESS_UPSTREAM_FAILED",
      cls: "Transient",
      retryable: true,
      status: 502,
    });
  });
});

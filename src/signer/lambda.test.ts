import { readFileSync } from "node:fs";
import { afterEach, describe, expect, it, vi } from "vitest";
import { heartbeatWarning } from "../verifier/heartbeat.js";
import {
  type AlbEvent,
  albResultOf,
  handler,
  requestOf,
  resetSignerConfigForTest,
  SIGNER_ENV,
  SIGNER_FUNCTION_NAME,
  SignerConfigError,
  signerConfigFromEnv,
} from "./lambda.js";
import { handleSignerRequest, type SignerConfig } from "./server.js";

// the signer is a pinned function behind the edge. It answers exactly what the pod answered, for the same requests, and
// nothing else; it logs nothing and reads only its four environment values.

const ENV = {
  WARDEN_CONSOLE_HOSTNAME: "wardensec.example.com",
  WARDEN_SIGNING_HOSTNAME: "sign.wardensec.example.com",
  WARDEN_LOGIN_ORIGIN: "https://wardensec-dev-3f9a1c2e.auth.eu-central-1.amazoncognito.com",
  WARDEN_INSTALL_ID: "a2b3c4d5",
} as const;
const CFG: SignerConfig = {
  consoleHostname: ENV.WARDEN_CONSOLE_HOSTNAME,
  signingHostname: ENV.WARDEN_SIGNING_HOSTNAME,
  instanceId: "a2b3c4d5",
  loginOrigin: ENV.WARDEN_LOGIN_ORIGIN,
};

// The shape an application load balancer sends a Lambda target (multi-value headers off).
function event(path: string, over: Partial<AlbEvent> = {}): AlbEvent {
  return {
    httpMethod: "GET",
    path,
    queryStringParameters: {},
    headers: { host: ENV.WARDEN_SIGNING_HOSTNAME, "user-agent": "test", "x-forwarded-proto": "https" },
    body: "",
    isBase64Encoded: false,
    ...over,
  };
}

const NONCE = /'nonce-([A-Za-z0-9+/=]+)'/;
function stripNonce(v: { headers: Record<string, string>; body: string }) {
  const nonce = NONCE.exec(v.headers["content-security-policy"] ?? "")?.[1] ?? "";
  const swap = (s: string) => (nonce === "" ? s : s.split(nonce).join("<nonce>"));
  return {
    headers: Object.fromEntries(Object.entries(v.headers).map(([k, x]) => [k, swap(x)])),
    body: swap(v.body),
  };
}

function withEnv(env: Record<string, string>) {
  for (const k of SIGNER_ENV) vi.stubEnv(k, env[k] ?? "");
  resetSignerConfigForTest();
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  resetSignerConfigForTest();
});

describe("the signer function", () => {
  it("serves the four pages with the pod's page and headers, less the length the load balancer sets", async () => {
    withEnv(ENV);
    for (const path of ["/sign", "/register", "/warrant", "/enrol"]) {
      const out = await handler(event(path));
      expect(out.statusCode).toBe(200);
      expect(out.statusDescription).toBe("200 OK");
      expect(out.isBase64Encoded).toBe(false);
      // /warrant carries the heartbeat words; with no state bucket named, the heartbeat could not be read.
      const words = path === "/warrant" ? heartbeatWarning(null) : null;
      const pod = handleSignerRequest({ method: "GET", url: path, headers: { host: CFG.signingHostname } }, CFG, words);
      const { "content-length": length, ...podHeaders } = pod.headers;
      expect(length).toBe(String(Buffer.byteLength(pod.body)));
      expect(out).not.toHaveProperty("multiValueHeaders");
      if (!out.headers) throw new Error("expected single-value headers");
      expect(out.headers["content-length"]).toBeUndefined();
      expect(stripNonce({ headers: out.headers, body: out.body })).toEqual(
        stripNonce({ headers: podHeaders, body: pod.body }),
      );
      expect(out.headers["content-security-policy"]).toContain("connect-src 'none';");
      expect(out.headers["content-security-policy"]).toContain(
        `form-action https://${CFG.consoleHostname} ${CFG.loginOrigin};`,
      );
    }
  });

  it("answers the load balancer's health check, which carries no signing Host, with an empty 421", async () => {
    withEnv(ENV);
    const check = await handler({ httpMethod: "GET", path: "/", headers: { "user-agent": "ELB-HealthChecker/2.0" } });
    expect(check).toMatchObject({ statusCode: 421, statusDescription: "421 Misdirected Request", body: "" });
    const consoleHost = await handler(event("/sign", { headers: { host: ENV.WARDEN_CONSOLE_HOSTNAME } }));
    expect(consoleHost.statusCode).toBe(421);
  });

  it.each(["/", "/sign/", "/signx", "/zz-does-not-exist"])(
    "shows the console link at %s through the load balancer handler",
    async (path) => {
      withEnv(ENV);
      const out = await handler(event(path));
      expect(out.statusCode).toBe(404);
      expect(out.headers?.["content-type"]).toContain("text/html");
      expect(out.body).toContain(`href="https://${CFG.consoleHostname}/"`);
      expect(out.body).not.toMatch(/<form|<script(?! data-wd-theme nonce=)/);
    },
  );

  it("keeps encoded paths, unsupported methods, queries, bodies and the WebAuthn well-known file inert", async () => {
    withEnv(ENV);
    const refused: AlbEvent[] = [
      event("/%73ign"),
      event("/.well-known/webauthn"),
      event("/sign", { httpMethod: "POST", body: "intent=x&record=y" }),
      event("/sign", { httpMethod: "HEAD" }),
      event("/warrant", { queryStringParameters: { v: "2" } }),
      event("/enrol", { multiValueQueryStringParameters: { a: ["1"] } }),
      event("/sign", { body: "x" }),
      event("/sign", { headers: { host: ENV.WARDEN_SIGNING_HOSTNAME, "transfer-encoding": "chunked" } }),
    ];
    for (const e of refused) {
      const out = await handler(e);
      expect(out.statusCode, JSON.stringify(e)).toBe(404);
      expect(out.body).toBe("");
      expect(out.headers?.["x-frame-options"]).toBe("DENY");
    }
  });

  it("reads the Host header in any case the load balancer passes it", () => {
    expect(requestOf(event("/sign", { headers: { Host: "SIGN.wardensec.example.com" } })).headers.host).toBe(
      "SIGN.wardensec.example.com",
    );
    expect(requestOf(event("/sign", { headers: null, body: null })).headers).toEqual({});
  });

  it("logs nothing: not a page, not a refusal, not the health check", async () => {
    withEnv(ENV);
    const writes: unknown[] = [];
    const keep = (c: unknown): boolean => {
      writes.push(c);
      return true;
    };
    vi.spyOn(process.stdout, "write").mockImplementation(keep);
    vi.spyOn(process.stderr, "write").mockImplementation(keep);
    for (const m of ["log", "info", "warn", "error", "debug"] as const) {
      vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void writes.push(a));
    }
    for (let i = 0; i < 50; i++) await handler(event(i % 2 === 0 ? "/" : "/sign", { headers: {} }));
    await handler(event("/warrant"));
    await handler(event("/<script>"));
    expect(writes).toEqual([]);
  });

  it("refuses to serve on an environment the edge stack did not set, and throws so AWS/Lambda counts it", async () => {
    expect(signerConfigFromEnv(ENV)).toEqual(CFG);
    const bad: [string, string][] = [
      ["WARDEN_CONSOLE_HOSTNAME", ""],
      ["WARDEN_CONSOLE_HOSTNAME", "https://wardensec.example.com"],
      ["WARDEN_SIGNING_HOSTNAME", ENV.WARDEN_CONSOLE_HOSTNAME],
      ["WARDEN_SIGNING_HOSTNAME", "Sign.wardensec.example.com"],
      ["WARDEN_LOGIN_ORIGIN", ""],
      ["WARDEN_LOGIN_ORIGIN", "https://evil.example.com"],
      ["WARDEN_LOGIN_ORIGIN", "http://wardensec-dev.auth.eu-central-1.amazoncognito.com"],
      ["WARDEN_INSTALL_ID", ""],
      ["WARDEN_INSTALL_ID", "wardensec"],
      ["WARDEN_INSTALL_ID", "A2B3C4D5"],
    ];
    for (const [k, v] of bad) {
      expect(() => signerConfigFromEnv({ ...ENV, [k]: v }), `${k}=${v}`).toThrow(SignerConfigError);
      withEnv({ ...ENV, [k]: v });
      await expect(handler(event("/sign"))).rejects.toThrow(k);
    }
  });

  it("throws rather than send a status it does not declare", () => {
    expect(() => albResultOf({ status: 500, headers: {}, body: "" })).toThrow(/does not declare/);
  });

  it("reads exactly the values the edge stack sets on wardensec-signer, and serves the install it names", () => {
    expect(SIGNER_FUNCTION_NAME).toBe("wardensec-signer");
    expect(signerConfigFromEnv(ENV).instanceId).toBe("a2b3c4d5");
    const src = readFileSync(new URL("./lambda.ts", import.meta.url), "utf8");
    const read = [...src.matchAll(/env\.(WARDEN_[A-Z_]+)/g)].map((m) => m[1]);
    expect([...new Set(read)].sort()).toEqual([...SIGNER_ENV].sort());
  });

  it("keeps all cookie clears and the redirect on a multi-value sign-out event", async () => {
    withEnv(ENV);
    const multi = {
      httpMethod: "GET",
      path: "/signout",
      multiValueHeaders: { host: [ENV.WARDEN_SIGNING_HOSTNAME], "sec-fetch-site": ["same-origin"] },
      multiValueQueryStringParameters: { client_id: ["abc123"] },
    };
    const out = await handler(multi);
    expect(out.statusCode).toBe(303);
    expect(out).not.toHaveProperty("headers");
    expect(out.multiValueHeaders?.location).toEqual([
      `${ENV.WARDEN_LOGIN_ORIGIN}/logout?client_id=abc123&logout_uri=https%3A%2F%2F${ENV.WARDEN_CONSOLE_HOSTNAME}%2Fsigned-out`,
    ]);
    expect(out.multiValueHeaders?.["clear-site-data"]).toEqual(['"cookies"']);
    expect(out.multiValueHeaders?.["set-cookie"]).toEqual(
      [0, 1, 2, 3].map((i) => `WardensecSignerAuth-${i}=; Max-Age=0; Path=/; Secure; HttpOnly`),
    );
    expect(out.multiValueHeaders?.["content-length"]).toBeUndefined();
    const mixed = { ...multi.multiValueHeaders, "sec-fetch-site": ["cross-site", "same-site"] };
    expect((await handler({ ...multi, multiValueHeaders: mixed })).statusCode).toBe(404);
  });

  it("handles same-site GET /signout?client_id=... with 303 See Other and cookie clearing, refusing cross-site and extra query params", async () => {
    withEnv(ENV);
    const client = "4n2m8k5p7q1r3s6t9u0v2w4x6y";
    const ok = await handler(
      event("/signout", {
        queryStringParameters: { client_id: client },
        headers: { host: ENV.WARDEN_SIGNING_HOSTNAME, "sec-fetch-site": "same-site" },
      }),
    );
    expect(ok.statusCode).toBe(303);
    expect(ok.statusDescription).toBe("303 See Other");
    expect(ok.headers?.location).toBe(
      `${ENV.WARDEN_LOGIN_ORIGIN}/logout?client_id=${client}&logout_uri=https%3A%2F%2F${ENV.WARDEN_CONSOLE_HOSTNAME}%2Fsigned-out`,
    );
    expect(ok.headers?.["clear-site-data"]).toBe('"cookies"');
    expect(ok.headers?.["set-cookie"]).toContain("WardensecSignerAuth-0=;");
    expect(ok).not.toHaveProperty("multiValueHeaders");

    const cross = await handler(
      event("/signout", {
        queryStringParameters: { client_id: client },
        headers: { host: ENV.WARDEN_SIGNING_HOSTNAME, "sec-fetch-site": "cross-site" },
      }),
    );
    expect(cross.statusCode).toBe(404);

    const extraQuery = await handler(
      event("/signout", {
        queryStringParameters: { client_id: client, extra: "1" },
        headers: { host: ENV.WARDEN_SIGNING_HOSTNAME, "sec-fetch-site": "same-site" },
      }),
    );
    expect(extraQuery.statusCode).toBe(404);
  });
});

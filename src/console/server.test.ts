import { createHash, randomBytes } from "node:crypto";
import { type IncomingHttpHeaders, type IncomingMessage, request } from "node:http";
import type { AddressInfo } from "node:net";
import { PassThrough } from "node:stream";
import type { DestinationStream } from "pino";
import { afterEach, describe, expect, it } from "vitest";
import type { FoldState } from "../authority/kernel/fold.js";
import { viewerReadsFrom } from "../authority/words/viewer-notice.js";
import { createObsLogger } from "../log.js";
import {
  Allowlists,
  type ConsoleProvider,
  type LoadedConfig,
  type OperatorsFile,
  PolicyFile,
  WardenConfig,
} from "../model/config.js";
import { setUntrustedKey, untrustedDigest } from "../obs/untrusted.js";
import { credentialsOf } from "../policy/enrolments.js";
import { escHtml } from "../render/escape.js";
import { ALB_PINS, albKeys, albToken } from "./__fixtures__/alb.js";
import { PEOPLE_KEY, rosterSource, rosterState } from "./__fixtures__/roster.js";
import {
  ALICE,
  browserHeaders,
  consoleHarness,
  VIEWER as HARNESS_VIEWER,
  stubToken,
  stubVerifier,
} from "./__fixtures__/signing.js";
import { CONSOLE_FONTS, fontPath } from "./fonts.js";
import { CONSOLE_CSS, CONSOLE_CSS_PATH, CONSOLE_CSS_SHA, CONSOLE_STYLESHEET, FIRST_PAINT_CSS } from "./html.js";
import { html, redirect, SIGN_OUT_COOKIES, SIGN_OUT_FORM } from "./http.js";
import { albVerifier, type IdentityVerifier } from "./identity.js";
import { IntentSigner } from "./intent.js";
import { CLIENT_ID, COGNITO_DOMAIN, consoleBlock } from "./pages/__fixtures__/console.js";
import { emailHmac } from "./roles.js";
import { ROUTES } from "./routes/index.js";
import { createConsoleServer, handleConsoleRequest, type RawRequest } from "./server.js";
import type { ConsoleStore } from "./store.js";
import type { ConsoleDeps, Route } from "./types.js";
import { NOT_INVITED, VIEWER_WAITING } from "./words/refusals.js";
import { dateTimeWords } from "./words/when.js";

const withoutFirstPaint = (body: string) =>
  body.replace(/<style nonce="[^"]+" data-snappy>([^<]*)<\/style>/, (m, css) => (css === FIRST_PAINT_CSS ? "" : m));

const HOST = "console.wardensec.example.com";
const SIGN_HOST = "sign.wardensec.example.com";
const NOW = Date.parse("2026-09-12T10:00:00Z");
// Cloudflare Access is deleted.
const PROVIDERS: readonly ConsoleProvider[] = ["alb-cognito"];
const LOGOUT = `https://${COGNITO_DOMAIN}/logout?client_id=${CLIENT_ID}&logout_uri=https%3A%2F%2Fconsole.wardensec.example.com%2Fsigned-out`;
const SIGNER_LOGOUT = `https://${SIGN_HOST}/signout?client_id=${CLIENT_ID}`;
const CLEARS = [0, 1, 2, 3].map((i) => `WardensecConsoleAuth-${i}=; Max-Age=0; Path=/; Secure; HttpOnly`);
const D = "D-01J9Q7ZZZZZZZZZZZZZZZZZZZZ";
const FID = "2QQQn5XkAB";

// The one operator is also the one admin, so the origin gate is exercised on the admin routes too: a 403 for the role
// would never reach the gate under test.
const operators: OperatorsFile = {
  viewers: ["viewer@example.com"],
  operators: [{ email: "op@example.com", credentials: [] }],
  admins: ["op@example.com"],
  approvals: { critical_suppress: 1, accept_class: 1, overlay: 1 },
};

function configFor(provider: ConsoleProvider): LoadedConfig {
  return {
    config: WardenConfig.parse({
      state: { bucket: "wardensec-state-123456789012-abcdefgh" },
      admission: { managers: ["system:serviceaccount:gitops:application-controller"] },
      console: consoleBlock(provider, HOST, SIGN_HOST),
    }),
    policy: PolicyFile.parse({}),
    allowlists: Allowlists.parse({}),
    suppressions: [],
    invalid_suppressions: [],
    operators,
    hashes: { config_hash: "0".repeat(64), suppressions_hash: "0".repeat(64), allowlists_hash: "0".repeat(64) },
    warnings: [],
  };
}

type TestDeps = ConsoleDeps & { lines: string[] };

// Deps for a console under `provider`, with a log that keeps every line it writes.
function depsFor(provider: ConsoleProvider, identity: IdentityVerifier = stubVerifier(provider)): TestDeps {
  const lines: string[] = [];
  const destination: DestinationStream = {
    write: (msg: string) => {
      lines.push(msg);
    },
  };
  return {
    config: configFor(provider),
    operators,
    people: rosterSource(["op@example.com"], ["viewer@example.com"]),
    store: { dashboard: () => Promise.resolve(null) } as unknown as ConsoleStore,
    identity,
    intents: new IntentSigner(Buffer.alloc(32, 7)),
    log: createObsLogger({ level: "debug", destination }),
    clock: () => new Date(NOW),
    newDecisionId: () => D,
    newEnrolmentId: () => "E-01J9Q7ZZZZZZZZZZZZZZZZZZZZ",
    lines,
  };
}

// A verifier that records every value the server hands it.
function watched(inner: IdentityVerifier): IdentityVerifier & { seen: unknown[] } {
  const seen: unknown[] = [];
  return {
    provider: inner.provider,
    header: inner.header,
    seen,
    verify: (value, nowMs) => {
      seen.push(value);
      return inner.verify(value, nowMs);
    },
  };
}

function logged(deps: TestDeps): Record<string, unknown>[] {
  return deps.lines.map((line) => JSON.parse(line) as Record<string, unknown>);
}

const routes: Route[] = [
  {
    method: "GET",
    pattern: /^\/$/,
    template: "/",
    role: "viewer",
    handle: (ctx) => Promise.resolve(html(200, `<p>role ${ctx.role}</p>`)),
  },
  {
    method: "POST",
    pattern: /^\/do\/(?<id>[a-z]+)$/,
    template: "/do/:id",
    role: "keeper",
    form: (p) => `do:${p.id}`,
    handle: (ctx) => Promise.resolve(redirect(`/done?x=${ctx.params.id}`)),
  },
  {
    method: "GET",
    pattern: /^\/boom$/,
    template: "/boom",
    role: "viewer",
    handle: () => Promise.reject(new Error("secret detail")),
  },
  {
    method: "GET",
    pattern: /^\/evil$/,
    template: "/evil",
    role: "viewer",
    handle: () => Promise.resolve({ status: 303, body: "", location: "//evil.example.com" }),
  },
  {
    // The sign-out's own Location, without the response that carries it.
    method: "GET",
    pattern: /^\/smuggle$/,
    template: "/smuggle",
    role: "viewer",
    handle: () => Promise.resolve({ status: 303, body: "", location: LOGOUT }),
  },
  {
    // The sign-out's cookies on another response.
    method: "GET",
    pattern: /^\/cookie$/,
    template: "/cookie",
    role: "viewer",
    handle: () => Promise.resolve({ status: 200, body: "", clearCookies: SIGN_OUT_COOKIES }),
  },
];

interface RequestOver {
  method?: string;
  url?: string;
  body?: string | null;
  email?: string | null;
  origin?: string | null;
  site?: string | null;
  headers?: IncomingHttpHeaders;
}

// A request as a browser on the console's own page sends it: POSTs carry the console's Origin as same-origin.
function req(deps: ConsoleDeps, over: RequestOver = {}): RawRequest {
  const method = over.method ?? "GET";
  const headers: IncomingHttpHeaders = { host: HOST };
  const email = over.email === undefined ? "viewer@example.com" : over.email;
  if (email !== null) headers[deps.identity.header] = stubToken(email);
  if (method === "POST") {
    headers["content-type"] = "application/x-www-form-urlencoded";
    if (over.origin !== null) headers.origin = over.origin ?? `https://${HOST}`;
    if (over.site !== null) headers["sec-fetch-site"] = over.site ?? "same-origin";
  }
  return {
    method,
    url: over.url ?? "/",
    body: over.body === undefined ? "" : over.body,
    headers: { ...headers, ...over.headers },
  };
}

function expectConsoleHeaders(headers: IncomingHttpHeaders, asset = false) {
  const csp = String(headers["content-security-policy"]);
  const nonce = /script-src 'nonce-([A-Za-z0-9+/]{24})'/.exec(csp)?.[1];
  expect(nonce).toBeDefined();
  expect(headers).toMatchObject({
    "content-security-policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'self' 'nonce-${nonce}'; font-src 'self'; img-src data:; connect-src 'self'; form-action 'self' https://${COGNITO_DOMAIN} https://${SIGN_HOST}; frame-ancestors 'none'; base-uri 'none'`,
    "referrer-policy": "same-origin",
    "strict-transport-security": "max-age=31536000",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "cache-control": asset ? "public, max-age=31536000, immutable" : "no-store",
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-resource-policy": "same-origin",
    "permissions-policy": "publickey-credentials-get=(self), publickey-credentials-create=(self)",
  });
  return nonce;
}

describe("console response headers", () => {
  const deps = depsFor("alb-cognito");
  const responses: Route[] = [
    ...routes,
    {
      method: "GET",
      pattern: /^\/download$/,
      template: "/download",
      role: "viewer",
      handle: () => Promise.resolve({ status: 200, contentType: "text/csv", body: "name\n", download: "rows.csv" }),
    },
    {
      method: "GET",
      pattern: /^\/snapshot$/,
      template: "/snapshot",
      role: "viewer",
      handle: () =>
        Promise.resolve({ status: 200, contentType: "application/json", body: "{}", cacheControl: "public" }),
    },
    {
      method: "GET",
      pattern: /^\/moved$/,
      template: "/moved",
      role: "viewer",
      handle: () => Promise.resolve(redirect("/")),
    },
  ];

  it.each<[string, RequestOver, number, string | undefined]>([
    ["page", {}, 200, "text/html"],
    ["authenticated JSON cannot opt into public caching", { url: "/snapshot" }, 200, "application/json"],
    ["download", { url: "/download" }, 200, "text/csv"],
    ["redirect", { url: "/moved" }, 303, undefined],
    ["invalid address", { url: "/".padEnd(2049, "a") }, 400, "text/html"],
    ["expired session", { email: null }, 401, "text/html"],
    ["unlisted person", { email: "stranger@example.com" }, 403, "text/html"],
    ["missing page", { url: "/missing" }, 404, "text/html"],
    ["unsupported method", { method: "PUT" }, 405, "text/html"],
    ["health check", { headers: { host: "other" } }, 421, undefined],
    ["route failure", { url: "/boom" }, 500, "text/html"],
    ["refused redirect", { url: "/evil" }, 500, undefined],
    ["stylesheet", { url: CONSOLE_CSS_PATH, email: null }, 200, "text/css"],
    ...CONSOLE_FONTS.map((face): [string, RequestOver, number, string] => [
      face.file,
      { url: fontPath(face), email: null },
      200,
      "font/woff2",
    ]),
  ])("%s", async (_, over, status, type) => {
    const out = await handleConsoleRequest(req(deps, over), deps, responses);
    expect(out.status).toBe(status);
    expect(out.headers["content-type"]?.split(";")[0]).toBe(type);
    const nonce = expectConsoleHeaders(out.headers, type === "text/css" || type === "font/woff2");
    for (const match of out.body.matchAll(/ nonce="([^"]+)"/g)) expect(match[1]).toBe(nonce);
  });

  it.each([
    ["HPE_INVALID_HEADER_TOKEN", 400],
    ["ERR_HTTP_REQUEST_TIMEOUT", 408],
    ["HPE_CHUNK_EXTENSIONS_OVERFLOW", 413],
    ["HPE_HEADER_OVERFLOW", 431],
  ] as const)("preserves the HTTP status and closes on %s", (code, status) => {
    const server = createConsoleServer(deps);
    const socket = Object.assign(new PassThrough(), { bytesWritten: 0 });
    let reply = "";
    socket.on("data", (chunk: Buffer) => {
      reply += chunk.toString();
    });
    server.emit("clientError", Object.assign(new Error("parser"), { code }), socket);
    expect(socket.destroyed).toBe(true);
    const [head, body] = reply.split("\r\n\r\n");
    expect(body).toBe("");
    const [line, ...fields] = (head ?? "").split("\r\n");
    expect(line).toMatch(new RegExp(`^HTTP/1[.]1 ${status} `));
    const headers = Object.fromEntries(fields.map((field) => field.split(": ")));
    expect(headers).toMatchObject({ Connection: "close", "Content-Length": "0" });
    expectConsoleHeaders(headers);
  });

  it("closes without appending a parser error to bytes already sent", () => {
    const socket = Object.assign(new PassThrough(), { bytesWritten: 1 });
    createConsoleServer(deps).emit("clientError", new Error("parser"), socket);
    expect(socket.destroyed).toBe(true);
    expect(socket.readableLength).toBe(0);
  });

  it.each([
    ["missing host", 400, {}, false],
    ["unsupported expectation", 417, { expect: "unsupported" }, true],
    ["oversized headers", 431, { "x-padding": "a".repeat(32_768) }, true],
    ["verification unavailable", 503, {}, true],
    ["uncaught failure", 500, {}, true],
  ] as const)("sends the policy over HTTP for %s", async (_, status, headers, setHost) => {
    const identity: IdentityVerifier = {
      ...stubVerifier("alb-cognito"),
      verify: () =>
        status === 500
          ? Promise.reject(new Error("verification failed"))
          : Promise.resolve({ ok: false, reason: "keys_unavailable", status: 503 } as const),
    };
    const server = createConsoleServer(depsFor("alb-cognito", identity), routes);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const { port } = server.address() as AddressInfo;
      const res = await new Promise<IncomingMessage>((resolve, reject) => {
        const call = request(
          {
            host: "127.0.0.1",
            port,
            agent: false,
            setHost,
            headers: setHost ? { host: HOST, ...headers } : {},
          },
          resolve,
        );
        call.on("error", reject);
        call.end();
      });
      res.resume();
      expect(res.statusCode).toBe(status);
      expectConsoleHeaders(res.headers);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

describe.each(PROVIDERS)("the console's front door under %s", (provider) => {
  const deps = depsFor(provider);
  const r = (over: RequestOver = {}) => req(deps, over);
  const send = (raw: RawRequest) => handleConsoleRequest(raw, deps, routes);

  it("puts the security headers on every response, errors included", async () => {
    for (const raw of [r(), r({ email: null }), r({ url: "/nowhere" }), r({ headers: { host: "other" } })]) {
      const out = await send(raw);
      const csp = out.headers["content-security-policy"] ?? "";
      expect(csp).toMatch(/^default-src 'none'; script-src 'nonce-[A-Za-z0-9+/=]+'/);
      expect(csp).toContain(
        provider === "alb-cognito"
          ? `; form-action 'self' https://${COGNITO_DOMAIN} https://${SIGN_HOST}; `
          : "; form-action 'self'; ",
      );
      expect(out.headers["referrer-policy"]).toBe("same-origin");
      expect(out.headers["strict-transport-security"]).toBe("max-age=31536000");
      expect(out.headers["x-content-type-options"]).toBe("nosniff");
      expect(out.headers["cache-control"]).toBe("no-store");
      expect(out.headers["permissions-policy"]).toContain("publickey-credentials-get=(self)");
      expect(out.setCookie).toBeUndefined();
    }
  });

  it("refuses a foreign Host, a missing token, and a person the roster does not know", async () => {
    const foreign = await send(r({ headers: { host: "evil.example.com" } }));
    expect(foreign.status).toBe(421);
    // 421 stays bare. It is the load balancer's health check, answered before anything is verified or logged.
    expect(foreign.body).toBe("");
    expect(foreign.headers["content-length"]).toBe("0");
    const anon = await send(r({ email: null }));
    expect(anon.status).toBe(401);
    expect(anon.body).toContain("Your sign-in could not be verified. Sign in again.");
    expect(anon.headers["content-type"]).toBe("text/html; charset=utf-8");
    // The page before a role is known carries no navigation: nothing is claimed about a session that does not exist.
    expect(anon.body).not.toContain("<nav");
    const unlisted = await send(r({ email: "stranger@example.com" }));
    expect(unlisted.status).toBe(403);
    expect(unlisted.body).toContain("stranger@example.com");
    // the roster, not a file, decides; the page says to ask a keeper and names no file.
    expect(unlisted.body).toContain("Ask an approver to invite you");
    expect(unlisted.body).toContain("under Settings, People.");
    expect(unlisted.body).not.toContain("Approvers page");
    expect(unlisted.body).not.toContain("operators.yaml");
  });

  it("tells an approved viewer in their hold when they can read, and serves them nothing", async () => {
    const state = rosterState(["op@example.com"]);
    // Off the whole minute: the page names the minute the viewer can read from, rounded up as every page rounds it.
    const from = NOW + 12 * 60_000 + 27_000;
    const reader = { email_hmac: emailHmac(PEOPLE_KEY, "soon@example.com"), display: "soon", role: "viewer" as const };
    const waiting: FoldState = {
      ...state,
      decisions: [
        {
          source: "hub",
          seq: 2,
          lm: NOW,
          body_sha256: "e".repeat(64),
          kind: "people.set",
          cls: "access",
          author: "k_fixture_0",
          subject: null,
          counted: ["k_fixture_0"],
          need: 1,
          solo: true,
          active_ms: NOW,
          lock_s: 900,
          status: "locked",
          apply_at: from,
          reader,
        },
      ],
    };
    const held = await handleConsoleRequest(
      r({ email: "soon@example.com" }),
      {
        ...deps,
        people: { fold: () => Promise.resolve(waiting), emailHmac: (e) => emailHmac(PEOPLE_KEY, e) },
      },
      routes,
    );
    expect(held.status).toBe(403);
    expect(held.body).toContain(VIEWER_WAITING.title);
    for (const line of VIEWER_WAITING.lines("soon@example.com", dateTimeWords(viewerReadsFrom(from)))) {
      expect(held.body).toContain(escHtml(line));
    }
    expect(held.body).not.toContain(NOT_INVITED.title);
    // A cancel counts only until the lock ends, before the read-from time: the page never offers that time as both.
    expect(held.body).not.toContain("until then it can still be canceled");
    expect(held.body).not.toContain("<p>role viewer</p>");
  });

  it("serves a viewer, 404s an unknown path, 405s the wrong method, and keeps operator routes from viewers", async () => {
    const ok = await send(r());
    expect(ok.status).toBe(200);
    expect(ok.body).toBe("<p>role viewer</p>");
    expect(ok.headers["content-type"]).toBe("text/html; charset=utf-8");
    const missing = await send(r({ url: "/nowhere" }));
    expect(missing.status).toBe(404);
    expect(missing.body).toContain("<title>Page not found. · Warden AI</title>");
    expect(missing.body).toContain(`<link rel="stylesheet" href="${CONSOLE_CSS_PATH}">`);
    // the first-paint rule is the one inline style a page carries; nothing else is inlined.
    expect(withoutFirstPaint(missing.body)).not.toContain("<style");
    expect(missing.body).toContain('<meta name="referrer" content="same-origin">');
    expect(missing.body.includes('<form class="signout" method="post" action="/signout">')).toBe(
      provider === "alb-cognito",
    );
    expect((await send(r({ method: "POST", url: "/" }))).status).toBe(405);
    const viewerPost = await send(r({ method: "POST", url: "/do/abc", body: "intent=x" }));
    expect(viewerPost.status).toBe(403);
  });

  it("takes a POST only urlencoded, under the size cap, with an intent for this identity and this form", async () => {
    const post = (body: string | null, type = "application/x-www-form-urlencoded") =>
      send(r({ email: "op@example.com", method: "POST", url: "/do/abc", body, headers: { "content-type": type } }));
    const good = deps.intents.issue("sub-op@example.com", "do:abc", NOW);
    const wrongType = await post(`intent=${good}`, "application/json");
    expect(wrongType.status).toBe(415);
    expect(wrongType.body).toContain("application/x-www-form-urlencoded");
    expect(wrongType.body).toContain("nothing was recorded");
    expect((await post("")).status).toBe(400);
    expect((await post(`intent=${deps.intents.issue("sub-op@example.com", "do:xyz", NOW)}`)).status).toBe(400);
    expect((await post(`intent=${deps.intents.issue("sub-viewer@example.com", "do:abc", NOW)}`)).status).toBe(400);
    expect((await post(`intent=${good}&intent=${good}`)).status).toBe(400);
    const tooBig = await post(null);
    expect(tooBig.status).toBe(413);
    expect(tooBig.body).toContain("larger than the console accepts");
    const done = await post(`intent=${good}`);
    expect(done.status).toBe(303);
    expect(done.headers.location).toBe("/done?x=abc");
  });

  // An intent refusal is more than one sentence about expiry and one log field saying "refused", or a form that reached
  // the other replica and a cross-site forgery would be the same page and the same line. They need different answers: the
  // first is Warden's own fault and the second is not.
  it("says why an intent was refused, and logs which key issued the form beside the key it holds", async () => {
    const post = (intent: string) =>
      send(
        r({
          email: "op@example.com",
          method: "POST",
          url: "/do/abc",
          body: `intent=${intent}`,
          headers: { "content-type": "application/x-www-form-urlencoded" },
        }),
      );
    const other = new IntentSigner(Buffer.alloc(32, 8));

    // The defect's shape: a form issued by a replica holding another key.
    const crossed = await post(other.issue("sub-op@example.com", "do:abc", NOW));
    expect(crossed.status).toBe(400);
    expect(crossed.body).toContain("This form came from another console");
    expect(crossed.body).toContain("carries an intent key this console does not hold");
    expect(crossed.body).toContain("runbooks/R-console-edge.md");
    expect(logged(deps).at(-1)).toMatchObject({
      path: "/do/:id",
      status: 400,
      intent: "other_key",
      intent_key: deps.intents.keyId,
      intent_issued_key: other.keyId,
      fetch_site: "same-origin",
    });

    // This console's key, past its ten minutes.
    const stale = await send(
      r({
        email: "op@example.com",
        method: "POST",
        url: "/do/abc",
        body: `intent=${deps.intents.issue("sub-op@example.com", "do:abc", NOW - 600_001)}`,
        headers: { "content-type": "application/x-www-form-urlencoded" },
      }),
    );
    expect(stale.status).toBe(400);
    expect(stale.body).toContain("This form has expired");
    expect(logged(deps).at(-1)).toMatchObject({ intent: "expired", intent_issued_key: deps.intents.keyId });

    // This console's key, in date, signing another form: the one that is worth reading twice.
    const wrongForm = await post(deps.intents.issue("sub-op@example.com", "do:xyz", NOW));
    expect(wrongForm.status).toBe(400);
    expect(wrongForm.body).toContain("This form was not accepted");
    expect(wrongForm.body).toContain("was not issued for this form and this sign-in");
    expect(logged(deps).at(-1)).toMatchObject({ intent: "mismatch", intent_issued_key: deps.intents.keyId });

    // Nothing usable at all: no token, a token sent twice, or something that is not one.
    const good = deps.intents.issue("sub-op@example.com", "do:abc", NOW);
    for (const [body, reason] of [
      ["", "absent"],
      [`intent=${good}&intent=${good}`, "absent"],
      ["intent=nope", "malformed"],
    ] as const) {
      const out = await send(
        r({
          email: "op@example.com",
          method: "POST",
          url: "/do/abc",
          body,
          headers: { "content-type": "application/x-www-form-urlencoded" },
        }),
      );
      expect(out.status, body).toBe(400);
      expect(out.body, body).toContain("did not carry an intent token this console issued");
      expect(logged(deps).at(-1), body).toMatchObject({ intent: reason, intent_issued_key: null });
    }
  });

  it("ties a failed page to its log lines by a random id on the answer, and says it failed at error", async () => {
    const deps = depsFor("alb-cognito");
    const boom = await handleConsoleRequest(req(deps, { url: "/boom" }), deps, routes);
    const id = boom.headers["x-warden-request"];
    expect(id).toMatch(/^[0-9a-f]{32}$/);
    const said = logged(deps).filter((l) => l.level === "error");
    expect(said.map((l) => [l.level, l.msg, l.request_id, l.status, l.path])).toEqual([
      ["error", "console.route.failed", id, undefined, "/boom"],
      ["error", "console.request", id, 500, "/boom"],
    ]);
    expect(deps.lines.join("")).not.toContain("secret detail");
    const again = await handleConsoleRequest(req(deps, { url: "/" }), deps, routes);
    expect(again.headers["x-warden-request"]).not.toBe(id);
    expect(logged(deps).filter((l) => l.msg === "console.request")).toHaveLength(2);
    expect(logged(deps).filter((l) => l.msg === "console.request")[1]).toMatchObject({
      level: "info",
      request_id: again.headers["x-warden-request"],
    });
    // A cached asset belongs to no one request, and an id a client sends is never taken.
    const css = await handleConsoleRequest(req(deps, { url: CONSOLE_CSS_PATH }), deps, routes);
    expect(css.headers).not.toHaveProperty("x-warden-request");
    const forged = await handleConsoleRequest(
      req(deps, { url: "/", headers: { "x-warden-request": "f".repeat(32) } }),
      deps,
      routes,
    );
    expect(forged.headers["x-warden-request"]).not.toBe("f".repeat(32));
  });

  it("logs a page's own polls at debug while they answer, and at error when they do not", async () => {
    const deps = depsFor("alb-cognito");
    let status = 200;
    const polls = ["/live.json", "/api/now"].map(
      (path): Route => ({
        method: "GET",
        pattern: new RegExp(`^${path.replace(".", "\\.")}$`),
        template: path,
        role: "viewer",
        handle: () => Promise.resolve({ status, contentType: "application/json", body: "{}" }),
      }),
    );
    for (status of [200, 304, 503])
      for (const url of ["/live.json", "/api/now"]) await handleConsoleRequest(req(deps, { url }), deps, polls);
    expect(logged(deps).map((l) => [l.level, l.status])).toEqual([
      ["debug", 200],
      ["debug", 200],
      ["debug", 304],
      ["debug", 304],
      ["error", 503],
      ["error", 503],
    ]);
  });

  it("never leaks a handler's error, never redirects off the origin, and sets no cookie but the sign-out's", async () => {
    const boom = await send(r({ url: "/boom" }));
    expect(boom.status).toBe(500);
    expect(boom.body).not.toContain("secret detail");
    expect((await send(r({ url: "/evil" }))).status).toBe(500);
    expect((await send(r({ url: "https://evil.example.com/" }))).status).toBe(400);
    for (const url of ["/smuggle", "/cookie"]) {
      const out = await send(r({ url }));
      expect(out.status, url).toBe(500);
      expect(out.headers.location, url).toBeUndefined();
      expect(out.setCookie, url).toBeUndefined();
    }
  });
});

describe("the gate's order", () => {
  it("answers a wrong Host with an empty 421 before verification, and logs nothing", async () => {
    for (const provider of PROVIDERS) {
      const identity = watched(stubVerifier(provider));
      const deps = depsFor(provider, identity);
      for (const host of ["10.0.192.5:8080", "evil.example.com", `${HOST}.evil.example.com`, SIGN_HOST, ""]) {
        const out = await handleConsoleRequest(
          { method: "GET", url: "/", body: "", headers: { host, [identity.header]: stubToken("op@example.com") } },
          deps,
          routes,
        );
        expect(out.status, host).toBe(421);
        expect(out.body).toBe("");
      }
      const hostless = await handleConsoleRequest({ method: "POST", url: "/", body: "", headers: {} }, deps, routes);
      expect(hostless.status).toBe(421);
      expect(identity.seen).toEqual([]);
      expect(deps.lines).toEqual([]);
    }
  });

  it("gives 401 to a request that carries only the load balancer's unsigned headers and a cookie", async () => {
    const identity = watched(albVerifier(ALB_PINS, albKeys()));
    const deps = depsFor("alb-cognito", identity);
    const unsigned = await handleConsoleRequest(
      {
        method: "GET",
        url: "/",
        body: "",
        headers: {
          host: HOST,
          "x-amzn-oidc-identity": "7d3b8e2a-1c4f-4a6b-9d8e-2f1a3b4c5d6e",
          "x-amzn-oidc-accesstoken": albToken(),
          "cf-access-jwt-assertion": albToken(),
          cookie: `WardensecConsoleAuth-0=${albToken()}`,
        },
      },
      deps,
      routes,
    );
    expect(unsigned.status).toBe(401);
    expect(unsigned.body).toContain("Your sign-in could not be verified. Sign in again.");
    // The verifier was handed its own header's value, which was absent, and nothing else.
    expect(identity.seen).toEqual([undefined]);
    // The same token in the one header it reads passes verification and meets the roster.
    const signed = await handleConsoleRequest(
      { method: "GET", url: "/", body: "", headers: { host: HOST, "x-amzn-oidc-data": albToken() } },
      deps,
      routes,
    );
    expect(signed.status).toBe(403);
    expect(signed.body).toContain("Ask an approver to invite you");
    // A repeated header arrives as it came, and the verifier refuses it.
    const repeated = await handleConsoleRequest(
      { method: "GET", url: "/", body: "", headers: { host: HOST, "x-amzn-oidc-data": [albToken(), albToken()] } },
      deps,
      routes,
    );
    expect(repeated.status).toBe(401);
    // Both values reach the verifier as they arrived, not one of them picked by the server.
    expect(identity.seen.at(-1)).toEqual([expect.any(String), expect.any(String)]);
  });

  // keys_unavailable is the answer a stranger meets when console-proxy or its egress allowlist is mis-wired: the
  // console is up, the sign-in provider is not reachable from it, and the person has no way to tell that apart from bad
  // DNS or a dead pod.
  it("answers a 503 from the verifier with a page that says whose problem it is", async () => {
    for (const provider of PROVIDERS) {
      const keysGone: IdentityVerifier = {
        provider,
        header: stubVerifier(provider).header,
        verify: () => Promise.resolve({ ok: false, reason: "keys_unavailable", status: 503 } as const),
      };
      const deps = depsFor(provider, keysGone);
      const out = await handleConsoleRequest(
        { method: "GET", url: "/", body: "", headers: { host: HOST, [keysGone.header]: stubToken(ALICE) } },
        deps,
        routes,
      );
      expect(out.status).toBe(503);
      expect(out.body).toContain(
        "Warden cannot reach the service that verifies your sign-in. This is a Warden configuration problem, not yours.",
      );
      // The page points at the runbook by its repository file, which an operator can open without a verified sign-in:
      // the console's own /runbooks route sits behind the very check that just failed.
      expect(out.body).toContain("runbooks/R-console-edge.md");
      expect(out.body).not.toContain("(/runbooks/");
      expect(out.headers["content-type"]).toBe("text/html; charset=utf-8");
      // The verifier's own reason never reaches the page, and the page reads nothing: no board, no ledger, no nav.
      expect(out.body).not.toContain("keys_unavailable");
      expect(out.body).not.toContain("<nav");
      expect(out.body).toContain(`<link rel="stylesheet" href="${CONSOLE_CSS_PATH}">`);
    }
  });

  it("gives an unauthenticated POST 401 before its Origin is looked at", async () => {
    for (const provider of PROVIDERS) {
      const deps = depsFor(provider);
      const out = await handleConsoleRequest(
        req(deps, { method: "POST", url: "/do/abc", email: null, origin: "https://x.example.com", site: "cross-site" }),
        deps,
        routes,
      );
      expect(out.status).toBe(401);
      expect(logged(deps).filter((l) => l.origin === "refused")).toEqual([]);
    }
  });

  it("points an unverified visitor at a runbook they can open without the sign-in that just failed", async () => {
    for (const provider of PROVIDERS) {
      const deps = depsFor(provider);
      const out = await handleConsoleRequest(req(deps, { method: "GET", url: "/", email: null }), deps, routes);
      expect(out.status).toBe(401);
      expect(out.body).toContain("runbooks/R-console-edge.md");
      expect(out.body).not.toContain("(/runbooks/");
      // The console's own copy of the runbook is behind the same check, so it is no way out of this page.
      const runbook = await handleConsoleRequest(
        req(deps, { method: "GET", url: "/runbooks/R-console-edge", email: null }),
        deps,
        routes,
      );
      expect(runbook.status).toBe(401);
    }
  });
});

// One path per POST route in the console's table, and the page each one's form is rendered on.
const POST_PATHS: readonly { path: string; from: "console" | "signer" }[] = [
  // an authority record is drafted on the console and its signed reply comes back from the signer.
  { path: "/authority/exceptions/renew-selected", from: "console" },
  { path: "/authority/suppress/draft", from: "console" },
  { path: "/authority/suppress/decide", from: "signer" },
  // the invited approver's enrolment is drafted from their panel; its record comes back from the signer.
  { path: "/authority/keeper.accept/draft", from: "console" },
  { path: "/authority/keeper.accept/decide", from: "signer" },
  // the founder's browser genesis is drafted on the console; its record comes back to the decide above.
  { path: "/genesis/draft", from: "console" },
  // onboarding's five screens post to Review on the console.
  { path: "/genesis/review", from: "console" },
  { path: "/runs/request", from: "console" },
  { path: "/runs/decide", from: "signer" },
  { path: "/passkeys/register", from: "signer" },
  { path: "/passkeys/revoke", from: "signer" },
  // a chat question is the console's own form, under the same origin gate and intent as every other.
  { path: "/chat", from: "console" },
  // the same question as JSON, behind the same gate.
  { path: "/api/chat", from: "console" },
  // a Defend plan request and its sign hand-off come from the console's pages; the signed act from the signer.
  { path: `/f/${FID}/defend/plan`, from: "console" },
  { path: "/defend/p/01J9ZK4A1B2C3D4E5F6G7H8J9K/sign", from: "console" },
  { path: "/defend/p/01J9ZK4A1B2C3D4E5F6G7H8J9K/drill", from: "console" },
  { path: "/defend/test-run/decide", from: "signer" },
  { path: "/defend/decide", from: "signer" },
  { path: "/defend/r/0123456789ab/paste", from: "console" },
  { path: "/defend/a/0123456789ab/confirm", from: "console" },
  // Undo now, Renew and Undo all.
  { path: "/defend/a/0123456789ab/undo", from: "console" },
  { path: "/defend/a/0123456789ab/renew", from: "console" },
  { path: "/defend/plans/01J9Q7ZZZZZZZZZZZZZZZZZZZZ/undo", from: "console" },
  { path: "/defend/plans/01J9Q7ZZZZZZZZZZZZZZZZZZZZ/confirm", from: "console" },
  { path: "/defend/plans/01J9Q7ZZZZZZZZZZZZZZZZZZZZ/renew", from: "console" },
  { path: "/defend/undo-all", from: "console" },
  { path: "/defend/confirm/decide", from: "signer" },
  // the case plan ask is the response panel's form; a plan's signature and a cancel come from the signer.
  { path: "/defend/plan-request", from: "console" },
  { path: "/defend/listener-policy/request", from: "console" },
  { path: "/defend/plans/01J9Q7ZZZZZZZZZZZZZZZZZZZZ/sign", from: "signer" },
  { path: "/defend/cancel/decide", from: "signer" },
  // the rule wizard's steps are the console's own form.
  { path: "/rules/new", from: "console" },
  { path: "/rules/CR-001/edit", from: "console" },
  // the Bedrock check a keeper runs from Settings › Agents.
  { path: "/settings/agents/check", from: "console" },
  // the e-mail confirmation check a keeper runs from Settings › Alerts.
  { path: "/settings/alerts/check", from: "console" },
  { path: "/settings/accounts/draft", from: "console" },
  // the access-entry check on Settings › Watching.
  { path: "/settings/watching/check", from: "console" },
  { path: "/settings/watching/advisories", from: "console" },
  // a guided step's read-only Check from Install › AWS checks.
  { path: "/install/check/dns_delegation", from: "console" },
  // "I fixed this" next-scan re-check request from a finding detail page.
  { path: `/findings/${FID}/recheck`, from: "console" },
  // Sign-out is a state-changing POST with CSRF/Origin enforcement.
  { path: "/signout", from: "console" },
];

const ORIGIN_CASES: readonly {
  name: string;
  origin: string | null;
  site: string | null;
  accepts: "console" | "signer" | null;
}[] = [
  { name: "the console's own page", origin: `https://${HOST}`, site: "same-origin", accepts: "console" },
  { name: "the signer's page", origin: `https://${SIGN_HOST}`, site: "same-site", accepts: "signer" },
  { name: "a sibling application", origin: "https://x.example.com", site: "same-site", accepts: null },
  { name: "an opaque origin", origin: "null", site: "same-origin", accepts: null },
  { name: "no Origin", origin: null, site: "same-origin", accepts: null },
  { name: "a cross-site post naming the console", origin: `https://${HOST}`, site: "cross-site", accepts: null },
  { name: "the console's origin without Sec-Fetch-Site", origin: `https://${HOST}`, site: null, accepts: null },
  { name: "the signer's origin as same-origin", origin: `https://${SIGN_HOST}`, site: "same-origin", accepts: null },
  { name: "the console's origin as same-site", origin: `https://${HOST}`, site: "same-site", accepts: null },
  { name: "the console's host over http", origin: `http://${HOST}`, site: "same-origin", accepts: null },
  { name: "an unknown Sec-Fetch-Site", origin: `https://${HOST}`, site: "same-origin, same-site", accepts: null },
];

describe.each(PROVIDERS)("the POST origin gate under %s", (provider) => {
  it("covers every POST route in the console's table, and knows which are the signer's", () => {
    for (const route of ROUTES.filter((r) => r.method === "POST")) {
      expect(
        POST_PATHS.filter((p) => route.pattern.test(p.path)),
        route.template,
      ).toHaveLength(1);
    }
    const origins = POST_PATHS.map(
      (p) => ROUTES.find((r) => r.method === "POST" && r.pattern.test(p.path))?.origin ?? "console",
    );
    expect(origins).toEqual(POST_PATHS.map((p) => p.from));
  });

  it.each(ORIGIN_CASES)("$name", async ({ origin, site, accepts }) => {
    for (const { path, from } of POST_PATHS) {
      const deps = depsFor(provider);
      const out = await handleConsoleRequest(
        req(deps, { method: "POST", url: path, body: "note=x", email: "op@example.com", origin, site }),
        deps,
        ROUTES,
      );
      const refused = logged(deps).filter((l) => l.origin === "refused");
      if (accepts === from) {
        // Past the gate: no intent was sent, so the intent step refuses it.
        expect(out.status, path).toBe(400);
        expect(refused, path).toEqual([]);
      } else {
        expect(out.status, path).toBe(403);
        // A passkey record and a decision are both signed replies, and each refusal names the page to start from
        // again: a person turned away at this gate must never be left on a page with nowhere to go.
        const passkeys = path.startsWith("/passkeys/");
        expect(out.body, path).toContain(
          from !== "signer"
            ? "This form did not come from Warden&#39;s own pages. Open the page again and resubmit."
            : passkeys
              ? `The signed reply did not come from the signing page at ${SIGN_HOST}. Start again from Passkeys.`
              : `The signed reply did not come from the signing page at ${SIGN_HOST}. Draft it again from its page.`,
        );
        expect(refused, path).toHaveLength(1);
        const expected = site === null ? "absent" : site.includes(",") ? "invalid" : site;
        expect(refused[0]?.fetch_site, path).toBe(expected);
        expect(JSON.stringify(refused[0])).not.toContain(origin ?? "no origin was sent");
      }
    }
  });
});

// The frozen decision ledger's addresses are gone. This suite's subject changed: the routes that answered 410 are
// deleted, so each address matches no route and answers 404 at a POST from any origin and at a GET, before the origin,
// the form or the intent is read, and writes nothing.
const FROZEN_PATHS = [
  `/f/${FID}/draft`,
  `/f/${FID}/decide`,
  "/config/draft",
  "/config/decide",
  "/config/admin/draft",
  "/config/admin/decide",
  "/config/admin/secret",
  `/decisions/${D}/draft`,
  `/decisions/${D}/decide`,
];

describe.each(PROVIDERS)("the frozen decision ledger's addresses under %s", (provider) => {
  it("match no route in the table, and each answers 404 from any origin, at a POST and a GET", async () => {
    for (const path of FROZEN_PATHS)
      expect(
        ROUTES.filter((r) => r.pattern.test(path)),
        path,
      ).toEqual([]);
    for (const { origin, site } of ORIGIN_CASES) {
      for (const path of FROZEN_PATHS) {
        const deps = depsFor(provider);
        const out = await handleConsoleRequest(
          req(deps, { method: "POST", url: path, body: "note=x", email: "op@example.com", origin, site }),
          deps,
          ROUTES,
        );
        expect(out.status, `${path} ${origin}`).toBe(404);
      }
    }
    const h = await consoleHarness(undefined, { provider });
    const before = [...h.bucket.objects.keys()].sort();
    for (const path of FROZEN_PATHS) {
      for (const who of [ALICE, HARNESS_VIEWER]) expect((await h.get(who, path)).status, path).toBe(404);
    }
    expect([...h.bucket.objects.keys()].sort()).toEqual(before);
  });
});

function samplePostPath(template: string): string {
  const ulid = "01J9ZK4A1B2C3D4E5F6G7H8J9K";
  const resolved = template
    .replace("/defend/plans/:id", `/defend/plans/${ulid}`)
    .replace("/plans/:id", `/plans/${ulid}`)
    .replace("/findings/:id", `/findings/${FID}`)
    .replace("/f/:id", `/f/${FID}`)
    .replace("/rules/:id", "/rules/CR-001")
    .replace(":id", ulid)
    .replace(":plan", ulid)
    .replace(":act", "0123456789ab")
    .replace(":kind", "policy.change")
    .replace(":check", "pager");
  return resolved;
}

describe("a GET on a POST action path", () => {
  it.each(PROVIDERS)(
    "answers 405 Method Not Allowed with Allow: POST and Nothing was sent under %s, for viewers and operators, and writes nothing",
    async (provider) => {
      const h = await consoleHarness(undefined, { provider });
      const snapshot = () => new Map([...h.bucket.objects].map(([k, v]) => [k, Buffer.from(v).toString("base64")]));
      const before = snapshot();
      const cases: [string, string, string][] = [
        ["/runs/request", "the Runs page", "/runs"],
        ["/runs/decide", "the Runs page", "/runs"],
      ];
      for (const [path, from, back] of cases) {
        for (const who of [ALICE, HARNESS_VIEWER]) {
          const res = await h.get(who, path);
          expect(res.status, `${who} ${path}`).toBe(405);
          expect(res.headers.allow, `${who} ${path}`).toBe("POST");
          expect(res.body).toContain("<h1>Nothing was sent</h1>");
          expect(res.body).toContain(
            `Nothing was sent: this address accepts form submissions only. Start from ${from}.`,
          );
          expect(res.body).not.toContain("sign-in ended");
          expect(res.body).not.toContain("Not recorded");
          expect(res.body).not.toContain("Draft");
          expect(res.body).toContain(`<a href="${back}">`);
          const main = res.body.slice(res.body.indexOf("<main"), res.body.indexOf("</main>"));
          expect(main).not.toContain('name="intent"');
        }
      }
      expect(snapshot()).toEqual(before);
    },
  );

  it("walks every POST route registered in ROUTES and proves plain GET never returns 200 blaming an ended sign-in", async () => {
    const h = await consoleHarness();
    const postRoutes = ROUTES.filter((r) => r.method === "POST");
    expect(postRoutes.length).toBeGreaterThan(20);
    // Routes that intentionally have their own GET page (not a POST-only action endpoint).
    const dualMethodTemplates = new Set(["/chat", "/rules/new", "/rules/:id/edit", "/defend/plans/:id/sign"]);
    let guarded = 0;
    for (const r of postRoutes) {
      const path = samplePostPath(r.template);
      expect(r.pattern.test(path), `sample path ${path} must match ${r.template}`).toBe(true);
      const res = await h.get(ALICE, path);
      expect(res.body, `GET ${path}`).not.toContain("Your sign-in ended");
      expect(res.body, `GET ${path}`).not.toContain("<h1>Not recorded</h1>");
      if (!dualMethodTemplates.has(r.template)) {
        expect(res.status, `GET ${path} (${r.template})`).toBe(405);
        expect(res.headers.allow, `Allow header on GET ${path}`).toContain("POST");
        expect(res.body, `GET ${path}`).toContain("Nothing was sent");
        guarded += 1;
      }
    }
    expect(guarded).toBeGreaterThan(20);
  });

  it("answers 401 with sign-in ended and Sign in again when POST /runs/request arrives with an expired session", async () => {
    const h = await consoleHarness();
    const res = await handleConsoleRequest(
      {
        method: "POST",
        url: "/runs/request",
        headers: {
          host: HOST,
          origin: `https://${HOST}`,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: "reason=manual",
      },
      h.deps,
    );
    expect(res.status).toBe(401);
    expect(res.body).toContain("sign-in ended");
    expect(res.body).toContain("Sign in again");
  });
});

describe("sign-in passkey enrollment", () => {
  const wirePasskeySignIn = (h: Awaited<ReturnType<typeof consoleHarness>>, mode: "on" | "off") => {
    const sha = createHash("sha256").update(mode, "utf8").digest("hex");
    const param = { stack: "edge", name: "PasskeySignIn", value_sha256: sha, shown: mode, by: null };
    const state = {
      ...rosterState([ALICE], [HARNESS_VIEWER]),
      degraded: null,
      genesis: { params: [param] },
      install_records: { params: [param] },
    } as unknown as FoldState;
    h.deps.people = { fold: async () => state, emailHmac: (e) => emailHmac(PEOPLE_KEY, e) };
    const host = h.deps.config.config.console.hostname ?? "";
    h.deps.signInCallbacks = async () => [
      `https://${host}/oauth2/idpresponse`,
      ...(mode === "on" ? [`https://${host}/sign-in/passkey/return`] : []),
    ];
  };

  it("uses the configured Cognito domain and a dedicated callback behind the console session", async () => {
    const h = await consoleHarness();
    wirePasskeySignIn(h, "on");
    const start = await h.get(HARNESS_VIEWER, "/sign-in/passkey?redirect_uri=https://example.org/");
    expect(start.status).toBe(200);
    expect(start.body).toContain("<h1>Add a sign-in passkey</h1>");
    expect(start.body).toContain(
      `href="https://${COGNITO_DOMAIN}/passkeys/add?client_id=${CLIENT_ID}&amp;redirect_uri=https%3A%2F%2Fconsole.wardensec.example.com%2Fsign-in%2Fpasskey%2Freturn"`,
    );
    expect(start.body).not.toContain("example.org");
    const returned = await h.get(HARNESS_VIEWER, "/sign-in/passkey/return?code=unused&state=ignored");
    expect([returned.status, returned.headers.location, returned.setCookie, returned.body]).toEqual([
      303,
      "/",
      undefined,
      "",
    ]);
  });

  it("surfaces the sign-in passkey enrollment link on /passkeys when on and refuses /sign-in/passkey when off", async () => {
    const h = await consoleHarness(undefined, { edge: true });
    wirePasskeySignIn(h, "on");
    const passkeys = await h.get(ALICE, "/passkeys");
    expect(passkeys.status).toBe(200);
    expect(passkeys.body).toContain('href="/sign-in/passkey"');
    expect((await h.get(ALICE, "/sign-in/passkey")).status).toBe(200);

    h.deps.signInCallbacks = async () => null;
    const pending = await h.get(ALICE, "/sign-in/passkey");
    expect(pending.status).toBe(404);
    expect(pending.body).not.toContain("Passkey sign-in is off on this install");

    wirePasskeySignIn(h, "off");
    const off = await h.get(ALICE, "/sign-in/passkey");
    expect(off.status).toBe(404);
    expect(off.body).toContain("Passkey sign-in is off on this install");
  });
});

describe("POST /signout", () => {
  it("refuses GET /signout with 405, refuses cross-origin/missing-intent POST, and clears console+signer cookies on valid POST", async () => {
    const h = await consoleHarness();
    // GET /signout is refused with 405 Allow: POST so cross-site img/link navigations cannot log out a user.
    const getOut = await h.get(HARNESS_VIEWER, "/signout");
    expect(getOut.status).toBe(405);
    expect(getOut.headers.allow).toBe("POST");
    expect(getOut.setCookie).toBeUndefined();

    // Missing or wrong CSRF intent on POST /signout is refused with 400 and clears no cookies.
    const badIntent = await h.post(HARNESS_VIEWER, "/signout", { intent: "bad" });
    expect(badIntent.status).toBe(400);
    expect(badIntent.setCookie).toBeUndefined();

    // Valid POST /signout clears WardensecConsoleAuth-0..3, emits Clear-Site-Data, and chains to the signing host.
    const out = await h.post(HARNESS_VIEWER, "/signout", {}, SIGN_OUT_FORM);
    expect(out.status).toBe(303);
    expect(out.headers.location).toBe(SIGNER_LOGOUT);
    expect(out.headers["clear-site-data"]).toBe('"cookies"');
    expect(out.headers["x-frame-options"]).toBe("DENY");
    expect(out.setCookie).toEqual(CLEARS);
    expect(out.body).toBe("");

    const server = createConsoleServer(h.deps);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const { port } = server.address() as AddressInfo;
    try {
      const intent = h.intent(HARNESS_VIEWER, SIGN_OUT_FORM);
      const body = new URLSearchParams({ intent }).toString();
      // Cross-site POST /signout is rejected by the origin gate with 403.
      const crossSite = await new Promise<{ status: number; headers: IncomingHttpHeaders }>((resolve, reject) => {
        const call = request(
          {
            host: "127.0.0.1",
            port,
            path: "/signout",
            method: "POST",
            agent: false,
            headers: {
              ...browserHeaders(h.deps.identity, HARNESS_VIEWER, "POST", "/signout"),
              origin: "https://evil.example.com",
              "sec-fetch-site": "cross-site",
              "content-type": "application/x-www-form-urlencoded",
              "content-length": String(Buffer.byteLength(body)),
            },
          },
          (res) => {
            res.resume();
            res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers }));
          },
        );
        call.on("error", reject);
        call.end(body);
      });
      expect(crossSite.status).toBe(403);
      expect(crossSite.headers["set-cookie"]).toBeUndefined();

      // Same-origin POST /signout with valid intent clears console cookies and chains to the signer /signout.
      const reply = await new Promise<{ status: number; headers: IncomingHttpHeaders }>((resolve, reject) => {
        const call = request(
          {
            host: "127.0.0.1",
            port,
            path: "/signout",
            method: "POST",
            agent: false,
            headers: {
              ...browserHeaders(h.deps.identity, HARNESS_VIEWER, "POST", "/signout"),
              "content-type": "application/x-www-form-urlencoded",
              "content-length": String(Buffer.byteLength(body)),
            },
          },
          (res) => {
            res.resume();
            res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers }));
          },
        );
        call.on("error", reject);
        call.end(body);
      });
      expect(reply.status).toBe(303);
      expect(reply.headers.location).toBe(SIGNER_LOGOUT);
      expect(reply.headers["clear-site-data"]).toBe('"cookies"');
      expect(reply.headers["set-cookie"]).toEqual(CLEARS);

      // Oversized declared Content-Length fails immediately with 413 and Connection: close without waiting for body bytes.
      const oversized = await new Promise<{ status: number; headers: IncomingHttpHeaders }>((resolve) => {
        const call = request(
          {
            host: "127.0.0.1",
            port,
            path: "/signout",
            method: "POST",
            agent: false,
            headers: {
              ...browserHeaders(h.deps.identity, HARNESS_VIEWER, "POST", "/signout"),
              "content-type": "application/x-www-form-urlencoded",
              "content-length": String(500_000),
            },
          },
          (res) => {
            res.resume();
            res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers }));
          },
        );
        call.on("error", () => undefined);
        // Send a tiny chunk and leave the stream open: server must answer 413 immediately instead of hanging.
        call.write("intent=abc");
      });
      expect(oversized.status).toBe(413);
      expect(oversized.headers.connection).toBe("close");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("refuses protocol-relative Referer in backOf() on POST refusal pages", async () => {
    const h = await consoleHarness();
    const res = await handleConsoleRequest(
      {
        method: "POST",
        url: "/signout",
        headers: {
          ...browserHeaders(h.deps.identity, HARNESS_VIEWER, "POST", "/signout"),
          referer: `https://${HOST}//evil.example.com/phish`,
          "content-type": "application/x-www-form-urlencoded",
        },
        body: "intent=invalid",
      },
      h.deps,
    );
    expect(res.status).toBe(400);
    expect(res.body).not.toContain("//evil.example.com");
  });

  // The cloudflare-access case (sign-out is the 404 any unknown path gets) went with the provider.
});

describe("the request log", () => {
  // The key Untrusted fields hash under is module state; a known one makes each hash checkable, and a fresh random
  // one is left behind, as a process starts with.
  const KEY = Buffer.alloc(32, 9);
  afterEach(() => {
    setUntrustedKey(randomBytes(32));
  });

  it("names the identity by key alone: no e-mail, token, cookie or header value in any line", async () => {
    setUntrustedKey(KEY);
    const keyOf = (email: string) => `cognito:${createHash("sha256").update(email).digest("hex").slice(0, 32)}`;
    const deps = depsFor("alb-cognito", stubVerifier("alb-cognito", keyOf));
    const emails = ["op@example.com", "viewer@example.com", "stranger@example.com"];
    const secrets = {
      cookie: "WardensecConsoleAuth-0=c2Vzc2lvbi1zZWNyZXQtdmFsdWU",
      accessToken: "eyJhY2Nlc3MiOiJ0b2tlbi12YWx1ZSJ9.e30.c2ln",
      unsignedIdentity: "0f5c3a0e-7c1d-4a52-9a0e-3b1d2f8b9c11",
      userAgent: "Mozilla/5.0 (agent-under-test)",
      sibling: "https://x.example.com",
      malformed: "not-a-token-value",
      query: "query-value-under-test",
    };
    const common: IncomingHttpHeaders = {
      cookie: secrets.cookie,
      "x-amzn-oidc-accesstoken": secrets.accessToken,
      "x-amzn-oidc-identity": secrets.unsignedIdentity,
      "user-agent": secrets.userAgent,
    };
    const raws: RawRequest[] = [
      { method: "GET", url: "/", body: "", headers: { host: "10.0.192.5:8080", ...common } },
      { method: "GET", url: "/", body: "", headers: { host: HOST, ...common } },
      { method: "GET", url: "/", body: "", headers: { host: HOST, "x-amzn-oidc-data": secrets.malformed, ...common } },
      ...emails.map(
        (email): RawRequest => ({
          method: "GET",
          url: `/?q=${secrets.query}`,
          body: "",
          headers: { host: HOST, "x-amzn-oidc-data": stubToken(email), ...common },
        }),
      ),
      req(deps, {
        method: "POST",
        url: "/do/abc",
        body: "intent=x",
        email: "op@example.com",
        origin: secrets.sibling,
        site: "same-site",
        headers: common,
      }),
      req(deps, { method: "POST", url: "/do/abc", body: "intent=x", email: "op@example.com", headers: common }),
      req(deps, { url: "/boom", email: "op@example.com", headers: common }),
    ];
    for (const raw of raws) await handleConsoleRequest(raw, deps, routes);
    const text = deps.lines.join("");
    expect(deps.lines.length).toBeGreaterThan(5);
    for (const value of [...emails, ...emails.map(stubToken), ...Object.values(secrets)]) {
      expect(text, value).not.toContain(value);
    }
    // The identity is named by the hash of its key: the key itself is not written either.
    expect(text).not.toContain(keyOf("op@example.com"));
    // Each line names the identity that acted, as the hash of its key under the install's key: the console resolves
    // it to a person from evidence, and two people never share one.
    const hashOf = (email: string): string => untrustedDigest(KEY, keyOf(email));
    const known = new Set(emails.map(hashOf));
    expect(known.size).toBe(emails.length);
    const subs = logged(deps)
      .map((l) => l.sub as { h?: unknown } | undefined)
      .filter((sub) => sub !== undefined);
    expect(subs.length).toBeGreaterThan(0);
    for (const sub of subs) expect(known.has(String(sub.h)), String(sub.h)).toBe(true);
    // The operator's own requests carry the operator's hash and no other.
    // In request order: the three identities' page loads, then the operator's two posts and the page that failed.
    expect(subs.map((sub) => sub.h)).toEqual([
      hashOf("op@example.com"),
      hashOf("viewer@example.com"),
      hashOf("stranger@example.com"),
      hashOf("op@example.com"),
      hashOf("op@example.com"),
      hashOf("op@example.com"),
    ]);
    expect(logged(deps).filter((l) => l.origin === "refused")).toMatchObject([
      { origin: "refused", fetch_site: "same-site", path: "/do/:id", status: 403 },
    ]);
  });
});

// The console transport invariants: the console previously served 24,342 bytes of inline CSS under a
// per-response nonce, which made it uncacheable and re-sent it on every navigation; and it wrote content-length over a
// raw string and never once wrote content-encoding, so /findings went over the wire at its measured 183,065 bytes.
describe("the stylesheet and the wire", () => {
  it("serves the stylesheet at its own content-addressed path, immutable, before any identity is checked", async () => {
    const h = await consoleHarness();
    // No identity header at all: this is the path the 401 and the 503 page link to, and a stylesheet that answered 401
    // would leave exactly those two pages unstyled.
    const out = await handleConsoleRequest(
      { method: "GET", url: CONSOLE_CSS_PATH, body: "", headers: { host: HOST } },
      h.deps,
    );
    expect(out.status).toBe(200);
    expect(out.headers["content-type"]).toBe("text/css; charset=utf-8");
    expect(out.headers["cache-control"]).toBe("public, max-age=31536000, immutable");
    // The served file is the font faces and then the rules (html.ts CONSOLE_STYLESHEET).
    expect(out.body).toBe(CONSOLE_STYLESHEET);
    // The path is the hash of the bytes, so a changed stylesheet is a changed URL and a cached one cannot go stale.
    expect(CONSOLE_CSS_PATH).toBe(`/a/${CONSOLE_CSS_SHA}.css`);
    expect(createHash("sha256").update(CONSOLE_STYLESHEET, "utf8").digest("hex").startsWith(CONSOLE_CSS_SHA)).toBe(
      true,
    );
    // Any other path under the prefix is nothing: it is one file, not a directory.
    const other = await handleConsoleRequest(
      { method: "GET", url: "/a/0123456789abcdef0123456789abcdef.css", body: "", headers: { host: HOST } },
      h.deps,
    );
    expect(other.status).toBe(401);
  });

  it("sets capitals on .label alone and carries no inline style anywhere on a page", async () => {
    const h = await consoleHarness();
    // authority-and-license.md gives labels capitals and tracking; nothing else in the stylesheet has them
    // (html.test.ts reads it rule by rule).
    expect(CONSOLE_CSS.match(/text-transform:uppercase/g)).toHaveLength(1);
    expect(CONSOLE_CSS).toContain(".label{");
    for (const url of ["/", "/findings", "/decisions/config"]) {
      const out = await h.get(HARNESS_VIEWER, url);
      // but the first-paint rule, which paints the background before the stylesheet arrives.
      expect((out.body.match(/<style/g) ?? []).length, url).toBeLessThanOrEqual(1);
      expect(withoutFirstPaint(out.body), url).not.toContain("<style");
      expect(out.body, url).not.toMatch(/\sstyle="/);
    }
  });

  it("serves each font as its own bytes at its content-addressed path, before any identity is checked", async () => {
    const h = await consoleHarness();
    for (const face of CONSOLE_FONTS) {
      const out = await handleConsoleRequest(
        { method: "GET", url: fontPath(face), body: "", headers: { host: HOST } },
        h.deps,
      );
      expect(out.status, face.file).toBe(200);
      expect(out.headers["content-type"]).toBe("font/woff2");
      expect(out.headers["cache-control"]).toBe("public, max-age=31536000, immutable");
      expect(out.headers["content-security-policy"]).toContain("; font-src 'self'; ");
      expect(out.body).toBe("");
      const bytes = Buffer.from(out.bytes ?? new Uint8Array());
      expect(out.headers["content-length"]).toBe(String(bytes.length));
      expect(createHash("sha256").update(bytes).digest("hex")).toBe(face.sha256);
    }
    // A woff2 name that is not one of the six, and a POST to one that is, go through the front door like anything else.
    const other = await handleConsoleRequest(
      { method: "GET", url: `/a/${"0".repeat(64)}.woff2`, body: "", headers: { host: HOST } },
      h.deps,
    );
    expect(other.status).toBe(401);
    const face = CONSOLE_FONTS[0] as (typeof CONSOLE_FONTS)[number];
    const post = await handleConsoleRequest(
      { method: "POST", url: fontPath(face), body: "", headers: { host: HOST } },
      h.deps,
    );
    expect(post.bytes).toBeUndefined();
    expect(post.status).toBe(401);
  });

  it("writes a font to the socket as it is, uncompressed, whatever the client offers", async () => {
    const h = await consoleHarness();
    const server = createConsoleServer(h.deps);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const { port } = server.address() as AddressInfo;
    const face = CONSOLE_FONTS[1] as (typeof CONSOLE_FONTS)[number];
    try {
      const got = await new Promise<{ headers: IncomingHttpHeaders; body: Buffer }>((resolve, reject) => {
        const req = request(
          {
            host: "127.0.0.1",
            port,
            path: fontPath(face),
            agent: false,
            headers: { host: HOST, "accept-encoding": "gzip" },
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on("data", (c: Buffer) => chunks.push(c));
            res.on("end", () => resolve({ headers: res.headers, body: Buffer.concat(chunks) }));
          },
        );
        req.on("error", reject);
        req.end();
      });
      expect(got.headers["content-encoding"]).toBeUndefined();
      expect(got.headers["content-type"]).toBe("font/woff2");
      expect(createHash("sha256").update(got.body).digest("hex")).toBe(face.sha256);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("compresses a page over a socket and says so, and leaves a client that did not ask for it alone", async () => {
    const h = await consoleHarness();
    const server = createConsoleServer(h.deps);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const { port } = server.address() as AddressInfo;
    const fetchRaw = (path: string, encoding: string | null) =>
      new Promise<{ headers: IncomingHttpHeaders; bytes: number }>((resolve, reject) => {
        const headers: Record<string, string> = {
          ...browserHeaders(h.deps.identity, HARNESS_VIEWER, "GET", path),
        };
        if (encoding !== null) headers["accept-encoding"] = encoding;
        const call = request({ host: "127.0.0.1", port, path, method: "GET", agent: false, headers }, (res) => {
          let bytes = 0;
          res.on("data", (chunk: Buffer) => {
            bytes += chunk.length;
          });
          res.on("end", () => resolve({ headers: res.headers, bytes }));
        });
        call.on("error", reject);
        call.end();
      });
    try {
      const plain = await fetchRaw("/findings", null);
      expect(plain.headers["content-encoding"]).toBeUndefined();
      // `vary` is set whichever way it went, so a shared cache cannot hand a gzip body to a client that did not ask.
      expect(plain.headers.vary).toBe("accept-encoding");
      const packed = await fetchRaw("/findings", "gzip, deflate, br");
      expect(packed.headers["content-encoding"]).toBe("gzip");
      expect(packed.headers.vary).toBe("accept-encoding");
      expect(packed.bytes).toBeLessThan(plain.bytes);
      expect(Number(packed.headers["content-length"])).toBe(packed.bytes);
      // A refusal is a refusal: q=0 is not an offer.
      const refused = await fetchRaw("/findings", "gzip;q=0");
      expect(refused.headers["content-encoding"]).toBeUndefined();
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it("reads a genesis decide return past the ordinary form cap over a socket, and no other kind", async () => {
    const h = await consoleHarness();
    const server = createConsoleServer(h.deps);
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const { port } = server.address() as AddressInfo;
    const postTotal = (path: string, total: number) =>
      new Promise<{ status: number; body: string }>((resolve, reject) => {
        const fixed = "intent=x&record=".length;
        const call = request(
          {
            host: "127.0.0.1",
            port,
            path,
            method: "POST",
            agent: false,
            headers: browserHeaders(h.deps.identity, ALICE, "POST", path),
          },
          (res) => {
            const chunks: Buffer[] = [];
            res.on("data", (chunk: Buffer) => chunks.push(chunk));
            res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
          },
        );
        call.on("error", reject);
        call.end(`intent=x&record=${"x".repeat(total - fixed)}`);
      });
    try {
      const genesis = await postTotal("/authority/genesis/decide", 100_000);
      expect(genesis.status).not.toBe(413);
      expect((await postTotal("/authority/regenesis/decide", 65_537)).status).not.toBe(413);
      const genesisOver = await postTotal("/authority/genesis/decide", 787_320);
      expect(genesisOver.status).toBe(413);
      expect(genesisOver.body).toContain("larger than the console accepts");
      const otherOver = await postTotal("/authority/keeper.invite/decide", 65_537);
      expect(otherOver.status).toBe(413);
      expect(otherOver.body).toContain("larger than the console accepts");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});

// who may open the console moved to the ledger's roster (roles.test.ts, access.test.ts). What the older decision ledger
// counts as one person's passkeys stays a read of its own resolved set, and decides no role.
describe("credentialsOf, for the older decision ledger", () => {
  it("lists one person's passkeys from a resolved set, and nobody else's", () => {
    expect(credentialsOf("op@example.com", operators)).toEqual([]);
    expect(credentialsOf("other@example.com", operators)).toEqual([]);
  });
});

// The old addresses answer 301 to where their function lives now, kept one release. /passkeys still serves: it
// registers the console credentials that sign run requests and plans, and redirecting it would lose that function until
// those move onto the ledger's keys.
describe("the old routes redirect", () => {
  const MOVED: readonly [string, string][] = [
    ["/config", "/settings"],
    ["/keepers", "/settings#people"],
    ["/license", "/settings#licence"],
    ["/setup", "/install#placement"],
    ["/health", "/install#health"],
    ["/release", "/install#version"],
    ["/footprint", "/install/reference/footprint"],
    ["/uninstall", "/install#uninstall"],
    ["/coverage", "/settings#watching"],
    ["/clusters", "/settings#w-clusters"],
    ["/decisions", "/ledger"],
  ];

  it("answers each with a 301 to its section, for an approver and a viewer", async () => {
    const h = await consoleHarness();
    for (const who of [ALICE, HARNESS_VIEWER]) {
      for (const [from, to] of MOVED) {
        const res = await h.get(who, from);
        expect(res.status, `${who} ${from}`).toBe(301);
        expect(res.headers.location, `${who} ${from}`).toBe(to);
      }
    }
  });
});

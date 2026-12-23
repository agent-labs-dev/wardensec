import { newNonce, securityHeaders } from "../console/headers.js";
import { type SignerPage, signerPage } from "./page.js";

// The signer's front: GET /sign, /register, /warrant and /enrol, plus a fallback link to the console. It runs as the pinned
// function wardensec-signer behind the edge (src/signer/lambda.ts), not as a pod. It reads no cookie, takes no body,
// verifies no token (the edge guards the hostname, and there is nothing here to protect but the page itself) and makes
// no outbound call of its own (lambda.ts reads the one heartbeat object before calling it): the function has no VPC and
// no permission beyond its own log group and that object. Host must be the signing hostname; anything else, the load
// balancer's health check included, gets an empty 421. /.well-known/webauthn is never served, so no other origin can
// borrow this relying party. This file imports no package: the signer's zip is built package-free
// (tools/build-lambda.ts).

export interface SignerConfig {
  // console.hostname: the only origin the page may post the assertion to.
  consoleHostname: string;
  // console.signing_hostname: the host this pod answers for, and the WebAuthn relying party every signature binds to.
  signingHostname: string;
  instanceId: string;
  // The install's genesis hash from this signer's own config. When set, the plan's install check words come from it and
  // a link naming another hash is refused. NOT LIVE: no production path sets it, so the words still come from the link.
  installSha256?: string | null;
  // https://<cognito_domain> under alb-cognito: when the console's session has ended, the load balancer answers the
  // signed reply with a redirect to sign-in, which form-action must allow. Null under cloudflare-access.
  loginOrigin: string | null;
}

export interface SignerRequest {
  method: string;
  url: string;
  headers: Readonly<Record<string, string | string[] | undefined>>;
}

export interface SignerResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  /** Sign-out only: all WardensecSignerAuth cookie shard clears for multi-header servers. */
  setCookie?: readonly string[];
}

// The console's headers, narrowed: the page fetches nothing, and its one form goes to the console, or through the
// console's sign-in when that session has ended, and nowhere else. The reply's Origin is the signer's (strict-origin).
export function signerHeaders(
  nonce: string,
  cfg: Pick<SignerConfig, "consoleHostname" | "loginOrigin">,
): Record<string, string> {
  const headers = securityHeaders(nonce, { referrerPolicy: "strict-origin", loginOrigin: cfg.loginOrigin });
  const csp = headers["content-security-policy"] ?? "";
  const login = cfg.loginOrigin === null ? "" : ` ${cfg.loginOrigin}`;
  const formAction = `form-action https://${cfg.consoleHostname}${login};`;
  const narrowed = csp
    .replace("connect-src 'self';", "connect-src 'none';")
    // The console serves its stylesheet as one same-origin, content-addressed file and admits 'self' for it. The
    // signer serves no asset of its own and inlines its stylesheet under this nonce, so 'self' is dropped here: the
    // check below refuses any 'self' left anywhere in the signer's policy.
    .replace(`style-src 'self' 'nonce-${nonce}';`, `style-src 'nonce-${nonce}';`)
    // The console serves its typefaces as its own files under font-src 'self'. The signer serves no file: its three
    // faces are data: URIs inside the page (page.ts), so the directive narrows to data: and 'self' goes.
    .replace(" font-src 'self';", " font-src data:;")
    .replace(`form-action 'self'${login};`, formAction);
  // A change to the console's policy must not quietly leave the signer able to fetch, or to post anywhere but the
  // console and its sign-in page.
  if (
    !narrowed.includes("connect-src 'none';") ||
    !narrowed.includes(formAction) ||
    !narrowed.includes("; font-src data:; ") ||
    narrowed.includes("'self'")
  ) {
    throw new Error(
      "the console's CSP no longer carries the connect-src and form-action directives the signer narrows",
    );
  }
  headers["content-security-policy"] = narrowed;
  return headers;
}

/** Every path that can render a signing form. */
export const SIGNER_ROUTES = Object.freeze(["/sign", "/register", "/warrant", "/enrol"] as const);

/** Cookie clears for the load balancer's signer session shards (WardensecSignerAuth-0..3). */
export const SIGNER_SIGN_OUT_COOKIES: readonly string[] = Object.freeze(
  [0, 1, 2, 3].map((i) => `WardensecSignerAuth-${i}=; Max-Age=0; Path=/; Secure; HttpOnly`),
);

const SIGN_OUT_QUERY = /^\/signout\?client_id=([a-z0-9]{1,128})$/;

function isBodylessGet(req: SignerRequest): boolean {
  const length = req.headers["content-length"];
  return (
    req.method === "GET" && req.headers["transfer-encoding"] === undefined && (length === undefined || length === "0")
  );
}

// Same-site sign-out hop from the console's POST /signout: clears WardensecSignerAuth-* on the signing origin and
// forwards to Cognito's logout. Cross-site navigations are refused so /signout cannot be abused for logout CSRF.
function signOutClientId(req: SignerRequest, cfg: SignerConfig): string | null {
  if (cfg.loginOrigin === null || !isBodylessGet(req)) return null;
  if (!/^[a-z0-9.-]+$/.test(cfg.consoleHostname)) return null;
  const site = req.headers["sec-fetch-site"];
  if (site !== "same-site" && site !== "same-origin") return null;
  const match = SIGN_OUT_QUERY.exec(req.url);
  return match?.[1] ?? null;
}

function strictEncode(value: string): string {
  return encodeURIComponent(value).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

export function pageFor(req: SignerRequest): SignerPage | null {
  if (!isBodylessGet(req)) return null;
  // Exact paths: no query, no trailing slash, no second route hiding behind a prefix.
  if (req.url === "/sign") return "sign";
  if (req.url === "/register") return "register";
  // Version 2: an authority record or a Defend confirmation or cancel (/warrant), keeper passkeys (/enrol).
  if (req.url === "/warrant") return "warrant";
  if (req.url === "/enrol") return "enrol";
  return null;
}

function bare(status: number, headers: Record<string, string>): SignerResponse {
  return { status, headers: { ...headers, "content-length": "0" }, body: "" };
}

/**
 * One request. `defendHeartbeat` is the heartbeat warning the function read for this request (lambda.ts), or null when
 * Defend checked in within two minutes; it is fixed words, embedded as text.
 */
export function handleSignerRequest(
  req: SignerRequest,
  cfg: SignerConfig,
  defendHeartbeat: string | null = null,
): SignerResponse {
  const nonce = newNonce();
  const headers = signerHeaders(nonce, cfg);
  const host = req.headers.host;
  if (typeof host !== "string" || host.toLowerCase() !== cfg.signingHostname) return bare(421, headers);
  const clientId = signOutClientId(req, cfg);
  if (clientId !== null && cfg.loginOrigin !== null) {
    const logoutUri = strictEncode(`https://${cfg.consoleHostname}/signed-out`);
    return {
      status: 303,
      headers: {
        ...headers,
        location: `${cfg.loginOrigin}/logout?client_id=${clientId}&logout_uri=${logoutUri}`,
        "clear-site-data": '"cookies"',
        "set-cookie": SIGNER_SIGN_OUT_COOKIES[0] as string,
        "content-length": "0",
      },
      setCookie: SIGNER_SIGN_OUT_COOKIES,
      body: "",
    };
  }
  const page = pageFor(req);
  if (page === null) {
    // Keep reserved well-known paths, and malformed variants of signing URLs, inert.
    if (
      !isBodylessGet(req) ||
      !req.url.startsWith("/") ||
      req.url.startsWith("/.well-known") ||
      /[%?#]/.test(req.url) ||
      !/^[a-z0-9.-]+$/.test(cfg.consoleHostname)
    )
      return bare(404, headers);
    const body = `<!doctype html><html lang="en"><meta charset="utf-8"><title>Warden</title><main><h1>Nothing to sign here</h1><a href="https://${cfg.consoleHostname}/">Open the Warden console</a></main></html>`;
    return {
      status: 404,
      body,
      headers: {
        ...headers,
        "content-type": "text/html; charset=utf-8",
        "content-length": String(Buffer.byteLength(body)),
      },
    };
  }
  if (cfg.installSha256 !== undefined && cfg.installSha256 !== null && !/^[0-9a-f]{64}$/.test(cfg.installSha256)) {
    throw new Error("the signer's configured install hash is not a SHA-256");
  }
  const body = signerPage({
    page,
    nonce,
    consoleOrigin: `https://${cfg.consoleHostname}`,
    instanceId: cfg.instanceId,
    signingHostname: cfg.signingHostname,
    ...(cfg.installSha256 === undefined || cfg.installSha256 === null ? {} : { installSha256: cfg.installSha256 }),
    ...(page === "warrant" ? { defendHeartbeat } : {}),
  });
  headers["content-type"] = "text/html; charset=utf-8";
  headers["content-length"] = String(Buffer.byteLength(body));
  return { status: 200, headers, body };
}

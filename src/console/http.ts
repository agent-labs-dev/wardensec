import { albCookieShards, COOKIE_NAMES } from "../install/contract.js";
import { cognitoLogoutUrl, strictEncode } from "../install/urls.js";
import { type ConsoleConfig, consoleProvider, EdgeCognitoDomain } from "../model/config.js";
import { HOSTNAME_PATTERN } from "../model/hostnames.js";
import type { HeaderOptions } from "./headers.js";
import type { ConsoleResponse } from "./types.js";

// Response helpers and the headers every response carries.

export { MAX_FORM_BYTES } from "../authority/words/registration-limits.js";

export { type HeaderOptions, HSTS, newNonce, type ReferrerPolicy, securityHeaders } from "./headers.js";

// The sign-in page's origin under this console's provider, from config alone and only in the shape the edge stack
// names; null under cloudflare-access, for an unset domain, and for anything that is not a Cognito prefix domain.
export function loginOriginOf(cfg: ConsoleConfig): string | null {
  if (consoleProvider(cfg) !== "alb-cognito") return null;
  const parsed = EdgeCognitoDomain.safeParse(cfg.edge.cognito_domain);
  return parsed.success ? `https://${parsed.data}` : null;
}

export function consoleHeaderOptions(cfg: ConsoleConfig): HeaderOptions {
  const signOut = signOutLocation(cfg);
  return {
    referrerPolicy: "same-origin",
    loginOrigin: loginOriginOf(cfg),
    signOutOrigin: signOut === null ? null : new URL(signOut).origin,
  };
}

export function html(status: number, body: string): ConsoleResponse {
  return { status, body, contentType: "text/html" };
}

export function json(status: number, value: unknown): ConsoleResponse {
  return { status, body: JSON.stringify(value), contentType: "application/json" };
}

// A year, and immutable: the URL carries the sha256 of these bytes, so a changed stylesheet is a different URL and a
// cached one can never be stale.
export const ASSET_CACHE_CONTROL = "public, max-age=31536000, immutable";

export function css(body: string): ConsoleResponse {
  return { status: 200, body, contentType: "text/css", cacheControl: ASSET_CACHE_CONTROL };
}

// A typeface, under the same year and immutability as the stylesheet: its URL is the sha256 of these bytes. It is the
// one response whose body is bytes rather than text, and WOFF2 is already compressed, so it is never gzipped.
export function font(bytes: Uint8Array): ConsoleResponse {
  return { status: 200, body: "", bytes, contentType: "font/woff2", cacheControl: ASSET_CACHE_CONTROL };
}

// Below this a gzip frame costs more than it saves and adds latency for nothing.
export const COMPRESS_MIN_BYTES = 1024;

// The server wrote content-length over a raw string and never once wrote content-encoding, so every byte of every page
// went over the wire uncompressed: /findings measured 183,065 bytes with encodedBodySize equal to decodedBodySize.
export function wantsGzip(acceptEncoding: string | string[] | undefined): boolean {
  const value = Array.isArray(acceptEncoding) ? acceptEncoding.join(",") : (acceptEncoding ?? "");
  // A quality of zero is a refusal, and "gzip" inside another token (x-gzip is not gzip) is not an offer.
  return value
    .toLowerCase()
    .split(",")
    .map((part) => part.trim())
    .some((part) => {
      const [name = "", ...rest] = part.split(";");
      if (name.trim() !== "gzip" && name.trim() !== "*") return false;
      return !rest.some((p) => /^\s*q\s*=\s*0(\.0{1,3})?\s*$/.test(p));
    });
}

// Compressible only where the body is text this console generated. An empty body, a redirect and anything under the
// floor are left alone.
export function shouldCompress(
  contentType: string | undefined,
  byteLength: number,
  acceptEncoding: string | string[] | undefined,
): boolean {
  if (contentType === undefined || byteLength < COMPRESS_MIN_BYTES) return false;
  return wantsGzip(acceptEncoding);
}

// A same-origin path and nothing else: no scheme, no host, not protocol-relative, no backslash, no control character. A
// fragment may follow (a moved page names its section); it never leaves the origin.
const SAME_ORIGIN_PATH = /^\/(?![/\\])[A-Za-z0-9._~!$&'()*+,;=:@%/?-]*(?:#[A-Za-z0-9_-]*)?$/;

export function isSameOriginPath(location: string): boolean {
  return SAME_ORIGIN_PATH.test(location);
}

export function redirect(location: string): ConsoleResponse {
  if (!isSameOriginPath(location)) throw new Error("redirect target is not a same-origin path");
  return { status: 303, body: "", location };
}

// POST /signout: the load balancer's console session cookie cleared on this host, then chained through the signing
// host's /signout (when configured) to clear WardensecSignerAuth-0..3 before Cognito's logout returns to the load
// balancer's fixed signed-out page.
export const SIGN_OUT_FORM = "session:signout";

export const SIGN_OUT_COOKIES: readonly string[] = Object.freeze(
  albCookieShards(COOKIE_NAMES.console).map((name) => `${name}=; Max-Age=0; Path=/; Secure; HttpOnly`),
);

export const SIGNER_SIGN_OUT_COOKIES: readonly string[] = Object.freeze(
  albCookieShards(COOKIE_NAMES.signer).map((name) => `${name}=; Max-Age=0; Path=/; Secure; HttpOnly`),
);

export function signOutLocation(cfg: ConsoleConfig): string | null {
  const { cognito_domain: cognitoDomain, client_id: clientId } = cfg.edge;
  const hostname = cfg.hostname;
  if (
    consoleProvider(cfg) !== "alb-cognito" ||
    typeof cognitoDomain !== "string" ||
    typeof clientId !== "string" ||
    typeof hostname !== "string"
  ) {
    return null;
  }
  let logout: string;
  try {
    logout = cognitoLogoutUrl({ cognitoDomain, clientId, consoleHostname: hostname });
  } catch {
    return null;
  }
  const signing = cfg.signing_hostname;
  if (typeof signing === "string" && signing !== "" && signing !== hostname && HOSTNAME_PATTERN.test(signing)) {
    return `https://${signing}/signout?client_id=${strictEncode(clientId)}`;
  }
  return logout;
}

export function signOutResponse(cfg: ConsoleConfig): ConsoleResponse | null {
  const location = signOutLocation(cfg);
  return location === null ? null : { status: 303, body: "", location, clearCookies: SIGN_OUT_COOKIES };
}

// Whether a response is exactly the sign-out this config builds: the one response allowed an off-origin Location and a
// cookie header.
export function isSignOut(res: ConsoleResponse, cfg: ConsoleConfig): boolean {
  return (
    res.status === 303 &&
    res.clearCookies === SIGN_OUT_COOKIES &&
    res.location !== undefined &&
    res.location === signOutLocation(cfg)
  );
}

export function parseForm(body: string, contentType: string | undefined): URLSearchParams | null {
  const type = (contentType ?? "").split(";")[0]?.trim().toLowerCase();
  if (type !== "application/x-www-form-urlencoded") return null;
  return new URLSearchParams(body);
}

// One value for a field, or null when it is absent, repeated, or longer than `max`: a form that sends a field twice is
// not a form this console rendered.
export function formValue(form: URLSearchParams | null, name: string, max = 4096): string | null {
  if (form === null) return null;
  const all = form.getAll(name);
  if (all.length !== 1) return null;
  const v = all[0] ?? "";
  return v.length > max ? null : v;
}

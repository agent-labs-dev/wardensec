import { createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";
import { Email } from "../model/primitives.js";

export const ACCESS_TOKEN_ALGS = Object.freeze(["RS256"] as const);

// Cloudflare Access JWT verification at the origin.

export interface AccessConfig {
  teamDomain: string; // <team>.cloudflareaccess.com
  aud: string; // the Access application's AUD tag
}

export interface AccessIdentity {
  // `sub` for a person; "svc:" + common_name for an Access service token.
  key: string;
  email: string | null;
  service: boolean;
}

export type AccessFailure =
  | "missing"
  | "malformed"
  | "alg"
  | "kid"
  | "keys_unavailable"
  | "signature"
  | "iss"
  | "aud"
  | "type"
  | "expired"
  | "not_yet"
  | "identity";

export type AccessVerdict = { ok: true; identity: AccessIdentity } | { ok: false; reason: AccessFailure };

export interface JwksSource {
  key(kid: string): Promise<KeyObject | null>;
}

const B64URL = /^[A-Za-z0-9_-]+$/;
const MAX_TOKEN_CHARS = 8192;
const NBF_SKEW_MS = 60_000;
const MIN_RSA_BITS = 2048;

function fail(reason: AccessFailure): AccessVerdict {
  return { ok: false, reason };
}

function decodeObject(part: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(Buffer.from(part, "base64url").toString("utf8"));
    return typeof value === "object" && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

export async function verifyAccess(
  header: string | string[] | undefined,
  config: AccessConfig,
  jwks: JwksSource,
  nowMs: number,
): Promise<AccessVerdict> {
  if (typeof header !== "string" || header.length === 0) return fail("missing");
  if (header.length > MAX_TOKEN_CHARS) return fail("malformed");
  const parts = header.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0 || !B64URL.test(p))) return fail("malformed");
  const [h, p, s] = parts as [string, string, string];
  const head = decodeObject(h);
  const claims = decodeObject(p);
  if (head === null || claims === null) return fail("malformed");
  // The algorithm is pinned, never chosen by the token: `none`, HS256 with the public key as a secret, and every
  // other substitution end here.
  if (!ACCESS_TOKEN_ALGS.some((alg) => alg === head.alg)) return fail("alg");
  if (head.crit !== undefined) return fail("malformed");
  if (typeof head.kid !== "string" || head.kid.length === 0 || head.kid.length > 256) return fail("kid");
  let key: KeyObject | null;
  try {
    key = await jwks.key(head.kid);
  } catch {
    return fail("keys_unavailable");
  }
  if (key === null) return fail("kid");
  let valid = false;
  try {
    valid = cryptoVerify("sha256", Buffer.from(`${h}.${p}`, "ascii"), key, Buffer.from(s, "base64url"));
  } catch {
    valid = false;
  }
  if (!valid) return fail("signature");
  if (claims.iss !== `https://${config.teamDomain}`) return fail("iss");
  const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!aud.includes(config.aud)) return fail("aud");
  if (claims.type !== "app") return fail("type");
  if (typeof claims.exp !== "number" || claims.exp * 1000 <= nowMs) return fail("expired");
  if (claims.nbf !== undefined && (typeof claims.nbf !== "number" || claims.nbf * 1000 > nowMs + NBF_SKEW_MS)) {
    return fail("not_yet");
  }
  const sub = typeof claims.sub === "string" ? claims.sub : "";
  if (sub.length > 0) {
    if (sub.length > 256) return fail("identity");
    const email = typeof claims.email === "string" ? claims.email.toLowerCase() : "";
    if (!Email.safeParse(email).success) return fail("identity");
    return { ok: true, identity: { key: sub, email, service: false } };
  }
  const cn = claims.common_name;
  if (typeof cn === "string" && /^[A-Za-z0-9._-]{1,128}$/.test(cn)) {
    return { ok: true, identity: { key: `svc:${cn}`, email: null, service: true } };
  }
  return fail("identity");
}

type FetchLike = (url: string, init: RequestInit) => Promise<Pick<Response, "ok" | "status" | "json">>;

// The team's signing keys, cached for an hour, refetched once on an unknown kid (Cloudflare rotates every six weeks
// with a seven-day overlap) and never more than once a minute, so a stream of forged kids cannot make the console
// hammer the certs endpoint.
export class HttpJwksSource implements JwksSource {
  private keys = new Map<string, KeyObject>();
  private fetchedAt = 0;
  private lastAttempt = Number.NEGATIVE_INFINITY;

  constructor(
    private readonly teamDomain: string,
    private readonly fetchFn: FetchLike = globalThis.fetch as unknown as FetchLike,
    private readonly now: () => number = Date.now,
    private readonly ttlMs = 3_600_000,
    private readonly minRefetchMs = 60_000,
  ) {}

  async key(kid: string): Promise<KeyObject | null> {
    const t = this.now();
    if (this.fetchedAt === 0 || t - this.fetchedAt > this.ttlMs) {
      if (t - this.lastAttempt >= this.minRefetchMs || this.fetchedAt === 0) await this.refresh(t);
    }
    const known = this.keys.get(kid);
    if (known !== undefined) return known;
    if (t - this.lastAttempt < this.minRefetchMs) return null;
    await this.refresh(t);
    return this.keys.get(kid) ?? null;
  }

  private async refresh(t: number): Promise<void> {
    this.lastAttempt = t;
    const res = await this.fetchFn(`https://${this.teamDomain}/cdn-cgi/access/certs`, {
      headers: { accept: "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw new Error(`Access certs answered HTTP ${res.status}`);
    const doc = (await res.json()) as { keys?: unknown };
    const next = new Map<string, KeyObject>();
    for (const jwk of Array.isArray(doc.keys) ? doc.keys : []) {
      if (typeof jwk !== "object" || jwk === null) continue;
      const k = jwk as Record<string, unknown>;
      if (k.kty !== "RSA" || typeof k.kid !== "string" || typeof k.n !== "string" || typeof k.e !== "string") continue;
      if (k.alg !== undefined && !ACCESS_TOKEN_ALGS.some((alg) => alg === k.alg)) continue;
      if (k.use !== undefined && k.use !== "sig") continue;
      try {
        const key = createPublicKey({ key: { kty: "RSA", n: k.n, e: k.e }, format: "jwk" });
        if ((key.asymmetricKeyDetails?.modulusLength ?? 0) < MIN_RSA_BITS) continue;
        next.set(k.kid, key);
      } catch {
        // a key that will not parse is not a key
      }
    }
    if (next.size === 0) throw new Error("Access certs carried no usable RS256 key");
    this.keys = next;
    this.fetchedAt = t;
  }
}

import { createPublicKey, verify as cryptoVerify, type KeyObject } from "node:crypto";

export const ALB_TOKEN_ALGS = Object.freeze(["ES256"] as const);

// The console's check of the load balancer's sign-in claims. The key comes from the configured region, never from the
// token. Every failure names its reason and answers 401; only a key service that cannot answer now answers 503.

export type AlbFailure =
  | "missing"
  | "malformed"
  | "alg"
  | "kid"
  | "signer"
  | "client"
  | "issuer"
  | "expired"
  | "keys_unavailable"
  | "signature"
  | "identity"
  | "email_unverified";

export interface AlbIdentity {
  // "cognito:" + the user pool's sub: stable when an e-mail changes.
  key: string;
  // Lower-cased; roles come from the roster by this address.
  email: string;
}

export type AlbVerdict = { ok: true; identity: AlbIdentity } | { ok: false; reason: AlbFailure; status: 401 | 503 };

// The values a token must carry, from configuration only.
export interface AlbPins {
  albArn: string;
  clientId: string;
  userPoolId: string;
  region: string;
}

export interface AlbKeySource {
  // The public key for a key id; null when the key service does not know it. Rejects when it cannot be asked now.
  key(kid: string): Promise<KeyObject | null>;
}

export type AlbFetch = (url: string, init: RequestInit) => Promise<Response>;

export const ALB_TOKEN_MAX_CHARS = 8192;
export const ALB_EXP_MAX_AHEAD_MS = 24 * 3600 * 1000;
export const ALB_SIGNATURE_BYTES = 64;
export const ALB_KEY_CACHE_MAX = 16;
export const ALB_KEY_TTL_MS = 24 * 3600 * 1000;
export const ALB_KEY_MISSING_TTL_MS = 5 * 60 * 1000;
export const ALB_KEY_MISSING_MAX = 64;
export const ALB_KEY_FETCH_SPACING_MS = 10_000;
const ALB_KEY_FETCH_BURST = 2;
export const ALB_KEY_TIMEOUT_MS = 10_000;
export const ALB_KEY_MAX_BYTES = 4096;

// The load balancer pads every segment; an unpadded segment is accepted too, and the signature is checked over the
// segments exactly as they arrived.
const SEGMENT = /^[A-Za-z0-9_-]+={0,2}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const REGION = /^[a-z]{2}(-[a-z]+)+-[0-9]$/;
const USER_POOL_ID = /^[a-z0-9-]+_[A-Za-z0-9]+$/;
const EXP_DIGITS = /^[0-9]{1,12}$/;
const PEM_PUBLIC_KEY = /^-----BEGIN PUBLIC KEY-----\r?\n(?:[A-Za-z0-9+/=]{1,76}\r?\n)+-----END PUBLIC KEY-----\n$/;
// The shape of src/model/primitives.ts Email, restated because this module imports nothing but node:crypto; alb.test.ts
// holds the two to the same answers.
export const ALB_EMAIL_PATTERN = /^[a-z0-9._%+-]{1,64}@[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63})*\.[a-z]{2,63}$/;
const EMAIL_MAX_CHARS = 254;

export function albKeyHost(region: string): string {
  if (!REGION.test(region)) throw new Error(`not an AWS region: ${JSON.stringify(region.slice(0, 32))}`);
  return `public-keys.auth.elb.${region}.amazonaws.com`;
}

export function albKeyUrl(region: string, kid: string): string {
  if (!UUID.test(kid)) throw new Error("a load balancer key id is a UUID");
  return `https://${albKeyHost(region)}/${kid}`;
}

export function cognitoIssuerUrl(region: string, userPoolId: string): string {
  if (!REGION.test(region)) throw new Error(`not an AWS region: ${JSON.stringify(region.slice(0, 32))}`);
  if (!USER_POOL_ID.test(userPoolId)) throw new Error("not a Cognito user pool id");
  return `https://cognito-idp.${region}.amazonaws.com/${userPoolId}`;
}

function refuse(reason: AlbFailure): AlbVerdict {
  return { ok: false, reason, status: reason === "keys_unavailable" ? 503 : 401 };
}

function unpadded(segment: string): Buffer {
  return Buffer.from(segment.replace(/=+$/, ""), "base64url");
}

function decodeObject(segment: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(unpadded(segment).toString("utf8"));
    return typeof value === "object" && value !== null && !Array.isArray(value)
      ? (value as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

// exp as the load balancer writes it: seconds since the epoch, a number or a string of 1-12 digits.
export function albExpiryMs(exp: unknown): number | null {
  if (typeof exp === "number" && Number.isFinite(exp)) return exp * 1000;
  if (typeof exp === "string" && EXP_DIGITS.test(exp)) return Number(exp) * 1000;
  return null;
}

export async function verifyAlbToken(
  value: string | string[] | undefined,
  pins: AlbPins,
  keys: AlbKeySource,
  nowMs: number,
): Promise<AlbVerdict> {
  // 1. Shape: one string of 1-8,192 characters, three base64url segments.
  if (value === undefined) return refuse("missing");
  if (typeof value !== "string") return refuse("malformed");
  if (value.length === 0) return refuse("missing");
  if (value.length > ALB_TOKEN_MAX_CHARS) return refuse("malformed");
  const parts = value.split(".");
  if (parts.length !== 3 || parts.some((part) => !SEGMENT.test(part))) return refuse("malformed");
  const [h, p, s] = parts as [string, string, string];
  const head = decodeObject(h);
  const claims = decodeObject(p);
  if (head === null || claims === null) return refuse("malformed");

  // 2. The header, pinned before any network call.
  if (!ALB_TOKEN_ALGS.some((alg) => alg === head.alg)) return refuse("alg");
  if (head.crit !== undefined) return refuse("malformed");
  const kid = head.kid;
  if (typeof kid !== "string" || !UUID.test(kid)) return refuse("kid");
  if (head.signer !== pins.albArn) return refuse("signer");
  if (head.client !== pins.clientId) return refuse("client");
  if (head.iss !== `https://cognito-idp.${pins.region}.amazonaws.com/${pins.userPoolId}`) return refuse("issuer");

  // 3. Expiry, from the header: in the future, and no more than a day ahead.
  const exp = albExpiryMs(head.exp);
  if (exp === null || exp <= nowMs || exp > nowMs + ALB_EXP_MAX_AHEAD_MS) return refuse("expired");

  // 4-5. The key for this kid from the configured region, then ES256 over the segments as received (raw r||s).
  const signature = unpadded(s);
  if (signature.length !== ALB_SIGNATURE_BYTES) return refuse("signature");
  let key: KeyObject | null;
  try {
    key = await keys.key(kid);
  } catch {
    return refuse("keys_unavailable");
  }
  if (key === null) return refuse("kid");
  let valid = false;
  try {
    valid = cryptoVerify("sha256", Buffer.from(`${h}.${p}`, "ascii"), { key, dsaEncoding: "ieee-p1363" }, signature);
  } catch {
    valid = false;
  }
  if (!valid) return refuse("signature");

  // 6. Claims: a UUID sub, a lower-cased e-mail, and Cognito's word that the e-mail is verified.
  const sub = claims.sub;
  if (typeof sub !== "string" || !UUID.test(sub)) return refuse("identity");
  const email = typeof claims.email === "string" ? claims.email.toLowerCase() : "";
  if (email.length > EMAIL_MAX_CHARS || !ALB_EMAIL_PATTERN.test(email)) return refuse("identity");
  if (claims.email_verified !== true && claims.email_verified !== "true") return refuse("email_unverified");
  return { ok: true, identity: { key: `cognito:${sub.toLowerCase()}`, email } };
}

// The token that authorised a first passkey enrolment, kept with the key it verified under (src/model/enrolment.ts
// EdgeIdentity).
export async function albTokenProof(
  value: string | string[] | undefined,
  pins: AlbPins,
  keys: AlbKeySource,
  nowMs: number,
): Promise<{ token: string; kid: string; key_pem: string } | null> {
  const verdict = await verifyAlbToken(value, pins, keys, nowMs);
  if (!verdict.ok || typeof value !== "string") return null;
  const kid = decodeObject(value.split(".")[0] ?? "")?.kid;
  if (typeof kid !== "string" || !UUID.test(kid)) return null;
  let key: KeyObject | null;
  try {
    key = await keys.key(kid);
  } catch {
    return null;
  }
  if (key === null) return null;
  return { token: value, kid, key_pem: key.export({ type: "spki", format: "pem" }).toString() };
}

// Trusted ALB key resolver for the configured region's AWS public key endpoint, or null when no ALB pins exist
// (or the region is malformed). Never constructs a key source from an untrusted record's embedded PEM.
export function albKeySourceFor(pins: AlbPins | null, fetchFn?: AlbFetch): AlbKeySource | null {
  if (pins === null) return null;
  try {
    return new HttpAlbKeySource(pins.region, fetchFn);
  } catch {
    return null;
  }
}

async function readCapped(res: Response): Promise<string> {
  const declared = res.headers.get("content-length");
  if (declared !== null && Number(declared) > ALB_KEY_MAX_BYTES) {
    throw new Error("the load balancer key service sent more than 4 KB");
  }
  if (res.body === null) throw new Error("the load balancer key service sent no body");
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const next = await reader.read();
    if (next.done) break;
    total += next.value.byteLength;
    if (total > ALB_KEY_MAX_BYTES) {
      await reader.cancel();
      throw new Error("the load balancer key service sent more than 4 KB");
    }
    chunks.push(next.value);
  }
  return Buffer.concat(chunks).toString("utf8");
}

function p256FromPem(text: string): KeyObject {
  // The key service's exact line ending is undocumented, so the ending is normalised rather than
  // required: trailing whitespace of any kind, or none at all, becomes one newline.
  const pem = `${text.trimEnd()}\n`;
  if (!PEM_PUBLIC_KEY.test(pem)) throw new Error("the load balancer key is not a PEM public key");
  let key: KeyObject;
  try {
    key = createPublicKey({ key: pem, format: "pem" });
  } catch {
    throw new Error("the load balancer key does not parse");
  }
  if (key.asymmetricKeyType !== "ec" || key.asymmetricKeyDetails?.namedCurve !== "prime256v1") {
    throw new Error("the load balancer key is not an EC P-256 key");
  }
  return key;
}

// https://public-keys.auth.elb.<region>.amazonaws.com/<kid>, through whatever proxy the fetch carries (the console's
// console-proxy).
export class HttpAlbKeySource implements AlbKeySource {
  private readonly host: string;
  private readonly fetchFn: AlbFetch;
  private readonly now: () => number;
  private readonly keys = new Map<string, { key: KeyObject; at: number }>();
  private readonly missing = new Map<string, number>();
  private readonly inflight = new Map<string, Promise<KeyObject | null>>();
  private nextFetch = Number.NEGATIVE_INFINITY;

  constructor(region: string, fetchFn: AlbFetch = globalThis.fetch, now: () => number = () => performance.now()) {
    this.host = albKeyHost(region);
    this.fetchFn = fetchFn;
    this.now = now;
  }

  key(kid: string): Promise<KeyObject | null> {
    if (!UUID.test(kid)) return Promise.resolve(null);
    const t = this.now();
    const cached = this.keys.get(kid);
    if (cached !== undefined && t - cached.at < ALB_KEY_TTL_MS) return Promise.resolve(cached.key);
    if (cached !== undefined) this.keys.delete(kid);
    const missingUntil = this.missing.get(kid);
    if (missingUntil !== undefined && t < missingUntil) return Promise.resolve(null);
    const pending = this.inflight.get(kid);
    if (pending !== undefined) return pending;
    // A cold replica may see both keys during rotation. Allow that pair, then replenish one lookup per interval.
    if (
      t < this.nextFetch - (ALB_KEY_FETCH_BURST - 1) * ALB_KEY_FETCH_SPACING_MS ||
      this.inflight.size >= ALB_KEY_FETCH_BURST
    ) {
      return Promise.reject(new Error("the load balancer key lookup limit was reached"));
    }
    this.nextFetch = Math.max(t, this.nextFetch) + ALB_KEY_FETCH_SPACING_MS;
    const fetching = this.fetchKey(kid, t).finally(() => {
      this.inflight.delete(kid);
    });
    this.inflight.set(kid, fetching);
    return fetching;
  }

  private async fetchKey(kid: string, t: number): Promise<KeyObject | null> {
    const res = await this.fetchFn(`https://${this.host}/${kid}`, {
      method: "GET",
      redirect: "error",
      signal: AbortSignal.timeout(ALB_KEY_TIMEOUT_MS),
    });
    if (res.status === 404) {
      if (this.missing.size >= ALB_KEY_MISSING_MAX) this.dropOldest(this.missing);
      this.missing.set(kid, t + ALB_KEY_MISSING_TTL_MS);
      return null;
    }
    if (res.status !== 200 || res.redirected) {
      throw new Error(`the load balancer key service answered HTTP ${res.status}`);
    }
    const key = p256FromPem(await readCapped(res));
    this.keys.delete(kid);
    if (this.keys.size >= ALB_KEY_CACHE_MAX) this.dropOldest(this.keys);
    this.keys.set(kid, { key, at: t });
    this.missing.delete(kid);
    return key;
  }

  private dropOldest(map: Map<string, unknown>): void {
    const oldest = map.keys().next();
    if (oldest.done !== true) map.delete(oldest.value);
  }
}

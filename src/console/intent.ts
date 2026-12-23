import { createHash, createHmac, timingSafeEqual } from "node:crypto";

// Intent tokens: the second CSRF layer behind Access's SameSite=Strict cookie, and the binding of a
// form to the person who was shown it. The constructor therefore takes no default — a caller must say which key it
// means.

const MAX_TTL_MS = 3_600_000;
export const INTENT_TTL_MS = 600_000;
export const DEFEND_INTENT_TTL_MS = 1_800_000;
// The bytes the console signs with. Shorter is refused at construction.
export const INTENT_KEY_BYTES = 32;

const TOKEN_RE = /^([0-9a-f]{8})\.([0-9]{13})\.([A-Za-z0-9_-]{43})$/;

// Why a token was refused, for the log line and for the sentence the page shows.
export type IntentRefusal = "absent" | "malformed" | "other_key" | "expired" | "mismatch";

export type IntentCheck = { ok: true } | { ok: false; reason: IntentRefusal; issuedKeyId: string | null };

export class IntentSigner {
  private readonly key: Buffer;
  // This console's key id, as a token it issues carries it.
  readonly keyId: string;

  constructor(key: Buffer) {
    if (key.length < INTENT_KEY_BYTES) throw new Error(`an intent key is at least ${INTENT_KEY_BYTES} bytes`);
    this.key = key;
    this.keyId = createHash("sha256").update(key).digest("hex").slice(0, 8);
  }

  issue(identityKey: string, formId: string, nowMs: number, ttlMs = INTENT_TTL_MS): string {
    const expiry = Math.floor(nowMs + Math.min(ttlMs, MAX_TTL_MS));
    return `${this.keyId}.${expiry}.${this.mac(identityKey, formId, expiry)}`;
  }

  verify(token: string | null | undefined, identityKey: string, formId: string, nowMs: number): boolean {
    return this.check(token, identityKey, formId, nowMs).ok;
  }

  // The same decision as verify, with the reason kept.
  check(token: string | null | undefined, identityKey: string, formId: string, nowMs: number): IntentCheck {
    if (typeof token !== "string") return { ok: false, reason: "absent", issuedKeyId: null };
    const m = TOKEN_RE.exec(token);
    if (m === null || m[1] === undefined || m[2] === undefined || m[3] === undefined) {
      return { ok: false, reason: "malformed", issuedKeyId: null };
    }
    const issuedKeyId = m[1];
    if (issuedKeyId !== this.keyId) return { ok: false, reason: "other_key", issuedKeyId };
    const expiry = Number(m[2]);
    // issue() caps every lifetime at MAX_TTL_MS, so an expiry beyond it is not a token that aged: it was written.
    if (expiry - nowMs > MAX_TTL_MS) return { ok: false, reason: "mismatch", issuedKeyId };
    if (!(expiry > nowMs)) return { ok: false, reason: "expired", issuedKeyId };
    const expected = Buffer.from(this.mac(identityKey, formId, expiry), "base64url");
    const got = Buffer.from(m[3], "base64url");
    const ok = got.length === expected.length && timingSafeEqual(got, expected);
    return ok ? { ok: true } : { ok: false, reason: "mismatch", issuedKeyId };
  }

  // A keyed hash of an identity for the sink's per-person chat cap: stable for the install, not reversible to a name.
  actorHash(identityKey: string): string {
    return createHmac("sha256", this.key).update(`actor ${identityKey}`, "utf8").digest("hex");
  }

  /** Domain-separated, length-framed HMAC-SHA256 for server-trusted state carried across requests. */
  sealMac(domain: string, parts: readonly (string | Buffer)[]): Buffer {
    const h = createHmac("sha256", this.key);
    const d = Buffer.from(domain, "utf8");
    h.update(`${d.length}:`, "utf8");
    h.update(d);
    for (const part of parts) {
      const b = typeof part === "string" ? Buffer.from(part, "utf8") : part;
      h.update(`:${b.length}:`, "utf8");
      h.update(b);
    }
    return h.digest();
  }

  verifyMac(domain: string, parts: readonly (string | Buffer)[], got: Buffer): boolean {
    const expected = this.sealMac(domain, parts);
    return got.length === expected.length && timingSafeEqual(got, expected);
  }

  private mac(identityKey: string, formId: string, expiry: number): string {
    return createHmac("sha256", this.key).update(`${identityKey} ${formId} ${expiry}`, "utf8").digest("base64url");
  }
}

import { createPublicKey, verify as cryptoVerify } from "node:crypto";
import { mlDsa87PublicKey, verifyMlDsa87 } from "../release/ml-dsa.js";
import {
  CURATOR_APPLICATION,
  FEED_THRESHOLD,
  type FeedKey,
  type RootRecord,
  type RootState,
  sha256Hex,
} from "../release/root.js";
import { verifySshsig } from "../release/sshsig.js";
import type { VerifiedDelegation } from "./delegation.js";
import {
  type Advisory,
  CLOCK_AHEAD_MS,
  curatedMessage,
  type FeedSig,
  type FileKind,
  HEAD_LIFETIME_MS,
  type Head,
  type Manifest,
  parseHead,
  parseManifest,
  type RecordLine,
  type Rejected,
  reject,
} from "./format.js";

// Signatures on the advisory feed.

export const FEED_NAMESPACE = "wardensec-advisories-v1";
export const CURATED_NAMESPACE = "wardensec-curated-v1";

/** What a feed key signs: the namespace, a NUL, then the message, so a feed signature is bound to its purpose. */
export function feedSignedData(message: Uint8Array, namespace = FEED_NAMESPACE): Buffer {
  return Buffer.concat([Buffer.from(namespace, "latin1"), Buffer.from([0]), Buffer.from(message)]);
}

function feedSigOk(key: FeedKey, data: Buffer, sig: Buffer): boolean {
  try {
    if (key.alg === "ml-dsa-87") {
      const pq = mlDsa87PublicKey(key.der);
      return pq !== null && verifyMlDsa87(data, pq, sig);
    }
    const pub = createPublicKey({ key: key.der, format: "der", type: "spki" });
    return key.alg === "ed25519"
      ? cryptoVerify(null, data, pub, sig)
      : cryptoVerify("sha256", data, { key: pub, dsaEncoding: "der" }, sig);
  } catch {
    return false;
  }
}

export type CountedFeed = { kid: string; custody: string };

/**
 * The distinct feed keys of `record` whose signature over `message` verifies, each counted once. A distrusted key never
 * counts; a key outside `active` (the newest delegation's list) never counts; a retired feed key counts only on a head
 * or manifest at or below its `feed-seq` bound.
 */
export function countFeedSignatures(input: {
  message: Uint8Array;
  sigs: readonly FeedSig[];
  record: RootRecord;
  distrusted: ReadonlySet<string>;
  retiredFeed?: ReadonlyMap<string, number>;
  /** The feed seq being signed (a head's seq; a manifest's anchor_seq), for the retire bound. */
  seq: number;
  active?: ReadonlySet<string>;
}): CountedFeed[] {
  const byKid = new Map(input.record.feed.map((k) => [k.kid, k]));
  const data = feedSignedData(input.message);
  // A companion is additional to the delegated classical quorum. Older co-signers see only that quorum.
  for (const key of input.record.pqFeed ?? []) {
    if (
      input.record.distrust.has(key.kid) ||
      input.distrusted.has(key.kid) ||
      input.seq > (input.retiredFeed?.get(key.kid) ?? Number.MAX_SAFE_INTEGER)
    )
      return [];
    const signatures = input.sigs.filter((s) => s.kid === key.kid);
    const encoded = signatures[0]?.sig;
    if (signatures.length !== 1 || !encoded) return [];
    const bytes = Buffer.from(encoded, "base64");
    if (bytes.toString("base64") !== encoded || !feedSigOk(key, data, bytes)) return [];
  }
  const counted = new Map<string, CountedFeed>();
  for (const s of input.sigs) {
    const key = byKid.get(s.kid);
    if (key === undefined || counted.has(s.kid)) continue;
    if (input.record.distrust.has(s.kid) || input.distrusted.has(s.kid)) continue;
    if (input.active !== undefined && !input.active.has(s.kid)) continue;
    const bound = input.retiredFeed?.get(s.kid);
    if (bound !== undefined && input.seq > bound) continue;
    const sig = Buffer.from(s.sig, "base64");
    if (sig.toString("base64") !== s.sig || !feedSigOk(key, data, sig)) continue;
    counted.set(s.kid, { kid: s.kid, custody: key.custody as string });
  }
  return [...counted.values()];
}

/** Whether the counted feed signatures meet the feed threshold: two keys, in two distinct custodies. */
export function feedThresholdMet(counted: readonly CountedFeed[]): "met" | "short" | "custody_duplicate" {
  if (counted.length < FEED_THRESHOLD) return "short";
  if (new Set(counted.map((c) => c.custody)).size < FEED_THRESHOLD) return "custody_duplicate";
  return "met";
}

/**
 * Whether a curated record carries a valid signature by a curator key the root lists and nobody distrusted, over the
 * record's canonical bytes without the signature.
 */
export function curatedSignatureOk(a: Advisory, record: RootRecord, distrusted: ReadonlySet<string>): boolean {
  if (a.curated === undefined) return false;
  const { kid, sig } = a.curated;
  const key = record.curators.find((k) => k.kid === kid);
  if (key === undefined || record.distrust.has(kid) || distrusted.has(kid)) return false;
  const r = verifySshsig({
    message: curatedMessage(a),
    sig,
    namespace: CURATED_NAMESPACE,
    application: CURATOR_APPLICATION,
    key: key.key.blob,
  });
  return r.ok && `wdc-${r.kid.slice(4)}` === kid;
}

// ----------------------------------------------------------------------------------------------------------

/**
 * What a head or manifest is checked against: the verified root chain, the newest delegation and the clock. `accepted`
 * holds the SHA-256 of heads and manifests the install already accepted: they stay in use (stale) after the delegation
 * lapses, while every new one is refused.
 */
export type TrustContext = {
  root: RootState;
  delegation: VerifiedDelegation;
  now: Date;
  accepted?: ReadonlySet<string>;
};
/** A head's `issued` may run at most this far ahead of the install's clock. */
export const MAX_CLOCK_AHEAD_MS = CLOCK_AHEAD_MS;
/** After the delegation's `not_after` on the install's clock, new heads are refused once a head's lifetime has passed. */
export const DELEGATION_GRACE_MS = HEAD_LIFETIME_MS;

/**
 * The feed keys' authority ends at the delegation's `not_after` (plus one head lifetime) on the install's clock, not on
 * the `issued` a signer chooses, so backdating cannot carry a head past it (3.4: it "can never reach past 30 days").
 */
function lapsed(ctx: TrustContext, sha256: string, issued: string): boolean {
  if (Date.parse(issued) > Date.parse(ctx.delegation.notAfter)) return true;
  if (ctx.now.getTime() <= Date.parse(ctx.delegation.notAfter) + DELEGATION_GRACE_MS) return false;
  return !(ctx.accepted?.has(sha256) ?? false);
}

function feedSigned(
  kind: "head" | "manifest",
  canonical: Buffer,
  sigs: readonly FeedSig[],
  seq: number,
  ctx: TrustContext,
): { ok: true; signers: string[] } | Rejected {
  const counted = countFeedSignatures({
    message: canonical,
    sigs,
    record: ctx.root.current,
    distrusted: ctx.root.distrusted,
    retiredFeed: ctx.root.retiredFeed,
    seq,
    active: ctx.delegation.active,
  });
  const met = feedThresholdMet(counted);
  if (met !== "met") return reject(kind, met === "short" ? "signatures_short" : "signatures_custody");
  return { ok: true, signers: counted.map((c) => c.kid) };
}

export type VerifiedHead = { head: Head; sha256: string; signers: string[]; stale: boolean };

/**
 * A head: the schema and bounds, two signatures by distinct-custody feed keys active in the newest delegation, issued
 * no later than its `not_after` and no later than now plus five minutes, naming a delegation serial the install holds,
 * and refused (unless already accepted) once the install's clock is past `not_after` plus one head lifetime.
 */
export function verifyHead(bytes: Uint8Array, ctx: TrustContext): { ok: true; verified: VerifiedHead } | Rejected {
  const p = parseHead(bytes);
  if (!p.ok) return p;
  const { body, sigs, canonical } = p.file;
  if (body.delegation_serial > ctx.delegation.serial) return reject("head", "delegation_unknown");
  const sha256 = sha256Hex(canonical);
  if (lapsed(ctx, sha256, body.issued)) return reject("head", "delegation_lapsed");
  if (Date.parse(body.issued) > ctx.now.getTime() + MAX_CLOCK_AHEAD_MS) return reject("head", "issued_future");
  const s = feedSigned("head", canonical, sigs, body.seq, ctx);
  if (!s.ok) return s;
  return {
    ok: true,
    verified: {
      head: body,
      sha256,
      signers: s.signers,
      stale: ctx.now.getTime() > Date.parse(body.expires),
    },
  };
}

export type VerifiedManifest = { manifest: Manifest; sha256: string; signers: string[] };

/** A snapshot manifest: its schema and bounds and the same two feed signatures, counted at its anchor seq. */
export function verifyManifest(
  bytes: Uint8Array,
  ctx: TrustContext,
): { ok: true; verified: VerifiedManifest } | Rejected {
  const p = parseManifest(bytes);
  if (!p.ok) return p;
  const { body, sigs, canonical } = p.file;
  const sha256 = sha256Hex(canonical);
  if (lapsed(ctx, sha256, body.issued)) return reject("manifest", "delegation_lapsed");
  if (Date.parse(body.issued) > ctx.now.getTime() + MAX_CLOCK_AHEAD_MS) return reject("manifest", "issued_future");
  const s = feedSigned("manifest", canonical, sigs, body.anchor_seq, ctx);
  if (!s.ok) return s;
  return { ok: true, verified: { manifest: body, sha256, signers: s.signers } };
}

/** The manifest a head names is this one: its serial and the SHA-256 of its canonical body. */
export function headNamesManifest(head: Head, m: VerifiedManifest): boolean {
  return head.snapshot.serial === m.manifest.serial && head.snapshot.manifest_sha256 === m.sha256;
}

/** A file a head or manifest names: its size first (before hashing), then its SHA-256. */
export function fileMatches(
  kind: FileKind,
  bytes: Uint8Array,
  want: { sha256: string; bytes: number },
): { ok: true } | Rejected {
  if (bytes.length !== want.bytes) return reject(kind, "size");
  if (sha256Hex(bytes) !== want.sha256) return reject(kind, "digest");
  return { ok: true };
}

/** Every curated record in a file needs its curator's signature; one without refuses the file whole. */
export function curatedLinesOk(kind: FileKind, lines: readonly RecordLine[], root: RootState): { ok: true } | Rejected {
  for (const l of lines) {
    if (l.advisory.curated !== undefined && !curatedSignatureOk(l.advisory, root.current, root.distrusted)) {
      return reject(kind, "curated");
    }
  }
  return { ok: true };
}

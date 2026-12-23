import type { Counted, RootRecord } from "./root.js";
import type { KeyClass } from "./sshsig.js";

// the words for what stands behind a running release, shared by the setup card A01 (src/setup/trust-card.ts), the
// console's Release page and the /health release-trust block.

/** The long words for each class, from the table. */
export const CLASS_WORDS: Readonly<Record<KeyClass, string>> = {
  software: "software key (password manager or file): no proof of where it lives",
  security_key: "security key (as the key reports)",
  security_key_attested: "security key, verified",
};

/** The short words the one-line forms use. */
export const CLASS_SHORT: Readonly<Record<KeyClass, string>> = {
  software: "software key",
  security_key: "security key",
  security_key_attested: "verified security key",
};

/** A release line the newest index holds that is still inside the root's delay (`INDEX_NOT_YET_ADOPTABLE`). */
export interface PendingRelease {
  readonly name: string;
  readonly seq: number;
  /** ISO time from which it may be adopted: first seen plus the root's delay. */
  readonly adoptableFrom: string;
}

export interface TrustKey {
  readonly kid: string;
  readonly role: "root" | "release";
  readonly class: KeyClass;
  readonly custody: string | null;
}

/** The release-trust posture: the root behind the running release, who signed it, and what is pending. */
export interface ReleaseTrust {
  readonly rootSerial: number;
  readonly thresholds: { readonly root: number; readonly release: number };
  readonly require: "security-key" | "attested-security-key" | null;
  readonly distinctCustody: boolean;
  readonly delayHours: number;
  readonly keys: readonly TrustKey[];
  /** The keys whose signatures counted on the running release. */
  readonly signers: readonly Pick<TrustKey, "kid" | "class" | "custody">[];
  readonly pending: readonly PendingRelease[];
}

function summary(keys: readonly TrustKey[]): string {
  const n = (c: KeyClass[]) => keys.filter((k) => c.includes(k.class)).length;
  const sk = n(["security_key", "security_key_attested"]);
  const sw = n(["software"]);
  const parts: string[] = [];
  if (sk > 0) parts.push(`${sk} security key${sk > 1 ? "s" : ""}`);
  if (sw > 0) parts.push(`${sw} software key${sw > 1 ? "s" : ""}`);
  return parts.join(" and ");
}

/** "root 2: 3 software keys, 2 needed; release keys: …; this root does not require security keys". */
export function rootLine(t: ReleaseTrust): string {
  const role = (r: "root" | "release") => t.keys.filter((k) => k.role === r);
  let s = `root ${t.rootSerial}: ${summary(role("root"))}, ${t.thresholds.root} needed; release keys: ${summary(role("release"))}, ${t.thresholds.release} needed`;
  if (t.distinctCustody) s += ", with distinct self-reported custody labels";
  s +=
    t.require === null
      ? "; this root does not require security keys"
      : t.require === "security-key"
        ? "; this root requires security keys"
        : "; this root requires attested security keys";
  if (t.delayHours > 0) s += `; a new release waits ${t.delayHours} hours after it is first seen`;
  return s;
}

/** One line per key that signed the running release: "release signed by wdr-…, software key, 1 of 1 needed". */
export function signerLines(t: ReleaseTrust): string[] {
  return t.signers.map(
    (s) =>
      `release signed by ${s.kid}, ${CLASS_SHORT[s.class]}${s.custody === null ? "" : `, self-reported custody label: ${s.custody}`}, ${t.signers.length} of ${t.thresholds.release} needed`,
  );
}

/** One line per root or release key, with its class in the words and its custody. */
export function keyLines(t: ReleaseTrust): string[] {
  return t.keys.map(
    (k) =>
      `${k.role} key ${k.kid}: ${CLASS_WORDS[k.class]}${k.custody === null ? "" : `; self-reported custody label: ${k.custody}`}`,
  );
}

/** One line per pending release, with the time from which it may be adopted. */
export function pendingLines(t: ReleaseTrust): string[] {
  return t.pending.map((p) => `release ${p.name} seq ${p.seq} pending: adoptable from ${p.adoptableFrom}`);
}

const KID = /^wdr-[0-9a-f]{16}$/;
const CUSTODY = /^[a-z0-9][a-z0-9.-]{0,31}$/;
const RELEASE = /^v[0-9]+\.[0-9]+\.[0-9]+[0-9a-z.-]*$/;
const ISO = /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/;

/**
 * The posture of a verified root, the signatures counted on the running release, and the pending lines. Anything
 * outside its closed shape is refused (null) rather than shown: every field here reaches a page or a terminal.
 */
export function releaseTrustOf(
  record: RootRecord,
  signers: readonly Counted[],
  pending: readonly PendingRelease[],
): ReleaseTrust | null {
  const keys: TrustKey[] = [];
  for (const k of record.keys) {
    if (k.role === "witness") continue;
    if (!KID.test(k.kid) || (k.custody !== null && !CUSTODY.test(k.custody))) return null;
    keys.push({ kid: k.kid, role: k.role, class: k.class, custody: k.custody });
  }
  const listed = new Map(keys.filter((k) => k.role === "release").map((k) => [k.kid, k]));
  const counted: Pick<TrustKey, "kid" | "class" | "custody">[] = [];
  for (const s of signers) {
    const k = listed.get(s.kid);
    if (k === undefined) return null;
    counted.push({ kid: k.kid, class: k.class, custody: k.custody });
  }
  for (const p of pending) {
    if (!RELEASE.test(p.name) || p.name.length > 40 || !Number.isSafeInteger(p.seq) || p.seq < 1) return null;
    if (!ISO.test(p.adoptableFrom)) return null;
  }
  return {
    rootSerial: record.serial,
    thresholds: { root: record.thresholds.root, release: record.thresholds.release },
    require: record.require,
    distinctCustody: record.distinctCustody,
    delayHours: record.delayHours,
    keys,
    signers: counted,
    pending: [...pending],
  };
}

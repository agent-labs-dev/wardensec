import { createHash, createPublicKey, verify } from "node:crypto";
import {
  baseKeyClass,
  ED25519,
  type KeyClass,
  keyId,
  type PublicKey,
  parsePublicKeyLine,
  SK_ED25519,
  verifySshsig,
} from "./sshsig.js";

// The root chain. Root and release keys may be software keys or security keys; each key's class comes from its type and
// attestation, never from a label. Only the `test` line makes a test root, which a product build refuses (ROOT_TEST).

export const ROOT_NAMESPACE = "wardensec-root-v1";
export const ROOT_APPLICATION = "ssh:wardensec-root";
export const RELEASE_APPLICATION = "ssh:wardensec-release";
/** The FIDO application a security-key curator key must carry. */
export const CURATOR_APPLICATION = "ssh:wardensec-curator";
/** A head or snapshot manifest needs this many feed signatures, by keys in distinct custody. */
export const FEED_THRESHOLD = 2;
export const MAX_FEED_KEYS = 4;
export const MAX_CURATOR_KEYS = 4;
export const MAX_RECORD_BYTES = 64 * 1024;

export type RootCode =
  | "RECORD_FORMAT"
  | "ROOT_GRAMMAR"
  | "ROOT_KID_MISMATCH"
  | "ROOT_DUPLICATE_KEY"
  | "ROOT_KEY_TWO_ROLES"
  | "ROOT_KEY_APPLICATION"
  | "ROOT_THRESHOLD"
  | "ROOT_DISTRUST_DROPPED"
  | "ROOT_SERIAL_SKIPPED"
  | "ROOT_DOWNGRADE"
  | "ROOT_NOT_BUILT_IN"
  | "ROOT_TEST"
  | "ROOT_KEY_CLASS_BELOW_REQUIRED"
  | "ROOT_CUSTODY_DUPLICATE"
  | "ROOT_UNSIGNED_BY_PREVIOUS"
  | "ROOT_UNSIGNED_BY_ITSELF"
  | "ROOT_WITNESS_KEY_TYPE"
  | "ROOT_KEY_UNATTESTED"
  | "ROOT_LOG_MISSING"
  | "ROOT_LOG_KEY"
  | "ROOT_RETIRED_KEY_LISTED"
  | "ROOT_RETIRE_DROPPED"
  | "ROOT_FEED_KEY";

/** The roles whose signatures the release trust core counts. Witnesses cosign; their own threshold counts them. */
export type SigningRole = "root" | "release";
export type Role = SigningRole | "witness";
export type RootKey = {
  kid: string;
  role: Role;
  key: PublicKey;
  /** From the key type and attestation only. Witness keys are software keys by design. */
  class: KeyClass;
  /** The `custody` label the root gives this root or release key, or null. Shown, and counted under distinct-custody. */
  custody: string | null;
};
/** The opt-in floor a root may set for its root and release keys. */
export const REQUIREMENTS = ["security-key", "attested-security-key"] as const;
export type Requirement = (typeof REQUIREMENTS)[number];
/** The longest publication delay a root may set: one week, well inside an index's 92-day life. */
export const MAX_DELAY_HOURS = 168;
/** A software key's retire bound: the last index serial and the last release seq its signature may count on. */
export type SoftwareRetire = { serial: number; seq: number };
/** What a signature is being counted for, so a software key's retire bound can be applied. */
export type CountAt = { index_serial: number } | { release_seq: number };
/** The transparency log's public key: DER SubjectPublicKeyInfo, and its id, the SHA-256 hex of those bytes. */
export type LogKey = { id: string; key: Buffer };
export const MAX_COUNTER = 0xffff_ffff;
/** A curator key: an SSH key like a release key, signing one curated record at a time. */
export type CuratorKey = { kid: string; key: PublicKey; class: KeyClass; custody: string | null };
/** A feed key: a DER SubjectPublicKeyInfo, Ed25519, ECDSA P-256 or ml-dsa-87. Its custody label is required. */
export type FeedKey = { kid: string; der: Buffer; alg: "ed25519" | "p256" | "ml-dsa-87"; custody: string | null };

type PqSigningKey = { kid: string; role: SigningRole; der: Buffer; custody: string | null };

/** One parsed root file. */
export type RootRecord = {
  serial: number;
  issued: string;
  thresholds: { root: number; release: number; witness: number };
  keys: RootKey[];
  /** kid -> sha256 hex of the key's attestation file (`root/attest/<kid>.bin`), for the security keys that carry one. */
  attest: Map<string, string>;
  /** Null only in a test root. */
  log: LogKey | null;
  /** The advisory curators (`wdc-`), in line order. Never counted for anything but a curated record. */
  curators: CuratorKey[];
  /** The advisory feed keys (`wdf-`), in line order. Never counted for anything but an advisory head or manifest. */
  feed: (FeedKey & { alg: "ed25519" | "p256" })[];
  /** Each role also needs a separate quorum of post-quantum signing keys. */
  pqSigning?: readonly PqSigningKey[];
  pqFeed?: readonly (FeedKey & { alg: "ml-dsa-87" })[];
  /** Additional required checkpoint signatures, never substitutes for the SSH witnesses. */
  pqWitnesses?: readonly { kid: string; der: Buffer }[];
  /** kid -> the last feed seq a retired feed key's signature may count on (`retire <wdf-kid> feed-seq <n>`). */
  retireFeed: Map<string, number>;
  /** kid -> the time from which it is distrusted, exactly as the line carries it. */
  distrust: Map<string, string>;
  /** The exact `distrust` lines, which every later root must carry unchanged. */
  distrustLines: string[];
  /** kid -> last counter at which a retired security key's signature still counts (`retire <kid> <counter>`). */
  retire: Map<string, number>;
  /** kid -> the bounds within which a retired software key's signature still counts (`retire <kid> serial <n> seq <m>`). */
  retireSoftware: Map<string, SoftwareRetire>;
  /** The exact `retire` lines, which every later root must carry unchanged. */
  retireLines: string[];
  /** The one index this root lets the chain return to, or null. Not carried forward. */
  reset: { serial: number; sha256: string } | null;
  /** The `test` line: a test root, which a product build refuses anywhere in the chain (ROOT_TEST). */
  test: boolean;
  /** The `require` line, or null: no root or release key below this class. */
  require: Requirement | null;
  /** The `distinct-custody` line: counted signatures must come from at least the threshold of distinct custodies. */
  distinctCustody: boolean;
  /** The `delay <hours>` line: an index line is adoptable only this long after its issue. 0 when absent. */
  delayHours: number;
  sha256: string;
  bytes: Buffer;
};

/** The verified chain: the newest root, every root by serial, and what no signature may ever count for. */
export type RootState = {
  current: RootRecord;
  roots: Map<number, RootRecord>;
  /** Distrusted kids of the newest root; carried forward, so this is every distrust any root ever stated. */
  distrusted: Set<string>;
  /** kid -> last counter a retired key may still count at: the newest root's `retire` lines, carried from every root. */
  retired: Map<string, number>;
  /** kid -> a retired software key's bounds, from the newest root's `retire <kid> serial <n> seq <m>` lines. */
  retiredSoftware: Map<string, SoftwareRetire>;
  /** kid -> the last feed seq a retired feed key may count on, from the newest root's `feed-seq` retire lines. */
  retiredFeed: Map<string, number>;
};

export type Fail<C> = { ok: false; code: C };

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const KID = /^wdr-[0-9a-f]{16}$/;
const PQ_KID = /^wdp-[0-9a-f]{16}$/;
const WITNESS_KID = /^wdw-[0-9a-f]{16}$/;
const CURATOR_KID = /^wdc-[0-9a-f]{16}$/;
const FEED_KID = /^wdf-[0-9a-f]{16}$/;
const HEX64 = /^[0-9a-f]{64}$/;
/** A custody label: a short closed-alphabet name the vendor gives one place keys live ("vault-a", "kms-1"). */
const CUSTODY = /^[a-z0-9][a-z0-9.-]{0,31}$/;
const CLASS_RANK: Record<KeyClass, number> = { software: 0, security_key: 1, security_key_attested: 2 };
const REQUIRED_RANK: Record<Requirement, number> = { "security-key": 1, "attested-security-key": 2 };

export function isIso(s: string): boolean {
  if (!ISO.test(s)) return false;
  const t = Date.parse(s);
  return Number.isFinite(t) && new Date(t).toISOString().replace(".000Z", "Z") === s;
}

export function posInt(s: string | undefined): number | null {
  if (s === undefined || !/^[1-9][0-9]{0,15}$/.test(s)) return null;
  const n = Number(s);
  return Number.isSafeInteger(n) ? n : null;
}

/** The highest index serial a reset may name: the launcher reads a serial of at most nine digits. */
const MAX_RESET_SERIAL = 999_999_999;

/**
 * The lines of a text record: ASCII, LF only, one space between fields, no tab, no trailing space, exactly one LF at
 * the end, at most 64 KiB.
 */
export function recordLines(bytes: Uint8Array): string[] | null {
  const buf = Buffer.from(bytes);
  if (buf.length === 0 || buf.length > MAX_RECORD_BYTES) return null;
  for (const b of buf) if (b !== 0x0a && (b < 0x20 || b > 0x7e)) return null;
  const s = buf.toString("latin1");
  if (!s.endsWith("\n") || s.endsWith("\n\n")) return null;
  const lines = s.slice(0, -1).split("\n");
  for (const line of lines) {
    if (line === "" || line.startsWith(" ") || line.endsWith(" ") || line.includes("  ")) return null;
  }
  return lines;
}

/** A decimal counter, 0 to 2^32-1, no leading zero. */
function counterOf(s: string | undefined): number | null {
  if (s === undefined || !/^(0|[1-9][0-9]{0,9})$/.test(s)) return null;
  const n = Number(s);
  return n <= MAX_COUNTER ? n : null;
}

/** Strict base64: the text must be exactly what re-encoding its bytes gives. */
function strictBase64(s: string): Buffer | null {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(s)) return null;
  const b = Buffer.from(s, "base64");
  return b.length > 0 && b.toString("base64") === s ? b : null;
}

/** Canonical DER only. The log retains its classical algorithm set. */
export function spkiAlg(der: Buffer): FeedKey["alg"] | null {
  try {
    const k = createPublicKey({ key: der, format: "der", type: "spki" });
    if (!Buffer.from(k.export({ format: "der", type: "spki" })).equals(der)) return null;
    if (der.length === 2614 && der.subarray(0, 22).toString("hex") === "30820a32300b060960864801650304031303820a2100")
      return "ml-dsa-87";
    if (k.asymmetricKeyType === "ed25519") return "ed25519";
    return k.asymmetricKeyType === "ec" && k.asymmetricKeyDetails?.namedCurve === "prime256v1" ? "p256" : null;
  } catch {
    return null;
  }
}

function logKeyOk(der: Buffer): boolean {
  const alg = spkiAlg(der);
  return alg === "ed25519" || alg === "p256";
}

/** A feed key's kid: `wdf-` and the first 16 hex of the SHA-256 of its DER, the log id's derivation cut to a kid. */
export function feedKeyId(der: Uint8Array): string {
  return `wdf-${sha256Hex(der).slice(0, 16)}`;
}

/** The raw 32-byte key inside an Ed25519 SPKI, so a feed key cannot also be listed as an SSH key. */
function spkiEd25519Raw(der: Buffer): string | null {
  return der.length === 44 ? der.subarray(12).toString("hex") : null;
}

export function sha256Hex(b: Uint8Array): string {
  return createHash("sha256").update(b).digest("hex");
}

export function parseRoot(bytes: Uint8Array): { ok: true; root: RootRecord } | Fail<RootCode> {
  const lines = recordLines(bytes);
  if (lines === null) return { ok: false, code: "RECORD_FORMAT" };
  let i = 0;
  const next = (): string[] => (lines[i++] ?? "").split(" ");
  const bad = { ok: false, code: "ROOT_GRAMMAR" } as const;

  if (lines[i++] !== "wardensec-root 1") return bad;
  const test = lines[i] === "test";
  if (test) i++;
  const serialLine = next();
  const serial = serialLine[0] === "serial" && serialLine.length === 2 ? posInt(serialLine[1]) : null;
  if (serial === null) return bad;
  const issuedLine = next();
  if (issuedLine.length !== 2 || issuedLine[0] !== "issued" || !isIso(issuedLine[1] as string)) return bad;
  const thresholds = { root: 0, release: 0, witness: 0 };
  for (const role of ["root", "release", "witness"] as const) {
    const t = next();
    const n =
      t.length === 3 && t[0] === "threshold" && t[1] === role
        ? role === "witness" && t[2] === "0"
          ? 0
          : posInt(t[2])
        : null;
    if (n === null) return bad;
    thresholds[role] = n;
  }
  // The optional lines are matched by their first word, so a malformed one is a grammar refusal, never skipped.
  const word = () => (lines[i] ?? "").split(" ")[0];
  let require: Requirement | null = null;
  if (word() === "require") {
    const f = next();
    require = REQUIREMENTS.find((r) => r === f[1]) ?? null;
    if (f.length !== 2 || require === null) return bad;
  }
  const distinctCustody = word() === "distinct-custody";
  if (distinctCustody && next().length !== 1) return bad;
  let delayHours = 0;
  if (word() === "delay") {
    const f = next();
    const n = posInt(f[1]);
    if (f.length !== 2 || n === null || n > MAX_DELAY_HOURS) return bad;
    delayHours = n;
  }

  // Every optional header line is behind us: the next line is a key, or the root is malformed.
  if (!lines[i]?.startsWith("key ")) return bad;
  const keys: RootKey[] = [];
  const seenKid = new Set<string>();
  const seenBlob = new Map<string, Role | "curator" | "feed">();
  type LineRole = Role | "curator";
  const ORDER: Record<LineRole, number> = { root: 0, release: 1, witness: 2, curator: 3 };
  const KID_OF: Record<LineRole, RegExp> = { root: KID, release: KID, witness: WITNESS_KID, curator: CURATOR_KID };
  const PREFIX_OF: Record<LineRole, string> = { root: "wdr-", release: "wdr-", witness: "wdw-", curator: "wdc-" };
  const APP_OF: Record<LineRole, string> = {
    root: ROOT_APPLICATION,
    release: RELEASE_APPLICATION,
    witness: RELEASE_APPLICATION,
    curator: CURATOR_APPLICATION,
  };
  const curators: CuratorKey[] = [];
  let lastRole: LineRole = "root";
  while (lines[i]?.startsWith("key ")) {
    const f = next();
    if (f.length !== 5) return bad;
    const [, kid, role, type, b64] = f as [string, string, string, string, string];
    if (role !== "root" && role !== "release" && role !== "witness" && role !== "curator") return bad;
    if (!KID_OF[role].test(kid)) return bad;
    // Root keys first, then release keys, then witnesses, then curators.
    if (ORDER[role] < ORDER[lastRole]) return bad;
    lastRole = role;
    const parsed = parsePublicKeyLine(`${type} ${b64}`);
    if (!parsed.ok) return bad;
    if (role === "witness" && parsed.key.type !== ED25519) return { ok: false, code: "ROOT_WITNESS_KEY_TYPE" };
    if (`${PREFIX_OF[role]}${keyId(parsed.key.raw).slice(4)}` !== kid) return { ok: false, code: "ROOT_KID_MISMATCH" };
    const blobKey = parsed.key.raw.toString("hex");
    const other = seenBlob.get(blobKey);
    if (other !== undefined) return { ok: false, code: other === role ? "ROOT_DUPLICATE_KEY" : "ROOT_KEY_TWO_ROLES" };
    if (seenKid.has(kid)) return { ok: false, code: "ROOT_DUPLICATE_KEY" };
    seenKid.add(kid);
    seenBlob.set(blobKey, role);
    if (parsed.key.type === SK_ED25519 && role !== "witness" && parsed.key.application !== APP_OF[role]) {
      return { ok: false, code: "ROOT_KEY_APPLICATION" };
    }
    if (role === "curator") {
      curators.push({ kid, key: parsed.key, class: baseKeyClass(parsed.key.type), custody: null });
      if (curators.length > MAX_CURATOR_KEYS) return bad;
    } else {
      keys.push({ kid, role, key: parsed.key, class: baseKeyClass(parsed.key.type), custody: null });
    }
  }
  // The feed keys: `spki <wdf-kid> feed <base64 DER>`, the log key's line type extended to a role.
  const feed: FeedKey[] = [];
  const pqSigning: PqSigningKey[] = [];
  const pqWitnesses: { kid: string; der: Buffer }[] = [];
  while (lines[i]?.startsWith("spki ")) {
    const f = next();
    const witness = f[2] === "witness";
    const role = f[2];
    if (role === "root" || role === "release") {
      const kid = f[1] ?? "";
      const der = strictBase64(f[3] ?? "");
      if (f.length !== 4 || !PQ_KID.test(kid) || !der || spkiAlg(der) !== "ml-dsa-87") return bad;
      if (kid !== `wdp-${sha256Hex(der).slice(0, 16)}`) return { ok: false, code: "ROOT_KID_MISMATCH" };
      if (seenKid.has(kid) || seenBlob.has(der.toString("hex"))) return { ok: false, code: "ROOT_DUPLICATE_KEY" };
      seenKid.add(kid);
      seenBlob.set(der.toString("hex"), role);
      pqSigning.push({ kid, role, der, custody: null });
      continue;
    }
    if (pqSigning.length) return bad;
    if (
      f.length !== 4 ||
      (witness
        ? !WITNESS_KID.test(f[1] as string)
        : f[2] !== "feed" || pqWitnesses.length > 0 || !FEED_KID.test(f[1] as string))
    )
      return bad;
    const der = strictBase64(f[3] as string);
    if (der === null) return bad;
    const alg = spkiAlg(der);
    if (alg === null) return { ok: false, code: "ROOT_FEED_KEY" };
    const kid = f[1] as string;
    if (witness) {
      if (alg !== "ml-dsa-87" || pqWitnesses.length >= thresholds.witness) return bad;
      if (kid !== `wdw-${sha256Hex(der).slice(0, 16)}`) return { ok: false, code: "ROOT_KID_MISMATCH" };
      if (seenKid.has(kid) || seenBlob.has(der.toString("hex"))) return { ok: false, code: "ROOT_DUPLICATE_KEY" };
      seenKid.add(kid);
      seenBlob.set(der.toString("hex"), "witness");
      pqWitnesses.push({ kid, der });
      continue;
    }
    if (feedKeyId(der) !== kid) return { ok: false, code: "ROOT_KID_MISMATCH" };
    const raw = spkiEd25519Raw(der);
    const blobKey = raw ?? der.toString("hex");
    const other = seenBlob.get(blobKey);
    if (other !== undefined) return { ok: false, code: other === "feed" ? "ROOT_DUPLICATE_KEY" : "ROOT_KEY_TWO_ROLES" };
    if (seenKid.has(kid)) return { ok: false, code: "ROOT_DUPLICATE_KEY" };
    seenKid.add(kid);
    seenBlob.set(blobKey, "feed");
    feed.push({ kid, der, alg, custody: null });
    if (feed.length > MAX_FEED_KEYS) return bad;
  }
  // Zero feed keys is a root that ships before the feed; one is a threshold no head can meet.
  const classical = feed.filter((k): k is RootRecord["feed"][number] => k.alg !== "ml-dsa-87");
  const pqFeed = feed.filter((k): k is FeedKey & { alg: "ml-dsa-87" } => k.alg === "ml-dsa-87");
  if (feed.length > 0 && classical.length < FEED_THRESHOLD) return { ok: false, code: "ROOT_THRESHOLD" };
  for (const role of ["root", "release"] as const) {
    const count = keys.filter((k) => k.role === role).length;
    // At launch the release role may be ONE key at threshold 1, signed on one ceremony machine.
    // Threshold 1 is that shape only; with two or more release keys, one of them is never enough.
    const floor = role === "release" && count === 1 ? 1 : 2;
    if (thresholds[role] < floor || thresholds[role] > count) return { ok: false, code: "ROOT_THRESHOLD" };
  }
  // A root names no witness role: this release publishes no log with cosigners.
  const witnesses = keys.filter((k) => k.role === "witness").length;
  if (thresholds.witness > witnesses || (!test && witnesses > 0 && thresholds.witness < 1)) {
    return { ok: false, code: "ROOT_THRESHOLD" };
  }

  // At most one `attest` line per security-key root or release key, in key order; a software key cannot be attested.
  const signing = keys.filter((k) => k.role !== "witness");
  const attested = signing.filter((k) => k.key.type === SK_ED25519);
  const attest = new Map<string, string>();
  let lastAt = -1;
  while (lines[i]?.startsWith("attest ")) {
    const f = next();
    const hash = f[2]?.startsWith("sha256:") ? f[2].slice(7) : "";
    if (f.length !== 3 || !HEX64.test(hash)) return bad;
    // Only a listed, attestable key, once, in key order.
    const at = attested.findIndex((k) => k.kid === f[1]);
    if (at <= lastAt) return bad;
    lastAt = at;
    attest.set(f[1] as string, hash);
  }
  // An attestation is evidence checks; until then a security key is `security_key` (as the key reports), with or
  // without its line. Under `require attested-security-key` every security key must carry one.
  if (require === "attested-security-key" && attest.size !== attested.length) {
    return { ok: false, code: "ROOT_KEY_UNATTESTED" };
  }
  if (require !== null && signing.some((k) => CLASS_RANK[k.class] < REQUIRED_RANK[require])) {
    return { ok: false, code: "ROOT_KEY_CLASS_BELOW_REQUIRED" };
  }

  // At most one `custody` line per root, release, curator or feed key, in key order; every root and release key under
  // `distinct-custody`, and every feed key always.
  const holders: { kid: string; custody: string | null }[] = [...signing, ...curators, ...feed, ...pqSigning];
  let lastCu = -1;
  while (lines[i]?.startsWith("custody ")) {
    const f = next();
    if (f.length !== 3 || !CUSTODY.test(f[2] as string)) return bad;
    const at = holders.findIndex((k) => k.kid === f[1]);
    if (at <= lastCu) return bad;
    lastCu = at;
    (holders[at] as { custody: string | null }).custody = f[2] as string;
  }
  if (feed.some((k) => k.custody === null) || pqSigning.some((k) => k.custody === null)) return bad;
  if (pqSigning.length) {
    for (const role of ["root", "release"] as const) {
      const group = pqSigning.filter((key) => key.role === role);
      if (group.length > 4 || new Set(group.map((key) => key.custody)).size < Math.max(2, thresholds[role]))
        return { ok: false, code: "ROOT_THRESHOLD" };
    }
  }
  if (feed.length > 0 && new Set(classical.map((k) => k.custody)).size < FEED_THRESHOLD) {
    return { ok: false, code: "ROOT_CUSTODY_DUPLICATE" };
  }
  if (distinctCustody) {
    if (signing.some((k) => k.custody === null)) return bad;
    // A threshold the custodies cannot meet is a threshold no signing can meet.
    for (const role of ["root", "release"] as const) {
      const custodies = new Set(signing.filter((k) => k.role === role).map((k) => k.custody));
      if (custodies.size < thresholds[role]) return { ok: false, code: "ROOT_THRESHOLD" };
    }
  }

  let log: LogKey | null = null;
  if (lines[i]?.startsWith("log ")) {
    const f = next();
    if (f.length !== 3 || !HEX64.test(f[1] as string)) return bad;
    const der = strictBase64(f[2] as string);
    if (der === null) return bad;
    if (!logKeyOk(der) || sha256Hex(der) !== f[1]) return { ok: false, code: "ROOT_LOG_KEY" };
    // The log key may hold no other role.
    if (feed.some((k) => k.der.equals(der))) return { ok: false, code: "ROOT_KEY_TWO_ROLES" };
    log = { id: f[1] as string, key: der };
  }
  if (lines[i]?.startsWith("log ")) return bad;
  // The log key travels with the witness role: a production root that requires cosignatures names its log.
  if (log === null && !test && thresholds.witness > 0) return { ok: false, code: "ROOT_LOG_MISSING" };

  const distrust = new Map<string, string>();
  const distrustLines: string[] = [];
  while (lines[i]?.startsWith("distrust ")) {
    const line = lines[i] as string;
    const f = next();
    const dk = f[1] as string;
    const kidOk = PQ_KID.test(dk) || KID.test(dk) || WITNESS_KID.test(dk) || FEED_KID.test(dk) || CURATOR_KID.test(dk);
    if (f.length !== 3 || !kidOk || !isIso(f[2] as string)) {
      return bad;
    }
    if (distrust.has(f[1] as string)) return bad;
    distrust.set(f[1] as string, f[2] as string);
    distrustLines.push(line);
  }

  const retire = new Map<string, number>();
  const retireSoftware = new Map<string, SoftwareRetire>();
  const retireFeed = new Map<string, number>();
  const retireLines: string[] = [];
  while (lines[i]?.startsWith("retire ")) {
    const line = lines[i] as string;
    const f = next();
    const kid = f[1] as string;
    if (retire.has(kid) || retireSoftware.has(kid) || retireFeed.has(kid)) return bad;
    if (FEED_KID.test(kid)) {
      // A feed key: the last feed seq its signature may count on.
      const n = f[2] === "feed-seq" ? posInt(f[3]) : null;
      if (f.length !== 4 || n === null) return bad;
      retireFeed.set(kid, n);
    } else if (KID.test(kid) && f.length === 3) {
      // A security key: its last counter.
      const n = counterOf(f[2]);
      if (n === null) return bad;
      retire.set(kid, n);
    } else {
      // A software key: the last index serial and the last release seq it may count on.
      if (!KID.test(kid) && !PQ_KID.test(kid)) return bad;
      const serialN = f[2] === "serial" ? posInt(f[3]) : null;
      const seqN = f[4] === "seq" ? posInt(f[5]) : null;
      if (f.length !== 6 || serialN === null || seqN === null) return bad;
      retireSoftware.set(kid, { serial: serialN, seq: seqN });
    }
    if (seenKid.has(kid)) return { ok: false, code: "ROOT_RETIRED_KEY_LISTED" };
    retireLines.push(line);
  }

  let reset: RootRecord["reset"] = null;
  if (lines[i]?.startsWith("reset ")) {
    const f = next();
    const n = posInt(f[1]);
    if (f.length !== 3 || n === null || n > MAX_RESET_SERIAL || !HEX64.test(f[2] as string)) return bad;
    reset = { serial: n, sha256: f[2] as string };
  }
  if (lines[i++] !== "end" || i !== lines.length) return bad;

  const buf = Buffer.from(bytes);
  return {
    ok: true,
    root: {
      serial,
      issued: issuedLine[1] as string,
      thresholds,
      keys,
      attest,
      log,
      curators,
      feed: classical,
      ...(pqSigning.length ? { pqSigning } : {}),
      ...(pqFeed.length ? { pqFeed } : {}),
      ...(pqWitnesses.length ? { pqWitnesses } : {}),
      retireFeed,
      distrust,
      distrustLines,
      retire,
      retireSoftware,
      retireLines,
      reset,
      test,
      require,
      distinctCustody,
      delayHours,
      sha256: sha256Hex(buf),
      bytes: buf,
    },
  };
}

export type Counted = { kid: string; counter: number | null; class: KeyClass; custody: string | null };

/** Detached text so the same signature survives the release store and the text-only chart. */
export function pqMessage(namespace: string, message: Uint8Array): Buffer {
  return Buffer.from(
    `wardensec-ml-dsa-87 1\n${namespace}\n${createHash("sha512").update(message).digest("hex")}\n`,
    "ascii",
  );
}

export function pqSigner(
  keys: readonly { kid: string; der: Buffer }[],
  namespace: string,
  message: Uint8Array,
  sig: string | Uint8Array,
): string | null {
  if (!keys.length || sig.length > 6300) return null;
  const text = typeof sig === "string" ? sig : Buffer.from(sig).toString("latin1");
  const match = /^wardensec-ml-dsa-87 1 (wdp-[a-f0-9]{16}) ([A-Za-z0-9+/]+==)\n$/.exec(text);
  if (!match?.[2]) return null;
  const entry = keys.find((key) => key.kid === match[1]);
  if (!entry) return null;
  const bytes = Buffer.from(match[2], "base64");
  if (bytes.length !== 4627 || bytes.toString("base64") !== match[2] || spkiAlg(entry.der) !== "ml-dsa-87") return null;
  try {
    const key = createPublicKey({ key: entry.der, format: "der", type: "spki" });
    return verify(null, pqMessage(namespace, message), key, bytes) ? entry.kid : null;
  } catch {
    return null;
  }
}

export function pqThresholdMet(
  record: RootRecord,
  role: SigningRole,
  namespace: string,
  message: Uint8Array,
  sigs: readonly (string | Uint8Array)[],
  distrusted: ReadonlySet<string>,
  retiredSoftware: ReadonlyMap<string, SoftwareRetire> = record.retireSoftware,
  at?: CountAt,
): boolean {
  if (!record.pqSigning) return true;
  const keys = record.pqSigning.filter((k) => {
    if (k.role !== role || record.distrust.has(k.kid) || distrusted.has(k.kid)) return false;
    const bound = retiredSoftware.get(k.kid);
    return bound === undefined || (role === "release" && withinSoftwareRetire(bound, at));
  });
  const counted = new Set<string>();
  for (const sig of sigs) {
    const kid = pqSigner(keys, namespace, message, sig);
    const custody = keys.find((k) => k.kid === kid)?.custody;
    if (custody) counted.add(custody);
  }
  return counted.size >= Math.max(2, record.thresholds[role]);
}

/** The distinct trusted kids of `role` in `record` whose signature over `message` verifies. */
export function countSignatures(input: {
  message: Uint8Array;
  sigs: readonly (string | Uint8Array)[];
  record: RootRecord;
  role: SigningRole;
  namespace: string;
  distrusted: ReadonlySet<string>;
  retired?: ReadonlyMap<string, number>;
  retiredSoftware?: ReadonlyMap<string, SoftwareRetire>;
  at?: CountAt;
}): Counted[] {
  const byKid = new Map(input.record.keys.filter((k) => k.role === input.role).map((k) => [k.kid, k]));
  const application = input.role === "root" ? ROOT_APPLICATION : RELEASE_APPLICATION;
  const counted = new Map<string, Counted>();
  for (const sig of input.sigs) {
    const r = verifySshsig({ message: input.message, sig, namespace: input.namespace, application });
    if (!r.ok) continue;
    const entry = byKid.get(r.kid);
    // The kid is a prefix hash; the whole key must be the listed one.
    if (entry === undefined || !entry.key.blob.equals(r.key.blob)) continue;
    if (input.record.distrust.has(r.kid) || input.distrusted.has(r.kid)) continue;
    const retire = input.retired?.get(r.kid);
    if (retire !== undefined && (r.counter === null || r.counter > retire)) continue;
    const soft = input.retiredSoftware?.get(r.kid);
    if (soft !== undefined && !withinSoftwareRetire(soft, input.at)) continue;
    if (!counted.has(r.kid))
      counted.set(r.kid, { kid: r.kid, counter: r.counter, class: entry.class, custody: entry.custody });
  }
  if (
    !pqThresholdMet(
      input.record,
      input.role,
      input.namespace,
      input.message,
      input.sigs,
      input.distrusted,
      input.retiredSoftware,
      input.at,
    )
  )
    return [];
  return [...counted.values()];
}

function withinSoftwareRetire(bound: SoftwareRetire, at: CountAt | undefined): boolean {
  if (at === undefined) return false;
  return "index_serial" in at ? at.index_serial <= bound.serial : at.release_seq <= bound.seq;
}

/**
 * Whether `counted` meets `record`'s threshold for `role`: `short` when too few keys counted, `custody_duplicate` when
 * enough keys counted but, under `distinct-custody`, too few distinct custodies among them.
 */
export function thresholdMet(
  counted: readonly Counted[],
  record: RootRecord,
  role: SigningRole,
): "met" | "short" | "custody_duplicate" {
  const need = record.thresholds[role];
  if (counted.length < need) return "short";
  if (record.distinctCustody && new Set(counted.map((c) => c.custody)).size < need) return "custody_duplicate";
  return "met";
}

/** Whether `next` lowers what `prev` required of its keys: a root that drops or weakens a `require` line. */
export function requirementLowered(prev: RootRecord, next: RootRecord): boolean {
  const rank = (r: Requirement | null) => (r === null ? 0 : REQUIRED_RANK[r]);
  return rank(next.require) < rank(prev.require);
}

export type RootFile = { bytes: Uint8Array; sigs: readonly (string | Uint8Array)[] };

/**
 * Verifies root 2..N on top of the built-in root 1. `files` are the newer roots in serial order. A root carrying the
 * `test` line is refused anywhere in the chain (ROOT_TEST) unless `allowTestRoots` is set, which only the suites and
 * the pre-ceremony build do.
 */
export function verifyRootChain(
  builtIn: Uint8Array,
  files: readonly RootFile[],
  opts: { allowTestRoots?: boolean } = {},
): { ok: true; state: RootState } | Fail<RootCode> {
  const first = parseRoot(builtIn);
  if (!first.ok) return first;
  if (first.root.serial !== 1) return { ok: false, code: "ROOT_NOT_BUILT_IN" };
  if (first.root.test && opts.allowTestRoots !== true) return { ok: false, code: "ROOT_TEST" };
  const roots = new Map<number, RootRecord>([[1, first.root]]);
  let prev = first.root;
  for (const file of files) {
    const parsed = parseRoot(file.bytes);
    if (!parsed.ok) return parsed;
    const root = parsed.root;
    if (root.serial <= prev.serial) return { ok: false, code: "ROOT_DOWNGRADE" };
    if (root.serial !== prev.serial + 1) return { ok: false, code: "ROOT_SERIAL_SKIPPED" };
    if (root.test && opts.allowTestRoots !== true) return { ok: false, code: "ROOT_TEST" };
    // Only an independently bootstrapped hybrid root can authorize hybrid rotations.
    if (!!prev.pqSigning !== !!root.pqSigning || root.thresholds.witness < prev.thresholds.witness)
      return { ok: false, code: "ROOT_DOWNGRADE" };
    const carried = new Set(root.distrustLines);
    if (prev.distrustLines.some((line) => !carried.has(line))) return { ok: false, code: "ROOT_DISTRUST_DROPPED" };
    const carriedRetire = new Set(root.retireLines);
    if (prev.retireLines.some((line) => !carriedRetire.has(line))) return { ok: false, code: "ROOT_RETIRE_DROPPED" };
    // Both distrust lists apply: the new root may distrust a key of the old one that is being rotated out.
    const distrusted = new Set([...prev.distrust.keys(), ...root.distrust.keys()]);
    const common = {
      message: root.bytes,
      sigs: file.sigs,
      role: "root" as const,
      namespace: ROOT_NAMESPACE,
      distrusted,
      // The bounds earlier roots stated; a root's own retire lines bind from the next root on. A retired software key
      // never counts on a root (no `at`): its bounds name index serials and release seqs only.
      retired: prev.retire,
      retiredSoftware: prev.retireSoftware,
    };
    const byPrev = thresholdMet(countSignatures({ ...common, record: prev }), prev, "root");
    if (byPrev !== "met") {
      return { ok: false, code: byPrev === "short" ? "ROOT_UNSIGNED_BY_PREVIOUS" : "ROOT_CUSTODY_DUPLICATE" };
    }
    const byItself = thresholdMet(countSignatures({ ...common, record: root }), root, "root");
    if (byItself !== "met") {
      return { ok: false, code: byItself === "short" ? "ROOT_UNSIGNED_BY_ITSELF" : "ROOT_CUSTODY_DUPLICATE" };
    }
    roots.set(root.serial, root);
    prev = root;
  }
  return {
    ok: true,
    state: {
      current: prev,
      roots,
      distrusted: new Set(prev.distrust.keys()),
      retired: new Map(prev.retire),
      retiredSoftware: new Map(prev.retireSoftware),
      retiredFeed: new Map(prev.retireFeed),
    },
  };
}

/** The built-in root as a product build loads it: a `test` root is refused (until the ceremony replaces root-1.txt). */
export function loadBuiltInRoot(bytes: Uint8Array): { ok: true; state: RootState } | Fail<RootCode> {
  return verifyRootChain(bytes, []);
}

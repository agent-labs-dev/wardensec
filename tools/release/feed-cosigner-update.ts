import { createHash } from "node:crypto";

// The vendor co-signer's release-signed update: the closed grammars the release builder writes and every later
// reader checks. Nothing here reads a file, the network or AWS, and nothing imports beyond node:crypto, so the
// ceremony's assembly, the account verifier and the rehearsal can share one reader without pulling in a builder.
//
//  feed-cosigner-update.txt  the authorization record: which release may put which co-signer bundle on which function,
//                            under which configuration, roots and account verifier bundle. Private; the release commits
//                            to it by digest in its provenance (predicate.feed_cosigner_update).
//  feed-cosigner-config.json the canonical configuration projection the record's config-sha256 names.
//  feed-build-receipt.txt    what one builder built: its inputs and each bundle's bytes and digest.
//  roots set                 the root files a co-signer bundle carries, as sorted `<name> <bytes> <sha256>` rows.

// The function is fixed by name and region; its account is the vendor's co-signer account, which this repository never
// names: the reviewed input states it, the owner pins it, and the account verifier compares it with its own.
export const COSIGNER_FUNCTION = "wardensec-feed-cosigner";
export const COSIGNER_REGION = "us-east-1";
const ACCOUNT = /^[0-9]{12}$/;
const TARGET = /^arn:aws:lambda:us-east-1:[0-9]{12}:function:wardensec-feed-cosigner$/;
/** The exact unqualified ARN of the co-signer function in `account`. */
export function cosignerTarget(account: string): string {
  if (!ACCOUNT.test(account)) throw new CosignerUpdateError("AUTHORIZATION_TARGET", "an account is 12 digits");
  return `arn:aws:lambda:${COSIGNER_REGION}:${account}:function:${COSIGNER_FUNCTION}`;
}
export const AUTHORIZATION_FILE = "feed-cosigner-update.txt";
export const CONFIG_FILE = "feed-cosigner-config.json";
export const RECEIPT_FILE = "feed-build-receipt.txt";
export const AUTHORIZATION_MAX_BYTES = 4096;
export const CONFIG_MAX_BYTES = 16384;
export const RECEIPT_MAX_BYTES = 4096;
export const LINK_PREDICATE = "https://in-toto.io/attestation/link/v0.3";
export const PROVENANCE_MAX_BYTES = 1_048_576;
/** Lambda takes a directly uploaded ZIP up to 50 MB; the update path holds the co-signer's to 30 MiB. */
export const BUNDLE_MAX_BYTES = 30 * 1024 * 1024;
export const PROVENANCE_MEMBER = "feed_cosigner_update";
/** The two bundles a record names: the co-signer itself and the account verifier that applies it. */
export const RECORD_BUNDLES = {
  cosigner: "wardensec-feed-cosign.zip",
  verifier: "wardensec-feed-cosigner-release-verifier.zip",
} as const;
export type RecordBundle = keyof typeof RECORD_BUNDLES;

export type CosignerCode =
  | "AUTHORIZATION_GRAMMAR"
  | "AUTHORIZATION_SIZE"
  | "AUTHORIZATION_TARGET"
  | "CONFIG_GRAMMAR"
  | "CONFIG_SIZE"
  | "RECEIPT_GRAMMAR"
  | "ROOTS_GRAMMAR"
  | "PROVENANCE_GRAMMAR"
  | "PROVENANCE_SIZE"
  | "MEMBER_GRAMMAR"
  | "MEMBER_MISSING"
  | "MEMBER_UNSOLICITED"
  | "MEMBER_MISMATCH";

export class CosignerUpdateError extends Error {
  readonly code: CosignerCode;
  constructor(code: CosignerCode, message: string) {
    super(`${code}: ${message}`);
    this.name = "CosignerUpdateError";
    this.code = code;
  }
}

const HEX64 = /^[0-9a-f]{64}$/;
const COMMIT = /^[0-9a-f]{40}$/;
const POSITIVE = /^[1-9][0-9]{0,8}$/;
const NAME = /^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})(-(alpha|beta|rc)\.[1-9][0-9]{0,3})?$/;
const ASCII_LINE = /^[\x20-\x7e]*$/;

export const sha256Hex = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");
const fail = (code: CosignerCode, message: string): never => {
  throw new CosignerUpdateError(code, message);
};

// ---- the authorization record --------------------------------------------------------------------------------------

export interface CosignerUpdate {
  readonly release: string;
  readonly sequence: number;
  readonly commit: string;
  readonly target: string;
  readonly rootsSha256: string;
  readonly configSha256: string;
  readonly bundleSha256: string;
  readonly bundleBytes: number;
  readonly verifierBundleSha256: string;
  readonly verifierBundleBytes: number;
}

type Field = { key: string; get: (u: CosignerUpdate) => string; kind: "name" | "count" | "commit" | "arn" | "hex" };
const FIELDS: readonly Field[] = [
  { key: "release", get: (u) => u.release, kind: "name" },
  { key: "sequence", get: (u) => String(u.sequence), kind: "count" },
  { key: "commit", get: (u) => u.commit, kind: "commit" },
  { key: "target", get: (u) => u.target, kind: "arn" },
  { key: "roots-sha256", get: (u) => u.rootsSha256, kind: "hex" },
  { key: "config-sha256", get: (u) => u.configSha256, kind: "hex" },
  { key: "bundle-sha256", get: (u) => u.bundleSha256, kind: "hex" },
  { key: "bundle-bytes", get: (u) => String(u.bundleBytes), kind: "count" },
  { key: "verifier-bundle-sha256", get: (u) => u.verifierBundleSha256, kind: "hex" },
  { key: "verifier-bundle-bytes", get: (u) => String(u.verifierBundleBytes), kind: "count" },
];
const HEADER = "wardensec-feed-cosigner-update 1";

function fieldValid(kind: Field["kind"], value: string): boolean {
  switch (kind) {
    case "name":
      return NAME.test(value);
    case "count":
      return POSITIVE.test(value);
    case "commit":
      return COMMIT.test(value);
    case "hex":
      return HEX64.test(value);
    case "arn":
      return TARGET.test(value);
  }
}

/** The record's exact bytes. Refuses any value outside the grammar, so a writer can only produce what a reader takes. */
export function authorizationText(u: CosignerUpdate): Buffer {
  const lines = [HEADER];
  for (const f of FIELDS) {
    const value = f.get(u);
    if (!fieldValid(f.kind, value)) {
      fail(f.kind === "arn" ? "AUTHORIZATION_TARGET" : "AUTHORIZATION_GRAMMAR", `${f.key} ${JSON.stringify(value)}`);
    }
    if (f.kind === "count" && Number(value) > (f.key === "sequence" ? 999_999_999 : BUNDLE_MAX_BYTES)) {
      fail("AUTHORIZATION_GRAMMAR", `${f.key} out of range`);
    }
    lines.push(`${f.key} ${value}`);
  }
  const bytes = Buffer.from(`${lines.join("\n")}\nend\n`, "ascii");
  if (bytes.length > AUTHORIZATION_MAX_BYTES) fail("AUTHORIZATION_SIZE", `${bytes.length} bytes`);
  return bytes;
}

/**
 * The record from its exact bytes: strict ASCII, one LF after every line, the fields once each in their order, nothing
 * after `end`, and bytes that equal the record written back from what was read.
 */
export function parseAuthorization(bytes: Uint8Array): CosignerUpdate {
  if (bytes.length > AUTHORIZATION_MAX_BYTES) fail("AUTHORIZATION_SIZE", `${bytes.length} bytes`);
  const text = Buffer.from(bytes).toString("latin1");
  if (!text.endsWith("\nend\n")) fail("AUTHORIZATION_GRAMMAR", "the record does not end with `end` and one LF");
  const lines = text.slice(0, -1).split("\n");
  if (lines.length !== FIELDS.length + 2 || lines[0] !== HEADER || lines.at(-1) !== "end") {
    fail("AUTHORIZATION_GRAMMAR", "missing, repeated, extra or reordered lines");
  }
  const values: Record<string, string> = {};
  for (const [i, f] of FIELDS.entries()) {
    const line = lines[i + 1] as string;
    if (!ASCII_LINE.test(line) || !line.startsWith(`${f.key} `)) fail("AUTHORIZATION_GRAMMAR", `line ${i + 2}`);
    const value = line.slice(f.key.length + 1);
    if (!fieldValid(f.kind, value)) {
      fail(f.kind === "arn" ? "AUTHORIZATION_TARGET" : "AUTHORIZATION_GRAMMAR", `${f.key} ${JSON.stringify(value)}`);
    }
    values[f.key] = value;
  }
  const v = (k: string) => values[k] as string;
  const u: CosignerUpdate = {
    release: v("release"),
    sequence: Number(v("sequence")),
    commit: v("commit"),
    target: v("target"),
    rootsSha256: v("roots-sha256"),
    configSha256: v("config-sha256"),
    bundleSha256: v("bundle-sha256"),
    bundleBytes: Number(v("bundle-bytes")),
    verifierBundleSha256: v("verifier-bundle-sha256"),
    verifierBundleBytes: Number(v("verifier-bundle-bytes")),
  };
  if (!authorizationText(u).equals(Buffer.from(bytes))) fail("AUTHORIZATION_GRAMMAR", "the record is not canonical");
  return u;
}

// ---- the provenance member -----------------------------------------------------------------------------------------

export interface CosignerMember {
  readonly version: 1;
  readonly authorization_sha256: string;
  readonly authorization_bytes: number;
}

/** The member a release's provenance carries for this exact record; the record is parsed first, so only a valid one. */
export function memberOf(authorization: Uint8Array): CosignerMember {
  parseAuthorization(authorization);
  return { version: 1, authorization_sha256: sha256Hex(authorization), authorization_bytes: authorization.length };
}

/** The member's exact shape: three keys in this order, version 1, a digest, a positive byte count within the cap. */
export function checkMember(value: unknown): CosignerMember {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail("MEMBER_GRAMMAR", "not an object");
  const m = value as Record<string, unknown>;
  const keys = Object.keys(m);
  if (keys.join(",") !== "version,authorization_sha256,authorization_bytes") fail("MEMBER_GRAMMAR", "members");
  if (
    m.version !== 1 ||
    typeof m.authorization_sha256 !== "string" ||
    !HEX64.test(m.authorization_sha256) ||
    typeof m.authorization_bytes !== "number" ||
    !Number.isSafeInteger(m.authorization_bytes) ||
    m.authorization_bytes < 1 ||
    m.authorization_bytes > AUTHORIZATION_MAX_BYTES
  ) {
    fail("MEMBER_GRAMMAR", "values");
  }
  return m as unknown as CosignerMember;
}

/**
 * The provenance statement's co-signer member, or null when it declares none. The statement must be the writer's own
 * serialization of what it holds (one-space indentation, final LF), which also refuses duplicate keys, the member
 * anywhere but last in the predicate, and any byte the writer would not have written.
 */
export function provenanceMember(provenance: Uint8Array): CosignerMember | null {
  if (provenance.length > PROVENANCE_MAX_BYTES) fail("PROVENANCE_SIZE", `${provenance.length} bytes`);
  const text = Buffer.from(provenance).toString("utf8");
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return fail("PROVENANCE_GRAMMAR", "not JSON");
  }
  if (`${JSON.stringify(doc, null, 1)}\n` !== text || !Buffer.from(text, "utf8").equals(Buffer.from(provenance))) {
    fail("PROVENANCE_GRAMMAR", "not the writer's canonical bytes");
  }
  const d = doc as { _type?: unknown; predicateType?: unknown; predicate?: unknown };
  if (
    d._type !== "https://in-toto.io/Statement/v1" ||
    (d.predicateType !== "https://wardensec.ai/provenance/v1" && d.predicateType !== LINK_PREDICATE) ||
    typeof d.predicate !== "object" ||
    d.predicate === null ||
    Array.isArray(d.predicate)
  ) {
    fail("PROVENANCE_GRAMMAR", "statement or predicate type");
  }
  const predicate = d.predicate as Record<string, unknown>;
  if (!Object.hasOwn(predicate, PROVENANCE_MEMBER)) return null;
  if (Object.keys(predicate).at(-1) !== PROVENANCE_MEMBER) fail("MEMBER_GRAMMAR", "the member is not after builders");
  return checkMember(predicate[PROVENANCE_MEMBER]);
}

/**
 * The one rule for both modes. An ordinary release carries no member; a declared update carries exactly the member of
 * its record. The record bytes are parsed and their digest and length compared, never trusted from the member.
 */
export function checkCommitment(provenance: Uint8Array, authorization: Uint8Array | null): CosignerMember | null {
  const member = provenanceMember(provenance);
  if (authorization === null) {
    if (member !== null) fail("MEMBER_UNSOLICITED", "an ordinary release's provenance declares a co-signer update");
    return null;
  }
  const want = memberOf(authorization);
  if (member === null) fail("MEMBER_MISSING", "the provenance declares no co-signer update");
  const got = member as CosignerMember;
  if (got.authorization_sha256 !== want.authorization_sha256 || got.authorization_bytes !== want.authorization_bytes) {
    fail("MEMBER_MISMATCH", "the provenance commits to another record");
  }
  return got;
}

// ---- the configuration projection ---------------------------------------------------------------------------------

/** JSON with every object's keys in byte order at every depth, arrays in their order, no spaces, one final LF. */
export function canonicalJson(value: unknown): Buffer {
  const sort = (v: unknown): unknown => {
    if (Array.isArray(v)) return v.map(sort);
    if (v !== null && typeof v === "object") {
      return Object.fromEntries(
        Object.keys(v)
          .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
          .map((k) => [k, sort((v as Record<string, unknown>)[k])]),
      );
    }
    if (typeof v === "number" && !Number.isSafeInteger(v)) throw new CosignerUpdateError("CONFIG_GRAMMAR", "number");
    return v;
  };
  // JSON.stringify escapes control characters; anything above `~` would not survive an ASCII encoding unchanged, so two
  // different values could share bytes. The projection is of an ASCII template: such a character is refused, never
  // encoded.
  const text = `${JSON.stringify(sort(value))}\n`;
  if (!/^[\x20-\x7e]*\n$/.test(text)) throw new CosignerUpdateError("CONFIG_GRAMMAR", "a character outside ASCII");
  return Buffer.from(text, "ascii");
}

export const CONFIG_SECTIONS = ["version", "account", "region", "function", "settings", "invocation", "runtime_role"];

/** The projection from its exact bytes: ASCII, within the cap, canonical, version 1 with exactly its sections. */
export function parseConfig(bytes: Uint8Array): Record<string, unknown> {
  if (bytes.length > CONFIG_MAX_BYTES) fail("CONFIG_SIZE", `${bytes.length} bytes`);
  const text = Buffer.from(bytes).toString("latin1");
  if (!/^[\x20-\x7e]*\n$/.test(text)) fail("CONFIG_GRAMMAR", "not one ASCII line");
  let doc: unknown;
  try {
    doc = JSON.parse(text);
  } catch {
    return fail("CONFIG_GRAMMAR", "not JSON");
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) fail("CONFIG_GRAMMAR", "not an object");
  const config = doc as Record<string, unknown>;
  if (!canonicalJson(config).equals(Buffer.from(bytes))) fail("CONFIG_GRAMMAR", "not canonical");
  if (Object.keys(config).sort().join(",") !== [...CONFIG_SECTIONS].sort().join(",") || config.version !== 1) {
    fail("CONFIG_GRAMMAR", "sections");
  }
  return config;
}

/** Every leaf path where two projections differ, sorted: the named difference the owner sees. */
export function configDifferences(a: unknown, b: unknown, at = ""): string[] {
  const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
  if (isObj(a) && isObj(b)) {
    const keys = [...new Set([...Object.keys(a), ...Object.keys(b)])].sort();
    return keys.flatMap((k) => configDifferences(a[k], b[k], at === "" ? k : `${at}.${k}`));
  }
  return JSON.stringify(a) === JSON.stringify(b) ? [] : [at === "" ? "(whole)" : at];
}

// ---- the roots set -------------------------------------------------------------------------------------------------

const ROOT_FILE = /^([1-9][0-9]{0,5})\.txt(\.wd[a-z]-[0-9a-f]{16}\.sig)?$/;

/**
 * The roots a bundle carries, as sorted `<name> <bytes> <sha256>` rows: root 1 as `1.txt`, later roots and their
 * signature files by their published names. Root 1 is required and carries no signature file; a name twice is refused.
 */
export function rootsSetText(files: readonly { name: string; bytes: Uint8Array }[]): Buffer {
  const names = files.map((f) => f.name);
  if (new Set(names).size !== names.length) fail("ROOTS_GRAMMAR", "a root file is named twice");
  for (const f of files) {
    const m = ROOT_FILE.exec(f.name);
    if (m === null || (m[1] === "1" && m[2] !== undefined)) fail("ROOTS_GRAMMAR", `not a root file name: ${f.name}`);
    if (f.bytes.length === 0) fail("ROOTS_GRAMMAR", `${f.name} is empty`);
  }
  if (!names.includes("1.txt")) fail("ROOTS_GRAMMAR", "root 1 is missing");
  for (const f of files) {
    const serial = ROOT_FILE.exec(f.name)?.[1];
    if (f.name.endsWith(".sig") && !names.includes(`${serial}.txt`)) fail("ROOTS_GRAMMAR", `${f.name} signs no root`);
  }
  const rows = [...files]
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
    .map((f) => `${f.name} ${f.bytes.length} ${sha256Hex(f.bytes)}\n`);
  return Buffer.from(rows.join(""), "ascii");
}

// ---- a builder's receipt -------------------------------------------------------------------------------------------

export interface BuildReceipt {
  readonly commit: string;
  readonly lockfileSha256: string;
  readonly node: string;
  readonly rootsSha256: string;
  readonly bundles: Partial<Record<RecordBundle, { readonly bytes: number; readonly sha256: string }>>;
}

const RECEIPT_HEADER = "wardensec-feed-build 1";
const NODE = /^v[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$/;

/** What one builder built: its inputs, then one line per bundle in RECORD_BUNDLES order, then `end`. */
export function receiptText(r: BuildReceipt): Buffer {
  if (!COMMIT.test(r.commit) || !HEX64.test(r.lockfileSha256) || !NODE.test(r.node) || !HEX64.test(r.rootsSha256)) {
    fail("RECEIPT_GRAMMAR", "inputs");
  }
  const lines = [
    RECEIPT_HEADER,
    `commit ${r.commit}`,
    `lockfile-sha256 ${r.lockfileSha256}`,
    `node ${r.node}`,
    `roots-sha256 ${r.rootsSha256}`,
  ];
  for (const id of Object.keys(RECORD_BUNDLES) as RecordBundle[]) {
    const b = r.bundles[id];
    if (b === undefined) continue;
    if (!Number.isSafeInteger(b.bytes) || b.bytes < 1 || b.bytes > BUNDLE_MAX_BYTES || !HEX64.test(b.sha256)) {
      fail("RECEIPT_GRAMMAR", `bundle ${id}`);
    }
    lines.push(`bundle ${id} ${RECORD_BUNDLES[id]} ${b.bytes} ${b.sha256}`);
  }
  if (Object.keys(r.bundles).some((k) => !Object.hasOwn(RECORD_BUNDLES, k))) fail("RECEIPT_GRAMMAR", "a bundle");
  return Buffer.from(`${lines.join("\n")}\nend\n`, "ascii");
}

export function parseReceipt(bytes: Uint8Array): BuildReceipt {
  if (bytes.length > RECEIPT_MAX_BYTES) fail("RECEIPT_GRAMMAR", "size");
  const text = Buffer.from(bytes).toString("latin1");
  const lines = text.endsWith("\n") ? text.slice(0, -1).split("\n") : [];
  const field = (i: number, key: string) => {
    const line = lines[i];
    return line?.startsWith(`${key} `) ? line.slice(key.length + 1) : "";
  };
  if (lines[0] !== RECEIPT_HEADER || lines.at(-1) !== "end") fail("RECEIPT_GRAMMAR", "header or end");
  const bundles: Record<string, { bytes: number; sha256: string }> = {};
  for (const line of lines.slice(5, -1)) {
    const [word, id, zip, size, sha, ...extra] = line.split(" ");
    if (word !== "bundle" || extra.length > 0 || !Object.hasOwn(RECORD_BUNDLES, id ?? "")) {
      fail("RECEIPT_GRAMMAR", "a bundle line");
    }
    if (zip !== RECORD_BUNDLES[id as RecordBundle] || !POSITIVE.test(size ?? "")) fail("RECEIPT_GRAMMAR", "a bundle");
    bundles[id as string] = { bytes: Number(size), sha256: sha as string };
  }
  const r: BuildReceipt = {
    commit: field(1, "commit"),
    lockfileSha256: field(2, "lockfile-sha256"),
    node: field(3, "node"),
    rootsSha256: field(4, "roots-sha256"),
    bundles,
  };
  if (!receiptText(r).equals(Buffer.from(bytes))) fail("RECEIPT_GRAMMAR", "not canonical");
  return r;
}

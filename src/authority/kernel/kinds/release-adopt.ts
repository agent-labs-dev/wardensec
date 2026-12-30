// The `release.adopt` kind with distribution's fields.
//
// Two body forms are read. The authority form names the version, the release, the kernel and the trust hashes; it
// carries no manifests to compare, so it always waits the widening row (root.long: 1 hour with two approvers,
// 24 hours with one). The distribution form adds the release's sequence, the
// root serial and counted key ids, the catalogue hashes, the derived manifest's hash, every trust-path file's hash, the
// warrant's delta lines, the source delta, where it comes from, and the rollback flags. Both are root.
//
// Either form may name the release's guarded code (`guards {verifier, fence_writer, enclave}`); a body that names none
// cannot be compared and widens. Either form may also declare the release's fold rules (`fold_rules`, trust.ts); a
// body without it declares none.
//
// The distribution form waits the widening row when any of these holds, and the root row (at once with two
// approvers, 1 hour with one) otherwise:
//   - the trust delta widens (trust.ts), or cannot be computed here;
//   - the release changes the verifier, the fence writer or the enclave image, or either side's guarded code is not
//     named (`guard_changed`, or `not_comparable` when unknown);
//   - the derived capability delta adds a write, a dial, an egress host, a secret, or anything unmodelled;
//   - the derived detection delta removes a detector, a rule, an organisation-policy statement or a caught scenario;
//   - a trust-path file's hash differs from the adopted release's, or the adopted release's are not known;
//   - a schema's `writes` rises;
//   - the release's own declared manifests disagree with the derived ones;
//   - either derived manifest is not supplied here, so the lines cannot be recomputed.
// The kernel takes none of this from the body: it recomputes the lines from the derived manifests the folder supplied
// by hash (the gate's and the Witness's own derivation, or `gate/derived/<release_sha256>.json` for a folder that
// cannot derive) and refuses a body whose lines, `from`, `rollback` or declared hashes disagree (`wrong_class`).
//
// `TRUST_PATH_FILES` is the kernel's own data (data/trust-paths.json), so a release cannot shorten the list it is
// judged by without changing the kernel, which itself waits `root.long`.
//
// Every input is attacker-controlled. Nothing here throws. This file imports only sibling kernel files and kernel data.

import { HEADER_FIELDS } from "../body.js";
import trustPathsFile from "../data/trust-paths.json" with { type: "json" };
import { sha256, utf8Strict } from "../intrinsics.js";
import type { Json } from "../strictjson.js";
import { parseStrict } from "../strictjson.js";
import {
  type GuardHashes,
  isReleaseVersion,
  isWidening,
  type ReleaseRef,
  readReleaseAdopt,
  type TrustDelta,
  type TrustHashes,
} from "../trust.js";
import { exactly, isInt, isObject, isSha256, type JsonObject, ownFields } from "./read.js";

const TRUST_PATHS_DATA = trustPathsFile as { files: string[]; absent_until_witness: string[] };

/** Every trust-path file a release carries. A change to any of them waits the widening row. */
export const TRUST_PATH_FILES: readonly string[] = Object.freeze([...TRUST_PATHS_DATA.files]);

/**
 * The Witness's trust-path files, which this release does not carry. An adoption body hashes all of them or states
 * every one of them null; a mix is refused. Absent to present (or back) is a trust-path change like any
 * other, since null differs from every hash.
 */
export const TRUST_PATH_ABSENT_UNTIL_WITNESS: readonly string[] = Object.freeze([
  ...TRUST_PATHS_DATA.absent_until_witness,
]);

/** The schema stores a release names (`release.txt` `schema` lines). */
export const SCHEMA_STORES = Object.freeze(["authority", "config", "ledger", "state"] as const);
export type SchemaStore = (typeof SCHEMA_STORES)[number];

/** The most lines each delta carries onto the warrant; the last says how many more there are. */
export const MAX_DELTA_LINES = 40;
const MAX_MANIFEST_LINES = 4096;
const MAX_MANIFEST_BYTES = 1_048_576;
const MAX_KIDS = 16;
const KID = /^wdr-[0-9a-f]{16}$/;
const LINE_BODY = "[!-~](?:[ -~]{0,510}[!-~])?";
const CAPABILITY_LINE = new RegExp(`^(read|write|dial|egress|secret|unmodelled:) ${LINE_BODY}$`);
const DETECTION_LINE = new RegExp(`^(detector|rule|statement|scenario) ${LINE_BODY}$`);
const DELTA_LINE = /^[+-] [!-~](?:[ -~]{0,520}[!-~])?$|^and \d{1,6} more$/;
/** Capability categories whose addition is a new power: the widening kind. A new read is not. */
const WIDENING_CAPABILITIES: ReadonlySet<string> = new Set(["write", "dial", "egress", "secret", "unmodelled:"]);

export interface AdoptFrom {
  readonly version: string;
  readonly seq: number;
  readonly release_sha256: string;
}

export interface AuthorityAdopt extends Omit<ReleaseRef, "guards" | "fold_rules"> {
  readonly form: "authority";
  readonly trust: TrustHashes;
  /** The release's guarded code, or null when the body names none. */
  readonly guards: GuardHashes | null;
  /** The fold rules the body declares; empty when it declares none. */
  readonly fold_rules: readonly string[];
}

export interface DistributionAdopt extends Omit<ReleaseRef, "guards" | "fold_rules"> {
  readonly form: "distribution";
  readonly trust: TrustHashes;
  /** The release's guarded code, or null when the body names none. */
  readonly guards: GuardHashes | null;
  /** The fold rules the body declares; empty when it declares none. */
  readonly fold_rules: readonly string[];
  readonly seq: number;
  readonly root_serial: number;
  readonly counted_kids: readonly string[];
  readonly capabilities_sha256: string;
  readonly capabilities_defend_sha256: string;
  readonly detection_sha256: string;
  readonly params_sha256: string;
  readonly derived_sha256: string;
  readonly trust_paths: Readonly<Record<string, string | null>>;
  readonly capability_delta: readonly string[];
  readonly detection_delta: readonly string[];
  readonly source_delta_sha256: string;
  readonly from: AdoptFrom | null;
  readonly rollback: boolean;
  readonly below_floor: boolean;
}

export type AdoptBody = AuthorityAdopt | DistributionAdopt;

const AUTHORITY_FIELDS = ["version", "release_sha256", "kernel_sha256", "trust"] as const;
/** Optional in either form: a body without it names no guarded code. */
const GUARDS_FIELD = "guards";
/** Optional in either form: a body without it declares no fold rule. */
const FOLD_RULES_FIELD = "fold_rules";
const DISTRIBUTION_FIELDS = [
  ...AUTHORITY_FIELDS,
  "seq",
  "root_serial",
  "counted_kids",
  "capabilities_sha256",
  "capabilities_defend_sha256",
  "detection_sha256",
  "params_sha256",
  "derived_sha256",
  "trust_paths",
  "capability_delta",
  "detection_delta",
  "source_delta_sha256",
  "from",
  "rollback",
  "below_floor",
] as const;

function strings(v: Json | undefined, max: number, re: RegExp): readonly string[] | null {
  if (!Array.isArray(v) || v.length > max) return null;
  for (const x of v) if (typeof x !== "string" || !re.test(x)) return null;
  return Object.freeze([...(v as string[])]);
}

/** Strictly ascending: sorted, no duplicate. */
function ascending(v: readonly string[]): boolean {
  for (let i = 1; i < v.length; i++) if (!((v[i - 1] as string) < (v[i] as string))) return false;
  return true;
}

function readTrustPaths(v: Json | undefined): Readonly<Record<string, string | null>> | null {
  if (!isObject(v) || !exactly(v, TRUST_PATH_FILES) || Object.keys(v).length !== TRUST_PATH_FILES.length) return null;
  const out: Record<string, string | null> = {};
  for (const f of TRUST_PATH_FILES) {
    const h = v[f];
    if (h === null && TRUST_PATH_ABSENT_UNTIL_WITNESS.includes(f)) out[f] = null;
    else if (isSha256(h)) out[f] = h;
    else return null;
  }
  const absent = TRUST_PATH_ABSENT_UNTIL_WITNESS.filter((f) => out[f] === null).length;
  if (absent !== 0 && absent !== TRUST_PATH_ABSENT_UNTIL_WITNESS.length) return null;
  return Object.freeze(out);
}

function readFrom(v: Json | undefined): AdoptFrom | null | undefined {
  if (v === null) return null;
  if (!isObject(v) || !exactly(v, ["version", "seq", "release_sha256"])) return undefined;
  const { version, seq, release_sha256 } = v;
  if (!isReleaseVersion(version) || !isSha256(release_sha256) || !isInt(seq, 1, Number.MAX_SAFE_INTEGER)) {
    return undefined;
  }
  return Object.freeze({ version, seq, release_sha256 });
}

/** A `release.adopt` body in either form, or null. */
export function readAdoptBody(body: JsonObject): AdoptBody | null {
  const header = HEADER_FIELDS as readonly string[];
  const own = Object.keys(body).filter((k) => !header.includes(k));
  // `guards` and `fold_rules` are read by readReleaseAdopt with the authority fields, exactly or not at all.
  const guarded = Object.hasOwn(body, GUARDS_FIELD);
  const declared = Object.hasOwn(body, FOLD_RULES_FIELD);
  const commitment = body.deployment_intents_sha256;
  if (commitment !== undefined && !isSha256(commitment)) return null;
  const extra = Number(guarded) + Number(declared) + Number(commitment !== undefined);
  const optional = [GUARDS_FIELD, FOLD_RULES_FIELD, "deployment_intents_sha256"];
  const refFields: readonly string[] = [
    ...AUTHORITY_FIELDS,
    ...(guarded ? [GUARDS_FIELD] : []),
    ...(declared ? [FOLD_RULES_FIELD] : []),
  ];
  const pick = (fields: readonly string[]): JsonObject =>
    Object.fromEntries(fields.map((f) => [f, body[f] ?? null])) as JsonObject;
  if (own.length === AUTHORITY_FIELDS.length + extra && ownFields(body, AUTHORITY_FIELDS, optional)) {
    const r = readReleaseAdopt(pick(refFields));
    return r === null ? null : Object.freeze({ form: "authority", ...r });
  }
  if (own.length !== DISTRIBUTION_FIELDS.length + extra || !ownFields(body, DISTRIBUTION_FIELDS, optional)) return null;
  const ref = readReleaseAdopt(pick(refFields));
  if (ref === null) return null;
  const b = body;
  if (!isInt(b.seq, 1, Number.MAX_SAFE_INTEGER) || !isInt(b.root_serial, 1, Number.MAX_SAFE_INTEGER)) return null;
  const kids = strings(b.counted_kids, MAX_KIDS, KID);
  if (kids === null || kids.length === 0 || !ascending(kids)) return null;
  const hashes = [
    b.capabilities_sha256,
    b.capabilities_defend_sha256,
    b.detection_sha256,
    b.params_sha256,
    b.derived_sha256,
    b.source_delta_sha256,
  ];
  if (!hashes.every(isSha256)) return null;
  const trust_paths = readTrustPaths(b.trust_paths);
  const capability_delta = strings(b.capability_delta, MAX_DELTA_LINES, DELTA_LINE);
  const detection_delta = strings(b.detection_delta, MAX_DELTA_LINES, DELTA_LINE);
  const from = readFrom(b.from);
  if (trust_paths === null || capability_delta === null || detection_delta === null || from === undefined) return null;
  if (typeof b.rollback !== "boolean" || typeof b.below_floor !== "boolean") return null;
  // Below the floor is a kind of rollback (`rollback: true, below_floor: true`).
  if (b.below_floor && !b.rollback) return null;
  return Object.freeze({
    form: "distribution",
    ...ref,
    seq: b.seq,
    root_serial: b.root_serial,
    counted_kids: kids,
    capabilities_sha256: b.capabilities_sha256 as string,
    capabilities_defend_sha256: b.capabilities_defend_sha256 as string,
    detection_sha256: b.detection_sha256 as string,
    params_sha256: b.params_sha256 as string,
    derived_sha256: b.derived_sha256 as string,
    trust_paths,
    capability_delta,
    detection_delta,
    source_delta_sha256: b.source_delta_sha256 as string,
    from,
    rollback: b.rollback,
    below_floor: b.below_floor,
  });
}

// ---------------------------------------------------------------------------------------------------------------
// The derived manifest.

/**
 * What the gate derived for one release (`gate/derived/<release_sha256>.json`): its capability and detection lines,
 * each schema's `writes`, the declared catalogue hashes it compared itself with, and whether they agreed. Named by the
 * sha256 of its exact bytes.
 */
export interface DerivedManifest {
  readonly v: 1;
  readonly release_sha256: string;
  readonly capabilities: readonly string[];
  readonly detection: readonly string[];
  readonly schema_writes: Readonly<Record<SchemaStore, number>>;
  readonly declared: {
    readonly capabilities_sha256: string;
    readonly capabilities_defend_sha256: string;
    readonly detection_sha256: string;
  };
  readonly declared_agrees: boolean;
}

function hexOf(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += b.toString(16).padStart(2, "0");
  return out;
}

/** The manifest bytes a folder supplied under `sha`, only when they hash to it. */
export function manifestBytes(
  manifests: ReadonlyMap<string, Uint8Array> | undefined,
  sha: string | null | undefined,
): Uint8Array | null {
  if (manifests === undefined || typeof sha !== "string" || !isSha256(sha)) return null;
  const bytes = manifests.get(sha);
  if (!(bytes instanceof Uint8Array) || bytes.length > MAX_MANIFEST_BYTES) return null;
  return hexOf(sha256(bytes)) === sha ? bytes : null;
}

/** Strict JSON of manifest bytes, or null. */
export function manifestJson(bytes: Uint8Array | null): JsonObject | null {
  if (bytes === null) return null;
  let text: string;
  try {
    text = utf8Strict(bytes);
  } catch {
    return null;
  }
  const r = parseStrict(text);
  return r.ok && isObject(r.value) ? r.value : null;
}

/** A derived manifest from its bytes, or null. */
export function readDerived(bytes: Uint8Array | null): DerivedManifest | null {
  const o = manifestJson(bytes);
  const keys = ["v", "release_sha256", "capabilities", "detection", "schema_writes", "declared", "declared_agrees"];
  if (o === null || !exactly(o, keys) || o.v !== 1 || !isSha256(o.release_sha256)) return null;
  const capabilities = strings(o.capabilities, MAX_MANIFEST_LINES, CAPABILITY_LINE);
  const detection = strings(o.detection, MAX_MANIFEST_LINES, DETECTION_LINE);
  if (capabilities === null || detection === null || !ascending(capabilities) || !ascending(detection)) return null;
  const sw = o.schema_writes;
  if (!isObject(sw) || !exactly(sw, SCHEMA_STORES)) return null;
  const schema_writes = {} as Record<SchemaStore, number>;
  for (const s of SCHEMA_STORES) {
    const n = sw[s];
    if (!isInt(n, 1, Number.MAX_SAFE_INTEGER)) return null;
    schema_writes[s] = n;
  }
  const d = o.declared;
  const declaredKeys = ["capabilities_sha256", "capabilities_defend_sha256", "detection_sha256"] as const;
  if (!isObject(d) || !exactly(d, declaredKeys) || !declaredKeys.every((k) => isSha256(d[k]))) return null;
  if (typeof o.declared_agrees !== "boolean") return null;
  return Object.freeze({
    v: 1,
    release_sha256: o.release_sha256 as string,
    capabilities,
    detection,
    schema_writes: Object.freeze(schema_writes),
    declared: Object.freeze({
      capabilities_sha256: d.capabilities_sha256 as string,
      capabilities_defend_sha256: d.capabilities_defend_sha256 as string,
      detection_sha256: d.detection_sha256 as string,
    }),
    declared_agrees: o.declared_agrees,
  });
}

/**
 * The warrant's lines from one manifest's lines to another's: `+ <line>` for each added, `- <line>` for each removed,
 * sorted, at most MAX_DELTA_LINES; past that, the first 39 and `and <n> more`.
 */
export function deltaLines(before: readonly string[], after: readonly string[]): readonly string[] {
  const was = new Set(before);
  const kept = new Set(after);
  const lines = [
    ...after.filter((l) => !was.has(l)).map((l) => `+ ${l}`),
    ...before.filter((l) => !kept.has(l)).map((l) => `- ${l}`),
  ].sort();
  if (lines.length <= MAX_DELTA_LINES) return Object.freeze(lines);
  const shown = lines.slice(0, MAX_DELTA_LINES - 1);
  return Object.freeze([...shown, `and ${lines.length - shown.length} more`]);
}

// ---------------------------------------------------------------------------------------------------------------
// The judgment.

/** What the ledger knows of the release adopted before this record. Unknown parts are null. */
export interface AdoptBase {
  readonly version: string;
  readonly release_sha256: string;
  readonly seq: number | null;
  readonly trust_paths: Readonly<Record<string, string | null>> | null;
  /** The adopted release's derived manifest, when its hash is signed and the folder supplied its bytes. */
  readonly derived: DerivedManifest | null;
}

/** Why a distribution-form adoption waits the widening row. Fixed words, shown on the warrant and in the decision. */
export const ADOPT_WIDENINGS = Object.freeze([
  "trust_widens",
  "guard_changed",
  "capability_added",
  "detection_removed",
  "trust_path_changed",
  "schema_raised",
  "declared_disagrees",
  "not_comparable",
] as const);
export type AdoptWidening = (typeof ADOPT_WIDENINGS)[number];

export type AdoptJudgment =
  | { readonly ok: true; readonly long: boolean; readonly widens: readonly AdoptWidening[] }
  | { readonly ok: false; readonly reason: "wrong_class" };

const WRONG: AdoptJudgment = Object.freeze({ ok: false, reason: "wrong_class" });

function sameLines(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function category(line: string): string {
  return line.slice(0, line.indexOf(" "));
}

/**
 * Why a trust delta (computed with the guarded code) widens, in adoption words: a changed verifier, fence writer or
 * enclave image is `guard_changed`, guarded code either side does not name is `not_comparable`, any other widening
 * item is `trust_widens`. A delta that could not be computed here is `not_comparable`.
 */
export function trustWidenings(delta: TrustDelta | null): readonly AdoptWidening[] {
  if (delta === null) return Object.freeze(["not_comparable"] as AdoptWidening[]);
  const widens = new Set<AdoptWidening>();
  for (const i of delta.items) {
    if (!isWidening(i.change)) continue;
    if (i.change === "guard_changed") widens.add("guard_changed");
    else if (i.change === "guard_unknown") widens.add("not_comparable");
    else widens.add("trust_widens");
  }
  // The delta's own verdict is never weakened by the mapping.
  if (delta.widens && widens.size === 0) widens.add("trust_widens");
  return Object.freeze(ADOPT_WIDENINGS.filter((w) => widens.has(w)));
}

/**
 * Judges a distribution-form adoption. `trust` is the trust delta, computed with both releases' guarded code, null
 * when it could not be computed here; `target` is the derived manifest of the release being adopted, null when not
 * supplied.
 */
export function judgeAdopt(
  body: DistributionAdopt,
  base: AdoptBase | null,
  target: DerivedManifest | null,
  trust: TrustDelta | null,
): AdoptJudgment {
  const widens = new Set<AdoptWidening>(trustWidenings(trust));
  if (target !== null) {
    if (target.release_sha256 !== body.release_sha256) return WRONG;
    const d = target.declared;
    if (
      d.capabilities_sha256 !== body.capabilities_sha256 ||
      d.capabilities_defend_sha256 !== body.capabilities_defend_sha256 ||
      d.detection_sha256 !== body.detection_sha256
    ) {
      return WRONG;
    }
    if (!target.declared_agrees) widens.add("declared_disagrees");
  } else {
    widens.add("not_comparable");
  }
  if (base === null) {
    widens.add("not_comparable");
    if (body.from !== null || body.rollback) return WRONG;
  } else {
    const f = body.from;
    if (f === null || f.release_sha256 !== base.release_sha256 || f.version !== base.version) return WRONG;
    if (base.seq !== null && (f.seq !== base.seq || body.rollback !== body.seq < base.seq)) return WRONG;
    if (base.trust_paths === null) widens.add("not_comparable");
    else if (TRUST_PATH_FILES.some((p) => base.trust_paths?.[p] !== body.trust_paths[p])) {
      widens.add("trust_path_changed");
    }
    if (base.derived === null) widens.add("not_comparable");
    else if (target !== null) {
      const cap = deltaLines(base.derived.capabilities, target.capabilities);
      const det = deltaLines(base.derived.detection, target.detection);
      if (!sameLines(cap, body.capability_delta) || !sameLines(det, body.detection_delta)) return WRONG;
      const was = new Set(base.derived.capabilities);
      if (target.capabilities.some((l) => !was.has(l) && WIDENING_CAPABILITIES.has(category(l)))) {
        widens.add("capability_added");
      }
      const kept = new Set(target.detection);
      if (base.derived.detection.some((l) => !kept.has(l))) widens.add("detection_removed");
      if (SCHEMA_STORES.some((s) => target.schema_writes[s] > (base.derived as DerivedManifest).schema_writes[s])) {
        widens.add("schema_raised");
      }
    }
  }
  const list = ADOPT_WIDENINGS.filter((w) => widens.has(w));
  return Object.freeze({ ok: true, long: list.length > 0, widens: Object.freeze(list) });
}

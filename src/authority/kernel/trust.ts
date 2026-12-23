// Trust data, the history archive, the meet and `release.adopt`.
//
// A release carries six trust files: hardware roots, license keys, never-quiet, policy defaults, floors and the
// Witness duties (and the kernel bundle, which is code). Each file is named by the sha256 of its canonical JSON. A release also carries, under
// data/history/, every earlier release's copies, content-addressed, and each earlier release's manifest
// (`{version, kernel_sha256, trust}` by release hash), so a folder can always find the files of the release the ledger
// adopted.
//
//   - `release.adopt {version, release_sha256, kernel_sha256, trust: {roots, license_keys, never_quiet, defaults,
//     floors, duties}}` is root. The kernel computes the delta itself, from the adopted files to the named ones (trustDelta):
//     a root or model added, a model moved from denied to trusted, a license key added or extended, a never-quiet
//     entry removed, a default made quieter, a floor lowered, a Witness duty removed or weakened, or any kernel change
//     widens, and waits the widening row (`root.long`);
//     anything else waits the root row. Genesis adopts its own release.
//   - Until a release is adopted, every folder running it uses the meet of the adopted files and its own (meetTrust):
//     the adopted roots (a model the new release denies is named, never frozen); the license keys both hold, each
//     with the earlier horizon; the union of never-quiet; per policy key the louder value; per floor the stricter;
//     every duty either holds.
//
// Duties. `duties` is the Witness duty manifest the release's `witness-duties.json` carries: `{v: 1, duties: [{id,
// scenario, codes}]}`, each duty a recorded SILENCE scenario and the Witness codes it must raise. The updater refuses a
// Witness zip that stops raising an adopted duty; here, adopting a release whose manifest drops a duty or a code of one
// is a widening, so it waits the widening row and the warrant names the duty.
//
// Kernel code cannot be met: the verifier, the notary check and the Witness's fold bound it. This file names a kernel
// change in the delta and nothing more.
//
// Guarded code. The verifier (src/verifier/**), the fence writer (src/fence-writer/**) and the enclave image are what
// keep a compromised scanner or verifier to denial only, so a release that changes any of them widens trust whatever
// its trust files or IAM say: adopting it waits the widening row with notices. A release names their digests in `guards
// {verifier, fence_writer, enclave}` (the sha256 of the empty input for a component the release does not ship); a
// release.adopt, an archived manifest and the running release carry them. A side whose guarded code is not named cannot
// be compared, and that widens too (`guard_unknown`).
//
// Every input here is a release's own data or a ledger record's hashes; a file that does not hash to its name is not
// that file. Nothing here throws for any record. This file imports only sibling kernel files.

import type { HardwareModel } from "./attest.js";
import { HEADER_FIELDS } from "./body.js";
import { canon, tryCanon } from "./canon.js";
import { type Floors, lowerIsStricter, parseFloors } from "./classes.js";
import defaultsFile from "./data/defaults.json" with { type: "json" };
import dutiesFile from "./data/duties.json" with { type: "json" };
import floorsFile from "./data/floors.json" with { type: "json" };
import { HISTORY_FILES, HISTORY_RELEASES } from "./data/history/index.js";
import keyFile from "./data/license-keys.json" with { type: "json" };
import neverQuietFile from "./data/never-quiet.json" with { type: "json" };
import { sha256, utf8 } from "./intrinsics.js";
import {
  classicalLicenseKeys,
  type LicenseKeyListResult,
  meetLicenseKeys,
  parseLicenseKeys,
  sameLicenseKey,
} from "./license.js";
import { evaluateChange, type PolicyOp, policyRow, rowAdmits } from "./policykeys.js";
import type { Json } from "./strictjson.js";

export const TRUST_FILES = Object.freeze([
  "roots",
  "license_keys",
  "never_quiet",
  "defaults",
  "floors",
  "duties",
] as const);
export type TrustFile = (typeof TRUST_FILES)[number];
export type TrustHashes = Readonly<Record<TrustFile, string>>;
/** The raw JSON of each trust file, as the release ships it. */
export type TrustSet = Readonly<Record<TrustFile, Json>>;

export const GUARDED_CODE = Object.freeze(["verifier", "fence_writer", "enclave"] as const);
export type GuardedCode = (typeof GUARDED_CODE)[number];
/** The sha256 of each guarded component of a release. */
export type GuardHashes = Readonly<Record<GuardedCode, string>>;

// Genesis and release assembly offer every rule in the kernel's closed table.
export { FOLD_RULE_TABLE, FOLD_RULES, type FoldRule, foldRulesKnown, OWN_FOLD_RULES } from "./fold-rules.js";
/** No declared rules: every release before the mechanism, and any adoption that declares none. */
export const NO_FOLD_RULES: readonly string[] = Object.freeze([]);

const FOLD_RULE_NAME = /^[a-z][a-z0-9_]{0,63}$/;
const MAX_FOLD_RULES = 32;

/**
 * A declared `fold_rules` list: sorted, unique, well-formed names; null otherwise. Membership in FOLD_RULES is the
 * fold's to judge, so a later release's name reads here and is refused there, never silently folded without.
 */
export function readFoldRules(v: Json | undefined): readonly string[] | null {
  if (!Array.isArray(v) || v.length > MAX_FOLD_RULES) return null;
  for (let i = 0; i < v.length; i += 1) {
    const name = v[i];
    if (typeof name !== "string" || !FOLD_RULE_NAME.test(name)) return null;
    const prev = v[i - 1];
    if (i > 0 && typeof prev === "string" && !(prev < name)) return null;
  }
  return Object.freeze([...(v as string[])]);
}

/** The names in `was` that `next` drops: an adoption may add a rule, never drop one. */
export function droppedFoldRules(was: readonly string[], next: readonly string[]): readonly string[] {
  return Object.freeze(was.filter((r) => !next.includes(r)));
}

export interface ReleaseRef {
  readonly version: string;
  readonly release_sha256: string;
  readonly kernel_sha256: string;
  /** The release's guarded code, when known. */
  readonly guards?: GuardHashes;
  /** The fold rules the release declares, when known. */
  readonly fold_rules?: readonly string[];
}

export interface AdoptedRelease extends Omit<ReleaseRef, "guards" | "fold_rules"> {
  /** The trust files the release carries, or null when no archive here holds its manifest. */
  readonly trust: TrustHashes | null;
  /** The release's guarded code, or null when no record or archive here names it. */
  readonly guards: GuardHashes | null;
  /** The fold rules the release declared, in what approvers signed; empty when it declared none. */
  readonly fold_rules: readonly string[];
}

/** The parsed views a fold uses. */
export interface TrustView {
  readonly models: readonly HardwareModel[];
  readonly license_keys: LicenseKeyListResult;
  readonly never_quiet: { readonly rules: readonly string[]; readonly self_codes: readonly string[] };
  readonly defaults: Readonly<Record<string, Json>>;
  readonly floors: Floors;
  readonly duties: readonly WitnessDuty[];
}

/** One Witness duty: a recorded scenario and the codes the Witness must raise on it. */
export interface WitnessDuty {
  readonly id: string;
  readonly scenario: string;
  readonly codes: readonly string[];
}

export const MAX_DUTIES = 256;

type JsonObject = { readonly [key: string]: Json };

const HEX = "0123456789abcdef";
const SHA256_HEX = /^[0-9a-f]{64}$/;
const AAGUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const VERSION = /^\d{1,4}\.\d{1,4}\.\d{1,6}(-[a-z0-9.]{1,32})?$/;

/** A release version as `release.adopt` names it. */
export function isReleaseVersion(v: unknown): v is string {
  return typeof v === "string" && VERSION.test(v);
}
const RULE = /^V-[0-9]{3}[a-z]?$/;
const SELF_CODE = /^[A-Z][A-Z0-9_]*$/;
const DUTY_ID = /^D-[A-Z0-9]+(-[A-Z0-9]+)*$/;
const SCENARIO = /^[a-z0-9]+(-[a-z0-9]+)*(\/[a-z0-9]+(-[a-z0-9]+)*){0,3}$/;
const WITNESS_CODE = /^[A-Z][A-Z0-9_]{0,63}$/;

function isObject(v: Json | undefined): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function hexOf(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) out += HEX.charAt(b >> 4) + HEX.charAt(b & 15);
  return out;
}

/** The name of a trust file: sha256 of its canonical JSON, or null when it has no canonical form. */
export function fileHash(raw: Json): string | null {
  const c = tryCanon(raw);
  return c.ok ? hexOf(sha256(utf8(c.text))) : null;
}

export function trustHashes(set: TrustSet): TrustHashes | null {
  const out: Record<string, string> = {};
  for (const f of TRUST_FILES) {
    const h = fileHash(set[f]);
    if (h === null) return null;
    out[f] = h;
  }
  return Object.freeze(out) as TrustHashes;
}

/** This release's own trust files, with the hardware attestation models it accepts; a folder may pass the models it
 * holds. With none, no key classifies as attested hardware and the default floor, any passkey, applies.
 */
export function ownTrust(models: readonly HardwareModel[] = []): TrustSet {
  return Object.freeze({
    roots: { models: models as unknown as Json },
    license_keys: keyFile as unknown as Json,
    never_quiet: neverQuietFile as unknown as Json,
    defaults: defaultsFile as unknown as Json,
    floors: floorsFile as unknown as Json,
    duties: dutiesFile as unknown as Json,
  });
}

// ---------------------------------------------------------------------------------------------------------------
// Reading a set.

function readModels(raw: Json): readonly HardwareModel[] | null {
  if (!isObject(raw) || Object.keys(raw).length !== 1 || !Array.isArray(raw.models)) return null;
  const out: HardwareModel[] = [];
  for (const m of raw.models as readonly Json[]) {
    if (!isObject(m) || Object.keys(m).length !== 4) return null;
    const { aaguid, status, aaguid_ext, roots } = m;
    if (typeof aaguid !== "string" || !AAGUID.test(aaguid)) return null;
    if (status !== "trusted" && status !== "denied") return null;
    if (aaguid_ext !== "required" && aaguid_ext !== "optional") return null;
    if (!Array.isArray(roots) || !roots.every((r) => typeof r === "string")) return null;
    out.push(Object.freeze({ aaguid, status, aaguid_ext, roots: Object.freeze([...(roots as string[])]) }));
  }
  return Object.freeze(out);
}

function sortedUnique(list: Json | undefined, re: RegExp): list is readonly string[] {
  if (!Array.isArray(list)) return false;
  for (let i = 0; i < list.length; i += 1) {
    const v = list[i];
    if (typeof v !== "string" || !re.test(v)) return false;
    const prev = list[i - 1];
    if (i > 0 && typeof prev === "string" && !(prev < v)) return false;
  }
  return true;
}

function readNeverQuiet(raw: Json): TrustView["never_quiet"] | null {
  if (!isObject(raw) || Object.keys(raw).length !== 3 || raw.version !== 1) return null;
  if (!sortedUnique(raw.rules, RULE) || !sortedUnique(raw.self_codes, SELF_CODE)) return null;
  return Object.freeze({ rules: Object.freeze([...raw.rules]), self_codes: Object.freeze([...raw.self_codes]) });
}

// The duty manifest: ids sorted and unique, each with a scenario and a sorted, unique, non-empty list of codes.
function readDuties(raw: Json): readonly WitnessDuty[] | null {
  if (!isObject(raw) || Object.keys(raw).length !== 2 || raw.v !== 1 || !Array.isArray(raw.duties)) return null;
  if (raw.duties.length > MAX_DUTIES) return null;
  const out: WitnessDuty[] = [];
  for (const d of raw.duties as readonly Json[]) {
    if (!isObject(d) || Object.keys(d).length !== 3) return null;
    const { id, scenario, codes } = d;
    if (typeof id !== "string" || !DUTY_ID.test(id) || id.length > 64) return null;
    if (typeof scenario !== "string" || scenario.length > 128 || !SCENARIO.test(scenario)) return null;
    if (!Array.isArray(codes) || codes.length < 1 || codes.length > 32 || !sortedUnique(codes, WITNESS_CODE))
      return null;
    const prev = out[out.length - 1];
    if (prev !== undefined && !(prev.id < id)) return null;
    out.push(Object.freeze({ id, scenario, codes: Object.freeze([...(codes as string[])]) }));
  }
  return Object.freeze(out);
}

// Defaults as this kernel reads them: only keys its table has, each holding a value its row admits.
function readDefaults(raw: Json): Readonly<Record<string, Json>> | null {
  if (!isObject(raw) || raw.version !== 1 || !isObject(raw.keys)) return null;
  const out: Record<string, Json> = {};
  for (const [key, value] of Object.entries(raw.keys)) {
    const row = policyRow(key);
    if (row === null) continue;
    if (!rowAdmits(row, value)) return null;
    out[key] = value;
  }
  return Object.freeze(out);
}

/** Parses every file of a set, or null when any is malformed. */
export function readTrust(set: TrustSet): TrustView | null {
  const models = readModels(set.roots);
  const license_keys = parseLicenseKeys(set.license_keys);
  const never_quiet = readNeverQuiet(set.never_quiet);
  const defaults = readDefaults(set.defaults);
  const floors = parseFloors(set.floors);
  const duties = readDuties(set.duties);
  if (models === null || !license_keys.ok || never_quiet === null || defaults === null || !floors.ok) return null;
  if (duties === null) return null;
  return Object.freeze({ models, license_keys, never_quiet, defaults, floors: floors.floors, duties });
}

// ---------------------------------------------------------------------------------------------------------------
// The archive.

/** A trust file by its name: this release's own copy, or an archived one that hashes to the name. */
function archived(hash: string, own: TrustSet, file: TrustFile): Json | null {
  if (fileHash(own[file]) === hash) return own[file];
  if (!Object.hasOwn(HISTORY_FILES, hash)) return null;
  const raw = HISTORY_FILES[hash] as Json;
  return fileHash(raw) === hash ? raw : null;
}

/** The set named by `hashes`, from this release or the archive, or null when any file is not held here. */
export function resolveTrust(hashes: TrustHashes, own: TrustSet): TrustSet | null {
  const out: Record<string, Json> = {};
  for (const f of TRUST_FILES) {
    const raw = archived(hashes[f], own, f);
    if (raw === null) return null;
    out[f] = raw;
  }
  return Object.freeze(out) as TrustSet;
}

/** A `guards` object: exactly the three guarded components, each a sha256; null otherwise. */
export function readGuards(v: Json | undefined): GuardHashes | null {
  if (!isObject(v) || Object.keys(v).length !== GUARDED_CODE.length) return null;
  const out: Record<string, string> = {};
  for (const c of GUARDED_CODE) {
    const h = v[c];
    if (typeof h !== "string" || !SHA256_HEX.test(h)) return null;
    out[c] = h;
  }
  return Object.freeze(out) as GuardHashes;
}

/** Whether a folder running `running` guarded code runs the adopted release's (both unknown counts as the same). */
export function guardsCurrent(adopted: GuardHashes | null, running: GuardHashes | null): boolean {
  if (adopted === null || running === null) return adopted === running;
  return GUARDED_CODE.every((c) => adopted[c] === running[c]);
}

function readHashes(v: Json | undefined): TrustHashes | null {
  if (!isObject(v) || Object.keys(v).length !== TRUST_FILES.length) return null;
  const out: Record<string, string> = {};
  for (const f of TRUST_FILES) {
    const h = v[f];
    if (typeof h !== "string" || !SHA256_HEX.test(h)) return null;
    out[f] = h;
  }
  return Object.freeze(out) as TrustHashes;
}

/** An earlier release's manifest from the archive, or null. */
export function archivedRelease(
  releaseSha256: string,
): { readonly kernel_sha256: string; readonly trust: TrustHashes; readonly guards: GuardHashes | null } | null {
  if (!Object.hasOwn(HISTORY_RELEASES, releaseSha256)) return null;
  const m = HISTORY_RELEASES[releaseSha256] as Json;
  if (!isObject(m)) return null;
  const trust = readHashes(m.trust);
  const k = m.kernel_sha256;
  if (trust === null || typeof k !== "string" || !SHA256_HEX.test(k)) return null;
  // An archived manifest without `guards` names no guarded code: unknown, which widens.
  return { kernel_sha256: k, trust, guards: m.guards === undefined ? null : readGuards(m.guards) };
}

// ---------------------------------------------------------------------------------------------------------------
// release.adopt

const HEADER: ReadonlySet<string> = new Set(HEADER_FIELDS);

/**
 * A `release.adopt` body's own fields, or null. `guards` is optional: a body without it names no guarded code.
 * `fold_rules` is optional the same way: a body without it declares no fold rule.
 */
export function readReleaseAdopt(body: JsonObject):
  | (Omit<ReleaseRef, "guards" | "fold_rules"> & {
      readonly trust: TrustHashes;
      readonly guards: GuardHashes | null;
      readonly fold_rules: readonly string[];
    })
  | null {
  const own = Object.keys(body).filter((k) => !HEADER.has(k));
  const fields = ["version", "release_sha256", "kernel_sha256", "trust"];
  const named = Object.hasOwn(body, "guards");
  const declared = Object.hasOwn(body, "fold_rules");
  if (own.length !== fields.length + Number(named) + Number(declared)) return null;
  if (!fields.every((f) => Object.hasOwn(body, f))) return null;
  const { version, release_sha256, kernel_sha256 } = body;
  if (typeof version !== "string" || !VERSION.test(version)) return null;
  if (typeof release_sha256 !== "string" || !SHA256_HEX.test(release_sha256)) return null;
  if (typeof kernel_sha256 !== "string" || !SHA256_HEX.test(kernel_sha256)) return null;
  const guards = named ? readGuards(body.guards) : null;
  if (named && guards === null) return null;
  const fold_rules = declared ? readFoldRules(body.fold_rules) : NO_FOLD_RULES;
  if (fold_rules === null) return null;
  const trust = readHashes(body.trust);
  return trust === null ? null : Object.freeze({ version, release_sha256, kernel_sha256, trust, guards, fold_rules });
}

// ---------------------------------------------------------------------------------------------------------------
// The delta.

export const DELTA_CHANGES = Object.freeze([
  // Widening.
  "root_added",
  "model_trusted",
  "license_key_added",
  "license_key_extended",
  "never_quiet_removed",
  "default_quieter",
  "floor_lowered",
  "kernel_changed",
  "guard_changed",
  "guard_unknown",
  "unreadable",
  "duty_removed",
  "duty_weakened",
  // Narrowing.
  "root_removed",
  "model_denied",
  "license_key_removed",
  "license_key_shortened",
  "never_quiet_added",
  "default_louder",
  "floor_raised",
  "duty_added",
  "duty_strengthened",
] as const);
export type DeltaChange = (typeof DELTA_CHANGES)[number];

const WIDENING: ReadonlySet<DeltaChange> = new Set<DeltaChange>([
  "root_added",
  "model_trusted",
  "license_key_added",
  "license_key_extended",
  "never_quiet_removed",
  "default_quieter",
  "floor_lowered",
  "kernel_changed",
  "guard_changed",
  "guard_unknown",
  "unreadable",
  "duty_removed",
  "duty_weakened",
]);

export interface DeltaItem {
  readonly file: TrustFile | "kernel" | "guard";
  readonly change: DeltaChange;
  /** What changed: an AAGUID, a key id, a rule or code, a policy key, a floor path. Release data, never record text. */
  readonly subject: string;
}

export interface TrustDelta {
  readonly widens: boolean;
  readonly items: readonly DeltaItem[];
}

/** Whether a delta change widens trust. */
export function isWidening(change: DeltaChange): boolean {
  return WIDENING.has(change);
}

// One elementary change from `before` toward `after` for a row, in a fixed order, so the louder value can be built a
// step at a time: for a list, removals then additions; for a map, unsets then sets.
function steps(
  shape: "value" | "list" | "map",
  before: Json,
  after: Json,
): { op: PolicyOp; subject?: string; value?: Json }[] {
  if (shape === "value") return [{ op: "set", value: after }];
  if (shape === "list") {
    const b = before as readonly Json[];
    const a = after as readonly Json[];
    const has = (list: readonly Json[], x: Json) => list.some((y) => canon(y) === canon(x));
    return [
      ...b.filter((x) => !has(a, x)).map((x) => ({ op: "remove" as const, value: x })),
      ...a.filter((x) => !has(b, x)).map((x) => ({ op: "add" as const, value: x })),
    ];
  }
  const b = before as JsonObject;
  const a = after as JsonObject;
  const out: { op: PolicyOp; subject?: string; value?: Json }[] = [];
  for (const k of Object.keys(b).sort()) if (!Object.hasOwn(a, k)) out.push({ op: "unset", subject: k });
  for (const k of Object.keys(a).sort()) {
    if (!Object.hasOwn(b, k) || canon(b[k] as Json) !== canon(a[k] as Json)) {
      out.push({ op: "set", subject: k, value: a[k] as Json });
    }
  }
  return out;
}

/**
 * Walks a default from the adopted value toward the new one, one elementary change at a time, and keeps each change
 * that only raises detection or narrows (loud or restraint). The result is the louder value; `quieter` says some
 * change was left out.
 */
function louder(key: string, adopted: Json, next: Json): { value: Json; quieter: boolean; changed: boolean } {
  const row = policyRow(key);
  if (row === null || !rowAdmits(row, adopted)) return { value: next, quieter: false, changed: false };
  if (canon(adopted) === canon(next)) return { value: next, quieter: false, changed: false };
  let value = adopted;
  let quieter = false;
  for (const s of steps(row.shape, adopted, next)) {
    let v: ReturnType<typeof evaluateChange>;
    try {
      v = evaluateChange({ key, ...s }, value);
    } catch {
      quieter = true;
      continue;
    }
    if (v.ok && (v.class === "loud" || v.class === "restraint")) value = v.after;
    else quieter = true;
  }
  return { value, quieter, changed: true };
}

function numbersOf(floors: Json, path = ""): Map<string, number> {
  const out = new Map<string, number>();
  if (typeof floors === "number") out.set(path, floors);
  else if (isObject(floors)) {
    for (const k of Object.keys(floors).sort()) {
      for (const [p, n] of numbersOf(floors[k] as Json, path === "" ? k : `${path}.${k}`)) out.set(p, n);
    }
  }
  return out;
}

// A number in floors.json is stricter when higher (longer locks, holds, windows and lapses) unless classes.ts names
// it as stricter when lower (the unlocked caps, the burst count, the baseline window). (The narrow-quiet limits are
// fixed by the schema, so they never differ between two sets that read.)
function stricter(path: string, a: number, b: number): number {
  return lowerIsStricter(path) ? Math.min(a, b) : Math.max(a, b);
}

function floorRuleDelta(path: string, before: Json, after: Json, items: DeltaItem[]): void {
  if (before === after) return;
  if (path.endsWith(".floor")) {
    items.push({ file: "floors", change: after === "pair" ? "floor_raised" : "floor_lowered", subject: path });
  } else if (path.endsWith(".veto")) {
    items.push({ file: "floors", change: after === true ? "floor_raised" : "floor_lowered", subject: path });
  } else {
    // The countermand and float rules of a class are kernel semantics: any change widens.
    items.push({ file: "floors", change: "floor_lowered", subject: path });
  }
}

/**
 * What adopting `next` changes from `adopted`, computed from the files themselves. `code.guards` compares the guarded
 * code: every caller that decides or predicts an adoption passes it; only a comparison of trust files alone leaves it
 * out.
 */
export function trustDelta(
  adopted: TrustSet,
  next: TrustSet,
  code: {
    readonly adopted: string;
    readonly next: string;
    readonly guards?: { readonly adopted: GuardHashes | null; readonly next: GuardHashes | null };
  },
): TrustDelta {
  const items: DeltaItem[] = [];
  if (code.adopted !== code.next) items.push({ file: "kernel", change: "kernel_changed", subject: "kernel" });
  const g = code.guards;
  if (g !== undefined) {
    if (g.adopted === null || g.next === null) {
      items.push({ file: "guard", change: "guard_unknown", subject: g.adopted === null ? "adopted" : "next" });
    } else {
      for (const c of GUARDED_CODE) {
        if (g.adopted[c] !== g.next[c]) items.push({ file: "guard", change: "guard_changed", subject: c });
      }
    }
  }
  const a = readTrust(adopted);
  const n = readTrust(next);
  if (a === null || n === null) {
    items.push({ file: "roots", change: "unreadable", subject: a === null ? "adopted" : "next" });
    return Object.freeze({ widens: true, items: Object.freeze(items) });
  }
  // Roots.
  for (const m of n.models) {
    const was = a.models.find((x) => x.aaguid === m.aaguid);
    if (was === undefined) {
      items.push({ file: "roots", change: m.status === "trusted" ? "root_added" : "model_denied", subject: m.aaguid });
      continue;
    }
    if (was.status === "denied" && m.status === "trusted") {
      items.push({ file: "roots", change: "model_trusted", subject: m.aaguid });
    }
    if (was.status === "trusted" && m.status === "denied") {
      items.push({ file: "roots", change: "model_denied", subject: m.aaguid });
    }
    if (m.roots.some((r) => !was.roots.includes(r)) || (was.aaguid_ext === "required" && m.aaguid_ext === "optional")) {
      items.push({ file: "roots", change: "root_added", subject: m.aaguid });
    }
  }
  for (const m of a.models) {
    if (!n.models.some((x) => x.aaguid === m.aaguid)) {
      items.push({ file: "roots", change: "root_removed", subject: m.aaguid });
    }
  }
  // License keys.
  const ak = a.license_keys.ok ? a.license_keys.keys : [];
  const nk = n.license_keys.ok ? n.license_keys.keys : [];
  for (const k of nk) {
    const was = ak.find((x) => sameLicenseKey(k, x));
    if (was === undefined) items.push({ file: "license_keys", change: "license_key_added", subject: k.kid });
    else if ((k.notAfterMs ?? Number.POSITIVE_INFINITY) > (was.notAfterMs ?? Number.POSITIVE_INFINITY)) {
      items.push({ file: "license_keys", change: "license_key_extended", subject: k.kid });
    } else if ((k.notAfterMs ?? Number.POSITIVE_INFINITY) < (was.notAfterMs ?? Number.POSITIVE_INFINITY)) {
      items.push({ file: "license_keys", change: "license_key_shortened", subject: k.kid });
    }
  }
  for (const k of ak) {
    if (!nk.some((x) => sameLicenseKey(k, x))) {
      items.push({ file: "license_keys", change: "license_key_removed", subject: k.kid });
    }
  }
  // Never-quiet.
  for (const part of ["rules", "self_codes"] as const) {
    for (const x of a.never_quiet[part]) {
      if (!n.never_quiet[part].includes(x))
        items.push({ file: "never_quiet", change: "never_quiet_removed", subject: x });
    }
    for (const x of n.never_quiet[part]) {
      if (!a.never_quiet[part].includes(x))
        items.push({ file: "never_quiet", change: "never_quiet_added", subject: x });
    }
  }
  // Defaults.
  for (const key of Object.keys(n.defaults).sort()) {
    if (!Object.hasOwn(a.defaults, key)) continue;
    const l = louder(key, a.defaults[key] as Json, n.defaults[key] as Json);
    if (!l.changed) continue;
    items.push({ file: "defaults", change: l.quieter ? "default_quieter" : "default_louder", subject: key });
  }
  // Floors.
  const an = numbersOf(adopted.floors);
  const nn = numbersOf(next.floors);
  for (const [path, v] of nn) {
    const was = an.get(path);
    if (was === undefined || was === v) continue;
    const raised = lowerIsStricter(path) ? v < was : v > was;
    items.push({ file: "floors", change: raised ? "floor_raised" : "floor_lowered", subject: path });
  }
  const ac = (a.floors.classes ?? {}) as unknown as Record<string, Record<string, Json>>;
  const nc = (n.floors.classes ?? {}) as unknown as Record<string, Record<string, Json>>;
  for (const cls of Object.keys(nc).sort()) {
    for (const rule of ["floor", "veto", "countermand", "floats"]) {
      floorRuleDelta(`classes.${cls}.${rule}`, ac[cls]?.[rule] as Json, nc[cls]?.[rule] as Json, items);
    }
  }
  // Duties: a duty the adopted manifest holds and the next drops, or keeps with another scenario or fewer codes,
  // widens; a new duty or more codes narrows.
  for (const d of a.duties) {
    const m = n.duties.find((x) => x.id === d.id);
    if (m === undefined) items.push({ file: "duties", change: "duty_removed", subject: d.id });
    else if (m.scenario !== d.scenario || !d.codes.every((c) => m.codes.includes(c))) {
      items.push({ file: "duties", change: "duty_weakened", subject: d.id });
    } else if (m.codes.length > d.codes.length)
      items.push({ file: "duties", change: "duty_strengthened", subject: d.id });
  }
  for (const d of n.duties) {
    if (!a.duties.some((x) => x.id === d.id)) items.push({ file: "duties", change: "duty_added", subject: d.id });
  }
  return Object.freeze({ widens: items.some((i) => isWidening(i.change)), items: Object.freeze(items) });
}

// Every duty either set holds. One id in both with the same scenario raises every code of both; with another
// scenario the adopted one stands until adoption.
function meetDuties(a: readonly WitnessDuty[], o: readonly WitnessDuty[]): Json {
  const byId = new Map<string, WitnessDuty>();
  for (const d of a) byId.set(d.id, d);
  for (const d of o) {
    const was = byId.get(d.id);
    if (was === undefined) byId.set(d.id, d);
    else if (was.scenario === d.scenario) {
      byId.set(d.id, { ...d, codes: [...new Set([...was.codes, ...d.codes])].sort() });
    }
  }
  const ids = [...byId.keys()].sort();
  return {
    v: 1,
    duties: ids.map((id) => {
      const d = byId.get(id) as WitnessDuty;
      return { id: d.id, scenario: d.scenario, codes: [...d.codes] };
    }),
  };
}

// ---------------------------------------------------------------------------------------------------------------
// The meet.

export interface Meet {
  readonly set: TrustSet;
  readonly view: TrustView;
  /** AAGUIDs the running release denies that the adopted one trusts: named, never frozen, until adoption. */
  readonly distrust_pending: readonly string[];
}

// Class rules: a floor of two keepers beats one, a veto beats none. Countermand and float rules are kernel semantics,
// which cannot be met; this kernel's own stand.
function meetClasses(a: Json | undefined, o: Json | undefined): Json {
  if (!isObject(o)) return o ?? null;
  const out: Record<string, Json> = {};
  for (const cls of Object.keys(o)) {
    const mine = o[cls] as JsonObject;
    const theirs = isObject(a) && isObject(a[cls]) ? (a[cls] as JsonObject) : mine;
    out[cls] = {
      ...mine,
      floor: mine.floor === "pair" || theirs.floor === "pair" ? "pair" : "one",
      veto: mine.veto === true || theirs.veto === true,
    };
  }
  return out;
}

function withNumbers(floors: Json, values: ReadonlyMap<string, number>, path = ""): Json {
  if (typeof floors === "number") return values.get(path) ?? floors;
  if (!isObject(floors)) return floors;
  const out: Record<string, Json> = {};
  for (const k of Object.keys(floors)) {
    out[k] = withNumbers(floors[k] as Json, values, path === "" ? k : `${path}.${k}`);
  }
  return out;
}

/**
 * The trust a folder uses while its own release is not the adopted one. When the meet of two readable sets does not
 * read as a set (a schema this kernel does not hold), the adopted set's parts are replaced by this release's own, part
 * by part, only where the adopted part does not read. A WDL2 issuer still needs a readable adopted trust set.
 */
export function meetTrust(adopted: TrustSet, own: TrustSet): Meet | null {
  const a = readTrust(adopted);
  const o = readTrust(own);
  if (o === null) return null;
  const fallback = (): Meet => {
    const license_keys = classicalLicenseKeys(o.license_keys);
    if (!license_keys.ok || license_keys === o.license_keys) return { set: own, view: o, distrust_pending: [] };
    const keys = meetLicenseKeys(license_keys.keys, license_keys.keys);
    const set = Object.freeze({ ...own, license_keys: { keys } });
    return { set, view: Object.freeze({ ...o, license_keys }), distrust_pending: [] };
  };
  if (a === null) return fallback();
  const keys = a.license_keys.ok && o.license_keys.ok ? meetLicenseKeys(o.license_keys.keys, a.license_keys.keys) : [];
  // Never-quiet: the union.
  const union = (x: readonly string[], y: readonly string[]) => [...new Set([...x, ...y])].sort();
  // Defaults: per key the louder value; keys this kernel's table lacks are left out.
  const defaults: Record<string, Json> = {};
  for (const key of Object.keys(o.defaults)) {
    defaults[key] = Object.hasOwn(a.defaults, key)
      ? louder(key, a.defaults[key] as Json, o.defaults[key] as Json).value
      : (o.defaults[key] as Json);
  }
  // Floors: this kernel's schema with every number at the stricter of the two, and the class rules as adopted.
  const an = numbersOf(adopted.floors);
  const merged = new Map<string, number>();
  for (const [path, v] of numbersOf(own.floors)) {
    const was = an.get(path);
    merged.set(path, was === undefined ? v : stricter(path, was, v));
  }
  const ownFloors = own.floors as JsonObject;
  const adoptedFloors = isObject(adopted.floors) ? adopted.floors : {};
  // A row's ceiling follows its solo lock (classes.ts): twice the solo length, never above the weekly cap.
  const cap = merged.get("max_solo_lock_s") ?? 0;
  for (const [path, v] of merged) {
    const m = /^locks\.([^.]+)\.solo_lock_s$/.exec(path);
    if (m !== null) merged.set(`locks.${m[1]}.max_s`, Math.min(2 * v, cap));
  }
  const floors = withNumbers({ ...ownFloors, classes: meetClasses(adoptedFloors.classes, ownFloors.classes) }, merged);
  const set: TrustSet = Object.freeze({
    roots: adopted.roots,
    license_keys: { keys },
    never_quiet: {
      version: 1,
      rules: union(a.never_quiet.rules, o.never_quiet.rules),
      self_codes: union(a.never_quiet.self_codes, o.never_quiet.self_codes),
    },
    defaults: { version: 1, keys: defaults },
    floors: parseFloors(floors).ok ? floors : own.floors,
    duties: meetDuties(a.duties, o.duties),
  });
  const view = readTrust(set);
  if (view === null) return fallback();
  const distrust = o.models
    .filter((m) => m.status === "denied" && a.models.some((x) => x.aaguid === m.aaguid && x.status === "trusted"))
    .map((m) => m.aaguid);
  return Object.freeze({ set, view, distrust_pending: Object.freeze(distrust) });
}

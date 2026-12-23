import { parseStrict } from "../../authority/kernel/strictjson.js";
import type { IsoDateTime } from "../../model/primitives.js";
import { type PackageRaw, packageRaw } from "../../vulns/inventory.js";
import { type Ecosystem, isEcosystem } from "../../vulns/purl.js";

// The SBOM export parser.

export const SBOM_PREFIX = "sbom/";
export const SBOM_FILE_MAX_BYTES = 64 * 1024 * 1024;
export const SBOM_COMPONENTS_MAX = 100_000;
export const SBOM_PATH_MAX = 1024;
const RESOURCE_MAX = 2048;
const HASH_ALGS: ReadonlySet<string> = new Set(["SHA-1", "SHA-256", "SHA-384", "SHA-512", "MD5"]);
const HEX_MAX = 128;

export interface SbomComponent {
  package: PackageRaw;
  /** Where in the image or function the component was found, when the file says (bounded, untrusted). */
  path?: string;
  /** Its content hashes, for hash-bound answers (malicious packages, private packages). */
  hashes: { alg: string; content: string }[];
}

export type SbomRefusal = "too_large" | "not_json" | "not_cyclonedx" | "no_resource" | "too_many";

export interface SbomFile {
  resource: string;
  components: SbomComponent[];
  /** Components dropped for a shape this parser does not accept: counted, never kept. */
  dropped: number;
  /** Always false: a package missing from an SBOM is not known to be absent. */
  authoritative_for_absence: false;
}

export type SbomParse = { ok: true; file: SbomFile } | { ok: false; reason: SbomRefusal };

type Obj = Record<string, unknown>;
const obj = (v: unknown): Obj | null => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : null);
const arr = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const str = (v: unknown): string | undefined => (typeof v === "string" && v !== "" ? v : undefined);

function printable(s: string, max: number): boolean {
  if (s.length === 0 || s.length > max) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return false;
  }
  return true;
}

function isHex(s: string): boolean {
  if (s.length === 0 || s.length > HEX_MAX) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || (c >= 0x41 && c <= 0x46))) return false;
  }
  return true;
}

function decode(s: string): string | null {
  try {
    return decodeURIComponent(s);
  } catch {
    return null;
  }
}

// A purl, `pkg:<type>/<namespace>/<name>@<version>?<qualifiers>#<subpath>`, read by its fixed delimiters; the name and
// version are handed to packageRaw, which bounds and normalises them.
export function parsePurl(
  purl: string,
): { ecosystem: Ecosystem; name: string; version: string; distro?: string } | null {
  if (!purl.startsWith("pkg:") || purl.length > 1024) return null;
  let rest = purl.slice(4);
  const hash = rest.indexOf("#");
  if (hash >= 0) rest = rest.slice(0, hash);
  let qualifiers = "";
  const q = rest.indexOf("?");
  if (q >= 0) {
    qualifiers = rest.slice(q + 1);
    rest = rest.slice(0, q);
  }
  const at = rest.lastIndexOf("@");
  if (at < 0) return null;
  const version = decode(rest.slice(at + 1));
  const path = rest.slice(0, at);
  const slash = path.indexOf("/");
  if (slash < 0 || version === null) return null;
  const type = path.slice(0, slash).toLowerCase();
  const segments = path.slice(slash + 1).split("/");
  const last = segments.pop();
  const name = last === undefined ? null : decode(last);
  if (name === null || name === "") return null;
  const ecosystem = type === "pypi" ? "pypi" : type === "golang" ? "golang" : type;
  if (!isEcosystem(ecosystem)) return null;
  // Maven and Go names keep their namespace (group id, module path); npm keeps its scope.
  const namespace = segments.map(decode);
  if (namespace.some((n) => n === null)) return null;
  const full =
    ecosystem === "maven"
      ? `${namespace.join(".")}:${name}`
      : ecosystem === "golang" || ecosystem === "npm" || ecosystem === "composer"
        ? [...namespace, name].join("/")
        : name;
  let distro: string | undefined;
  for (const pair of qualifiers.split("&")) {
    const eq = pair.indexOf("=");
    if (eq > 0 && pair.slice(0, eq) === "distro") distro = decode(pair.slice(eq + 1)) ?? undefined;
  }
  return { ecosystem, name: full, version, ...(distro === undefined ? {} : { distro }) };
}

function propertyValue(props: unknown[], suffix: string): string | undefined {
  for (const p of props) {
    const o = obj(p);
    const name = str(o?.name);
    if (name?.endsWith(suffix) === true) return str(o?.value);
  }
  return undefined;
}

function hashesOf(v: unknown): { alg: string; content: string }[] {
  const out: { alg: string; content: string }[] = [];
  for (const h of arr(v)) {
    const o = obj(h);
    const alg = str(o?.alg);
    const content = str(o?.content);
    if (alg !== undefined && HASH_ALGS.has(alg) && content !== undefined && isHex(content))
      out.push({ alg, content: content.toLowerCase() });
    if (out.length >= 8) break;
  }
  return out;
}

/** One CycloneDX file. */
export function parseSbom(bytes: Uint8Array, at: IsoDateTime, fallbackResource?: string): SbomParse {
  if (bytes.length > SBOM_FILE_MAX_BYTES) return { ok: false, reason: "too_large" };
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return { ok: false, reason: "not_json" };
  }
  const parsed = parseStrict(text);
  if (!parsed.ok) return { ok: false, reason: "not_json" };
  const bom = obj(parsed.value);
  if (bom === null || bom.bomFormat !== "CycloneDX" || typeof bom.specVersion !== "string")
    return { ok: false, reason: "not_cyclonedx" };
  const meta = obj(obj(bom.metadata)?.component);
  const resource =
    propertyValue(arr(meta?.properties), "resource_arn") ??
    str(meta?.name) ??
    (fallbackResource === undefined ? undefined : fallbackResource);
  if (resource === undefined || !printable(resource, RESOURCE_MAX)) return { ok: false, reason: "no_resource" };
  const list = arr(bom.components);
  if (list.length > SBOM_COMPONENTS_MAX) return { ok: false, reason: "too_many" };
  const components: SbomComponent[] = [];
  let dropped = 0;
  for (const c of list) {
    const o = obj(c);
    const purl = str(o?.purl);
    const id = purl === undefined ? null : parsePurl(purl);
    const row =
      id === null
        ? null
        : packageRaw({
            resource,
            ecosystem: id.ecosystem,
            ...(id.distro === undefined ? {} : { distro: id.distro }),
            name: id.name,
            version: id.version,
            source: "sbom",
            captured_at: at,
            reported_by: "scanner",
          });
    if (row === null) {
      dropped += 1;
      continue;
    }
    const path = propertyValue(arr(o?.properties), ":path");
    components.push({
      package: row,
      ...(path !== undefined && printable(path, SBOM_PATH_MAX) ? { path } : {}),
      hashes: hashesOf(o?.hashes),
    });
  }
  return { ok: true, file: { resource, components, dropped, authoritative_for_absence: false } };
}

// ---- the read ----

/** One object under the export prefix, as a listing gives it: its key, S3's write time and its size. */
export interface SbomObject {
  key: string;
  last_modified: IsoDateTime;
  size: number;
}

/** The advisories bucket as the scanner reads it: objects under a prefix, and one object's bytes, bounded. */
export interface SbomObjects {
  list(prefix: string): Promise<readonly SbomObject[]>;
  get(key: string, maxBytes: number): Promise<Uint8Array | null>;
}

export type SbomReadFault = "budget" | "ambiguous_export";

export interface SbomReadFile extends SbomFile {
  /** When Inspector wrote this file (S3's write time): every row in it is as of then, never the read time. */
  exported_at: IsoDateTime;
}

export interface SbomRead {
  files: SbomReadFile[];
  /** Files refused whole, by reason: counted for the receipt, never their bytes. */
  refused: Partial<Record<SbomRefusal | "absent" | "unplaced", number>>;
  /** Files of the export read that are past the per-run file cap. */
  left: number;
  /** The export read: its newest write time, when one was read. */
  exported_at?: IsoDateTime;
  /** Older exports under the prefix, superseded by the one read and never parsed. */
  superseded: number;
  /** Exports still being written (a write within the settle time), left for the next run. */
  pending: number;
  /** A receipt fault: the read stopped at its total budget, or more than one export landed in one day. */
  fault?: SbomReadFault;
}

export const SBOM_FILES_MAX = 5000;
/** Total bytes and components one read keeps in memory, across every file of the export. */
export const SBOM_TOTAL_BYTES_MAX = 512 * 1024 * 1024;
export const SBOM_TOTAL_COMPONENTS_MAX = 1_000_000;
/** An export whose newest file is younger than this may still be being written. */
export const SBOM_SETTLE_MS = 30 * 60 * 1000;
/** The export runs once a day: two exports this close together are not both the hub's. */
export const SBOM_EXPORT_SPACING_MS = 20 * 60 * 60 * 1000;

/** The newest complete export under sbom/raw/, parsed. */
export async function readSboms(objects: SbomObjects, at: IsoDateTime): Promise<SbomRead> {
  const prefix = `${SBOM_PREFIX}raw/`;
  const refused: SbomRead["refused"] = {};
  const reports = new Map<string, { time: number; objects: SbomObject[] }>();
  for (const o of await objects.list(prefix)) {
    if (!o.key.startsWith(prefix) || !o.key.endsWith(".json")) continue;
    const rest = o.key.slice(prefix.length);
    const slash = rest.indexOf("/");
    const t = Date.parse(o.last_modified);
    if (slash <= 0 || !Number.isFinite(t)) {
      refused.unplaced = (refused.unplaced ?? 0) + 1;
      continue;
    }
    const id = rest.slice(0, slash);
    const r = reports.get(id) ?? { time: 0, objects: [] };
    r.time = Math.max(r.time, t);
    r.objects.push(o);
    reports.set(id, r);
  }
  const now = Date.parse(at);
  const all = [...reports.values()].sort((a, b) => b.time - a.time);
  const settled = all.filter((r) => now - r.time >= SBOM_SETTLE_MS);
  const pending = all.length - settled.length;
  const base = { refused, pending };
  const newest = settled[0];
  if (newest === undefined) return { files: [], left: 0, superseded: 0, ...base };
  const second = settled[1];
  if (second !== undefined && newest.time - second.time < SBOM_EXPORT_SPACING_MS) {
    return { files: [], left: 0, superseded: settled.length, fault: "ambiguous_export", ...base };
  }
  const keys = [...newest.objects].sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : 0));
  const files: SbomReadFile[] = [];
  let bytesUsed = 0;
  let componentsUsed = 0;
  let fault: SbomReadFault | undefined;
  for (const o of keys.slice(0, SBOM_FILES_MAX)) {
    if (o.size > SBOM_FILE_MAX_BYTES) {
      refused.too_large = (refused.too_large ?? 0) + 1;
      continue;
    }
    if (bytesUsed + o.size > SBOM_TOTAL_BYTES_MAX) {
      fault = "budget";
      break;
    }
    const bytes = await objects.get(o.key, SBOM_FILE_MAX_BYTES);
    if (bytes === null) {
      refused.absent = (refused.absent ?? 0) + 1;
      continue;
    }
    bytesUsed += Math.max(o.size, bytes.length);
    if (bytesUsed > SBOM_TOTAL_BYTES_MAX) {
      fault = "budget";
      break;
    }
    const exported = new Date(Date.parse(o.last_modified)).toISOString() as IsoDateTime;
    const r = parseSbom(bytes, exported, o.key);
    if (!r.ok) {
      refused[r.reason] = (refused[r.reason] ?? 0) + 1;
      continue;
    }
    componentsUsed += r.file.components.length;
    if (componentsUsed > SBOM_TOTAL_COMPONENTS_MAX) {
      fault = "budget";
      break;
    }
    files.push({ ...r.file, exported_at: exported });
  }
  return {
    files,
    left: Math.max(0, keys.length - SBOM_FILES_MAX),
    exported_at: new Date(newest.time).toISOString() as IsoDateTime,
    superseded: settled.length - 1,
    ...base,
    ...(fault === undefined ? {} : { fault }),
  };
}

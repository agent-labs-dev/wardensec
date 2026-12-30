import { isGateZipVersion } from "../install/contract.js";

// The stock manifest setup writes for a release: `stock/<release_sha256>.txt`, naming release.json, the signatures, the
// root files and the index files by content address.

const HEX64 = /^[0-9a-f]{64}$/;

/** Where a release's stock manifest lives: the one key builder setup's put and the gate's read both use. */
export function stockKey(releaseSha256: string): string {
  if (!HEX64.test(releaseSha256)) throw new Error("stockKey: not a SHA-256 hex digest");
  return `stock/${releaseSha256}.txt`;
}
const KID = /^[A-Za-z0-9._-]{1,64}$/;
const MAX_STOCK_BYTES = 256 * 1024;
/** Eight digits: what a `root` or `index` line can carry, and what the gate's `index/<serial>.txt` keys are padded to. */
const MAX_STOCK_SERIAL = 99_999_999;

/** Whether a stock manifest can name this root or index serial. Writers check it before the first put. */
export const stockSerialOk = (serial: number): boolean =>
  Number.isSafeInteger(serial) && serial >= 1 && serial <= MAX_STOCK_SERIAL;
export const MAX_STOCK_LINES = 1024;

/** The stock manifest: `json`, `sig <file> <kid>`, `root <serial>` and `index <serial>` lines, each `sha256:<hex>`. */
export interface Stock {
  readonly json: string;
  readonly sigs: Readonly<Record<"release.txt" | "index.txt" | "root", readonly string[]>>;
  readonly roots: ReadonlyMap<number, string>;
  /** the index files setup stocked, by their place in the chain, each by its hash. */
  readonly indexes: ReadonlyMap<number, string>;
}

/** The stock manifest a release was stocked under, or null when it is not well formed. */
export function parseStock(bytes: Uint8Array): Stock | null {
  if (bytes.length > MAX_STOCK_BYTES) return null;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
  if (!text.endsWith("\n")) return null;
  const lines = text.slice(0, -1).split("\n");
  if (lines.length > MAX_STOCK_LINES) return null;
  let json: string | null = null;
  const sigs = { "release.txt": [] as string[], "index.txt": [] as string[], root: [] as string[] };
  const roots = new Map<number, string>();
  const indexes = new Map<number, string>();
  const hashOf = (field: string | undefined): string | null =>
    field?.startsWith("sha256:") === true && HEX64.test(field.slice(7)) ? field.slice(7) : null;
  const serialOf = (field: string | undefined): number | null =>
    field !== undefined && /^[1-9]\d*$/.test(field) && stockSerialOk(Number(field)) ? Number(field) : null;
  for (const line of lines) {
    const f = line.split(" ");
    if (f[0] === "json" && f.length === 2) {
      const h = hashOf(f[1]);
      if (h === null || json !== null) return null;
      json = h;
    } else if (f[0] === "sig" && f.length === 4) {
      const file = f[1];
      const h = hashOf(f[3]);
      if (h === null || !KID.test(f[2] ?? "")) return null;
      if (file !== "release.txt" && file !== "index.txt" && file !== "root") return null;
      sigs[file].push(h);
    } else if ((f[0] === "root" || f[0] === "index") && f.length === 3) {
      const serial = serialOf(f[1]);
      const h = hashOf(f[2]);
      if (serial === null || h === null) return null;
      if (f[0] === "root") {
        if (roots.has(serial)) return null;
        roots.set(serial, h);
      } else {
        if (indexes.has(serial)) return null;
        indexes.set(serial, h);
      }
    } else {
      return null;
    }
  }
  if (json === null) return null;
  return { json, sigs, roots, indexes };
}

// ---- the code record (wiring audit 2, E6) ----
//
// The hub loads its Lambda code by S3 object version from `releases/<release>/<zip>` (the notary, the checks function,
// the advisory fetch function).

/** The S3 object version shape every hub code-version parameter accepts. */
const CODE_VERSION = /^[A-Za-z0-9._+/=-]{1,80}$/;

/** The auxiliary gate ZIP is not a hub Lambda input. The gate pins its separate content-addressed copy. */
export function codeVersionOk(zip: string, version: string): boolean {
  return zip === "wardensec-gate.zip" ? isGateZipVersion(version) : version !== "null" && CODE_VERSION.test(version);
}
const ZIP_NAME = /^[a-z0-9][a-z0-9.-]{0,59}\.zip$/;
const RELEASE_KEY_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/;
const MAX_CODE_BYTES = 16 * 1024;

/** Where A03 records the zips' object versions for a release. */
export function codeRecordKey(releaseSha256: string): string {
  if (!HEX64.test(releaseSha256)) throw new Error("codeRecordKey: not a SHA-256 hex digest");
  return `stock/${releaseSha256}.code.txt`;
}

/** Where a release's zip is put for the templates that load it by version: `releases/<release>/<zip>`. */
export function releaseCodeKey(release: string, zip: string): string {
  if (!RELEASE_KEY_NAME.test(release)) throw new Error("releaseCodeKey: not a release name");
  if (!ZIP_NAME.test(zip)) throw new Error("releaseCodeKey: not a zip name");
  return `releases/${release}/${zip}`;
}

export interface CodeEntry {
  readonly zip: string;
  readonly sha256: string;
  readonly version: string;
}

/** The code record's text; throws on an entry no reader would accept, so nothing unreadable is ever put. */
export function codeRecordText(entries: readonly CodeEntry[]): string {
  const seen = new Set<string>();
  const lines: string[] = [];
  for (const e of entries) {
    if (!ZIP_NAME.test(e.zip) || !HEX64.test(e.sha256) || !codeVersionOk(e.zip, e.version) || seen.has(e.zip)) {
      throw new Error(`codeRecordText: ${ZIP_NAME.test(e.zip) ? e.zip : "<zip>"} is not recordable`);
    }
    seen.add(e.zip);
    lines.push(`code ${e.zip} sha256:${e.sha256} ${e.version}`);
  }
  return lines
    .sort()
    .map((l) => `${l}\n`)
    .join("");
}

/** The code record, or null when it is not well formed. */
export function parseCodeRecord(bytes: Uint8Array): CodeEntry[] | null {
  if (bytes.length > MAX_CODE_BYTES) return null;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
  if (text === "") return [];
  if (!text.endsWith("\n")) return null;
  const out: CodeEntry[] = [];
  const seen = new Set<string>();
  for (const line of text.slice(0, -1).split("\n")) {
    const f = line.split(" ");
    const [kind, zip, hash, version] = f;
    if (f.length !== 4 || kind !== "code" || zip === undefined || hash === undefined || version === undefined) {
      return null;
    }
    if (!ZIP_NAME.test(zip) || seen.has(zip) || !hash.startsWith("sha256:") || !HEX64.test(hash.slice(7))) return null;
    if (!codeVersionOk(zip, version)) return null;
    seen.add(zip);
    out.push({ zip, sha256: hash.slice(7), version });
  }
  return out;
}

/**
 * The object version of every bucket-delivered zip the verified release lists, from the code record: each recorded hash
 * must be the release's own line, and a listed zip the record leaves out is refused, so a version is never taken for
 * bytes the release did not sign and a zip the release ships is never silently left without its code.
 */
export function codeVersionsFor(
  entries: readonly CodeEntry[],
  files: Readonly<Record<string, { readonly sha256: string; readonly delivery?: readonly string[] }>>,
): { ok: true; versions: Readonly<Record<string, string>> } | { ok: false; why: string } {
  const byZip = new Map(entries.map((e) => [e.zip, e]));
  const versions: Record<string, string> = {};
  for (const [name, f] of Object.entries(files)) {
    if (!ZIP_NAME.test(name) || !(f.delivery ?? []).includes("bucket")) continue;
    const e = byZip.get(name);
    if (e === undefined) return { ok: false, why: `the code record names no object version for ${name}` };
    if (e.sha256 !== f.sha256) return { ok: false, why: `the code record's ${name} is not the release's ${name}` };
    versions[name] = e.version;
  }
  for (const e of entries) {
    if (versions[e.zip] === undefined)
      return { ok: false, why: `the code record names ${e.zip}, which the release does not deliver by bucket` };
  }
  return { ok: true, versions };
}

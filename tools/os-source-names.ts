// biome-ignore lint/style/noRestrictedImports: this command checks signatures with gpgv and decompresses indexes with xz. A person runs it to refresh the table and nothing in the build does.
import { execFileSync, spawnSync } from "node:child_process";
import { createHash, verify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { gunzipSync, gzipSync, inflateRawSync } from "node:zlib";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import { COVERED_DEB_APK } from "../src/vulns/match/distro-release.js";
import { parseSourceNames, SOURCE_NAMES_FILE } from "../src/vulns/match/source-names.js";

// Writes data/os-source-names.txt.gz (data/README.md "os-source-names.txt.gz"): for each Debian, Ubuntu and Alpine
// release the advisory feed covers, the source package each binary package is built from. Every index is checked against
// the distro's own signature before it is read. Needs gpgv, xz and the two distros' archive keyrings.

export const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const DEFAULT_OUT = join(ROOT, "data", SOURCE_NAMES_FILE);

const UBUNTU = "https://archive.ubuntu.com/ubuntu/dists";
const DEBIAN = "https://deb.debian.org/debian/dists";
const DEBIAN_SECURITY = "https://security.debian.org/debian-security/dists";
const ALPINE = "https://dl-cdn.alpinelinux.org/alpine";
// The key Alpine signs its x86_64 indexes with, held to its digest here.
const ALPINE_KEY = {
  url: "https://alpinelinux.org/keys/alpine-devel%40lists.alpinelinux.org-6165ee59.rsa.pub",
  sha256: "207e4696d3c05f7cb05966aee557307151f1f00217af4143c1bcaf33b8df733f",
};

const CODENAMES: Readonly<Record<string, string>> = {
  "debian-12": "bookworm",
  "debian-13": "trixie",
  "ubuntu-16.04": "xenial",
  "ubuntu-18.04": "bionic",
  "ubuntu-20.04": "focal",
  "ubuntu-22.04": "jammy",
  "ubuntu-24.04": "noble",
  "ubuntu-25.10": "questing",
  "ubuntu-26.04": "resolute",
};

export class SourceNamesBuildError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SourceNamesBuildError";
  }
}
const refuse = (message: string): never => {
  throw new SourceNamesBuildError(message);
};

export const sha256Of = (bytes: Buffer | string): string => createHash("sha256").update(bytes).digest("hex");

// ---- reading an index ----

/** One binary package of an index: its version, the source it is built from and that source's version. */
export interface Binary {
  name: string;
  version: string;
  source: string;
  sourceVersion: string;
}

const NAME = /^[a-z0-9][a-z0-9+._-]*$/;

function fieldsOf(stanza: string, separator: string, wanted: readonly string[]): string[] {
  const found = new Map<string, string>();
  for (const line of stanza.split("\n")) {
    const at = line.indexOf(separator);
    if (at > 0 && wanted.includes(line.slice(0, at))) found.set(line.slice(0, at), line.slice(at + 1).trim());
  }
  return wanted.map((w) => found.get(w) ?? "");
}

function binary(name: string, version: string, source: string, sourceVersion: string): Binary {
  const b = { name: name.toLowerCase(), version, source: source.toLowerCase(), sourceVersion };
  if (!NAME.test(b.name) || !NAME.test(b.source) || version === "") {
    refuse(`an index has a package this tool cannot read: ${JSON.stringify(name)}`);
  }
  return b;
}

/** A Debian or Ubuntu `Packages` file. `Source` is absent when it equals the package, and carries a version that differs. */
export function readPackages(text: string): Binary[] {
  const out: Binary[] = [];
  for (const stanza of text.split("\n\n")) {
    if (stanza.trim() === "") continue;
    const [name = "", version = "", stated = ""] = fieldsOf(stanza, ":", ["Package", "Version", "Source"]);
    const [, source, sourceVersion] = /^(\S+)(?: \((\S+)\))?$/.exec(stated) ?? [];
    out.push(binary(name, version, source ?? name, sourceVersion ?? version));
  }
  return out;
}

/** An Alpine `APKINDEX`. A subpackage always has its origin's version. */
export function readApkIndex(text: string): Binary[] {
  const out: Binary[] = [];
  for (const stanza of text.split("\n\n")) {
    if (stanza.trim() === "") continue;
    const [name = "", version = "", origin = ""] = fieldsOf(stanza, ":", ["P", "V", "o"]);
    out.push(binary(name, version, origin === "" ? name : origin, version));
  }
  return out;
}

// ---- the rules ----

export const EXCLUSIONS = ["same_name", "several_sources", "other_version", "kernel"] as const;
export type Exclusion = (typeof EXCLUSIONS)[number];

export interface ReleaseNames {
  names: Map<string, string>;
  excluded: Record<Exclusion, number>;
}

/**
 * The names of one release worth a row. A binary is left out when it has its source's name, when the release builds it
 * from more than one source, when its version is not its source's (the advisory's version would not compare), and when
 * its source is a kernel, which the feed identifies apart from packages.
 */
export function namesOf(binaries: Iterable<Binary>): ReleaseNames {
  const by = new Map<string, { sources: Set<string>; otherVersion: boolean }>();
  for (const b of binaries) {
    const row = by.get(b.name) ?? { sources: new Set<string>(), otherVersion: false };
    row.sources.add(b.source);
    // A rebuild of one binary without a new source upload adds "+bN".
    if (b.version.replace(/\+b\d+$/, "") !== b.sourceVersion) row.otherVersion = true;
    by.set(b.name, row);
  }
  const names = new Map<string, string>();
  const excluded: ReleaseNames["excluded"] = { same_name: 0, several_sources: 0, other_version: 0, kernel: 0 };
  for (const [name, { sources, otherVersion }] of by) {
    const [source = name] = sources;
    if (sources.size > 1) excluded.several_sources++;
    else if (source === name) excluded.same_name++;
    else if (source === "linux" || source.startsWith("linux-")) excluded.kernel++;
    else if (otherVersion) excluded.other_version++;
    else names.set(name, source);
  }
  return { names, excluded };
}

// ---- the table ----

export interface IndexRecord {
  release: string;
  url: string;
  sha256: string;
}

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The table's text. Releases that build the same binaries from a source share its line. */
export function renderTable(
  releases: ReadonlyMap<string, ReadonlyMap<string, string>>,
  indexes: readonly IndexRecord[],
  date: string,
): string {
  const lines = new Map<string, string[]>();
  for (const [release, names] of releases) {
    const bySource = new Map<string, string[]>();
    for (const [name, source] of names) bySource.set(source, [...(bySource.get(source) ?? []), name]);
    for (const [source, binaries] of bySource) {
      const row = `${source}\t${binaries.sort(byteOrder).join(" ")}`;
      lines.set(row, [...(lines.get(row) ?? []), release]);
    }
  }
  const head = [
    `# Generated by tools/os-source-names.ts on ${date}. Do not edit.`,
    ...indexes.map((i) => `# index ${i.release} ${i.url} ${i.sha256}`),
    ...[...releases].map(([release, names]) => `# release ${release} ${names.size}`),
  ];
  const rows = [...lines].sort(([a], [b]) => byteOrder(a, b)).map(([row, of]) => `${of.sort(byteOrder)}\t${row}`);
  return `${[...head, ...rows].join("\n")}\n`;
}

// ---- signatures ----

/** The text of an `InRelease` file, as gpgv wrote it after checking a signature by a key of `keyring`. */
export function signedRelease(file: Buffer, keyring: string, url: string): string {
  if (!existsSync(keyring)) refuse(`${keyring} does not exist: install the distro's archive keyring or name one`);
  const dir = makeTempDir("warden-source-names-");
  try {
    writeFileSync(join(dir, "in"), file);
    const args = ["--status-fd", "1", "--keyring", resolve(keyring), "--output", join(dir, "out"), join(dir, "in")];
    const r = spawnSync("gpgv", args, { encoding: "utf8" });
    if (r.error !== undefined) refuse(`gpgv did not run (${r.error.message})`);
    const words = r.stdout.split("\n").map((l) => l.split(" ")[1]);
    // A file signed by several keys passes on one good signature; gpgv's exit code also counts the keys it lacks.
    if (!words.includes("GOODSIG") || !words.includes("VALIDSIG") || words.includes("BADSIG")) {
      refuse(`${url} is not signed by a key in ${keyring}`);
    }
    return readFileSync(join(dir, "out"), "utf8");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The SHA-256 a signed release file states for one of its indexes. */
export function statedDigest(release: string, suite: string, path: string): string {
  const [name, codename] = fieldsOf(release, ":", ["Suite", "Codename"]);
  if (name !== suite && codename !== suite) refuse(`the release file is for ${codename}, not ${suite}`);
  const section = release.slice(release.indexOf("\nSHA256:"));
  for (const line of section.split("\n").slice(2)) {
    if (!line.startsWith(" ")) break;
    const [digest = "", , file] = line.trim().split(/\s+/);
    if (file === path && /^[0-9a-f]{64}$/.test(digest)) return digest;
  }
  return refuse(`the release file of ${suite} states no SHA-256 for ${path}`);
}

function tarEntries(tar: Buffer): Map<string, Buffer> {
  const out = new Map<string, Buffer>();
  const word = (from: number, to: number) => tar.toString("latin1", from, to).replace(/\0.*$/s, "").trim();
  for (let at = 0; at + 512 <= tar.length; ) {
    const name = word(at, at + 100);
    if (name === "") break;
    const size = Number.parseInt(word(at + 124, at + 136), 8);
    if (!Number.isSafeInteger(size) || size < 0) refuse("an Alpine index is not a tar archive");
    // Type "0" or NUL is a file. Others here are pax headers, which carry a longer modification time.
    if (tar[at + 156] === 0x30 || tar[at + 156] === 0) out.set(name, tar.subarray(at + 512, at + 512 + size));
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return out;
}

/** The `APKINDEX` text of an Alpine index: a gzip member holding the signature, then the signed bytes. */
export function signedApkIndex(file: Buffer, publicKey: string, url: string): string {
  if (file.length < 18 || file.readUInt16BE(0) !== 0x1f8b || file[3] !== 0) refuse(`${url} is not an Alpine index`);
  const { buffer, engine } = inflateRawSync(file.subarray(10), { info: true }) as unknown as {
    buffer: Buffer;
    engine: { bytesWritten: number };
  };
  const signed = file.subarray(10 + engine.bytesWritten + 8);
  const [entry] = tarEntries(buffer);
  const good =
    entry?.[0].startsWith(".SIGN.RSA.") === true && verify("RSA-SHA1", signed, publicKey, Buffer.from(entry[1]));
  if (!good) refuse(`${url} is not signed by Alpine's key`);
  return (tarEntries(gunzipSync(signed)).get("APKINDEX") ?? refuse(`${url} holds no APKINDEX`)).toString("utf8");
}

// ---- the build ----

export interface BuildOptions {
  releases?: readonly string[];
  keyrings: { debian: string; ubuntu: string };
  date: string;
  read: (url: string) => Promise<Buffer>;
}

export interface BuildReport {
  text: string;
  indexes: IndexRecord[];
  releases: Map<string, ReleaseNames>;
}

function suitesOf(release: string): { base: string; suite: string; components: readonly string[] }[] {
  const codename = CODENAMES[release] ?? refuse(`${release} has no codename in this tool`);
  if (release.startsWith("ubuntu-")) {
    return ["", "-updates", "-security"].map((pocket) => ({
      base: `${UBUNTU}/${codename}${pocket}`,
      suite: `${codename}${pocket}`,
      components: ["main", "universe"],
    }));
  }
  return [
    { base: `${DEBIAN}/${codename}`, suite: codename, components: ["main"] },
    { base: `${DEBIAN}/${codename}-updates`, suite: `${codename}-updates`, components: ["main"] },
    { base: `${DEBIAN_SECURITY}/${codename}-security`, suite: `${codename}-security`, components: ["main"] },
  ];
}

async function readDeb(release: string, o: BuildOptions, indexes: IndexRecord[]): Promise<Binary[]> {
  const keyring = release.startsWith("ubuntu-") ? o.keyrings.ubuntu : o.keyrings.debian;
  const out: Binary[][] = [];
  for (const { base, suite, components } of suitesOf(release)) {
    const signed = signedRelease(await o.read(`${base}/InRelease`), keyring, `${base}/InRelease`);
    for (const component of components) {
      const path = `${component}/binary-amd64/Packages.xz`;
      const sha256 = statedDigest(signed, suite, path);
      const url = `${base}/${path}`;
      const bytes = await o.read(url);
      if (sha256Of(bytes) !== sha256) refuse(`${url} is not the file its release file states`);
      indexes.push({ release, url, sha256 });
      const text = execFileSync("xz", ["-dc"], { input: bytes, maxBuffer: 512 * 1024 * 1024 }).toString("utf8");
      out.push(readPackages(text));
    }
  }
  return out.flat();
}

async function readApk(release: string, o: BuildOptions, indexes: IndexRecord[]): Promise<Binary[]> {
  const key = await o.read(ALPINE_KEY.url);
  if (sha256Of(key) !== ALPINE_KEY.sha256) refuse(`${ALPINE_KEY.url} is not the key this tool holds the digest of`);
  const out: Binary[] = [];
  for (const repository of ["main", "community"]) {
    const url = `${ALPINE}/v${release.slice("alpine-".length)}/${repository}/x86_64/APKINDEX.tar.gz`;
    const bytes = await o.read(url);
    out.push(...readApkIndex(signedApkIndex(bytes, key.toString("utf8"), url)));
    indexes.push({ release, url, sha256: sha256Of(bytes) });
  }
  return out;
}

export async function buildTable(o: BuildOptions): Promise<BuildReport> {
  const indexes: IndexRecord[] = [];
  const releases = new Map<string, ReleaseNames>();
  for (const release of o.releases ?? COVERED_DEB_APK) {
    releases.set(release, namesOf(await (release.startsWith("alpine-") ? readApk : readDeb)(release, o, indexes)));
  }
  const text = renderTable(new Map([...releases].map(([r, n]) => [r, n.names])), indexes, o.date);
  // The matcher's reader must accept what was written.
  for (const release of releases.keys()) parseSourceNames(text, release);
  return { text, indexes, releases };
}

/** The rows of data/README.md's two tables for this file. */
export function readmeRows(file: Buffer): string {
  const text = gunzipSync(file).toString("utf8");
  const head = text.split("\n").filter((l) => l.startsWith("#"));
  const rows = head.filter((l) => l.startsWith("# release ")).map((l) => l.split(" ").slice(2));
  return [
    `| written | ${/ on (\S+)\. /.exec(head[0] ?? "")?.[1] ?? "unknown"} |`,
    `| sha256 | \`${sha256Of(file)}\` |`,
    `| bytes | ${file.length} (${Buffer.byteLength(text)} decompressed) |`,
    `| indexes | ${head.filter((l) => l.startsWith("# index ")).length} |`,
    "",
    "| Release | Names |",
    "|---|---|",
    ...rows.map(([release, names]) => `| ${release} | ${names} |`),
  ].join("\n");
}

async function download(url: string): Promise<Buffer> {
  for (let attempt = 1; ; attempt++) {
    try {
      const res = await fetch(url, { headers: { "user-agent": "wardensec-os-source-names" } });
      if (!res.ok) refuse(`${url}: HTTP ${res.status}`);
      return Buffer.from(await res.arrayBuffer());
    } catch (e) {
      if (attempt === 3) throw e;
    }
  }
}

/** Downloads through a directory, so a run that stopped does not fetch again. Every file is checked on every read. */
function cachedIn(dir: string): BuildOptions["read"] {
  mkdirSync(dir, { recursive: true });
  return async (url) => {
    const path = join(dir, url.replace("https://", "").replaceAll("/", "_"));
    if (!existsSync(path)) writeFileSync(path, await download(url));
    return readFileSync(path);
  };
}

export async function main(argv: readonly string[]): Promise<number> {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      cache: { type: "string" },
      date: { type: "string", default: new Date().toISOString().slice(0, 10) },
      out: { type: "string", default: DEFAULT_OUT },
      "debian-keyring": { type: "string", default: "/usr/share/keyrings/debian-archive-keyring.gpg" },
      "ubuntu-keyring": { type: "string", default: "/usr/share/keyrings/ubuntu-archive-keyring.gpg" },
    },
  });
  const report = await buildTable({
    keyrings: { debian: values["debian-keyring"], ubuntu: values["ubuntu-keyring"] },
    date: values.date,
    read: values.cache === undefined ? download : cachedIn(values.cache),
  });
  const file = gzipSync(report.text, { level: 9 });
  const out = resolve(values.out);
  const tmp = join(dirname(out), `.${SOURCE_NAMES_FILE}.${process.pid}.tmp`);
  writeFileSync(tmp, file);
  renameSync(tmp, out);
  for (const [release, { names, excluded }] of report.releases) {
    process.stdout.write(
      `${release}: ${names.size} names; left out ${EXCLUSIONS.map((e) => `${e} ${excluded[e]}`).join(", ")}\n`,
    );
  }
  process.stdout.write(`\n${readmeRows(file)}\n`);
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (e: unknown) => {
      process.stderr.write(`os-source-names: ${e instanceof Error ? e.message : String(e)}\n`);
      process.exitCode = 1;
    },
  );
}

// Which source package a distro builds each binary package from. Debian, Ubuntu and Alpine publish advisories by source
// name ("openssl") and install packages by binary name ("libssl3"). The table is data/os-source-names.txt.gz
// (provenance in data/README.md, written by tools/os-source-names.ts).

import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { gunzipSync } from "node:zlib";
import { COVERED_DEB_APK } from "./distro-release.js";

export const SOURCE_NAMES_FILE = "os-source-names.txt.gz";
/** A bound on the table once decompressed, several times its size. */
const TABLE_MAX_BYTES = 64 * 1024 * 1024;

export class SourceNamesError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "SourceNamesError";
  }
}

/**
 * One release's binary names and their sources. A line of the table is `<release>,<release>\t<source>\t<binary> <binary>`
 * and `#` starts a comment, among them one `# release <release> <count>` for each release it holds.
 */
export function parseSourceNames(text: string, release: string): Map<string, string> {
  const names = new Map<string, string>();
  const head = `# release ${release} `;
  let stated: number | undefined;
  let at = 0;
  while (at < text.length) {
    const next = text.indexOf("\n", at);
    if (next === -1) throw new SourceNamesError("the table of source names is cut short");
    const line = text.slice(at, next);
    at = next + 1;
    if (line.startsWith("#")) {
      if (line.startsWith(head)) stated = Number(line.slice(head.length));
      continue;
    }
    const [releases, source, binaries, extra] = line.split("\t");
    if (!releases || !source || !binaries || extra !== undefined) {
      throw new SourceNamesError("the table of source names has a malformed line");
    }
    if (!releases.split(",").includes(release)) continue;
    for (const binary of binaries.split(" ")) names.set(binary, source);
  }
  if (stated === undefined || names.size === 0 || names.size !== stated) {
    throw new SourceNamesError(
      `the table of source names holds ${names.size} names for ${release} and states ${stated ?? "none"}`,
    );
  }
  return names;
}

/** Beside the compiled dist/vulns/match (tools/copy-assets.ts puts it in dist/data), then at the repository root. */
export function sourceNamesCandidates(moduleUrl: string = import.meta.url): string[] {
  return [`../../data/${SOURCE_NAMES_FILE}`, `../../../data/${SOURCE_NAMES_FILE}`].map((p) =>
    fileURLToPath(new URL(p, moduleUrl)),
  );
}

/** Reads one release's names. A table that is missing or does not read throws: without it every match would be missed. */
export function loadSourceNames(
  release: string,
  candidates: readonly string[] = sourceNamesCandidates(),
): Map<string, string> {
  const path = candidates.find((p) => existsSync(p));
  if (path === undefined) {
    throw new SourceNamesError(`the table of source names is missing: looked for ${candidates.join(" and ")}`);
  }
  let text: string;
  try {
    text = gunzipSync(readFileSync(path), { maxOutputLength: TABLE_MAX_BYTES }).toString("utf8");
  } catch {
    throw new SourceNamesError(`the table of source names at ${path} could not be read`);
  }
  return parseSourceNames(text, release);
}

const COVERED: ReadonlySet<string> = new Set(COVERED_DEB_APK);
// One release at a time, on first use: an estate runs a few of them, and the whole table is many times larger.
const loaded = new Map<string, ReadonlyMap<string, string>>();

/** The source package `release` builds this binary from, or the name itself where the table has none. */
export function feedNameOf(release: string, name: string): string {
  if (!COVERED.has(release)) return name;
  let names = loaded.get(release);
  if (names === undefined) {
    names = loadSourceNames(release);
    loaded.set(release, names);
  }
  return names.get(name) ?? name;
}

// Package identities.

export const ECOSYSTEMS = [
  "deb",
  "rpm",
  "apk",
  "windows",
  "npm",
  "pypi",
  "maven",
  "golang",
  "cargo",
  "gem",
  "composer",
  "nuget",
] as const;
export type Ecosystem = (typeof ECOSYSTEMS)[number];

// The instance's own package managers, and programs registered with Windows: the only lists SSM's AWS:Application holds
// completely.
export const OS_ECOSYSTEMS: ReadonlySet<Ecosystem> = new Set<Ecosystem>(["deb", "rpm", "apk", "windows"]);
export type OsEcosystem = "deb" | "rpm" | "apk" | "windows";

export function isEcosystem(value: unknown): value is Ecosystem {
  return typeof value === "string" && (ECOSYSTEMS as readonly string[]).includes(value);
}

export function isOsEcosystem(e: Ecosystem): e is OsEcosystem {
  return OS_ECOSYSTEMS.has(e);
}

// Ecosystems whose registries treat names case-insensitively.
export const CASE_FOLDED: readonly Ecosystem[] = ["deb", "apk", "npm", "pypi", "cargo", "composer", "nuget"];
const FOLDED = new Set<Ecosystem>(CASE_FOLDED);

// Name and version caps.
export const PURL_NAME_MAX = 256;
export const PURL_VERSION_MAX = 128;
const OPTIONAL_MAX = 512;

// controls, DEL and the range: a name carrying one is refused, so no separator can be forged into a key.
function hasControl(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return true;
  }
  return false;
}

function asciiLower(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    out += c >= 0x41 && c <= 0x5a ? String.fromCharCode(c + 0x20) : s[i];
  }
  return out;
}

// PEP 503: runs of "-", "_" and "." become one "-", then lower case (ASCII only: PyPI names are ASCII by PEP 508, and a
// fixed ASCII rule cannot fold a confusable onto a real name).
function pep503(s: string): string {
  let out = "";
  let inRun = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i] as string;
    if (ch === "-" || ch === "_" || ch === ".") {
      if (!inRun) out += "-";
      inRun = true;
    } else {
      out += ch;
      inRun = false;
    }
  }
  return asciiLower(out);
}

function boundedText(s: unknown, max: number): s is string {
  return typeof s === "string" && s.length > 0 && s.length <= max && !hasControl(s);
}

// The normalised name, or null when the name is empty, over the cap or carries a control character.
export function normaliseName(ecosystem: Ecosystem, raw: string): string | null {
  if (!boundedText(raw, PURL_NAME_MAX)) return null;
  if (ecosystem === "pypi") return pep503(raw);
  return FOLDED.has(ecosystem) ? asciiLower(raw) : raw;
}

const DISTRO_PART_MAX = 24;

function distroPart(s: string): string | undefined {
  if (s.length === 0 || s.length > DISTRO_PART_MAX) return undefined;
  const lower = asciiLower(s);
  for (let i = 0; i < lower.length; i++) {
    const c = lower.charCodeAt(i);
    const ok = (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) || c === 0x2e || c === 0x5f;
    if (!ok) return undefined;
  }
  return lower;
}

// "ubuntu-24.04", "amzn-2023": the os-release ID and VERSION_ID joined, when both are in [a-z0-9._] and short.
export function distroToken(id: string, versionId: string): string | undefined {
  const a = distroPart(id);
  const b = distroPart(versionId);
  return a === undefined || b === undefined ? undefined : `${a}-${b}`;
}

function isDistroToken(s: string): boolean {
  const dash = s.indexOf("-");
  if (dash <= 0) return false;
  return distroToken(s.slice(0, dash), s.slice(dash + 1)) === s;
}

export interface PurlInput {
  ecosystem: Ecosystem;
  distro?: string | undefined;
  name: string;
  version: string;
  repository_url?: string | undefined;
  file_owner?: string | undefined;
}

export interface PurlIdentity {
  readonly ecosystem: Ecosystem;
  readonly distro?: string;
  // Normalised, still untrusted: carried as a handle and a keyed hash, never shown or logged as text.
  readonly name: string;
  // As read, untrusted; the comparators parse it.
  readonly version: string;
  readonly repository_url?: string;
  readonly file_owner?: string;
}

export function purlIdentity(input: PurlInput): PurlIdentity | null {
  if (!isEcosystem(input.ecosystem)) return null;
  const name = normaliseName(input.ecosystem, input.name);
  if (name === null) return null;
  if (!boundedText(input.version, PURL_VERSION_MAX)) return null;
  if (input.distro !== undefined && !isDistroToken(input.distro)) return null;
  if (input.repository_url !== undefined && !boundedText(input.repository_url, OPTIONAL_MAX)) return null;
  if (input.file_owner !== undefined && normaliseName("deb", input.file_owner) === null) return null;
  return {
    ecosystem: input.ecosystem,
    ...(input.distro === undefined ? {} : { distro: input.distro }),
    name,
    version: input.version,
    ...(input.repository_url === undefined ? {} : { repository_url: input.repository_url }),
    ...(input.file_owner === undefined ? {} : { file_owner: input.file_owner }),
  };
}

// The byte-equality key of a package without its version: ecosystem, distro and normalised name joined by U+0000, which
// no accepted name or token can contain.
export function nameKey(p: Pick<PurlIdentity, "ecosystem" | "distro" | "name">): string {
  return `${p.ecosystem}\u0000${p.distro ?? ""}\u0000${p.name}`;
}

// The byte-equality key of one installed package.
export function purlKey(p: PurlIdentity): string {
  return `${nameKey(p)}\u0000${p.version}`;
}

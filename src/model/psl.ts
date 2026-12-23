import { existsSync, readFileSync } from "node:fs";
import { domainToASCII, fileURLToPath } from "node:url";

// The pinned Public Suffix List (data/public-suffix-list.dat; provenance in data/README.md, checked by
// tools/check-psl.ts).

export const PSL_FILE = "public-suffix-list.dat";
// Lambda bundles ship the list beside index.js and name it here (src/install/contract.ts RESPONDER_ENV).
export const PSL_PATH_ENV = "WARDEN_PSL_PATH";

// A list without all four markers was cut short: the private section, where cloudfront.net and the Cognito and ELB
// suffixes live, comes last.
export const PSL_SECTION_MARKERS = [
  "// ===BEGIN ICANN DOMAINS===",
  "// ===END ICANN DOMAINS===",
  "// ===BEGIN PRIVATE DOMAINS===",
  "// ===END PRIVATE DOMAINS===",
] as const;

export class PublicSuffixListError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PublicSuffixListError";
  }
}

export interface PublicSuffixList {
  readonly version: string;
  readonly commit: string;
  readonly rules: number;
  // The public suffix of a host name (case and one trailing dot ignored, IDN labels compared in their xn-- form); null
  // when the name has an empty label or does not convert to ASCII.
  publicSuffix(host: string): string | null;
  isPublicSuffix(host: string): boolean;
  // The public suffix plus one label: null for a public suffix itself and for a name publicSuffix() refuses.
  registrableDomain(host: string): string | null;
  // The public suffix when an explicit rule of the list prevails, null when only the default rule "*" applies (so
  // `prod.internal` has none) or the name is refused: what "ends in a real public suffix" means for name forms.
  listedSuffix(host: string): string | null;
}

const ASCII_NAME = /^[a-z0-9.-]+$/;

function labelsOf(host: string): string[] | null {
  const trimmed = host.trim().toLowerCase().replace(/\.$/, "");
  if (trimmed === "") return null;
  const ascii = ASCII_NAME.test(trimmed) ? trimmed : domainToASCII(trimmed);
  if (ascii === "") return null;
  const labels = ascii.split(".");
  return labels.some((l) => l === "") ? null : labels;
}

function asciiRule(rule: string, whole: string): string {
  if (ASCII_NAME.test(rule)) return rule;
  const out: string[] = [];
  for (const label of rule.split(".")) {
    const ascii = domainToASCII(label);
    if (ascii === "") {
      throw new PublicSuffixListError(`the Public Suffix List rule ${JSON.stringify(whole)} does not convert to ASCII`);
    }
    out.push(ascii);
  }
  return out.join(".");
}

class ParsedList implements PublicSuffixList {
  constructor(
    readonly version: string,
    readonly commit: string,
    readonly rules: number,
    private readonly exact: ReadonlySet<string>,
    private readonly wildcard: ReadonlySet<string>,
    private readonly exception: ReadonlySet<string>,
  ) {}

  // The number of labels in the prevailing rule (publicsuffix.org/list "Algorithm"): an exception rule prevails and
  // loses its leftmost label; otherwise the longest match; otherwise the default rule "*".
  private suffixLength(labels: readonly string[]): number {
    return this.prevailing(labels).length;
  }

  private prevailing(labels: readonly string[]): { length: number; listed: boolean } {
    const n = labels.length;
    let best = 1;
    let listed = false;
    for (let i = 0; i < n; i++) {
      const suffix = labels.slice(i).join(".");
      if (this.exception.has(suffix)) return { length: n - i - 1, listed: true };
      if (this.exact.has(suffix)) {
        best = Math.max(best, n - i);
        listed = true;
      }
      if (i > 0 && this.wildcard.has(suffix)) {
        best = Math.max(best, n - i + 1);
        listed = true;
      }
    }
    return { length: best, listed };
  }

  listedSuffix(host: string): string | null {
    const labels = labelsOf(host);
    if (labels === null) return null;
    const { length, listed } = this.prevailing(labels);
    return listed ? labels.slice(labels.length - length).join(".") : null;
  }

  publicSuffix(host: string): string | null {
    const labels = labelsOf(host);
    if (labels === null) return null;
    return labels.slice(labels.length - this.suffixLength(labels)).join(".");
  }

  isPublicSuffix(host: string): boolean {
    const labels = labelsOf(host);
    return labels !== null && this.suffixLength(labels) >= labels.length;
  }

  registrableDomain(host: string): string | null {
    const labels = labelsOf(host);
    if (labels === null) return null;
    const length = this.suffixLength(labels);
    return labels.length > length ? labels.slice(labels.length - length - 1).join(".") : null;
  }
}

export function parsePsl(text: string): PublicSuffixList {
  const version = /^\/\/ VERSION: (\S+)\s*$/m.exec(text)?.[1];
  const commit = /^\/\/ COMMIT: ([0-9a-f]{40})\s*$/m.exec(text)?.[1];
  if (version === undefined || commit === undefined) {
    throw new PublicSuffixListError(
      "the Public Suffix List has no VERSION and COMMIT lines, so it is not the file publicsuffix.org publishes",
    );
  }
  for (const marker of PSL_SECTION_MARKERS) {
    if (!text.includes(marker)) {
      throw new PublicSuffixListError(`the Public Suffix List is incomplete: the line ${marker} is missing`);
    }
  }
  const exact = new Set<string>();
  const wildcard = new Set<string>();
  const exception = new Set<string>();
  let rules = 0;
  for (const line of text.split("\n")) {
    const token = (line.trim().split(/\s+/)[0] ?? "").toLowerCase();
    if (token === "" || token.startsWith("//")) continue;
    if (token.startsWith("!")) exception.add(asciiRule(token.slice(1), token));
    else if (token.startsWith("*.")) wildcard.add(asciiRule(token.slice(2), token));
    else if (token.includes("*") || token.includes("!")) {
      throw new PublicSuffixListError(
        `the Public Suffix List rule ${JSON.stringify(token)} is not a rule this reader knows`,
      );
    } else exact.add(asciiRule(token, token));
    rules++;
  }
  if (exact.size === 0) throw new PublicSuffixListError("the Public Suffix List has no rules");
  return new ParsedList(version, commit, rules, exact, wildcard, exception);
}

export interface PslLocation {
  env?: Readonly<Record<string, string | undefined>>;
  // The module the dist and src layouts resolve from; tests point it at a copied tree.
  moduleUrl?: string;
}

// Where the list is looked for: WARDEN_PSL_PATH alone when set (a Lambda bundle); otherwise dist/data beside the
// compiled dist/model (tools/copy-assets.ts puts it there), then data/ at the repository root (tsx, vitest), then
// setup/ beside the setup entry point, where the setup image carries it (Dockerfile).
export function pslCandidates(opts: PslLocation = {}): string[] {
  const env = opts.env ?? process.env;
  const named = env[PSL_PATH_ENV];
  if (named !== undefined && named !== "") return [named];
  const base = opts.moduleUrl ?? import.meta.url;
  return [
    fileURLToPath(new URL(`../data/${PSL_FILE}`, base)),
    fileURLToPath(new URL(`../../data/${PSL_FILE}`, base)),
    fileURLToPath(new URL(`../setup/${PSL_FILE}`, base)),
  ];
}

// The setup image runs under Node's permission model, which answers a path outside --allow-fs-read with
// ERR_ACCESS_DENIED instead of "no": a candidate that cannot be looked at is a candidate that is not there.
function isThere(path: string): boolean {
  try {
    return existsSync(path);
  } catch {
    return false;
  }
}

const loaded = new Map<string, PublicSuffixList>();

export function loadPinnedPsl(opts: PslLocation = {}): PublicSuffixList {
  const env = opts.env ?? process.env;
  const candidates = pslCandidates(opts);
  const path = candidates.find(isThere);
  if (path === undefined) {
    const named = env[PSL_PATH_ENV];
    throw new PublicSuffixListError(
      named !== undefined && named !== ""
        ? `${PSL_PATH_ENV} names ${named}, which does not exist: the Public Suffix List must ship beside the code`
        : `the pinned Public Suffix List is missing: looked for ${candidates.join(" and ")}`,
    );
  }
  const cached = loaded.get(path);
  if (cached !== undefined) return cached;
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (e) {
    throw new PublicSuffixListError(
      `the pinned Public Suffix List at ${path} could not be read (${e instanceof Error ? e.name : "error"})`,
    );
  }
  let list: PublicSuffixList;
  try {
    list = parsePsl(text);
  } catch (e) {
    throw new PublicSuffixListError(`${path}: ${e instanceof Error ? e.message : String(e)}`);
  }
  loaded.set(path, list);
  return list;
}

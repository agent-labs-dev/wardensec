// The fixed version a fix template names.

import { type Ecosystem, isEcosystem } from "./purl.js";
import { versionsFor } from "./versions/index.js";

export const FIX_MIN_AGE_MS = 72 * 60 * 60_000;

export interface FixRange {
  readonly introduced: string;
  readonly fixed?: string;
  readonly last_affected?: string;
}

/** One advisory's claim about the package: where it is affected, who named the fix and when the registry published it. */
export interface FixAdvisory {
  readonly id: string;
  readonly ranges: readonly FixRange[];
  readonly fixed_sources: readonly string[];
  readonly fixed_published?: string;
}

export interface FixInput {
  readonly ecosystem: Ecosystem;
  readonly installed?: string;
  readonly advisories: readonly FixAdvisory[];
  readonly now_ms: number;
}

export type FixAge = "settled" | "young" | "unknown";
export type Corroboration = "two_sources" | "single_source";

export interface FixPick {
  readonly found: true;
  /** The comparator's re-printing; the only version a template may carry. */
  readonly version: string;
  readonly sources: readonly string[];
  readonly corroboration: Corroboration;
  readonly age: FixAge;
  /** Whole hours since the registry published it, when it did and the time is not in the future. */
  readonly age_hours?: number;
  readonly words: string;
}
export interface NoFix {
  readonly found: false;
  readonly words: string;
}

const SOURCE_RE = /^[a-z][a-z0-9_]{1,23}$/;

// A mirror counts with its origin: GitHub's advisory database is OSV's record, the vulnerability-enrichment feed is the
// NVD's.
const ORIGIN: Readonly<Record<string, string>> = { ghsa: "osv", vulnrichment: "nvd" };

function originOf(source: string): string {
  return ORIGIN[source] ?? source;
}

/** Whether the sources hold two that do not share an origin. */
export function independentSources(sources: readonly string[]): boolean {
  return new Set(sources.filter((s) => SOURCE_RE.test(s)).map(originOf)).size >= 2;
}

function agoWords(hours: number): string {
  if (hours < 1) return "less than an hour ago";
  if (hours < 48) return `${hours} hour${hours === 1 ? "" : "s"} ago`;
  const days = Math.floor(hours / 24);
  return `${days} days ago`;
}

interface Candidate {
  version: string;
  sources: Set<string>;
  published_ms: number | null;
}

function parseMs(s: string | undefined): number | null {
  if (s === undefined) return null;
  const t = Date.parse(s);
  return Number.isFinite(t) ? t : null;
}

/** Whether an advisory affects `v`. A comparison the comparator cannot make counts as affected: no proof, no fix. */
function affects(ecosystem: Ecosystem, a: FixAdvisory, v: string): boolean {
  const cmp = versionsFor(ecosystem).compare;
  for (const r of a.ranges) {
    const above = r.introduced === "0" ? 1 : cmp(v, r.introduced);
    if (above === "unknown") return true;
    if (above < 0) continue;
    if (r.fixed !== undefined) {
      const c = cmp(v, r.fixed);
      if (c === "unknown" || c < 0) return true;
    } else if (r.last_affected !== undefined) {
      const c = cmp(v, r.last_affected);
      if (c === "unknown" || c <= 0) return true;
    } else {
      return true;
    }
  }
  return false;
}

/** The lowest fixed version affected by nothing else, with its words; or no fix. */
export function pickFixVersion(input: FixInput): FixPick | NoFix {
  if (!isEcosystem(input.ecosystem)) return { found: false, words: "No fixed version is known" };
  const vs = versionsFor(input.ecosystem);
  const byVersion = new Map<string, Candidate>();
  for (const a of input.advisories) {
    const published = parseMs(a.fixed_published);
    for (const r of a.ranges) {
      if (r.fixed === undefined) continue;
      const v = vs.canonical(r.fixed);
      if (v === null) continue;
      const c = byVersion.get(v) ?? { version: v, sources: new Set<string>(), published_ms: null };
      for (const s of a.fixed_sources) if (SOURCE_RE.test(s)) c.sources.add(s);
      // The latest of the publish times named: the version is as old as the youngest claim that dates it.
      if (published !== null) c.published_ms = Math.max(c.published_ms ?? published, published);
      byVersion.set(v, c);
    }
  }
  const installed = input.installed === undefined ? null : vs.canonical(input.installed);
  const usable: Candidate[] = [];
  for (const c of byVersion.values()) {
    if (input.advisories.some((a) => affects(input.ecosystem, a, c.version))) continue;
    if (installed !== null) {
      const above = vs.compare(c.version, installed);
      if (above !== "unknown" && above <= 0) continue;
    }
    usable.push(c);
  }
  // Candidates whose order against another cannot be proven are dropped by the sort's "unknown" being no order.
  usable.sort((a, b) => {
    const c = vs.compare(a.version, b.version);
    return c === "unknown" ? (a.version < b.version ? -1 : 1) : c;
  });
  if (usable.length === 0) return { found: false, words: "No fixed version is known" };

  const ageOf = (c: Candidate): { age: FixAge; hours?: number } => {
    if (c.published_ms === null || c.published_ms > input.now_ms) return { age: "unknown" };
    const ms = input.now_ms - c.published_ms;
    return { age: ms >= FIX_MIN_AGE_MS ? "settled" : "young", hours: Math.floor(ms / 3_600_000) };
  };
  const chosen = usable.find((c) => ageOf(c).age === "settled") ?? (usable[0] as Candidate);
  const { age, hours } = ageOf(chosen);
  const sources = [...chosen.sources].sort();
  const corroboration: Corroboration = independentSources(sources) ? "two_sources" : "single_source";

  let words = `Fixed in ${chosen.version}`;
  if (age === "young") words += `, released ${agoWords(hours ?? 0)}`;
  const notes: string[] = [];
  if (age === "unknown") notes.push("fix age unknown");
  if (corroboration === "single_source") notes.push(`single source: ${sources[0] ?? "unnamed"}`);
  if (notes.length > 0) words += `; ${notes.join("; ")}`;
  return {
    found: true,
    version: chosen.version,
    sources,
    corroboration,
    age,
    ...(hours === undefined ? {} : { age_hours: hours }),
    words,
  };
}

/**
 * What a card says about versions of a malicious package: never a known-good or latest version, only what the named
 * source does not list. null when the source is not a plain source id.
 */
export function maliciousVersionWords(source: string): string | null {
  return SOURCE_RE.test(source) ? `versions not listed as malicious by ${source}` : null;
}

// Feed records and OSV range semantics.

import type { Advisory, Affect } from "../../advisories/format.js";
import type { Comparison } from "../versions/common.js";
import type { UnknownReason } from "./confidence.js";

/** Where a record came from: the feed file's sha256 and the record's index in it. */
export interface Citation {
  file_sha256: string;
  index: number;
}

/** One feed record as the store's view holds it, with its citation. */
export interface FeedRecord {
  identity: string;
  advisory: Advisory;
  cite: Citation;
}

/** A comparator over strings: the canonical re-printing, the comparison, and when a version is too coarse for a bound. */
export interface Order {
  canonical(s: string): string | null;
  compare(a: string, b: string): Comparison;
  coarse?(installed: string, bound: string): boolean;
}

export type Verdict =
  | { verdict: "affected"; fixed?: string }
  | { verdict: "unaffected" }
  | { verdict: "unknown"; reason: UnknownReason };

const NOT_UNDERSTOOD: Verdict = { verdict: "unknown", reason: "version_not_understood" };

/** One affect against one installed version. */
export function evaluate(order: Order, version: string, affect: Affect): Verdict {
  if (order.canonical(version) === null) return NOT_UNDERSTOOD;
  let unknown: Verdict | null = null;
  const note = (bound: string) => {
    unknown ??= {
      verdict: "unknown",
      reason: order.coarse?.(version, bound) === true ? "version_too_coarse" : "version_not_understood",
    };
  };
  for (const listed of affect.versions ?? []) {
    const c = order.compare(version, listed);
    if (c === 0) return { verdict: "affected" };
    if (c === "unknown" && order.canonical(listed) !== null) note(listed);
  }
  for (const r of affect.ranges) {
    if (r.introduced !== "0") {
      const lo = order.compare(version, r.introduced);
      if (lo === "unknown") {
        note(r.introduced);
        continue;
      }
      if (lo < 0) continue;
    }
    let out = false;
    let open: string | null = null;
    const upper: [string | undefined, (c: -1 | 0 | 1) => boolean][] = [
      [r.fixed, (c) => c < 0],
      [r.last_affected, (c) => c <= 0],
      [r.limit, (c) => c < 0],
    ];
    for (const [bound, inside] of upper) {
      if (bound === undefined) continue;
      const c = order.compare(version, bound);
      if (c === "unknown") open ??= bound;
      else if (!inside(c)) out = true;
    }
    // One bound that rules the version out decides, even when another bound could not be compared.
    if (out) continue;
    if (open !== null) {
      note(open);
      continue;
    }
    const fixed = r.fixed === undefined ? null : order.canonical(r.fixed);
    return fixed === null ? { verdict: "affected" } : { verdict: "affected", fixed };
  }
  if (unknown !== null) return unknown;
  // A distro's "pending" with no range yet names every version.
  if (affect.ranges.length === 0 && (affect.versions ?? []).length === 0 && affect.distro_status === "pending") {
    return { verdict: "affected" };
  }
  return { verdict: "unaffected" };
}

/** Every affect of a record: the first affected decides; otherwise any unknown; otherwise unaffected. */
export function evaluateAll(order: Order, version: string, affects: readonly Affect[]): Verdict {
  let unknown: Verdict | null = null;
  for (const a of affects) {
    const v = evaluate(order, version, a);
    if (v.verdict === "affected") return v;
    if (v.verdict === "unknown") unknown ??= v;
  }
  return unknown ?? { verdict: "unaffected" };
}

// ---------------------------------------------------------------------------------------------- identity keys

// purl types whose names fold to ASCII lower case (src/vulns/purl.ts CASE_FOLDED): the same fixed rule on both sides.
const FOLDED_TYPES = new Set(["deb", "apk", "npm", "pypi", "cargo", "composer", "nuget"]);

/** ASCII lower case, except the two digits of a percent escape: the feed writes them in upper case ("%2B"). */
function foldName(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 0x25) {
      out += s.slice(i, i + 3);
      i += 2;
      continue;
    }
    out += c >= 0x41 && c <= 0x5a ? String.fromCharCode(c + 0x20) : (s[i] as string);
  }
  return out;
}

/** The byte-equality key of a feed identity: a case-folded purl type's name part in lower case, else as written. */
export function matchKey(identity: string): string {
  const head = "purl:pkg:";
  if (!identity.startsWith(head)) return identity;
  const slash = identity.indexOf("/", head.length);
  if (slash === -1 || !FOLDED_TYPES.has(identity.slice(head.length, slash))) return identity;
  const q = identity.indexOf("?", slash);
  const name = q === -1 ? identity.slice(slash) : identity.slice(slash, q);
  return `${identity.slice(0, slash)}${foldName(name)}${q === -1 ? "" : identity.slice(q)}`;
}

const MATCHED_KINDS: ReadonlySet<Advisory["kind"]> = new Set(["vuln", "malicious"]);

function byteCmp(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/** The run's feed records by identity key, withdrawn and non-matching kinds left out, in a fixed order. */
export class FeedIndex {
  readonly #by = new Map<string, FeedRecord[]>();
  readonly #ids = new Map<string, ReadonlySet<string>>();

  constructor(records: Iterable<FeedRecord>) {
    for (const r of records) {
      if (r.advisory.withdrawn !== undefined || !MATCHED_KINDS.has(r.advisory.kind)) continue;
      const k = matchKey(r.identity);
      const list = this.#by.get(k);
      if (list === undefined) this.#by.set(k, [r]);
      else list.push(r);
    }
    for (const [k, list] of this.#by) {
      list.sort(
        (a, b) =>
          byteCmp(a.advisory.id, b.advisory.id) ||
          byteCmp(a.cite.file_sha256, b.cite.file_sha256) ||
          a.cite.index - b.cite.index,
      );
      // One record per advisory id under one key: the first in that order.
      this.#by.set(
        k,
        list.filter((r, i) => i === 0 || (list[i - 1] as FeedRecord).advisory.id !== r.advisory.id),
      );
    }
  }

  records(identity: string): readonly FeedRecord[] {
    return this.#by.get(matchKey(identity)) ?? [];
  }

  /** Whether `identity` holds a record for the same flaw as `a`: the same id, or one joined to it by a trusted alias. */
  publishes(identity: string, a: Advisory): boolean {
    const k = matchKey(identity);
    let ids = this.#ids.get(k);
    if (ids === undefined) {
      const s = new Set<string>();
      for (const r of this.#by.get(k) ?? []) {
        if (r.advisory.kind !== "vuln") continue;
        s.add(r.advisory.id);
        for (const x of r.advisory.aliases) s.add(x.id);
      }
      ids = s;
      this.#ids.set(k, ids);
    }
    if (ids.has(a.id)) return true;
    return a.aliases.some((x) => ids.has(x.id));
  }
}

export function indexFeed(records: Iterable<FeedRecord>): FeedIndex {
  return new FeedIndex(records);
}

import type { KeyedHash } from "../model/index.js";
import { type ArnBucket, type GlobRegistries, type PatternEntry, parseArn } from "../normalise/globs.js";

// Glob resolution in the graph step. The matcher is iterative, O(n·m) in its two inputs, never builds a regular
// expression from estate text, reads at most GLOB_INPUT_MAX characters of either input, and counts its character
// comparisons against the run's glob_ops budget.

export const GLOB_INPUT_MAX = 2048;
export const GLOB_PATTERN_MAX = 512;
export const GLOB_WILDCARDS_MAX = 8;
// How many principals and policies a bounded resolution names (GLOB_BOUNDED).
export const GLOB_BOUNDED_TOP = 5;
// The most members one iam.glob_match record lists (its volatile.members).
export const GLOB_MEMBERS_MAX = 2000;

// An operation budget: what was spent and the most that may be.
export interface OpCounter {
  used: number;
  readonly limit: number;
  // Set when a match was refused for want of budget: whatever answer it fed into is not the whole answer.
  refused?: boolean;
}

export function opCounter(limit: number): OpCounter {
  return { used: 0, limit };
}

export type GlobMode =
  // A policy Resource element: `*` and `?` stay inside one colon-separated segment, except a `*` that ends its segment,
  // which may run past the colons (AWS's published Resource matching).
  | "resource"
  // StringLike and action names: `*` is any run of characters, `?` any one.
  | "plain";

export interface GlobOptions {
  mode?: GlobMode;
  // Action names match case-insensitively; resource ARNs case-sensitively (the default).
  caseInsensitive?: boolean;
  budget?: OpCounter;
}

// The most comparisons globMatch can make on these inputs; what it charges up front against a budget.
export function globCost(pattern: string, text: string): number {
  return pattern.length * (text.length + 1) + 1;
}

// true or false, or null when the answer was not computed: an input over GLOB_INPUT_MAX, or a budget the worst case
// would overrun.
export function globMatch(pattern: string, text: string, options: GlobOptions = {}): boolean | null {
  if (pattern.length > GLOB_INPUT_MAX || text.length > GLOB_INPUT_MAX) return null;
  const budget = options.budget;
  if (budget !== undefined && budget.used + globCost(pattern, text) > budget.limit) {
    budget.refused = true;
    return null;
  }
  const p = options.caseInsensitive === true ? asciiLower(pattern) : pattern;
  const t = options.caseInsensitive === true ? asciiLower(text) : text;
  const segmented = (options.mode ?? "resource") === "resource";
  const m = p.length;
  // crosses[k]: the `*` at k may match a colon (it ends its segment, or the pattern).
  const crosses = new Uint8Array(m);
  for (let k = 0; k < m; k++) crosses[k] = !segmented || k === m - 1 || p[k + 1] === ":" ? 1 : 0;
  let prev = new Uint8Array(m + 1);
  let next = new Uint8Array(m + 1);
  // Row 0: the empty text matches a prefix of stars.
  prev[0] = 1;
  for (let j = 1; j <= m; j++) prev[j] = prev[j - 1] === 1 && p[j - 1] === "*" ? 1 : 0;
  let ops = 1;
  let result: boolean | undefined;
  for (let i = 0; i < t.length; i++) {
    const c = t[i];
    next[0] = 0;
    let any = 0;
    for (let j = 1; j <= m; j++) {
      const pc = p[j - 1];
      let v = 0;
      if (pc === "*") {
        if (next[j - 1] === 1) v = 1;
        else if (prev[j] === 1 && (c !== ":" || crosses[j - 1] === 1)) v = 1;
      } else if (pc === "?") {
        v = prev[j - 1] === 1 && (c !== ":" || !segmented) ? 1 : 0;
      } else {
        v = prev[j - 1] === 1 && pc === c ? 1 : 0;
      }
      next[j] = v;
      any |= v;
    }
    ops += m;
    if (any === 0) {
      result = false;
      break;
    }
    const swap = prev;
    prev = next;
    next = swap;
  }
  if (budget !== undefined) budget.used += ops;
  return result ?? prev[m] === 1;
}

function asciiLower(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    out += code >= 65 && code <= 90 ? String.fromCharCode(code + 32) : s[i];
  }
  return out;
}

// ---- resolution ----

export type GlobIncomplete =
  // More than GLOB_WILDCARDS_MAX wildcards, or longer than GLOB_PATTERN_MAX: cut at once, evidence of inflation.
  | "complex"
  // The run's glob_ops budget ran out before this pattern was resolved.
  | "budget";

// One iam.glob_match record's worth (writes the evidence kind): a pattern's members in one service and account.
export interface GlobMatchRecord {
  pattern_h: string;
  partition: string;
  service: string;
  account: string;
  members: KeyedHash[];
  members_count: number;
  complete: boolean;
}

export interface PatternResolution {
  entry: string;
  complete: boolean;
  reason?: GlobIncomplete;
  // Every collected ARN (keyed) the pattern matches, across services and accounts; a lower bound when incomplete.
  members: ReadonlySet<KeyedHash>;
}

export interface GlobResolution {
  // Keyed by the normalised policy's entry ("wild:<h>"). Variable patterns are absent: the evaluator resolves them
  // per principal.
  readonly patterns: ReadonlyMap<string, PatternResolution>;
  readonly records: readonly GlobMatchRecord[];
  readonly ops: { used: number; limit: number };
  readonly exhausted: boolean;
  // When exhausted: the owners (records' keyed stable ids) whose patterns consumed the most, most first.
  readonly top: readonly { owner: KeyedHash; ops: number }[];
  readonly complex: number;
}

const empty: ReadonlySet<KeyedHash> = new Set();

// Resolves every non-variable pattern the registries hold. Cheapest first (shortest pattern, then entry), so one
// expensive pattern cannot starve the many ordinary ones; a pattern either resolves whole or is left incomplete.
export function resolveGlobs(registries: GlobRegistries, budget: OpCounter): GlobResolution {
  const patterns = new Map<string, PatternResolution>();
  const records: GlobMatchRecord[] = [];
  const spentBy = new Map<KeyedHash, number>();
  const memo = new Map<string, Set<KeyedHash>>();
  const buckets = registries.arns.list();
  let exhausted = false;
  let complex = 0;
  const work = registries.patterns
    .entries()
    .filter((e) => !e.variable)
    .sort((a, b) => a.raw.length - b.raw.length || (a.entry < b.entry ? -1 : a.entry > b.entry ? 1 : 0));
  for (const e of work) {
    if (e.raw.length > GLOB_PATTERN_MAX || e.wildcards > GLOB_WILDCARDS_MAX) {
      complex++;
      patterns.set(e.entry, { entry: e.entry, complete: false, reason: "complex", members: empty });
      continue;
    }
    if (exhausted) {
      patterns.set(e.entry, { entry: e.entry, complete: false, reason: "budget", members: empty });
      continue;
    }
    const before = budget.used;
    const resolved = resolveOne(e, buckets, budget, memo);
    charge(spentBy, e, budget.used - before);
    if (resolved === null) {
      exhausted = true;
      patterns.set(e.entry, { entry: e.entry, complete: false, reason: "budget", members: empty });
      continue;
    }
    const members = new Set<KeyedHash>();
    for (const r of resolved) {
      for (const h of r.members) members.add(h);
      records.push(r.record);
    }
    patterns.set(e.entry, { entry: e.entry, complete: true, members });
  }
  const top = exhausted
    ? [...spentBy.entries()]
        .sort(([a, x], [b, y]) => y - x || (a < b ? -1 : a > b ? 1 : 0))
        .slice(0, GLOB_BOUNDED_TOP)
        .map(([owner, ops]) => ({ owner, ops }))
    : [];
  return { patterns, records, ops: { used: budget.used, limit: budget.limit }, exhausted, top, complex };
}

function charge(spentBy: Map<KeyedHash, number>, e: PatternEntry, ops: number): void {
  if (ops <= 0) return;
  for (const o of e.owners) spentBy.set(o, (spentBy.get(o) ?? 0) + ops);
}

// The pattern against every bucket its partition, service and account segments admit. null when the budget ran out part
// way: nothing of a part-resolved pattern is kept.
function resolveOne(
  e: PatternEntry,
  buckets: readonly ArnBucket[],
  budget: OpCounter,
  memo: Map<string, Set<KeyedHash>>,
): { members: Set<KeyedHash>; record: GlobMatchRecord }[] | null {
  const parts = parseArn(e.raw);
  const out: { members: Set<KeyedHash>; record: GlobMatchRecord }[] = [];
  for (const b of buckets) {
    if (parts !== null) {
      const seg = [
        globMatch(parts.partition, b.partition, { mode: "plain", budget }),
        globMatch(parts.service, b.service, { mode: "plain", budget }),
        globMatch(parts.account, b.account, { mode: "plain", budget }),
      ];
      if (seg.includes(null)) return null;
      if (seg.includes(false)) continue;
    }
    const key = `${e.entry}\u0000${b.partition}\u0000${b.service}\u0000${b.account}`;
    let members = memo.get(key);
    if (members === undefined) {
      members = new Set();
      for (const [h, arn] of b.members) {
        const hit = globMatch(e.raw, arn, { mode: "resource", budget });
        if (hit === null) {
          // An ARN over the input cap was never registered; null here is the budget.
          return null;
        }
        if (hit) members.add(h);
      }
      memo.set(key, members);
    }
    if (members.size === 0) continue;
    const sorted = [...members].sort();
    out.push({
      members,
      record: {
        pattern_h: e.entry,
        partition: b.partition,
        service: b.service,
        account: b.account,
        members: sorted.slice(0, GLOB_MEMBERS_MAX),
        members_count: sorted.length,
        complete: sorted.length <= GLOB_MEMBERS_MAX,
      },
    });
  }
  return out;
}

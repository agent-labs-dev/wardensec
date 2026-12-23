import { z } from "zod";
import { loadPinnedPsl, type PublicSuffixList } from "../model/psl.js";
import { CONFUSABLE_PAIRS, RESERVED_PREFIXES } from "./confusables.generated.js";

// Name forms: one closed value per untrusted name field, computed while the raw string is in memory, so no model and no
// rule ever reads the name itself.
export const NameForm = z.enum([
  "plain",
  "confusable",
  "hidden_chars",
  "reserved_lookalike",
  "mimics_existing",
  "random_shaped",
  "url_like",
]);
export type NameForm = z.infer<typeof NameForm>;

export const NAME_FORM_PRECEDENCE: readonly NameForm[] = [
  "reserved_lookalike",
  "mimics_existing",
  "hidden_chars",
  "confusable",
  "url_like",
  "random_shaped",
  "plain",
];

// Image constants (3.24: no setting). Every comparison of two names counts one operation against the run budget.
export const NAMEFORM_OPS_PER_RUN = 2_000_000;
// Per existing name, the comparisons its insertion into the metric tree may take; per new name, the comparisons its
// search may take.
export const NAMEFORM_INSERT_COMPARISONS = 64;
export const NAMEFORM_QUERY_COMPARISONS = 2_048;
// The skeleton is cut here (the quarantine cap), and a raw value is cut to RAW_CAP code units before anything runs.
export const NAMEFORM_MAX_CHARS = 128;
const RAW_CAP = 1_024;

export const RANDOM_SHAPED_BITS = 3.8;
export const RANDOM_SHAPED_MIN_CHARS = 16;

// The same set quarantineString strips (untrusted.ts): controls, format characters (zero-width, bidi, tags, BOM), line
// and paragraph separators, interlinear annotation anchors.
const HIDDEN = /[\p{Cc}\p{Cf}\u2028\u2029\uFFF9-\uFFFB]/u;
const HIDDEN_ALL = /[\p{Cc}\p{Cf}\u2028\u2029\uFFF9-\uFFFB]/gu;

const CONFUSABLE: ReadonlyMap<string, string> = new Map(
  CONFUSABLE_PAIRS.map(([cp, target]) => [String.fromCodePoint(cp), target]),
);
// ASCII characters a reader confuses with each other (TR39 skeleton): folded before lower-casing so `I` and `l` meet.
const ASCII_FOLD: Readonly<Record<string, string>> = { I: "l", "1": "l", "|": "l", "0": "O" };

const cut = (s: string): string => (s.length > RAW_CAP ? s.slice(0, RAW_CAP) : s);

function points(s: string, max = NAMEFORM_MAX_CHARS): string[] {
  const out = Array.from(s);
  return out.length > max ? out.slice(0, max) : out;
}

// NFKC → hidden characters removed → homoglyphs to their ASCII target → ASCII look-alikes folded → lower case → `rn`
// read as `m`.
export function skeleton(raw: string): string {
  let out = "";
  for (const ch of points(cut(raw).normalize("NFKC").replace(HIDDEN_ALL, ""), RAW_CAP)) {
    const t = CONFUSABLE.get(ch) ?? ch;
    out += ASCII_FOLD[t] ?? t;
  }
  return points(out.toLowerCase().replaceAll("rn", "m")).join("");
}

// Edits allowed for a name of this many characters. The design says "≤ 2"; on short names two edits join unrelated
// words (`app-` and `aws-`), so the allowance grows with length and a short name must match its skeleton exactly.
export function editBudget(length: number): 0 | 1 | 2 {
  return length >= 10 ? 2 : length >= 6 ? 1 : 0;
}

export type CodePoints = Int32Array;

export function codePoints(s: string): CodePoints {
  const out = new Int32Array(s.length);
  let n = 0;
  for (const ch of s) out[n++] = ch.codePointAt(0) ?? 0;
  return out.subarray(0, n);
}

// Two reusable rows: a distance is computed often (every one an operation) and must not allocate.
let rowA = new Int32Array(NAMEFORM_MAX_CHARS + 2);
let rowB = new Int32Array(NAMEFORM_MAX_CHARS + 2);

// Levenshtein distance over code points when it is at most `k`, else `k + 1`. Banded, so its cost is O(len * k).
export function distanceWithin(x: CodePoints, y: CodePoints, k: number): number {
  const over = k + 1;
  if (Math.abs(x.length - y.length) > k) return over;
  if (x.length === 0 || y.length === 0) return Math.min(Math.max(x.length, y.length), over);
  if (rowA.length < y.length + 1) {
    rowA = new Int32Array(y.length + 1);
    rowB = new Int32Array(y.length + 1);
  }
  let prev = rowA;
  let cur = rowB;
  for (let j = 0; j <= y.length; j++) prev[j] = j <= k ? j : over;
  for (let i = 1; i <= x.length; i++) {
    const lo = Math.max(1, i - k);
    const hi = Math.min(y.length, i + k);
    const xi = x[i - 1];
    cur[0] = i <= k ? i : over;
    if (lo > 1) cur[lo - 1] = over;
    let rowMin = lo === 1 ? (cur[0] as number) : over;
    for (let j = lo; j <= hi; j++) {
      let v = (prev[j - 1] as number) + (xi === y[j - 1] ? 0 : 1);
      const del = j <= i - 1 + k ? (prev[j] as number) + 1 : over;
      const ins = (cur[j - 1] as number) + 1;
      if (del < v) v = del;
      if (ins < v) v = ins;
      if (v > over) v = over;
      cur[j] = v;
      if (v < rowMin) rowMin = v;
    }
    if (hi < y.length) cur[hi + 1] = over;
    if (rowMin > k) return over;
    const t = prev;
    prev = cur;
    cur = t;
  }
  return Math.min(prev[y.length] as number, over);
}

export function boundedDistance(a: string, b: string, k: number): number {
  return distanceWithin(codePoints(a), codePoints(b), k);
}

// Full distance for the metric tree's edge labels; skeletons are cut to NAMEFORM_MAX_CHARS, so this is bounded too.
const distance = (a: CodePoints, b: CodePoints): number => distanceWithin(a, b, NAMEFORM_MAX_CHARS);

type ScriptGroup = "latin" | "cyrillic" | "greek" | "armenian" | "cherokee" | "hebrew" | "arabic" | "cjk" | "other";
const SCRIPTS: readonly (readonly [ScriptGroup, RegExp])[] = [
  ["latin", /\p{Script=Latin}/u],
  ["cyrillic", /\p{Script=Cyrillic}/u],
  ["greek", /\p{Script=Greek}/u],
  ["armenian", /\p{Script=Armenian}/u],
  ["cherokee", /\p{Script=Cherokee}/u],
  ["hebrew", /\p{Script=Hebrew}/u],
  ["arabic", /\p{Script=Arabic}/u],
  ["cjk", /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Hangul}\p{Script=Bopomofo}]/u],
];
const LETTER = /\p{L}/u;

// Mixed scripts among the letters. Latin with CJK is an ordinary mix (TR39 "highly restrictive" allows it).
function mixedScripts(s: string): boolean {
  const groups = new Set<ScriptGroup>();
  for (const ch of s) {
    if (!LETTER.test(ch)) continue;
    groups.add(SCRIPTS.find(([, re]) => re.test(ch))?.[0] ?? "other");
  }
  if (groups.has("latin")) groups.delete("cjk");
  return groups.size > 1;
}

function entropyBits(cps: readonly string[]): number {
  const counts = new Map<string, number>();
  for (const ch of cps) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / cps.length;
    h -= p * Math.log2(p);
  }
  return h;
}

// Measured per separator-delimited segment, case folded: over a whole name the design's 3.8 bits flags ordinary long
// names (`payments-api-production-writer` is 3.85, `OrganizationAccountAccessRole` 3.84), while a generated token is
// one segment and keeps its entropy when folded.
function randomShaped(cleaned: string): boolean {
  for (const segment of cleaned.toLowerCase().split(/[\s\-_.:/@]+/u)) {
    const cps = Array.from(segment);
    if (cps.length >= RANDOM_SHAPED_MIN_CHARS && entropyBits(cps) > RANDOM_SHAPED_BITS) return true;
  }
  return false;
}

function urlLike(cleaned: string, psl: () => PublicSuffixList): boolean {
  for (const raw of cleaned.toLowerCase().split(/[^\p{L}\p{N}.-]+/u)) {
    const tok = raw.replace(/^[.-]+|[.-]+$/g, "");
    if (!tok.includes(".")) continue;
    const labels = tok.split(".");
    if (labels.some((l) => l === "" || l.length > 63)) continue;
    if (psl().listedSuffix(tok) !== null) return true;
  }
  return false;
}

// The forms that need no comparison, in precedence order.
function cheapForm(raw: string, psl: () => PublicSuffixList): NameForm {
  if (HIDDEN.test(raw)) return "hidden_chars";
  const nfkc = raw.normalize("NFKC");
  if (nfkc !== raw || mixedScripts(nfkc) || Array.from(nfkc).some((ch) => CONFUSABLE.has(ch))) return "confusable";
  const cleaned = points(nfkc.replace(HIDDEN_ALL, ""));
  if (urlLike(cleaned.join(""), psl)) return "url_like";
  if (randomShaped(cleaned.join(""))) return "random_shaped";
  return "plain";
}

interface Prefix {
  lower: string;
  skel: CodePoints;
  budget: number;
}

const PREFIXES: readonly Prefix[] = RESERVED_PREFIXES.map((p) => {
  const skel = codePoints(skeleton(p));
  return { lower: p.toLowerCase(), skel, budget: editBudget(skel.length) };
});

// Within its edit budget of a reserved prefix's skeleton at the start of the name, and not that prefix itself (a name
// that starts with the prefix in any letter case is the reserved name, not a look-alike of it).
function reservedLookalike(raw: string, skel: CodePoints): boolean {
  const lower = raw.toLowerCase();
  for (const p of PREFIXES) {
    if (lower.startsWith(p.lower)) continue;
    const n = p.skel.length;
    for (let k = Math.max(0, n - p.budget); k <= Math.min(skel.length, n + p.budget); k++) {
      if (distanceWithin(skel.subarray(0, k), p.skel, p.budget) <= p.budget) return true;
    }
  }
  return false;
}

interface Node {
  key: CodePoints;
  raws: Set<string>;
  children: Map<number, Node>;
  // The largest child key: a search needs the exact distance only up to maxChild + r.
  maxChild: number;
}

export interface NameEntry {
  name: string;
  // New this run: only new names are searched for a resemblance to existing ones.
  new: boolean;
  // The creating principal (a handle or keyed id, never a raw name): named by NAMEFORM_BOUNDED on exhaustion.
  creator?: string;
}

export interface NameFormResult {
  form: NameForm;
  // The comparisons this name needed were not made (budget or cap): reported `plain`, and the run is partial.
  partial?: true;
}

export interface NameFormRun {
  forms: NameFormResult[];
  ops: number;
  // `nameform_partial`: some name is `plain` because its comparisons were not made.
  partial: boolean;
  // For NAMEFORM_BOUNDED (V-025, medium): the top five creators by count of new names; empty unless partial.
  bounded_creators: string[];
}

export interface NameFormOptions {
  psl?: PublicSuffixList;
  // Test seam; the image constant otherwise.
  opsBudget?: number;
}

class Budget {
  ops = 0;
  constructor(readonly limit: number) {}
  take(): boolean {
    if (this.ops >= this.limit) return false;
    this.ops++;
    return true;
  }
}

// One metric (BK) tree per skeleton length: distance ≤ r implies length difference ≤ r, so a search reads 2r + 1
// buckets.
class LengthBuckets {
  readonly roots = new Map<number, Node>();
  // Lengths holding a name the insertion cap left out: a search over them cannot be complete.
  readonly incomplete = new Set<number>();

  insert(skel: CodePoints, raw: string, budget: Budget): "ok" | "exhausted" {
    const len = skel.length;
    const root = this.roots.get(len);
    if (root === undefined) {
      this.roots.set(len, { key: skel, raws: new Set([raw]), children: new Map(), maxChild: 0 });
      return "ok";
    }
    let node = root;
    for (let n = 0; n < NAMEFORM_INSERT_COMPARISONS; n++) {
      if (!budget.take()) return "exhausted";
      const d = distance(skel, node.key);
      if (d === 0) {
        node.raws.add(raw);
        return "ok";
      }
      const child = node.children.get(d);
      if (child === undefined) {
        node.children.set(d, { key: skel, raws: new Set([raw]), children: new Map(), maxChild: 0 });
        if (d > node.maxChild) node.maxChild = d;
        return "ok";
      }
      node = child;
    }
    this.incomplete.add(len);
    return "ok";
  }

  // Whether an existing name other than `raw` lies within the edit budget; undefined when the search was cut short.
  search(skel: CodePoints, raw: string, budget: Budget): boolean | undefined {
    const len = skel.length;
    const r = editBudget(len);
    for (let l = len - r; l <= len + r; l++) if (this.incomplete.has(l)) return undefined;
    const stack: Node[] = [];
    for (let l = len - r; l <= len + r; l++) {
      const root = this.roots.get(l);
      if (root !== undefined) stack.push(root);
    }
    let visits = 0;
    while (stack.length > 0) {
      const node = stack.pop() as Node;
      if (visits++ >= NAMEFORM_QUERY_COMPARISONS || !budget.take()) return undefined;
      // Exact up to maxChild + r; beyond that no child can qualify and the node is no match either.
      const d = distanceWithin(skel, node.key, node.maxChild + r);
      if (d <= r && (node.raws.size > 1 || !node.raws.has(raw))) return true;
      for (const [k, child] of node.children) if (k >= d - r && k <= d + r) stack.push(child);
    }
    return false;
  }
}

function topCreators(entries: readonly NameEntry[]): string[] {
  const counts = new Map<string, number>();
  for (const e of entries)
    if (e.new && e.creator !== undefined) counts.set(e.creator, (counts.get(e.creator) ?? 0) + 1);
  return [...counts]
    .sort(([a, x], [b, y]) => y - x || (a < b ? -1 : a > b ? 1 : 0))
    .slice(0, 5)
    .map(([c]) => c);
}

// Every name's form for one run.
export function classifyNames(entries: readonly NameEntry[], opts: NameFormOptions = {}): NameFormRun {
  const budget = new Budget(opts.opsBudget ?? NAMEFORM_OPS_PER_RUN);
  let pslList = opts.psl;
  const psl = (): PublicSuffixList => {
    pslList ??= loadPinnedPsl();
    return pslList;
  };
  const skels = entries.map((e) => skeleton(e.name));
  const cps = skels.map(codePoints);
  const tree = new LengthBuckets();
  let exhausted = false;
  const existing = entries
    .map((e, i) => ({ raw: cut(e.name), skel: skels[i] as string, cps: cps[i] as CodePoints, isNew: e.new }))
    .filter((e) => !e.isNew)
    .sort((a, b) => (a.skel < b.skel ? -1 : a.skel > b.skel ? 1 : a.raw < b.raw ? -1 : a.raw > b.raw ? 1 : 0));
  for (const e of existing) {
    if (tree.insert(e.cps, e.raw, budget) === "exhausted") {
      exhausted = true;
      break;
    }
  }
  const forms: NameFormResult[] = entries.map((e, i) => {
    const partial: NameFormResult = { form: "plain", partial: true };
    if (exhausted || !budget.take()) return partial;
    const raw = cut(e.name);
    const skel = cps[i] as CodePoints;
    if (reservedLookalike(raw, skel)) return { form: "reserved_lookalike" };
    if (e.new) {
      const found = tree.search(skel, raw, budget);
      if (found === undefined) return partial;
      if (found) return { form: "mimics_existing" };
    }
    return { form: cheapForm(raw, psl) };
  });
  const isPartial = forms.some((f) => f.partial === true);
  return {
    forms,
    ops: budget.ops,
    partial: isPartial,
    bounded_creators: isPartial ? topCreators(entries) : [],
  };
}

// One name's form outside a run (no resemblance search): for fixtures, the renderer and single-record paths.
export function nameFormOf(name: string, opts: Pick<NameFormOptions, "psl"> = {}): NameForm {
  return (
    classifyNames([{ name, new: false }], { ...opts, opsBudget: Number.POSITIVE_INFINITY }).forms[0]?.form ?? "plain"
  );
}

// ---- The run's corpus pass (open item; gap W20) ----
//
// `mimics_existing` needs every name the run saw at once: the names of the estate's users and roles (existing) and the
// names created in this run's events (new).

export interface CorpusResult {
  // The refs of new names within the edit budget of an existing one.
  mimics: Set<string>;
  ops: number;
  limit: number;
  partial: boolean;
  // The creators (handles) with the most new names, when the pass was cut short; else empty.
  bounded_creators: string[];
}

export class NameCorpus {
  private readonly existing = new Set<string>();
  private readonly fresh = new Map<string, { name: string; creator?: string }>();

  addExisting(name: string): void {
    if (name.length > 0) this.existing.add(name);
  }

  // A name created this run, under the caller's ref. A second name under one ref replaces the first.
  addNew(ref: string, name: string, creator?: string): void {
    if (name.length > 0) this.fresh.set(ref, creator === undefined ? { name } : { name, creator });
  }

  get size(): number {
    return this.existing.size + this.fresh.size;
  }

  // One pass. Existing names go in sorted, new ones in ref order, so the result does not depend on collection order.
  classify(opts: NameFormOptions = {}): CorpusResult {
    const limit = opts.opsBudget ?? NAMEFORM_OPS_PER_RUN;
    const refs = [...this.fresh.keys()].sort();
    if (refs.length === 0) return { mimics: new Set(), ops: 0, limit, partial: false, bounded_creators: [] };
    const entries: NameEntry[] = [
      ...[...this.existing].sort().map((name) => ({ name, new: false })),
      ...refs.map((ref) => {
        const f = this.fresh.get(ref) as { name: string; creator?: string };
        return f.creator === undefined ? { name: f.name, new: true } : { name: f.name, new: true, creator: f.creator };
      }),
    ];
    const run = classifyNames(entries, { ...opts, opsBudget: limit });
    const mimics = new Set<string>();
    const offset = this.existing.size;
    refs.forEach((ref, i) => {
      if (run.forms[offset + i]?.form === "mimics_existing") mimics.add(ref);
    });
    return { mimics, ops: run.ops, limit, partial: run.partial, bounded_creators: run.bounded_creators };
  }
}

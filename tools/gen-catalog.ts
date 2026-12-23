import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { placementText } from "../src/rules/catalog.js";
import {
  type CatalogEntry,
  type CatalogFile,
  catalogEntry,
  catalogMismatches,
  docBlock,
  eventWatchGaps,
  GEN_BEGIN,
  GEN_END,
  loadCatalog,
  PHASE1_RULE_IDS,
  phaseIds,
  RULES,
  renderCatalogMd,
} from "../src/rules/index.js";
import type { Rule } from "../src/rules/types.js";

// renders docs/reference/CATALOG.md and the block from rules/catalog.yaml `sources[]`,
// asserts the registry agrees with the catalog, the starred set equals, every check is cited by one rule
// family (or sits on SHARED_CHECKS), and (once every phase-1 rule exists) the union of phase-1 eventWatch equals
// the family table. CI diffs the doc block against this output (M2).
//   --write [--out <file>] write CATALOG.md (default docs/reference/CATALOG.md)
//   --check compare the doc block (placement, notes, counts; whitespace, order and range/list
//                            notation tolerated); exit 1 on any gap
//   --strict with --check: the doc block must also equal the canonical text
//   --allow-incomplete tolerate unimplemented phase-1 rules (pre-M1)
export const SECTION = "§5.1";

const root = fileURLToPath(new URL("../", import.meta.url));

// The design's placement of every check (the block), held in data/ by phase and family.
export const PLACEMENT_FILE = "data/rules/check-placement.json";

export function placementDoc(base = root): string {
  const data: unknown = JSON.parse(readFileSync(resolve(base, PLACEMENT_FILE), "utf8"));
  return `${GEN_BEGIN}\n${placementText(data)}\n${GEN_END}`;
}

// Checks more than one rule family may cite, with the reason; everything else is cited exactly once (a V-0nn rule and
// its V-0nna slice are one family).
export const SHARED_CHECKS: Readonly<Record<string, string>> = {
  "aws DR-01": "the daily inventory diff is realised per family: V-003 principals, V-009 trust, V-012 cluster access",
};

// buckets, in shipping order. A check is placed once, at the earliest bucket any citing rule ships in.
export type Bucket = "1" | "pack" | "2" | "3";
export const BUCKETS: readonly Bucket[] = ["1", "pack", "2", "3"];
const BUCKET_LABEL: Readonly<Record<Bucket, string>> = {
  "1": "Phase 1",
  pack: "Crypto-signing pack",
  "2": "Phase 2",
  "3": "Phase 3",
};
const CHECK_PREFIX_ORDER = ["ID", "LG", "DT", "NW", "CP", "PS", "K8", "SC", "CS", "SP", "DR"] as const;

// The M2 bucket holds the pack and the core rules whose signing variants ship with it.
export function bucketOf(entry: Pick<CatalogEntry, "phase" | "milestone">): Bucket {
  if (entry.phase === 1) return "1";
  if (entry.phase === "pack" || entry.milestone === "M2") return "pack";
  return entry.phase === 3 ? "3" : "2";
}

export function ruleFamily(id: string): string {
  return id.replace(/[a-z]$/, "");
}

const nn = (n: number): string => String(n).padStart(2, "0");

function checkId(source: string): { id: string; prefix: string; n: number } | null {
  const m = /^aws ([A-Z][A-Z0-9])-([0-9]{2})$/.exec(source);
  if (m?.[1] === undefined || m[2] === undefined) return null;
  return { id: `${m[1]}-${m[2]}`, prefix: m[1], n: Number(m[2]) };
}

export interface Placement {
  id: string;
  prefix: string;
  n: number;
  bucket: Bucket;
  note?: string;
  // Every citing rule, earliest bucket first.
  rules: string[];
}

export function placeChecks(catalog: CatalogFile): Map<string, Placement> {
  const out = new Map<string, Placement>();
  const rank = (b: Bucket): number => BUCKETS.indexOf(b);
  for (const rule of catalog.rules) {
    const bucket = bucketOf(rule);
    for (const source of rule.sources) {
      const c = checkId(source);
      if (c === null) continue;
      const note = rule.source_notes[source];
      const have = out.get(c.id);
      if (have === undefined) {
        out.set(c.id, { ...c, bucket, rules: [rule.id], ...(note !== undefined ? { note } : {}) });
        continue;
      }
      if (rank(bucket) < rank(have.bucket)) {
        have.bucket = bucket;
        have.rules.unshift(rule.id);
        if (note !== undefined) have.note = note;
        else delete have.note;
      } else {
        have.rules.push(rule.id);
      }
    }
  }
  return out;
}

// Citation discipline: one family per check unless shared; a shared entry must actually be shared.
export function citationProblems(placements: ReadonlyMap<string, Placement>): string[] {
  const out: string[] = [];
  for (const p of [...placements.values()].sort((a, b) => a.id.localeCompare(b.id))) {
    const families = [...new Set(p.rules.map(ruleFamily))].sort();
    const shared = SHARED_CHECKS[`aws ${p.id}`] !== undefined;
    if (families.length > 1 && !shared)
      out.push(`aws ${p.id}: cited by ${families.join(", ")} and not on the shared list`);
    if (families.length === 1 && shared) out.push(`aws ${p.id}: on the shared list but cited only by ${families[0]}`);
  }
  return out;
}

// One prefix in the notation: unbroken unnoted runs of three or more as "LG-01..07", shorter runs as "SC-07/08", noted
// ids on their own as `DT-01 (slice)`; segments joined with ", ".
function renderPrefix(prefix: string, entries: readonly Placement[]): string {
  const sorted = [...entries].sort((a, b) => a.n - b.n);
  const segments: string[] = [];
  let run: Placement[] = [];
  const flush = (): void => {
    if (run.length === 0) return;
    const first = run[0];
    const last = run[run.length - 1];
    if (first !== undefined && last !== undefined) {
      segments.push(
        run.length >= 3 ? `${prefix}-${nn(first.n)}..${nn(last.n)}` : `${prefix}-${run.map((e) => nn(e.n)).join("/")}`,
      );
    }
    run = [];
  };
  for (const e of sorted) {
    if (e.note !== undefined) {
      flush();
      segments.push(`${prefix}-${nn(e.n)} (${e.note})`);
      continue;
    }
    const prev = run[run.length - 1];
    if (prev !== undefined && e.n !== prev.n + 1) flush();
    run.push(e);
  }
  flush();
  return segments.join(", ");
}

// Canonical block: one sentence per bucket, prefixes in catalog order, ids ascending.
export function renderPlacement(catalog: CatalogFile): string {
  const placements = placeChecks(catalog);
  const sentences: string[] = [];
  for (const bucket of BUCKETS) {
    const inBucket = [...placements.values()].filter((p) => p.bucket === bucket);
    if (inBucket.length === 0) continue;
    const groups = CHECK_PREFIX_ORDER.map((prefix) => inBucket.filter((p) => p.prefix === prefix))
      .filter((g) => g.length > 0)
      .map((g) => renderPrefix(g[0]?.prefix ?? "", g));
    sentences.push(`${BUCKET_LABEL[bucket]} (${inBucket.length}): ${groups.join("; ")}.`);
  }
  return sentences.join(" ");
}

export interface ParsedBucket {
  count: number;
  checks: Map<string, string | undefined>;
}

export interface ParsedBlock {
  buckets: Map<Bucket, ParsedBucket>;
  problems: string[];
}

const LABEL_BUCKET: ReadonlyMap<string, Bucket> = new Map(
  (Object.entries(BUCKET_LABEL) as [Bucket, string][]).map(([b, label]) => [label, b]),
);

// Reads a-style block: `Phase 1 (44, prose): ID-01/02, DT-01 (slice); LG-01..07`.
export function parsePlacementBlock(text: string): ParsedBlock {
  const flat = text.replace(/\s+/g, " ").trim();
  const buckets = new Map<Bucket, ParsedBucket>();
  const problems: string[] = [];
  const sentence =
    /(Phase 1|Crypto-signing pack|Phase 2|Phase 3) \(([0-9]+)[^)]*\):\s*(.*?)\.(?=\s+(?:Phase [123]|Crypto-signing pack) \(|\s*$)/g;
  const token = /([A-Z][A-Z0-9])-([0-9]{2})|\/([0-9]{2})|\.\.([0-9]{2})|\(([^)]*)\)/g;
  for (const m of flat.matchAll(sentence)) {
    const bucket = LABEL_BUCKET.get(m[1] ?? "");
    if (bucket === undefined) continue;
    if (buckets.has(bucket)) problems.push(`§5.8 lists ${m[1]} twice`);
    const checks = new Map<string, string | undefined>();
    let prefix: string | undefined;
    let last: string | undefined;
    let lastN = 0;
    const add = (p: string, n: number): void => {
      const id = `${p}-${nn(n)}`;
      if (checks.has(id)) problems.push(`§5.8 lists ${id} twice in ${m[1]}`);
      checks.set(id, undefined);
      last = id;
      lastN = n;
    };
    for (const t of (m[3] ?? "").matchAll(token)) {
      if (t[1] !== undefined && t[2] !== undefined) {
        prefix = t[1];
        add(prefix, Number(t[2]));
      } else if (t[3] !== undefined) {
        if (prefix === undefined) problems.push(`§5.8 ${m[1]}: "/${t[3]}" before any prefix`);
        else add(prefix, Number(t[3]));
      } else if (t[4] !== undefined) {
        if (prefix === undefined) problems.push(`§5.8 ${m[1]}: "..${t[4]}" before any prefix`);
        else for (let k = lastN + 1; k <= Number(t[4]); k += 1) add(prefix, k);
      } else if (t[5] !== undefined) {
        if (last === undefined) problems.push(`§5.8 ${m[1]}: note "(${t[5]})" before any id`);
        else checks.set(last, t[5].trim());
      }
    }
    buckets.set(bucket, { count: Number(m[2]), checks });
  }
  if (buckets.size === 0) problems.push("§5.8 block has no Phase/pack sentence");
  return { buckets, problems };
}

// A doc note satisfies a catalog note when it carries the same word ("RDS slice" ~ slice); a note on one side only
// is a gap.
function noteAgrees(docNote: string | undefined, note: string | undefined): boolean {
  if (note === undefined) return docNote === undefined;
  return docNote !== undefined && new RegExp(`\\b${note}\\b`).test(docNote);
}

// Placement diff, tolerant of whitespace, ordering and notation; strict about buckets, notes and counts.
export function comparePlacement(doc: ParsedBlock, placements: ReadonlyMap<string, Placement>): string[] {
  const problems = [...doc.problems];
  const docIds = new Map<string, { bucket: Bucket; note: string | undefined }>();
  for (const [bucket, b] of doc.buckets) {
    if (b.count !== b.checks.size)
      problems.push(`§5.8 ${BUCKET_LABEL[bucket]} says ${b.count}, lists ${b.checks.size}`);
    for (const [id, note] of b.checks) {
      const prior = docIds.get(id);
      if (prior !== undefined)
        problems.push(`§5.8 places ${id} in both ${BUCKET_LABEL[prior.bucket]} and ${BUCKET_LABEL[bucket]}`);
      docIds.set(id, { bucket, note });
    }
  }
  const uncited = [...docIds.keys()].filter((id) => !placements.has(id)).sort();
  if (uncited.length > 0) problems.push(`§5.8 names checks no rule cites: ${uncited.join(", ")}`);
  const unplaced = [...placements.keys()].filter((id) => !docIds.has(id)).sort();
  if (unplaced.length > 0) problems.push(`rules cite checks §5.8 does not place: ${unplaced.join(", ")}`);
  for (const [id, d] of [...docIds].sort(([a], [b]) => a.localeCompare(b))) {
    const p = placements.get(id);
    if (p === undefined) continue;
    if (p.bucket !== d.bucket) {
      problems.push(
        `§5.8 places ${id} in ${BUCKET_LABEL[d.bucket]}, the catalog (${p.rules.join(", ")}) in ${BUCKET_LABEL[p.bucket]}`,
      );
    }
    if (!noteAgrees(d.note, p.note)) {
      problems.push(
        `§5.8 notes ${id} as ${d.note === undefined ? "unnoted" : `"${d.note}"`}, the catalog as ${p.note ?? "unnoted"}`,
      );
    }
  }
  return problems;
}

export interface PlacementReport {
  doc_block: string | null;
  rendered: string;
  // Same placement, notes and counts.
  agrees: boolean;
  // Same text after whitespace collapse.
  exact: boolean;
  problems: string[];
}

export function placementReport(docText: string, catalog: CatalogFile): PlacementReport {
  const rendered = renderPlacement(catalog);
  const block = docBlock(docText);
  const placements = placeChecks(catalog);
  const problems =
    block === null ? ["§5.8 block markers missing"] : comparePlacement(parsePlacementBlock(block), placements);
  const squash = (s: string): string => s.replace(/\s+/g, " ").trim();
  return {
    doc_block: block,
    rendered,
    agrees: problems.length === 0,
    exact: block !== null && squash(block) === squash(rendered),
    problems,
  };
}

/** Public CATALOG.md: the rule table with public standard references only. */
export function renderCatalogMdWithPlacement(catalog: CatalogFile): string {
  return renderCatalogMd(catalog, RULES);
}

export interface CatalogReport {
  rendered: string;
  exact: boolean;
  problems: string[];
}

// Event-family ownership: a rule watching a name outside the families it owns is always a problem; a family left partly
// unwatched is one once every phase-1 rule is registered (`complete`).
export function eventFamilyProblems(rules: readonly Rule[], catalog: CatalogFile, complete: boolean): string[] {
  if (catalog.event_families === undefined) return ["catalog declares no event_families owners"];
  const gaps = eventWatchGaps(rules, catalog);
  const out: string[] = [];
  if (complete && gaps.missing.length > 0) out.push(`eventWatch union misses: ${gaps.missing.join(", ")}`);
  if (gaps.extra.length > 0) out.push(`eventWatch names outside the rule's own families: ${gaps.extra.join(", ")}`);
  return out;
}

export function report(argv: readonly string[]): CatalogReport {
  const args = new Set(argv);
  const catalog = loadCatalog();
  const problems: string[] = [];

  for (const rule of RULES) {
    for (const m of catalogMismatches(rule, catalogEntry(catalog, rule.id))) {
      problems.push(`${rule.id}: registry differs from catalog (${m})`);
    }
  }
  // a check's sentence describes code the registry declares; a planned rule has none to describe yet.
  const registered = new Set<string>(RULES.map((r) => r.id));
  for (const r of catalog.rules) {
    if (!registered.has(r.id) && Object.keys(r.checks).length > 0) problems.push(`${r.id}: check words for no code`);
  }
  const catalogPhase1 = new Set(phaseIds(catalog, 1));
  for (const id of PHASE1_RULE_IDS) if (!catalogPhase1.has(id)) problems.push(`${id}: phase 1 in §12, not in catalog`);
  for (const id of catalogPhase1)
    if (!PHASE1_RULE_IDS.includes(id)) problems.push(`${id}: phase 1 in catalog, not in §12`);
  problems.push(...citationProblems(placeChecks(catalog)));

  const implemented = new Set<string>(RULES.map((r) => r.id));
  const unimplemented = PHASE1_RULE_IDS.filter((id) => !implemented.has(id));
  if (unimplemented.length > 0 && !args.has("--allow-incomplete")) {
    problems.push(`phase-1 rules unimplemented: ${unimplemented.join(", ")}`);
  }
  problems.push(...eventFamilyProblems(RULES, catalog, unimplemented.length === 0));

  const doc = placementDoc();
  const check = placementReport(doc, catalog);
  if (args.has("--check")) {
    problems.push(...check.problems);
    if (args.has("--strict") && !check.exact) problems.push("§5.8 block differs from the canonical text");
  }
  if (args.has("--write")) {
    const argList = [...argv];
    const outIndex = argList.indexOf("--out");
    const named = outIndex >= 0 ? argList[outIndex + 1] : undefined;
    writeFileSync(resolve(root, named ?? "docs/reference/CATALOG.md"), renderCatalogMdWithPlacement(catalog));
  }
  return { rendered: check.rendered, exact: check.exact, problems };
}

export function main(argv: readonly string[], out: (s: string) => void): Promise<number> {
  const result = report(argv);
  out(`rendered: ${result.rendered}\n`);
  for (const p of result.problems) out(`problem: ${p}\n`);
  return Promise.resolve(result.problems.length === 0 ? 0 : 1);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2), (s) => process.stdout.write(s)).then(
    (code) => {
      process.exitCode = code;
    },
    (e: unknown) => {
      process.stderr.write(`${e instanceof Error ? e.message : String(e)}\n`);
      process.exitCode = 1;
    },
  );
}

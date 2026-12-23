import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { loadCatalog } from "../src/rules/catalog.js";
import { RULES } from "../src/rules/index.js";
import { profileEvaluates } from "../src/rules/profile.js";
import { OUT_OF_SCOPE, TECHNIQUES } from "../src/selfplay/corpus.js";
import {
  BAND_DEFINITION,
  type MapRow,
  MIN_BAND_VARIANTS,
  type PublicMap,
  publicMap,
  reportedBand,
  statusOf,
  type TechniqueMap,
} from "../src/selfplay/map.js";
import { GENERATOR, readScore, type Score } from "../src/selfplay/score.js";

// Intelligence 3.22: renders the technique map from the pinned self-play score (tools/selfplay-score.json), the corpus
// and the rule catalogue.
export const SECTION = "intelligence 3.22";
export const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const MAP_FILE = "techniques.json";
export const DOC_FILE = "docs/reference/TECHNIQUES.md";
export const SCORE_FILE = "tools/selfplay-score.json";

const ATTCK = "attck ";
const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);

/** The release map for this score. Throws when the score was made by another generator than this tree's. */
export function renderMap(score: Score): TechniqueMap {
  if (score.generator !== GENERATOR) throw new Error(`score made by ${score.generator}, this tree is ${GENERATOR}`);
  const catalog = loadCatalog();
  const rows: MapRow[] = [];
  for (const entry of catalog.rules) {
    const id = entry.id;
    const cited = entry.sources.filter((s) => s.startsWith(ATTCK)).map((s) => s.slice(ATTCK.length));
    const rule = RULES.find((r) => r.id === id);
    const cadence = rule === undefined ? null : profileEvaluates("log", rule) ? "hourly" : "daily";
    const checkIds = rule?.checks?.map((check) => check.id) ?? (rule === undefined ? Object.keys(entry.checks) : [id]);
    const emptyReplay = { covered: 0, total: checkIds.length };
    const technique = TECHNIQUES.find((t) => t.rule === id);
    const out = OUT_OF_SCOPE[id];
    if (out !== undefined) {
      rows.push({
        technique: id,
        attck: cited,
        status: "out_of_scope",
        rules: rule === undefined ? [] : [id],
        checks: [],
        cadence: null,
        variants: 0,
        n: 0,
        replay: emptyReplay,
        detected: 0,
        band: null,
        gaps: [out],
      });
      continue;
    }
    if (technique === undefined) {
      rows.push({
        technique: id,
        attck: cited,
        status: "not_detected",
        rules: rule === undefined ? [] : [id],
        checks: [],
        cadence,
        variants: 0,
        n: 0,
        replay: emptyReplay,
        detected: 0,
        band: null,
        gaps: [rule === undefined ? "no rule in this release" : "no self-play variant exercises this rule"],
      });
      continue;
    }
    const pinned = technique.variants.map((v) => {
      const hits = score.variants[v.id];
      if (hits === undefined) throw new Error(`${v.id}: not in the score; run tools/selfplay/ratchet.ts --write`);
      const codes = score.variant_check_codes?.[v.id];
      if (codes === undefined) throw new Error(`${v.id}: no check codes; run tools/selfplay/ratchet.ts --write`);
      return { v, hits, codes };
    });
    const detected = pinned.filter((p) => p.hits.length > 0).length;
    const checks = [...new Set(pinned.flatMap((p) => p.hits))].sort(byteOrder);
    const covered = new Set(pinned.flatMap((p) => p.codes));
    rows.push({
      technique: id,
      attck: [...technique.attck],
      status: statusOf(detected, pinned.length),
      rules: [id],
      checks,
      cadence,
      variants: pinned.length,
      n: pinned.length,
      replay: { covered: checkIds.filter((code) => covered.has(`${id} ${code}`)).length, total: checkIds.length },
      detected,
      band: reportedBand(detected, pinned.length),
      gaps: pinned.filter((p) => p.hits.length === 0).map((p) => `missed: ${p.v.what}`),
    });
  }
  for (const t of TECHNIQUES) {
    if (!rows.some((r) => r.technique === t.rule)) throw new Error(`${t.rule}: a technique with no catalog entry`);
  }
  rows.sort((a, b) => byteOrder(a.technique, b.technique));
  return {
    schema: 1,
    generator: score.generator,
    label: score.label,
    corpus: score.corpus,
    benign_false_positives: score.benign_false_positives,
    techniques: rows,
    band_definition: BAND_DEFINITION,
    band_min_n: MIN_BAND_VARIANTS,
  };
}

const STATUS_WORDS: Readonly<Record<MapRow["status"], string>> = {
  detected: "detected",
  partial: "partial",
  not_detected: "not detected",
  out_of_scope: "out of scope",
};

/** The public map as Markdown: status and band per technique, and the label, nothing more. */
export function renderDoc(m: PublicMap): string {
  const lines = [
    "# Technique map",
    "",
    `> ${m.label}`,
    "",
    `Generated from the self-play score (${m.generator}). Do not edit by hand.`,
    "",
    "Each row is a rule family's self-play technique: its status over the build-time corpus and the recall band of",
    "its variants. The signed release carries the full map as `techniques.json`, and `warden selfplay --verify`",
    "replays the corpus inside the installed image to check those bands offline.",
    "",
    BAND_DEFINITION,
    `A band is shown for at least ${MIN_BAND_VARIANTS} variants.`,
    "",
    "| Technique | ATT&CK | Status | Variants | Recall band |",
    "|---|---|---|---:|---|",
    ...m.techniques.map(
      (r) =>
        `| ${r.technique} | ${r.attck.length === 0 ? "-" : r.attck.join(", ")} | ${STATUS_WORDS[r.status]} | ${r.n} | ${r.band ?? "-"} |`,
    ),
    "",
  ];
  return lines.join("\n");
}

export function readPinnedScore(root = ROOT): Score {
  return readScore(readFileSync(resolve(root, SCORE_FILE), "utf8"));
}

export function main(argv: readonly string[]): Promise<number> {
  const map = renderMap(readPinnedScore());
  const doc = renderDoc(publicMap(map));
  if (argv.includes("--write")) {
    writeFileSync(resolve(ROOT, MAP_FILE), `${JSON.stringify(map, null, 2)}\n`);
    writeFileSync(resolve(ROOT, DOC_FILE), doc);
    return Promise.resolve(0);
  }
  const stale: string[] = [];
  const onDisk = JSON.parse(readFileSync(resolve(ROOT, MAP_FILE), "utf8")) as unknown;
  if (JSON.stringify(onDisk) !== JSON.stringify(map)) stale.push(MAP_FILE);
  if (readFileSync(resolve(ROOT, DOC_FILE), "utf8") !== doc) stale.push(DOC_FILE);
  for (const f of stale) process.stderr.write(`${f}: stale; run npx tsx tools/gen-coverage-map.ts --write\n`);
  return Promise.resolve(stale.length === 0 ? 0 : 1);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (e: unknown) => {
      process.stderr.write(`${e instanceof Error ? e.message : String(e)}\n`);
      process.exitCode = 1;
    },
  );
}

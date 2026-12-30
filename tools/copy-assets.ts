import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { FONT_ASSETS } from "../src/console/fonts.js";
import { BASELINE_SHARDS } from "../src/release/files.js";
import { stripYamlComments } from "./release/comment-text.js";

// ("rules, prompts and models.lock compiled in"): tsc emits.ts and imported.json only, so the data files the runtime
// reads beside their modules are copied src/ -> dist/ as the last build step. The list is closed: a new asset is added
// here, never discovered, so the image cannot pick up a stray file.
export const SECTION = "§8.13";
export const ROOT = fileURLToPath(new URL("..", import.meta.url));

export const ASSETS: readonly string[] = [
  "proof/wdp2/wdproof-verify.mjs",
  "rules/catalog.yaml",
  "rules/templates/remediation.yaml",
  "llm/prompts/t2.txt",
  "llm/prompts/t3.txt",
  "llm/prompts/agent.txt",
];

// Baked data the runtime reads from dist/data (src/model/psl.ts loads the pinned Public Suffix List there), copied from
// the repository root byte for byte.
export const ROOT_ASSETS: readonly string[] = [
  "data/public-suffix-list.dat",
  "data/ip-ranges.json",
  "data/threat-feeds/manifest.json",
  "data/threat-feeds/tor-exits.txt",
  "data/threat-feeds/spamhaus-drop.txt",
  "data/threat-feeds/spamhaus-dropv6.txt",
  "data/threat-feeds/feodo-c2.txt",
  "data/threat-feeds/et-compromised.txt",
  "data/threat-feeds/cins-army.txt",
  // the dated list prices the run counts model spend at (src/llm/spend.ts loadModelPrices).
  "data/model-prices.json",
  // the services AWS lists as supporting RCPs (src/graph/eval.ts loadRcpServices).
  "data/rcp-services.json",
  // the release's technique map, beside the corpus it was scored on (src/cli/selfplay.ts BAKED_MAP).
  "techniques.json",
  // the release narrative lexicon the narrative gate reads (src/agent/narrative-gate.ts loadNarrativeLexicon).
  "data/narrative-lexicon.txt",
  // the source package each Debian, Ubuntu and Alpine package is built from (src/vulns/match/source-names.ts).
  "data/os-source-names.txt.gz",
];

// Root files the image carries when the tree holds them (W07).
export const OPTIONAL_ROOT_ASSETS: readonly string[] = ["data/asn-prefixes.bin"];

// the advisory baseline tools/refresh-advisories.ts wrote, when the tree holds one: the manifest, the delegation and
// one archive for each shard of the feed's plan.
export const BASELINE_ROOT_ASSETS: readonly string[] = [
  "data/advisories/manifest.json",
  "data/advisories/delegation",
  ...BASELINE_SHARDS.map((s) => `data/advisories/${s}.ndjson.gz`),
];

/** Copies each optional asset the tree holds; names the ones it does not. */
export function copyOptionalAssets(
  rootDir: string,
  distDir: string,
  assets: readonly string[] = OPTIONAL_ROOT_ASSETS,
): CopyReport & { absent: string[] } {
  const present = assets.filter((rel) => existsSync(resolve(rootDir, rel)));
  return { ...copyAssets(rootDir, distDir, present), absent: assets.filter((rel) => !present.includes(rel)) };
}

// The console's typefaces, their licences and SHA256SUMS (src/console/fonts.ts), copied from the repository root into
// dist/assets/fonts, where the compiled console reads them.
export { FONT_ASSETS };

export interface CopyReport {
  copied: string[];
  bytes: number;
}

export function copyAssets(srcDir: string, distDir: string, assets: readonly string[] = ASSETS): CopyReport {
  if (!existsSync(distDir)) throw new Error(`${distDir} absent: run tsc before copying assets`);
  const copied: string[] = [];
  let bytes = 0;
  for (const rel of assets) {
    const from = resolve(srcDir, rel);
    if (!existsSync(from)) throw new Error(`asset missing: ${from}`);
    const to = resolve(distDir, rel);
    mkdirSync(dirname(to), { recursive: true });
    // A YAML asset ships without its comments (tools/release/shipped.ts); every other asset is copied as committed.
    if (rel.endsWith(".yaml")) writeFileSync(to, stripYamlComments(readFileSync(from, "utf8")));
    else copyFileSync(from, to);
    chmodSync(to, 0o644);
    bytes += statSync(to).size;
    copied.push(rel);
  }
  return { copied, bytes };
}

export function copyRootAssets(rootDir: string, distDir: string, assets: readonly string[] = ROOT_ASSETS): CopyReport {
  return copyAssets(rootDir, distDir, assets);
}

export function main(_argv: readonly string[]): Promise<number> {
  const dist = resolve(ROOT, "dist");
  const report = copyAssets(resolve(ROOT, "src"), dist);
  const data = copyRootAssets(ROOT, dist);
  const fonts = copyRootAssets(ROOT, dist, FONT_ASSETS);
  const optional = copyOptionalAssets(ROOT, dist);
  // The baseline is all or none; a tree with some of it is a refresh that stopped part way, and the build says so.
  const baseline = copyOptionalAssets(ROOT, dist, BASELINE_ROOT_ASSETS);
  if (baseline.copied.length > 0 && baseline.absent.length > 0) {
    throw new Error(`data/advisories is incomplete: ${baseline.absent.join(", ")}`);
  }
  const all = [...report.copied, ...data.copied, ...fonts.copied, ...optional.copied, ...baseline.copied];
  for (const rel of all) process.stdout.write(`dist/${rel}\n`);
  for (const rel of optional.absent) process.stdout.write(`absent: ${rel} (the image runs without it; boot says so)\n`);
  if (baseline.copied.length === 0)
    process.stdout.write("absent: data/advisories (no baseline; the scanner records that)\n");
  process.stdout.write(
    `${all.length} assets, ${report.bytes + data.bytes + fonts.bytes + optional.bytes + baseline.bytes} bytes\n`,
  );
  return Promise.resolve(0);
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

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { UsageError, WardenError } from "../src/model/errors.js";
import { PSL_FILE, parsePsl } from "../src/model/psl.js";

// data/README.md: data/public-suffix-list.dat is a pinned snapshot of the Public Suffix List, and its provenance row is
// a statement until something checks it.
export const SECTION = "§8.13";
export const ROOT = fileURLToPath(new URL("..", import.meta.url));
export const PSL_PATH = `data/${PSL_FILE}`;
export const README_PATH = "data/README.md";
export const PUBLIC_URL = "https://publicsuffix.org/list/public_suffix_list.dat";
export const README_HEADING = `## ${PSL_FILE}`;
export const PROVENANCE_FIELDS = ["VERSION", "COMMIT", "sha256", "bytes", "rules"] as const;
export type ProvenanceField = (typeof PROVENANCE_FIELDS)[number];

export interface PslFacts {
  version: string;
  commit: string;
  sha256: string;
  bytes: number;
  rules: number;
}

export function pslFacts(bytes: Buffer): PslFacts {
  const list = parsePsl(bytes.toString("utf8"));
  return {
    version: list.version,
    commit: list.commit,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    bytes: bytes.length,
    rules: list.rules,
  };
}

// The `| field | value |` rows under README_HEADING, backticks removed.
export function readProvenance(readme: string): Record<string, string> {
  const start = readme.indexOf(`\n${README_HEADING}\n`);
  if (start < 0) throw new Error(`${README_PATH} has no "${README_HEADING}" section`);
  const rest = readme.slice(start + README_HEADING.length + 2);
  const end = rest.search(/\n## /);
  const rows: Record<string, string> = {};
  for (const line of (end < 0 ? rest : rest.slice(0, end)).split("\n")) {
    const m = /^\|\s*([A-Za-z0-9_]+)\s*\|\s*(.+?)\s*\|$/.exec(line);
    if (m?.[1] !== undefined && m[2] !== undefined && m[1] !== "Field") rows[m[1]] = m[2].replaceAll("`", "");
  }
  return rows;
}

export function provenanceIssues(facts: PslFacts, rows: Readonly<Record<string, string>>): string[] {
  const actual: Record<ProvenanceField, string> = {
    VERSION: facts.version,
    COMMIT: facts.commit,
    sha256: facts.sha256,
    bytes: String(facts.bytes),
    rules: String(facts.rules),
  };
  const issues: string[] = [];
  for (const field of PROVENANCE_FIELDS) {
    const stated = rows[field];
    if (stated === undefined) issues.push(`${README_PATH} states no ${field} for ${PSL_PATH}`);
    else if (stated !== actual[field]) {
      issues.push(`${PSL_PATH}: ${field} is ${actual[field]}, but ${README_PATH} states ${stated}`);
    }
  }
  return issues;
}

export interface Verdict {
  current: boolean;
  lines: string[];
}

export function comparePublic(baked: PslFacts, published: PslFacts): Verdict {
  if (baked.version === published.version) {
    return baked.sha256 === published.sha256
      ? { current: true, lines: [`${PSL_PATH}: VERSION ${baked.version}, byte-identical to ${PUBLIC_URL}`] }
      : {
          current: false,
          lines: [
            `${PSL_PATH}: VERSION ${baked.version} but the bytes differ (pinned sha256 ${baked.sha256}, published ${published.sha256}): not the publication it names`,
          ],
        };
  }
  if (baked.version > published.version) {
    return {
      current: false,
      lines: [
        `${PSL_PATH}: VERSION ${baked.version} is newer than the published ${published.version}: no such list was published`,
      ],
    };
  }
  return {
    current: true,
    lines: [
      `${PSL_PATH}: pinned at VERSION ${baked.version} (${baked.rules} rules); the publication is ${published.version} (${published.rules} rules). Refresh per data/README.md when a suffix the checks rely on moves.`,
    ],
  };
}

export interface Args {
  bakedPath: string;
  readmePath: string;
  publicPath: string | null;
}

export function parseArgs(argv: readonly string[]): Args {
  const args: Args = { bakedPath: resolve(ROOT, PSL_PATH), readmePath: resolve(ROOT, README_PATH), publicPath: null };
  for (let i = 0; i < argv.length; i += 2) {
    const flag = argv[i] as string;
    const value = argv[i + 1];
    if (value === undefined || value.startsWith("--")) throw new UsageError(`${flag} needs a value`);
    if (flag === "--baked") args.bakedPath = resolve(value);
    else if (flag === "--readme") args.readmePath = resolve(value);
    else if (flag === "--public") args.publicPath = resolve(value);
    else throw new UsageError(`unknown argument ${flag}`);
  }
  return args;
}

function run(argv: readonly string[], out: (s: string) => void): number {
  const args = parseArgs(argv);
  const baked = pslFacts(readFileSync(args.bakedPath));
  const issues = provenanceIssues(baked, readProvenance(readFileSync(args.readmePath, "utf8")));
  for (const issue of issues) out(`${issue}\n`);
  if (issues.length === 0) {
    out(
      `${PSL_PATH}: VERSION ${baked.version}, COMMIT ${baked.commit}, sha256 ${baked.sha256}, ${baked.bytes} bytes, ${baked.rules} rules: as ${README_PATH} states\n`,
    );
  }
  let current = true;
  if (args.publicPath !== null) {
    const verdict = comparePublic(baked, pslFacts(readFileSync(args.publicPath)));
    for (const line of verdict.lines) out(`${line}\n`);
    current = verdict.current;
  }
  return issues.length === 0 && current ? 0 : 1;
}

// Every failure is a rejection (the entry point below prints it), never a synchronous throw.
export function main(
  argv: readonly string[],
  out: (s: string) => void = (s) => process.stdout.write(s),
): Promise<number> {
  return new Promise((resolveCode) => resolveCode(run(argv, out)));
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(
    (code) => {
      process.exitCode = code;
    },
    (e: unknown) => {
      process.stderr.write(`check-psl: ${e instanceof Error ? e.message : String(e)}\n`);
      process.exitCode = e instanceof WardenError ? e.exitCode : 1;
    },
  );
}

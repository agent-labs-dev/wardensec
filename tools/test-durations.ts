// Rewrites tools/test-durations.gen.json from Vitest logs: npx tsx tools/test-durations.ts <part logs...>
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import rootConfig from "../vitest.config.js";
import { testBudgetSettings } from "./test-budget-settings.js";
import { wallTimeBudgets } from "./vitest-wall-time-files.js";

const TABLE = fileURLToPath(new URL("./test-durations.gen.json", import.meta.url));
const ANSI = new RegExp(`${String.fromCharCode(27)}\\[[0-9;]*m`, "g");
const LINE = /[✓✗×↓]\s+(\S+\.test\.ts)\s+\(\d+ tests?[^)]*\)\s+(\d+)ms/;

// The median of every sample a file has across the given logs (a file appears once per suite that runs it, per
// run), so one slow runner period cannot move a file's weight the way a single last log would.
export function parseDurations(logs: string[]): Map<string, number> {
  const samples = new Map<string, number[]>();
  for (const log of logs)
    for (const line of log.split("\n")) {
      const m = LINE.exec(line.replace(ANSI, ""));
      if (m?.[1] && m[2]) {
        const seen = samples.get(m[1]) ?? [];
        seen.push(Number(m[2]));
        samples.set(m[1], seen);
      }
    }
  const ms = new Map<string, number>();
  for (const [file, seen] of samples) {
    const sorted = [...seen].sort((a, b) => a - b);
    const mid = sorted[Math.floor(sorted.length / 2)] ?? 0;
    ms.set(file, Math.round(mid / 100) * 100);
  }
  return ms;
}

type DurationTree = { [segment: string]: number | DurationTree };

export function nestDurations(entries: [string, number][]): DurationTree {
  const root: DurationTree = {};
  for (const [file, ms] of entries) {
    const parts = file.split("/");
    let cur = root;
    for (const dir of parts.slice(0, -1)) {
      const next = cur[dir];
      if (!next || typeof next === "number") cur[dir] = {};
      cur = cur[dir] as DurationTree;
    }
    const leaf = parts[parts.length - 1];
    if (leaf) cur[leaf] = ms;
  }
  return root;
}

function flatten(node: number | DurationTree, prefix: string, out: Map<string, number>): void {
  if (typeof node === "number") {
    out.set(prefix, Math.round(node * 1000));
    return;
  }
  for (const [k, v] of Object.entries(node)) flatten(v, prefix ? `${prefix}/${k}` : k, out);
}

function main(argv: string[]): void {
  const logs = argv;
  if (logs.length === 0) throw new Error("usage: tsx tools/test-durations.ts <part logs...>");
  const ms = parseDurations(logs.map((f) => readFileSync(f, "utf8")));
  const captured = [...ms.keys()];
  const previousTable = existsSync(TABLE)
    ? (JSON.parse(readFileSync(TABLE, "utf8")) as { s?: DurationTree; explicitTestTimeouts?: Record<string, number[]> })
    : {};
  // A file these logs never measured (a suite a part skips, a shard that failed before it ran) keeps its previous
  // measured time instead of falling back to the median weight until the next capture.
  if (previousTable.s) {
    const previous = new Map<string, number>();
    flatten(previousTable.s, "", previous);
    for (const [file, d] of previous) if (!ms.has(file)) ms.set(file, d);
  }
  const kept = [...ms].filter(([file]) => existsSync(file)).sort(([a], [b]) => (a < b ? -1 : 1));
  if (kept.length === 0) throw new Error("no vitest file lines in the logs");
  const explicitTimeouts = new Map(Object.entries(previousTable.explicitTestTimeouts ?? {}));
  for (const file of captured) {
    explicitTimeouts.delete(file);
    if (!existsSync(file)) continue;
    const { test } = testBudgetSettings(file, readFileSync(file, "utf8"));
    if (test.length) explicitTimeouts.set(file, test);
  }
  const table = {
    ...previousTable,
    generatedBy: "tools/test-durations.ts",
    measured: "vitest file timings",
    s: nestDurations(kept.map(([file, d]) => [file, d / 1000])),
    defaultTestTimeout: rootConfig.test?.testTimeout,
    wallTimeBudgetOverrides: Object.fromEntries(wallTimeBudgets),
    explicitTestTimeouts: Object.fromEntries(
      kept.flatMap(([file]) => {
        const timeouts = explicitTimeouts.get(file);
        return timeouts ? [[file, timeouts]] : [];
      }),
    ),
  };
  writeFileSync(TABLE, `${JSON.stringify(table, null, 2)}\n`);
  process.stdout.write(`${kept.length} files\n`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main(process.argv.slice(2));

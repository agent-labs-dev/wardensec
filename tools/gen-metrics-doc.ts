import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { renderMetricsDoc, renderObsSeries } from "../src/obs/catalog.js";

// Renders docs/reference/METRICS.md and src/authority/kernel/data/obs-series.json from the signal catalogue (.3,
// 3.3.4).

const DOC = fileURLToPath(new URL("../docs/reference/METRICS.md", import.meta.url));
const SERIES = fileURLToPath(new URL("../src/authority/kernel/data/obs-series.json", import.meta.url));

function read(path: string): string | null {
  try {
    return readFileSync(path, "utf8");
  } catch {
    return null;
  }
}

function main(argv: readonly string[]): number {
  const doc = renderMetricsDoc();
  const series = renderObsSeries();
  if (argv.includes("--write")) {
    writeFileSync(DOC, doc);
    writeFileSync(SERIES, `${JSON.stringify(series, null, 2)}\n`);
    return 0;
  }
  const have = read(SERIES);
  let sameSeries = false;
  try {
    sameSeries = have !== null && JSON.stringify(JSON.parse(have)) === JSON.stringify(series);
  } catch {
    sameSeries = false;
  }
  const sameDoc = read(DOC) === doc;
  if (!sameDoc) process.stderr.write("docs/reference/METRICS.md differs from the catalog; run with --write\n");
  if (!sameSeries) process.stderr.write("kernel/data/obs-series.json differs from the catalog; run with --write\n");
  return sameDoc && sameSeries ? 0 : 1;
}

process.exitCode = main(process.argv.slice(2));

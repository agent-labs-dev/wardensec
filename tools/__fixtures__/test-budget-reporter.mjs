import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { relative } from "node:path";
import { pathToFileURL } from "node:url";

// Set WD_TEST_BUDGET_REPORT to a fresh path and pass this fixture to Vitest with --reporter.
export default class TestBudgetReporter {
  onTestModuleEnd(module) {
    const output = process.env.WD_TEST_BUDGET_REPORT;
    if (!output) throw new Error("Set WD_TEST_BUDGET_REPORT before collecting test budgets.");
    const file = relative(process.cwd(), module.moduleId);
    const rows = [...module.children.allTests()].flatMap((test) => {
      const measurement = test.diagnostic();
      if (!measurement) return [];
      const budget = test.options.timeout;
      if (!budget) throw new Error(`Missing test timeout for ${file} > ${test.fullName}`);
      return [
        JSON.stringify({
          file,
          name: test.fullName,
          duration: measurement.duration,
          budget,
          retries: measurement.retryCount,
        }),
      ];
    });
    if (rows.length) appendFileSync(output, `${rows.join("\n")}\n`);
  }
}

// After regenerating the shard table with tools/test-durations.ts, run this file with the report paths to attach
// the maximum test-to-budget ratio in each file from those same runs.
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const reports = process.argv.slice(2);
  if (!reports.length) throw new Error("Provide at least one test budget report.");
  const highestByFile = new Map();
  const highestSetupByFile = new Map();
  for (const report of reports) {
    const caseNumbers = new Map();
    for (const line of readFileSync(report, "utf8").trim().split("\n")) {
      const { file, duration, budget, setup } = JSON.parse(line);
      // Keep microsecond precision and round upward for a conservative budget comparison.
      const measuredMs = Math.ceil(duration * 1_000) / 1_000;
      if (setup) {
        const previous = highestSetupByFile.get(file);
        if (!previous || measuredMs / budget > previous[0] / previous[1]) {
          highestSetupByFile.set(file, [measuredMs, budget]);
        }
        continue;
      }
      const caseNumber = (caseNumbers.get(file) ?? 0) + 1;
      caseNumbers.set(file, caseNumber);
      const previous = highestByFile.get(file);
      if (!previous || measuredMs / budget > previous.duration / previous.budget) {
        // Case names can contain fixture input. Keep only the position in the report for this file.
        highestByFile.set(file, { file, caseNumber, duration: measuredMs, budget });
      }
    }
  }
  const path = new URL("../test-durations.gen.json", import.meta.url);
  const table = JSON.parse(readFileSync(path, "utf8"));
  const samples = table.caseBudgetSamples ?? {};
  for (const { file, caseNumber, duration, budget } of [...highestByFile.values()].sort((a, b) =>
    a.file.localeCompare(b.file, "en"),
  )) {
    const segments = file.split("/");
    let group = samples;
    for (const directory of segments.slice(0, -1)) group = group[directory] ??= {};
    group[segments.at(-1)] = [caseNumber, duration, budget];
  }
  table.caseBudgetSamples = samples;
  const sharedSetup = new Map(Object.entries(table.sharedSetupBudgetSamples ?? {}));
  for (const file of highestByFile.keys()) sharedSetup.delete(file);
  for (const [file, sample] of highestSetupByFile) sharedSetup.set(file, sample);
  table.sharedSetupBudgetSamples = Object.fromEntries([...sharedSetup].sort(([a], [b]) => a.localeCompare(b, "en")));
  writeFileSync(path, `${JSON.stringify(table, null, 2)}\n`);
}

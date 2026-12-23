import { appendFileSync } from "node:fs";
import { relative } from "node:path";
import { beforeAll, expect } from "vitest";

export function beforeAllMeasured(prepare: () => void | Promise<void>, budget: number): void {
  beforeAll(async () => {
    const start = performance.now();
    await prepare();
    const duration = performance.now() - start;
    const output = process.env.WD_TEST_BUDGET_REPORT;
    if (!output) return;
    const path = expect.getState().testPath;
    if (!path) throw new Error("Missing the test file for a measured beforeAll hook.");
    const file = relative(process.cwd(), path);
    appendFileSync(output, `${JSON.stringify({ file, name: "beforeAll", setup: true, duration, budget })}\n`);
  }, budget);
}

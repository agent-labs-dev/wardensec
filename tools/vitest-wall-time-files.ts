import { existsSync, readFileSync } from "node:fs";

// The public source snapshot does not carry the internal timing list; without it every file simply runs
// in the main suite instead of the wall-time suite.
const wallTimeTests = new URL("./wall-time-tests.json", import.meta.url);
export const elapsedAssertionFiles = (
  existsSync(wallTimeTests) ? JSON.parse(readFileSync(wallTimeTests, "utf8")) : []
) as string[];

export const wallTimeBudgets = new Map([
  // Staging 40,000 held records took 15.3 s on the shared box.
  ["infra/vendor/feed/cosign-hold.test.ts", 40_000],
  // The broker's reserved-MFA contention case took 16.5 s.
  ["src/trial/broker.test.ts", 45_000],
]);
export const wallTimeFiles = [...new Set([...elapsedAssertionFiles, ...wallTimeBudgets.keys()])];

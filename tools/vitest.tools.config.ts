import { availableParallelism } from "node:os";
import { fileURLToPath } from "node:url";
import { configDefaults, defineConfig } from "vitest/config";
import DurationSequencer from "./vitest-sequencer.js";
import { wallTimeFiles } from "./vitest-wall-time-files.js";

// Runs the tools/ suites, and the vendor-side suites under infra/, on their own (ci.yml); the root vitest.config.ts
// owns `npm test`.
export default defineConfig({
  root: fileURLToPath(new URL("..", import.meta.url)),
  test: {
    // The suites run beside parallel builds and inside the Docker gate; heavy property and template tests can pass 5 s
    // under load without being wrong.
    testTimeout: 20_000,
    // Eight workers at most, as in vitest.config.ts.
    maxWorkers: Math.min(8, Math.max(1, availableParallelism() - 1)),
    sequence: { sequencer: DurationSequencer },
    // These shards run beside other tests. Keep real sockets and deadlines on the isolated runner.
    exclude: [...configDefaults.exclude, ...wallTimeFiles],
    include: ["tools/**/*.test.ts", "infra/**/*.test.ts"],
    environment: "node",
    globalSetup: ["./src/testing/__fixtures__/temp-run.ts"],
    restoreMocks: true,
    clearMocks: true,
    passWithNoTests: false,
    // Pass the heap limit as a worker flag, as in the root config. The entry guard checks NODE_OPTIONS.
    execArgv: ["--max-old-space-size=4096"],
  },
});

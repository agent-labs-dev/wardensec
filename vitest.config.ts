import { availableParallelism } from "node:os";
import { configDefaults, defineConfig } from "vitest/config";
import DurationSequencer from "./tools/vitest-sequencer.js";
import { wallTimeFiles } from "./tools/vitest-wall-time-files.js";

// Unit tests run offline: SDK clients are mocked (aws-sdk-client-mock), no cluster, no sink. The tools/ suites
// (manifest and policy parity, generators) run here as well so `npm test` and the Dockerfile test stage are the
// single gate; tools/vitest.tools.config.ts runs them alone for ci.yml.
export default defineConfig({
  test: {
    // The suites run beside parallel builds and inside the Docker gate; heavy property and template tests can pass 5 s
    // under load without being wrong. A real hang still fails.
    testTimeout: 20_000,
    // At most eight workers: one per core on a 16-core runner slowed every test past two and a half times its
    // time on four cores, and heavy tests past their timeouts. The CI shards therefore run on 8 vCPU (seven workers,
    // one per core); a bigger runner would sit half idle behind this cap.
    maxWorkers: Math.min(8, Math.max(1, availableParallelism() - 1)),
    sequence: { sequencer: DurationSequencer },
    exclude: [...configDefaults.exclude, ...wallTimeFiles],
    include: [
      "src/**/*.test.ts",
      "test/**/*.test.ts",
      "tools/**/*.test.ts",
      "launcher/**/*.test.ts",
      "infra/**/*.test.ts",
    ],
    environment: "node",
    globalSetup: ["./src/testing/__fixtures__/temp-run.ts"],
    restoreMocks: true,
    clearMocks: true,
    passWithNoTests: false,
    // The heap bounds (src/run/rules-heap.test.ts, src/state/s3.heap.test.ts) measure what a step still holds after
    // a full collection, which only an exposed collector can force; nothing else reads it. Workers get a 4 GB heap as
    // a flag, not through NODE_OPTIONS, which entry modules refuse (src/obs/env-guard.ts).
    execArgv: ["--expose-gc", "--max-old-space-size=4096"],
  },
});

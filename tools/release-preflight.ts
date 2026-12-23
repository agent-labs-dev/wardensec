// biome-ignore lint/style/noRestrictedImports: local validation starts isolated test processes, never product code.
import { spawn } from "node:child_process";
import { availableParallelism } from "node:os";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";
import { createTempRoot, removeTempRoot } from "../src/testing/__fixtures__/temp.js";
import { deployTagProofReport } from "./deploy-tag-proofs.js";

export const STAGES = {
  prose: ["tools/repo-shape.test.ts"],
  setup: [
    "tools/deployment-parameters.test.ts",
    "launcher/checklist-session.test.ts",
    "tools/launcher.test.ts",
    "src/setup/walk.bootstrap.test.ts",
    "src/setup/a11.bootstrap.test.ts",
    "src/setup/walk.ecs.test.ts",
    "src/setup/performed.bell.dispatch.test.ts",
    "src/setup/a17-walk.test.ts",
    "src/gate/handler.adopt-ecs.test.ts",
    "src/runtime/ecs-snapshot.test.ts",
  ],
  scanner: ["tools/ecs-start-contract.test.ts", "src/runtime/ecs-scanner.test.ts", "src/runtime/ecs-boot.test.ts"],
  status: [
    "tools/console-first-scan.test.ts",
    "src/run/vulns-depth.test.ts",
    "src/lane/custom-obligation.test.ts",
    "src/run/lifecycle.test.ts",
    "src/console/readers.test.ts",
    "src/install/checks/ecs-rows.test.ts",
    "src/console/routes/now-first-scan.e2e.test.ts",
    "src/console/routes/first-scan-pages.e2e.test.ts",
  ],
  historicalTags: [
    "src/setup/uninstall/historical-tags.test.ts",
    "src/install/aws.test.ts",
    "src/install/uninstall-ports.test.ts",
    "tools/temp-cleanup.test.ts",
  ],
  uninstall: [
    "src/setup/uninstall/index.test.ts",
    "src/setup/uninstall/ecs.test.ts",
    "src/gate/retire.test.ts",
    "src/gate/retire/index.test.ts",
    "src/gate/retire/ecs-settlement.test.ts",
    "src/install/ecs-retry-fence.test.ts",
    "src/gate/retire/uninstall.test.ts",
  ],
  decommission: ["src/gate/decommission.test.ts", "src/gate/head-wiring.test.ts", "src/gate/reconcile.test.ts"],
  policy: ["tools/deploy-tag-timing.release.test.ts"],
  ux: ["tools/ux-measure.test.ts"],
} as const;

export interface Result {
  stage: string;
  code: number;
  seconds: number;
}

// Each stage runs vitest with two workers, so the stages that run at once are held to half the cores: concurrent
// stages times their two workers stays at the core count, and every test keeps a core to itself as it did when the
// stages ran one after another on two cores. More at once only stretches tests toward their timeouts.
export function stageConcurrency(): number {
  return Math.max(1, Math.floor(availableParallelism() / 2));
}

// Stages start in STAGES order, up to `concurrency` at a time, and report as they finish; the returned results
// stay in STAGES order. A stage that fails or cannot start never stops the others: all stages always report.
export async function preflight(
  run: (stage: string, files: readonly string[]) => Promise<number>,
  report: (result: Result) => void,
  concurrency: number = stageConcurrency(),
): Promise<Result[]> {
  const entries = Object.entries(STAGES);
  const results = new Array<Result>(entries.length);
  let next = 0;
  const worker = async (): Promise<void> => {
    while (next < entries.length) {
      const index = next++;
      const entry = entries[index];
      if (entry === undefined) continue;
      const [stage, files] = entry;
      const start = performance.now();
      let code: number;
      try {
        code = await run(stage, files);
      } catch {
        code = 1;
      }
      const result = { stage, code, seconds: (performance.now() - start) / 1000 };
      results[index] = result;
      report(result);
    }
  };
  await Promise.all(Array.from({ length: Math.max(1, Math.min(concurrency, entries.length)) }, () => worker()));
  return results;
}

function tests(stage: string, files: readonly string[]): Promise<number> {
  return new Promise((done) => {
    // Each stage gets its own temporary directory, so concurrent stages never share mutable scratch. The runner
    // removes it when the stage ends.
    const tmpdir = createTempRoot();
    // Stages run concurrently, so a stage's output is buffered and replayed whole when it ends, in the order it
    // was written, instead of interleaving with the other stages' output.
    const output: { stderr: boolean; chunk: Buffer }[] = [];
    let finished = false;
    const finish = (code: number) => {
      if (finished) return;
      finished = true;
      for (const { stderr, chunk } of output) (stderr ? process.stderr : process.stdout).write(chunk);
      removeTempRoot(tmpdir);
      done(code);
    };
    const child = spawn(
      process.execPath,
      [
        "node_modules/vitest/vitest.mjs",
        "run",
        "--no-cache",
        "--silent=passed-only",
        "--maxWorkers=2",
        ...(stage === "decommission"
          ? ["--testNamePattern", "signed decommission|authorized retirement|installation decommission hold"]
          : []),
        ...files,
      ],
      {
        cwd: fileURLToPath(new URL("..", import.meta.url)),
        // No ambient cloud credentials, endpoint overrides, hooks or per-user SDK configuration.
        env: {
          PATH: process.env.PATH,
          HOME: "/nonexistent",
          TMPDIR: tmpdir,
          CI: "true",
          AWS_EC2_METADATA_DISABLED: "true",
          AWS_CONFIG_FILE: "/dev/null",
          AWS_SHARED_CREDENTIALS_FILE: "/dev/null",
          // A release tag's build refuses what ordinary runs only name (tools/deploy-tag-timing.release.test.ts).
          ...(process.env.GITHUB_REF_TYPE === "tag" ? { GITHUB_REF_TYPE: "tag" } : {}),
        },
        stdio: ["ignore", "pipe", "pipe"],
        timeout: 420_000,
      },
    );
    child.stdout.on("data", (chunk: Buffer) => output.push({ stderr: false, chunk }));
    child.stderr.on("data", (chunk: Buffer) => output.push({ stderr: true, chunk }));
    child.on("error", (error) => {
      process.stderr.write(`${error.message}\n`);
      finish(1);
    });
    child.on("close", (code) => finish(code ?? 1));
  });
}

async function main(): Promise<void> {
  const start = performance.now();
  const results = await preflight(tests, (r) => {
    process.stdout.write(
      `preflight ${r.stage}: ${r.code === 0 ? "PASS" : "FAIL"} (${r.seconds.toFixed(2)}s, exit ${r.code})\n`,
    );
    if (r.stage === "policy") {
      const { pending, invalid } = deployTagProofReport();
      if (pending.length + invalid.length > 0)
        process.stdout.write(`preflight policy: a release tag refuses: ${[...pending, ...invalid].join(", ")}\n`);
    }
  });
  const failed = results.filter((r) => r.code !== 0);
  process.stdout.write(
    `preflight: ${failed.length === 0 ? "PASS" : "FAIL"}; ${results.length} stages, ${failed.length} failed; ${((performance.now() - start) / 1000).toFixed(2)}s total\n`,
  );
  process.exitCode = failed.length === 0 ? 0 : 1;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) await main();

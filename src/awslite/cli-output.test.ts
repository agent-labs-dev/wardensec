// biome-ignore lint/style/noRestrictedImports: test only. Pipe backpressure and process exit require a child process.
import { spawn } from "node:child_process";
import { expect, it } from "vitest";

function pipedExit(closed?: "stdout" | "stderr"): Promise<{ code: number | null; stdout: string; stderr: string }> {
  const script = `
    import { installProcessStdioGuard, ownStdout, ownStderr } from "./src/obs/stdio-guard.ts";
    import { flushAndExit, handleClosedPipes } from "./src/obs/process.ts";
    installProcessStdioGuard();
    handleClosedPipes();
    setInterval(() => {}, 60_000);
    ownStdout("o".repeat(1024 * 1024));
    ownStderr("e".repeat(512 * 1024));
    await flushAndExit(0);
  `;
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 15_000,
    });
    if (closed) child[closed].destroy();
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    child.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    child.once("error", reject);
    child.once("close", (code) => resolve({ code, stdout, stderr }));
  });
}

it("drains both guarded pipes before exiting even with a live handle", async () => {
  const result = await pipedExit();
  expect(result.code).toBe(0);
  expect(result.stdout === "o".repeat(1024 * 1024)).toBe(true);
  expect(result.stderr === "e".repeat(512 * 1024)).toBe(true);
});

it.each(["stdout", "stderr"] as const)("handles a reader closing %s early", async (closed) => {
  const result = await pipedExit(closed);
  expect(result.code).toBe(0);
  expect(result.stdout).toHaveLength(closed === "stdout" ? 0 : 1024 * 1024);
  expect(result.stderr).toHaveLength(closed === "stderr" ? 0 : 512 * 1024);
});

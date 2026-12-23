// biome-ignore lint/style/noRestrictedImports: test only. The export runs in a process of its own, because it swaps node:crypto's randomness for a seeded one, which must never reach the test runner
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";

// The demo export's reproducibility, apart from tools/demo-export.test.ts: a full export takes minutes, and this test
// needs two of its own. Here they run side by side, and this file runs beside that one on another worker or shard.

const ROOT = fileURLToPath(new URL("..", import.meta.url));
// Under load this took 1481.0 s. Reproducibility requires two independent full exports of every recorded frame.
const EXPORT_TIMEOUT = 4_500_000;

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out.sort();
}

function digest(dir: string): string {
  const h = createHash("sha256");
  for (const f of walk(dir)) h.update(relative(dir, f)).update("\0").update(readFileSync(f)).update("\0");
  return h.digest("hex");
}

function exportTo(dir: string): Promise<void> {
  return new Promise((done, fail) => {
    const child = spawn(process.execPath, ["--import", "tsx", join(ROOT, "tools", "demo-export.ts"), "--out", dir], {
      cwd: ROOT,
      stdio: ["ignore", "ignore", "pipe"],
      // The recording holds every count-bearing page at every frame of every track (W03): a full export takes minutes.
      timeout: EXPORT_TIMEOUT,
    });
    let stderr = "";
    child.stderr.setEncoding("utf8");
    child.stderr.on("data", (d: string) => {
      stderr = (stderr + d).slice(-2000);
    });
    child.on("error", fail);
    child.on("close", (code, signal) =>
      code === 0 ? done() : fail(new Error(`demo export failed (${signal ?? code}): ${stderr}`)),
    );
  });
}

describe("the exported demo", () => {
  it("is the same bytes every time", { timeout: EXPORT_TIMEOUT }, async () => {
    const base = makeTempDir("wd-demo-repro-");
    try {
      const a = join(base, "a");
      const b = join(base, "b");
      await Promise.all([exportTo(a), exportTo(b)]);
      expect(walk(a).length).toBeGreaterThan(0);
      expect(digest(b)).toBe(digest(a));
    } finally {
      rmSync(base, { recursive: true, force: true });
    }
  });
});

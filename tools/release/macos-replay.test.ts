// biome-ignore lint/style/noRestrictedImports: run the candidate macOS replay harness under Bash 3.2 and BSD shims
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { ago, DAY, env as fixtureEnv, serveIndex, sha, world } from "../../launcher/fixture.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { createBsdShims } from "../bsd-shims.js";
import { buildLauncher } from "../launcher.js";

const SCRIPT = fileURLToPath(new URL("./macos-replay.sh", import.meta.url));

describe("candidate macOS replay harness (tools/release/macos-replay.sh)", () => {
  it("passes all five portability checks against a signed post-installer trust dir under BSD shims", () => {
    const dir = makeTempDir("macos-replay-test-");
    const w = world();
    try {
      const young = { name: "v1.1.0", seq: 3, date: ago(1 * DAY), channel: "stable" as const };
      w.publish(young, { minLauncher: 3 });
      serveIndex(w, {
        serial: 6,
        prev: sha(readFileSync(join(w.data, "trust/index.txt"))),
        releases: [young],
      });
      const shims = createBsdShims(join(dir, "shims"));
      const work = join(dir, "work");
      mkdirSync(work);
      const sh = process.env.WD_BASH32_SH ?? "/bin/sh";
      const xdgDataHome = dirname(w.data);
      const baseEnv = fixtureEnv(w);
      const r = spawnSync(
        sh,
        [
          SCRIPT,
          "--launcher",
          w.launcher,
          "--data-dir",
          xdgDataHome,
          "--workdir",
          work,
          "--run-whoami",
          "--skip-darwin-check",
        ],
        {
          encoding: "utf8",
          env: {
            ...baseEnv,
            PATH: `${shims}:${baseEnv.PATH}`,
            ...(process.env.WD_BASH32_SH ? { WD_BASH32_SH: process.env.WD_BASH32_SH } : {}),
          },
        },
      );
      expect(r.status, r.stdout + r.stderr).toBe(0);
      expect(r.stdout).toContain("macos-replay: ok");
    } finally {
      rmSync(w.dir, { recursive: true, force: true });
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a non-Darwin host unless --skip-darwin-check is supplied", () => {
    if (process.platform === "darwin") return;
    const dir = makeTempDir("macos-replay-darwin-");
    try {
      const launcher = join(dir, "warden");
      writeFileSync(launcher, buildLauncher());
      chmodSync(launcher, 0o755);
      const r = spawnSync("/bin/sh", [SCRIPT, "--launcher", launcher], { encoding: "utf8" });
      expect(r.status).toBe(2);
      expect(r.stderr).toContain("expected Darwin");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses to run without a caller-owned --workdir", () => {
    const dir = makeTempDir("macos-replay-noworkdir-");
    try {
      const launcher = join(dir, "warden");
      writeFileSync(launcher, buildLauncher());
      chmodSync(launcher, 0o755);
      const r = spawnSync("/bin/sh", [SCRIPT, "--launcher", launcher, "--skip-darwin-check"], { encoding: "utf8" });
      expect(r.status).toBe(2);
      expect(r.stderr).toContain("--workdir <dir> is required");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

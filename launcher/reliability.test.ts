// biome-ignore lint/style/noRestrictedImports: exercise the installed launcher in real POSIX pipelines.
import { spawnSync } from "node:child_process";
import { lstatSync, mkdirSync, readdirSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { dualOne } from "../src/release/__fixtures__/dual.js";
import { recordCleanup } from "../src/setup/cleanup-receipt.js";
import { nodeNamesIo } from "../src/setup/names-io.js";
import { BASE, env, pathWithout, run, SHELLS, type World, world } from "./fixture.js";

const shells = [...SHELLS];
if (spawnSync("busybox", ["sh", "-c", ":"]).status === 0) shells.push({ name: "busybox sh", argv: ["busybox", "sh"] });

const scratch: World[] = [];
function installed() {
  const w = world();
  scratch.push(w);
  return w;
}
afterEach(() => {
  for (const w of scratch.splice(0)) rmSync(w.dir, { recursive: true, force: true });
});

function expectClean(w: World) {
  expect(lstatSync(join(w.data, "lock"), { throwIfNoEntry: false })).toBeUndefined();
  expect(readdirSync(w.tmp)).toEqual([]);
}

for (const shell of shells) {
  describe(shell.name, () => {
    const trust = ["version", "--trust"];

    it("bounds stalled downloads and names the origin after the last retry", () => {
      const w = installed();
      writeFileSync(join(w.bin, "curl"), '#!/bin/sh\necho "$*" >>"$WD_CURL_LOG"\nexit 28\n');
      writeFileSync(join(w.bin, "sleep"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
      const r = run(w, shell, ["releases"]);
      expect(r.status, r.stderr).toBe(75);
      expect(w.requests()).toHaveLength(3);
      for (const request of w.requests())
        expect(request).toContain("--connect-timeout 15 --speed-limit 1024 --speed-time 30");
      expect(r.stderr).toContain("INDEX_FETCH");
      expect(r.stderr).toContain(BASE.slice(0, -1));
      expect(r.stderr).toMatch(/stalled.*network.*proxy/);
      expectClean(w);
    });

    it("distinguishes missing and unsupported Node from malformed hybrid roots", () => {
      const w = installed();
      const root = join(w.data, "trust", "root-1.txt");
      writeFileSync(root, dualOne);
      const PATH = `${w.bin}:${pathWithout(w.dir, ["node"])}`;
      for (const missing of [true, false]) {
        if (!missing) writeFileSync(join(w.bin, "node"), "#!/bin/sh\nexit 1\n", { mode: 0o755 });
        const r = run(w, shell, trust, { env: { PATH } });
        expect(r.status, r.stderr).toBe(65);
        expect(r.stderr).toMatch(/^NODE_MLDSA: .*Node.js 22\.21\+.*OpenSSL 3\.5.*ML-DSA-87/);
        expect(r.stderr).not.toContain("ROOT_GRAMMAR");
        expectClean(w);
      }
      rmSync(join(w.bin, "node"));
      const ok = run(w, shell, trust);
      expect(ok.status, ok.stderr).toBe(0);
      writeFileSync(root, dualOne.toString().replace(/^(spki \S+ \S+) .+$/m, "$1 YQ=="));
      expect(run(w, shell, trust).stderr).toMatch(/^ROOT_GRAMMAR:/);
      expectClean(w);
    });

    it("releases the lock and temporary directory when a pipe closes early", () => {
      const w = installed();
      const r = spawnSync("sh", ["-c", '"$@" | head -n 1', "pipe", ...shell.argv, w.launcher, ...trust], {
        cwd: w.dir,
        env: env(w),
        encoding: "utf8",
        timeout: 10000,
      });
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toMatch(/^(?:warden launcher \d+|Warden .*launcher \d+\))\n$/);
      expectClean(w);
      const retry = run(w, shell, trust);
      expect(retry.status, retry.stderr).toBe(0);
    });

    it("uses XDG data without HOME and explains missing data locations", () => {
      const w = installed();
      const vars = env(w);
      delete vars.HOME;
      const invoke = (args: string[]) =>
        spawnSync(shell.argv[0] as string, [...shell.argv.slice(1), w.launcher, ...args], {
          cwd: w.dir,
          env: vars,
          encoding: "utf8",
        });
      const missing = invoke(trust);
      expect(missing.status, missing.stderr).toBe(65);
      expect(missing.stderr).toMatch(/^DATA_HOME: .*XDG_DATA_HOME.*HOME/);
      vars.XDG_DATA_HOME = dirname(w.data);
      expect(invoke([`--root-sha256=${"0".repeat(64)}`, ...trust]).stderr).toMatch(/^ROOT_PIN:/);
      const ok = invoke(trust);
      expect(ok.status, ok.stderr).toBe(0);
      expect(ok.stdout).toContain("root serial 1");
      expect(ok.stderr).toBe("");
      expectClean(w);

      // No HOME means there is no home bin link to remove, even if a relative path looks familiar.
      const journalDir = join(w.data, "estate");
      mkdirSync(journalDir);
      writeFileSync(join(journalDir, "install-id"), "abcdefgh\n");
      recordCleanup({ journalDir }, nodeNamesIo());
      const link = join(w.dir, ".local/bin/warden");
      mkdirSync(dirname(link), { recursive: true });
      symlinkSync(w.launcher, link);
      const cleanup = invoke(["uninstall", "--cleanup"]);
      expect(cleanup.status, cleanup.stderr).toBe(0);
      expect(lstatSync(w.data, { throwIfNoEntry: false })).toBeUndefined();
      expect(readlinkSync(link)).toBe(w.launcher);
      expectClean(w);
    });
  });
}

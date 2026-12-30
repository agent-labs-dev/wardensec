// biome-ignore lint/style/noRestrictedImports: test only. Runs the real shellcheck over the shipped shell scripts
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { buildLauncher, SSHSIG_OK_PATH } from "../tools/launcher.js";

// `shellcheck -s sh` clean for both scripts, at shellcheck's default severity. The launcher carries
// its few justified directives in its own header. launcher/sshsig-ok.sh is checked with SC2017 excluded: its decoded
// length is floor(len / 4) * 3 on purpose, and a directive in that file would change the hash the website pins, so
// it is excluded here instead until the next re-embed.

const ROOT = join(import.meta.dirname, "..");
const have = spawnSync("sh", ["-c", "command -v shellcheck"]).status === 0;

describe.skipIf(!have)("shellcheck -s sh", () => {
  it("is clean over the launcher template", () => {
    const r = spawnSync("shellcheck", ["-s", "sh", join(ROOT, "launcher/warden")], { encoding: "utf8" });
    expect(r.stdout).toBe("");
    expect(r.status).toBe(0);
  }, 45_000);

  it("is clean over the built launcher", () => {
    const r = spawnSync("shellcheck", ["-s", "sh", "-"], { input: buildLauncher(), encoding: "utf8" });
    expect(r.stdout).toBe("");
    expect(r.status).toBe(0);
  }, 45_000);

  it("is clean over launcher/sshsig-ok.sh", () => {
    const r = spawnSync("shellcheck", ["-s", "sh", "-e", "SC2017", join(ROOT, SSHSIG_OK_PATH)], { encoding: "utf8" });
    expect(r.stdout).toBe("");
    expect(r.status).toBe(0);
  });
});

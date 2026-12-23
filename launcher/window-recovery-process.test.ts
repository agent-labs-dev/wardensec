import { existsSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { ago, DAY, type Rel, run, SHELLS, type World } from "./fixture.js";
import { setupWorld } from "./setup-world.js";

// An A02 that stopped with its deploy window held prints `setup recover --window` and `setup window-status`. In that
// install's home (an approved plan, no installer release) the launcher runs both on the release that planned it.

const worlds: World[] = [];
afterAll(() => {
  for (const w of worlds) rmSync(w.dir, { recursive: true, force: true });
});
const STABLE: Rel = { name: "v1.0.0", seq: 2, date: ago(10 * DAY), channel: "stable" };
function fresh() {
  const w = setupWorld(STABLE, {}, false);
  worlds.push(w);
  return w;
}
const flags = [
  "--hosting",
  "ecs",
  "--region",
  "eu-central-1",
  "--zone",
  "wardensec.example.com",
  "--first-operator-email",
  "you@example.com",
  "--state-retention-days",
  "30",
  "--expert",
  "--where-dns-lives",
  "elsewhere",
  "--watch-scope",
  "this-account",
];
for (const shell of SHELLS)
  describe(`the window commands an A02 stop prints, under ${shell.name}`, () => {
    it("runs the window recovery and status an A02 stop prints, on the release that planned the install", () => {
      const w = fresh();
      expect(run(w, shell, ["setup", "--hosting", "ecs"]).status).toBe(0);
      expect(run(w, shell, ["setup", "answers", ...flags]).status).toBe(0);
      expect(existsSync(join(w.data, "estate/installer-release"))).toBe(false);
      for (const printed of [["recover", "--window"], ["recover", "--clear-stale-window"], ["window-status"]]) {
        const r = run(w, shell, ["setup", ...printed]);
        expect(r.stderr, printed.join(" ")).not.toContain("NO_RELEASE_RUN");
        expect(r.stderr, printed.join(" ")).toContain("CREDENTIALS:");
        const argv = readFileSync(join(w.dir, "engine/setup-argv"), "utf8").trim().split("\n").at(-1);
        expect(JSON.parse(argv ?? "[]")).toEqual(["setup", ...printed, "--launcher-local-only"]);
      }
    }, 180_000);
  });

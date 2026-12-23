// biome-ignore-all lint/suspicious/noTemplateCurlyInString: the samples contain shell parameter expansions
// biome-ignore lint/style/noRestrictedImports: compare the lint with the pinned shell
import { spawnSync } from "node:child_process";
import { globSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { buildLauncher, LAUNCHER_TEMPLATE_PATH, ROOT } from "../launcher.js";
import { bash32Problems } from "./bash32.js";

const SHIPPED_SCRIPTS = [
  "launcher/warden",
  "launcher/enroll-member-defend.sh",
  "launcher/sshsig-ok.sh",
  "tools/release/fetch-installer.sh",
  "tools/test-ecs-administrator-exit.sh",
  "tools/release/macos-replay.sh",
] as const;

it("keeps customer shell sources and the assembled launcher compatible with Bash 3.2", () => {
  const sources = globSync("{launcher,setup,src,infra,tools}/**/*.{sh,sh.in}", { cwd: ROOT });
  const paths = [...new Set([LAUNCHER_TEMPLATE_PATH, ...sources, ...globSync("candidate-installer", { cwd: ROOT })])];
  for (const required of SHIPPED_SCRIPTS) expect(paths, required).toContain(required);
  const problems = paths.flatMap((path) => bash32Problems(readFileSync(join(ROOT, path), "utf8"), path));
  expect(problems).toEqual([]);
  expect(bash32Problems(buildLauncher(), "assembled launcher")).toEqual([]);
});

it("catches a Bash 3.2 case-in-command-substitution mutation injected into launcher/warden", () => {
  const mutated = `${readFileSync(join(ROOT, LAUNCHER_TEMPLATE_PATH), "utf8")}\nx=$(case a in *) echo y;; esac)\n`;
  expect(bash32Problems(mutated, LAUNCHER_TEMPLATE_PATH)).toContainEqual(expect.stringContaining("case inside"));
  if (pinned !== undefined) {
    const result = spawnSync(pinned, ["-n"], { input: mutated, encoding: "utf8" });
    expect(result.status).not.toBe(0);
  }
});

it.each([
  ['echo "$(case $x in x) echo yes ;; *) echo no ;; esac)"', "case inside"],
  ['echo "$(case "$x $y" in (*) : ;; y) : ;; esac)"', "case inside"],
  ["echo $(case $x in (x) : ;; *) : ;; esac)", "case inside"],
  ["echo $( (case $x in (x) : ;; *) : ;; esac) )", "case inside"],
  ["echo $(case $x in (x) : ;; esac; case $x in y) : ;; esac)", "case inside"],
  ['echo "${var^^}"', "parameter case conversion"],
  ['echo "${var,,}"', "parameter case conversion"],
  ["foo &>> log", "append"],
  ["foo |& bar", "pipe"],
  ["declare -A x", "associative"],
  ["mapfile x", "mapfile"],
  ["printf '%(%F)T' -1", "time conversion"],
  ["local -n var", "nameref"],
  ["coproc foo", "coprocess"],
  ["case $x in x) : ;& esac", "fallthrough"],
  ["case $x in x) : ;;& esac", "fallthrough"],
])("rejects %s", (line, reason) => {
  expect(bash32Problems(`#!/bin/sh\n${line}`, "script")).toEqual([expect.stringMatching(`^script:2: .*${reason}`)]);
});

it("allows case outside substitutions and parenthesized patterns inside substitutions", () => {
  expect(bash32Problems('case $x in x) : ;; esac\necho "$(case $x in (x) : ;; (*) : ;; esac)"', "script")).toEqual([]);
});

// The lint also runs without a Docker dependency in the ordinary test shards.
const pinned = process.env.WD_BASH32_SH;
const probes = [
  ["inline comment before a case pattern", 'x="$(echo ok # )\ncase yes in yes) echo yes ;; esac)"', false],
  ["continued associative declaration", "declare \\\n-A table", false],
  ["continued nameref declaration", "f() { local \\\n-n ref; }; f", false],
  ["continued printf time format", "printf \\\n'%(%F)T' -1", false],
  ["mapfile immediately after if", "if mapfile rows; then exit 0; else exit 1; fi", false],
  ["coproc immediately after an opening brace", "{ coproc true; }", false],
  ["quoted heredoc data", "cat <<'DATA'\n$(case x in x) : ;; esac) ${var^^}\nDATA", true],
  ["single-quoted data", "printf '%s\\n' '$(case x in x) : ;; esac) ${var^^} &>>'", true],
  ["supported negative substring offset", 'v=abc; [ "${v: -2}" = bc ]', true],
  ["supported quoted regex with a continuation", '[[ "^foo$" =~ \\\n"^foo$" ]]', true],
] as const;

it.each(probes)("classifies %s", (_name, script, works) => {
  expect(bash32Problems(script, "probe").length === 0).toBe(works);
  if (pinned !== undefined) {
    const result = spawnSync(pinned, ["-ec", script], { encoding: "utf8" });
    expect(result.error).toBeUndefined();
    expect(result.status === 0, result.stderr).toBe(works);
  }
});

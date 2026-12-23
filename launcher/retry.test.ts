// biome-ignore lint/style/noRestrictedImports: replay the launcher's printed command through the original shell parser.
import { spawnSync } from "node:child_process";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { LAUNCHER_SETUP_VERBS } from "../src/cli/catalogue.js";
import { env, run, SHELLS, world } from "./fixture.js";

const sha = "a".repeat(64);
const version = "v1.2.3";
const pins = [
  "--region",
  "us-east-1",
  "--expect-account",
  "000000000001",
  "--expect-partition",
  "aws",
  "--hosting",
  "eks",
  "--hint-cluster",
  "green",
];

for (const shell of SHELLS) {
  it(`replays each MFA and missing-target recovery through the ${shell.name} launcher parser`, () => {
    const w = world();
    const source = readFileSync(w.launcher, "utf8");
    // Stop immediately after parsing. Model the selected runner independently
    // from the legacy rollback target and capture just the operator's retry.
    const probe = source
      .replace("wd_local_now_hint() {", `wd_local_now_hint() { echo ${version}; return;`)
      .replace(
        '  if [ -n "$wd_preview" ]; then wd_admin_release',
        [
          '  if [ -n "$WD_REPLAY" ]; then echo accepted; return; fi',
          "  wd_rel=v4.0.0",
          '  if [ "$wd_cmd" = setup ]; then wd_resume_opts=$(wd_go_resume_options "$@"); fi',
          "  wd_mfa_retry; return",
          '  if [ -n "$wd_preview" ]; then wd_admin_release',
        ].join("\n"),
      );
    expect(probe).toContain("wd_mfa_retry; return");
    writeFileSync(w.launcher, probe);
    const replay = (line: string) => {
      const r = spawnSync(
        shell.argv[0] ?? "sh",
        [...shell.argv.slice(1), "-c", `warden() { "$WD_LAUNCHER_PATH" "$@"; }\n${line}`],
        {
          cwd: w.dir,
          env: env(w, { WD_LAUNCHER_PATH: w.launcher, WD_REPLAY: "1" }),
          encoding: "utf8",
        },
      );
      expect(r.status, line + r.stderr).toBe(0);
      expect(r.stdout.trim()).toBe("accepted");
    };
    for (const args of [
      ["defend", "on", "--full"],
      ["edge", "start"],
      ["edge", "remove", "--address"],
      ["refresh"],
      ["setup", "show", "--step", "A02", "--long"],
      ["setup", "do", "--step", "A02", "--plan-sha", sha, "--yes", "--parameter", "CreateUnusedAccessAnalyzer=false"],
      ["footprint", "--after-uninstall"],
      ["footprint", "--plain"],
      ["uninstall", "--wait"],
      ["uninstall", "--preview"],
      ["uninstall", "--to", version, "--now", "--wait"],
      ["upgrade", "--to", version, "--plan"],
      ["rollback", "--to", version, "--plan"],
      ["setup", "go", "--plan-sha", sha, "--parameter", "CreateUnusedAccessAnalyzer=false"],
      ["setup", ...pins],
    ]) {
      const result = run(w, shell, ["--profile=team", ...args], { env: { WD_REPLAY: "" } });
      expect(result.status, result.stderr).toBe(0);
      const line = result.stdout.trim();
      expect(line).toContain("warden --profile=team ");
      for (const arg of args) expect(line).toContain(arg);
      expect(line.includes("--now")).toBe(args.includes("--now"));
      if (args[0] === "footprint" || (args[0] === "uninstall" && !args.includes("--now")))
        expect(line).not.toContain("--to");
      if (["defend", "refresh", "edge"].includes(args[0] ?? "")) expect(line).not.toContain("--to");
      if (args.includes("--step")) expect(line).not.toContain("setup go");
      replay(line);
    }
    const confirm = run(w, shell, ["defend", "confirm", sha], { env: { WD_REPLAY: "" } });
    expect(confirm.stdout).toContain("original defend confirm command");
    expect(confirm.stdout).not.toContain(sha);
    const alerts = run(w, shell, ["alerts", "confirm"], { env: { WD_REPLAY: "" } });
    expect(alerts.stdout).toContain("supply the confirmation links again");
    expect(alerts.stdout).not.toContain("--to");
    mkdirSync(join(w.data, "estate"), { recursive: true });
    writeFileSync(join(w.data, "estate", "answers.json"), "{}");
    const resume = run(w, shell, ["--profile=team", "setup", "--region", "us-east-1", "--hosting", "ecs"], {
      env: { WD_REPLAY: "" },
    }).stdout.trim();
    expect(resume).toMatch(/^AWS_REGION=us-east-1 warden --profile=team .*setup go /);
    expect(resume).not.toMatch(/--region|--hosting/);
    replay(resume);
    for (const cmd of [["setup"], ["try", "--keep"], ["post-quantum", "--local", "--keep"]]) {
      const result = run(w, shell, ["--profile=team", ...cmd, ...pins, "--now"]);
      expect(result.status).toBe(64);
      const line = result.stderr.split("Next:\n")[1]?.trim() ?? "";
      for (const part of ["--profile=team", ...cmd, ...pins, "--now", `--to ${version}`]) expect(line).toContain(part);
      replay(line);
    }

    const site = JSON.parse(readFileSync("data/site/commands.json", "utf8"));
    const flags: string[] = site.launcher.find((row: { usage: string }) => row.usage === "setup go").flags;
    expect(flags).toEqual([...LAUNCHER_SETUP_VERBS.go].sort());
    for (const flag of flags) {
      const value = new Map([
        ["--to", version],
        ["--bundle", "offline.wdb"],
        ["--now", `--to ${version}`],
        ["--parameter", "CreateUnusedAccessAnalyzer=false"],
        ["--plan-sha", sha],
      ]).get(flag);
      replay(`warden setup go ${flag} ${value ?? ""}`);
    }
  }, 120000);
}

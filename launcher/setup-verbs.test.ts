// biome-ignore lint/style/noRestrictedImports: test only. The cases run real shells and launcher processes.
import { spawn, spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { launcherHelpTopics, SETUP_SUBCOMMANDS, setupCommandHelp } from "../src/cli/catalogue.js";
import { ExitCode } from "../src/model/exit.js";
import {
  ago,
  credsIni,
  DAY,
  EXPORTED,
  env,
  HOST_ARCH,
  INDEX_NS,
  imageIds,
  pathWithout,
  type Rel,
  ROOT1,
  run,
  runAtTerminal,
  SHELLS,
  sha,
  stubEngine,
  tar,
  type World,
} from "./fixture.js";
import { A02_DONE, argvOf, awsLog, CALLER, code, entryArgs, fresh, ran, V1, V2, YOUNG } from "./launcher-world.js";

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

// The non-terminal path a coding agent drives, and what any engine needs to run the image as the person who typed the
// command: their own uid, a terminal only when there is one, their proxy and CA, and their session's expiry.
const PLAN_SHA = "c".repeat(64);
const YOUNG_ONLY_AT = (r: Rel) => `${new Date(Date.parse(r.date) + 72 * 3_600_000).toISOString().slice(0, 19)}Z`;

for (const shell of SHELLS) {
  describe(`launcher setup verbs, engines and the caller under ${shell.name}`, () => {
    it("opens every setup help topic before reading installed trust", () => {
      const { w } = fresh();
      renameSync(join(w.data, "trust"), join(w.dir, "trust-held"));
      for (const verb of Object.keys(SETUP_SUBCOMMANDS)) {
        const expected = `${setupCommandHelp(verb).join("\n")}\n`;
        const byTopic = run(w, shell, ["help", "setup", verb]);
        expect(byTopic.status, byTopic.stderr).toBe(0);
        expect(byTopic.stdout).toBe(expected);
        expect(run(w, shell, ["setup", verb, "--help"]).stdout).toBe(expected);
      }
      const rootHelp = run(w, shell, ["help", "setup"]);
      const [summary, firstCommand] = rootHelp.stdout.split("\n");
      expect(summary).toBe("Install Warden on Fargate in its own VPC, or continue setup.");
      expect(firstCommand).toBe("");
      expect(run(w, shell, ["setup", "--help"]).stdout).toBe(rootHelp.stdout);
      expect(run(w, shell, ["help", "doctor"]).stdout).toContain("Health");
      expect(awsLog(w)).toBe("");
      expect(w.requests()).toEqual([]);
    });

    it("opens every other published subcommand topic before reading installed trust", () => {
      const { w } = fresh();
      renameSync(join(w.data, "trust"), join(w.dir, "trust-held"));
      for (const [topic, lines] of launcherHelpTopics()) {
        if (topic.startsWith("setup ")) continue;
        const args = topic.split(" ");
        const expected = `${lines.join("\n")}\n`;
        const byTopic = run(w, shell, ["help", ...args]);
        expect(byTopic.status, byTopic.stderr).toBe(0);
        expect(byTopic.stdout).toBe(expected);
        expect(run(w, shell, [...args, "--help"]).stdout).toBe(expected);
      }
      expect(w.requests()).toEqual([]);
    });

    it("names the sole setup topic accepting an option", () => {
      const { w } = fresh();
      const result = run(w, shell, ["setup", "plan", "--operator-roles", "existing"]);
      expect(result.status).toBe(64);
      expect(result.stderr).toContain("--operator-roles is not supported. It is accepted by warden setup answers.");
      expect(result.stderr).toContain("Next:\n  warden help setup answers\n");
      expect(w.requests()).toEqual([]);
    });

    it("passes setup plan, show, do, answers, skip and unskip through with their options, on the release setup ran", () => {
      const { w } = fresh({ minLauncher: 3 });
      const coldPlan = run(w, shell, ["setup", "plan", "--hosting", "ecs", `--to=${V2.name}`]);
      expect(coldPlan.status, coldPlan.stderr).toBe(0);
      expect(ran(w)).toBe(true);
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      for (const args of [
        ["setup", "plan"],
        ["setup", "receipt"],
        ["setup", "show", "--step", "A02"],
        // The hidden alias of `--step`, kept for one release.
        ["setup", "show", "--act", "A02"],
        ["setup", "do", "--act", "A11", "--plan-sha", PLAN_SHA, "--yes"],
        ["setup", "show", "--step", "A06c", "--long", "--parameter", "GenesisCommitment=ab12+/=="],
        ["setup", "do", "--step", "A11", "--plan-sha", PLAN_SHA, "--yes"],
        ["setup", "do", "--step", "A18", "--plan-sha", PLAN_SHA, "--yes", "--parameter", "GenesisCommitment=ab12"],
        ["setup", "answers"],
        ["setup", "answers", "--zone", "wardensec.example.com", "--first-operator-email", "ops%test@example.com"],
        [
          "setup",
          "answers",
          "--operator-permission-sets",
          "*",
          "--signer-ingress-cidrs",
          "",
          "--audit-region-opt-out",
          "",
        ],
        [
          "setup",
          "answers",
          "--set",
          "operatorPermissionSets=*",
          "--set",
          "noticeEmail=ops%tag@example.com",
          "--alert-email",
          "ops%team@example.com",
        ],
        [
          "setup",
          "answers",
          "--expert",
          "--trail-log-group-name",
          "aws-cloudtrail-logs-1/x#y",
          "--set",
          "region=eu-west-1",
        ],
        ["setup", "skip", "--step", "A17b", "--reason", "No Defend here (yet), per the review."],
        ["setup", "unskip", "--step", "A17b"],
      ]) {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        writeFileSync(join(w.dir, "aws.log"), "");
        const r = run(w, shell, args, { env: { WD_ROLE: "exists" } });
        expect(r.stderr, args.join(" ")).toBe("");
        expect(r.status, args.join(" ")).toBe(0);
        expect(entryArgs(w), args.join(" ")).toEqual(args);
        expect(argvOf(w), args.join(" ")).toContain(`${join(w.data, "releases", "v1.1.0")}:/release:ro`);
        if (args[1] === "plan") {
          expect(awsLog(w), args.join(" ")).not.toContain("sts assume-role");
          expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(EXPORTED));
        } else {
          expect(awsLog(w), args.join(" ")).toContain("sts assume-role");
        }
      }
      // No release file was fetched again: the verbs run the stored release, re-verified offline, after reading only
      // the website's index and its signatures for a withdrawal, each within ten seconds.
      const fetched = w.requests().length;
      run(w, shell, ["setup", "plan"]);
      const again = w.requests().slice(fetched);
      expect(again.length).toBeGreaterThan(0);
      for (const q of again) expect(q).toMatch(/--max-time 10 .*\/releases\/v1\/index\.txt(\.wdr-[0-9a-f]+\.sig)?$/);
      // Under pinned Bash this took 79.7 s. All setup verbs run as separate commands against the stored release.
    }, 240_000);

    it("refuses an option a verb does not take, a missing value and a value outside its set, before anything runs", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"]).status).toBe(0);
      rmSync(join(w.dir, "engine", "argv"));
      for (const bad of [
        ["setup", "plan", "--step", "A02"],
        ["setup", "plan", "x"],
        ["setup", "show", "--step"],
        ["setup", "show", "--step", "B02"],
        ["setup", "show", "--step", "A2"],
        ["setup", "show", "--step", "--yes"],
        ["setup", "show", "--journal", "/etc"],
        ["setup", "do", "--step", "A11", "--plan-sha", "abc", "--yes"],
        ["setup", "do", "--step", "A11", "--plan-sha", "C".repeat(64), "--yes"],
        ["setup", "do", "--step", "A11", "--plan-sha", PLAN_SHA, "--yes", "--parameter", "-x=1"],
        ["setup", "do", "--step", "A11", "--plan-sha", PLAN_SHA, "--yes", "--parameter", "N=$(id)"],
        ["setup", "do", "--step", "A11", "--plan-sha", PLAN_SHA, "--now"],
        ["setup", "answers", "--zone", "a b"],
        ["setup", "answers", "--zone", "*"],
        ["setup", "answers", "--set", "operatorPermissionSets=*;exit"],
        ["setup", "answers", "--first-operator-email", "x%$(id)@example.com"],
        ["setup", "answers", "--steps", "/tmp/acts.json"],
        ["setup", "answers", "--zone", "x".repeat(513)],
        ["setup", "skip", "--step", "A17b", "--reason", "--yes"],
        ["setup", "skip", "--step", "A17b", "--reason", "a\nb"],
        ["setup", "unskip", "--step", "A17b", "--reason", "x"],
        ["setup", "plan", "--bundle"],
      ])
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
      expect(ran(w)).toBe(false);
    });

    it.each([true, false])("runs the pending receipt on the pinned setup release (old plan left=%s)", (left) => {
      const preview: Rel = { ...V1, name: "v1.0.0-alpha.3" };
      const pinned: Rel = { ...YOUNG, name: "v1.0.0-alpha.4" };
      const { w } = fresh({ publish: [preview, pinned], minLauncher: 3 });
      const estate = join(w.data, "estate");
      expect(run(w, shell, ["setup", "--to", preview.name], A02_DONE).status).toBe(0);
      expect(readFileSync(join(estate, "installer-release"), "utf8").trim()).toBe(preview.name);
      expect(run(w, shell, ["uninstall"]).status).toBe(0);
      expect(existsSync(join(estate, "installer-release"))).toBe(false);
      expect(existsSync(join(estate, "planning-release"))).toBe(false);
      if (left) writeFileSync(join(estate, "planning-release"), `${preview.name}\n`);
      writeFileSync(join(estate, "founding-receipt.pending"), "pending\n");
      const runs = join(w.dir, "engine", "runs");
      writeFileSync(runs, "");

      const docker = join(w.bin, "docker");
      writeFileSync(
        docker,
        readFileSync(docker, "utf8").replace(
          "  run)\n",
          '  run)\n    case " $* " in *" setup receipt "*) [ -L "$HOME/.local/share/warden/lock" ] || exit 94 ;; esac\n',
        ),
      );

      const result = runAtTerminal(w, shell, [`--root-sha256=${sha(ROOT1)}`, "setup", "--to", pinned.name, "--now"]);
      expect(result.status, result.stdout).toBe(0);
      const commands = readFileSync(runs, "utf8")
        .trimEnd()
        .split(/\n--(?:\n|$)/)
        .filter(Boolean);
      expect(commands.some((args) => args.includes("\nsetup\nreceipt"))).toBe(true);
      expect(commands.some((args) => args.includes(`\nsetup\n--to\n${pinned.name}`))).toBe(true);
      for (const args of commands) {
        expect(args.split("\n").filter((arg) => arg.endsWith(":/release:ro"))).toEqual([
          `${join(w.data, "releases", pinned.name)}:/release:ro`,
        ]);
      }
    });

    it("checks the age of a cached pinned release before running its pending receipt", () => {
      const pinned: Rel = { ...YOUNG, name: "v1.0.0-alpha.4" };
      const { w } = fresh({ publish: [V1, pinned], minLauncher: 3 });
      const pin = `--root-sha256=${sha(ROOT1)}`;
      expect(run(w, shell, [pin, "setup", "--to", pinned.name, "--now"]).status).toBe(0);
      expect(existsSync(join(w.data, "releases", pinned.name, "release.txt"))).toBe(true);
      expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(false);
      writeFileSync(join(w.data, "estate", "founding-receipt.pending"), "pending\n");
      const docker = join(w.bin, "docker");
      writeFileSync(
        docker,
        readFileSync(docker, "utf8").replace("  run)\n", '  run)\n    echo run >>"$WD_ENGINE/attempts"\n'),
      );
      for (const args of [[], ["receipt"]]) {
        const result = runAtTerminal(w, shell, [pin, "setup", ...args, "--to", pinned.name]);
        expect(result.status, result.stdout).not.toBe(0);
        expect(result.stdout).toContain("RELEASE_TOO_YOUNG");
        expect(existsSync(join(w.dir, "engine", "attempts")), args.join(" ")).toBe(false);
      }
    });

    it.each([
      { step: "before data directory setup", command: "mkdir", when: "before", hasLock: false },
      { step: "after data directory setup", command: "mkdir", when: "after", hasLock: false },
      { step: "before lock publication", command: "ln", when: "before", hasLock: false },
      { step: "after lock publication", command: "ln", when: "after", hasLock: true },
      { step: "after recording ownership", command: "", when: "", hasLock: true },
    ])("a crash $step leaves either no lock or a dead owner link", ({ command, when, hasLock }) => {
      const { w } = fresh();
      const lock = join(w.data, "lock");
      const ownerFile = join(w.dir, "owner");
      if (command) {
        writeFileSync(
          join(w.bin, command),
          [
            "#!/bin/sh",
            `PATH=\${PATH#*:}; export PATH`,
            "for last; do :; done",
            'crash() { printf "%s\\n" "$PPID" >"$WD_OWNER_FILE"; kill -KILL "$PPID"; exit 1; }',
            'if [ "$last" = "$WD_CRASH_TARGET" ] && [ "$WD_CRASH_WHEN" = before ]; then crash; fi',
            `${command} "$@" || exit "$?"`,
            'if [ "$last" = "$WD_CRASH_TARGET" ] && [ "$WD_CRASH_WHEN" = after ]; then crash; fi',
            "",
          ].join("\n"),
          { mode: 0o755 },
        );
      } else {
        writeFileSync(
          w.launcher,
          readFileSync(w.launcher, "utf8").replace(
            "\n    wd_lock\n    wd_load_trust;",
            () =>
              `\n    wd_lock\n    if [ -n "\${WD_OWNER_FILE-}" ]; then printf "%s\\n" "$$" >"$WD_OWNER_FILE"; kill -KILL "$$"; fi\n    wd_load_trust;`,
          ),
        );
      }
      const crashed = run(w, shell, ["version", "--trust"], {
        env: { WD_CRASH_TARGET: command === "mkdir" ? w.data : lock, WD_CRASH_WHEN: when, WD_OWNER_FILE: ownerFile },
      });
      expect(crashed.status).toBeNull();
      const pid = readFileSync(ownerFile, "utf8").trim();
      expect(pid).toMatch(/^[1-9][0-9]*$/);
      expect(() => process.kill(Number(pid), 0)).toThrow(/ESRCH/);
      const retry = run(w, shell, ["version", "--trust"]);
      if (hasLock) {
        expect(readlinkSync(lock)).toBe(pid);
        expect(code(retry), retry.stderr).toBe("LAUNCHER_LOCK_STALE");
      } else {
        expect(() => readlinkSync(lock)).toThrow(/ENOENT/);
        expect(retry.status, retry.stderr).toBe(0);
      }
    });

    it("reports the dead owner and leaves the lock in place", () => {
      const { w } = fresh();
      const lock = join(w.data, "lock");
      const owner = spawnSync("sh", ["-c", 'printf "%s" "$$"'], { encoding: "utf8" });
      expect(owner.status).toBe(0);
      const pid = owner.stdout;
      expect(pid).toMatch(/^[1-9][0-9]*$/);
      expect(() => process.kill(Number(pid), 0)).toThrow(/ESRCH/);
      symlinkSync(pid, lock);
      const result = run(w, shell, ["version", "--trust"]);
      expect(code(result), result.stderr).toBe("LAUNCHER_LOCK_STALE");
      expect(result.stderr).toContain(`A previous Warden command (process ${pid}) ended without releasing its lock.`);
      expect(result.stderr).toContain(`If no Warden command is running, remove '${lock}' and run this again.`);
      expect(readlinkSync(lock)).toBe(pid);
      expect(w.requests()).toEqual([]);
    });

    it.each([true, false])("rechecks the lock after the observed owner exits (successor=%s)", async (replace) => {
      const { w } = fresh();
      const lock = join(w.data, "lock");
      const ownerReady = join(w.dir, "owner-ready");
      const ownerRelease = join(w.dir, "owner-release");
      const contenderRead = join(w.dir, "contender-read");
      const contenderResume = join(w.dir, "contender-resume");
      const successorReady = join(w.dir, "successor-ready");
      const successorRelease = join(w.dir, "successor-release");
      writeFileSync(
        join(w.bin, "ln"),
        [
          "#!/bin/sh",
          `PATH=\${PATH#*:}; export PATH`,
          'ln "$@" || exit "$?"',
          "for last; do :; done",
          'if [ "$last" = "$WD_TEST_LOCK" ] && [ -n "$WD_TEST_READY" ]; then',
          '  readlink "$last" >"$WD_TEST_READY"',
          '  while [ ! -f "$WD_TEST_RESUME" ]; do sleep 0.01; done',
          "fi",
          "",
        ].join("\n"),
        { mode: 0o755 },
      );
      writeFileSync(
        join(w.bin, "readlink"),
        [
          "#!/bin/sh",
          `PATH=\${PATH#*:}; export PATH`,
          'value=$(readlink "$@") || exit "$?"',
          'if [ "$1" = "$WD_TEST_LOCK" ] && [ -n "$WD_TEST_OBSERVED" ] && [ ! -f "$WD_TEST_OBSERVED" ]; then',
          '  printf "%s" "$value" >"$WD_TEST_OBSERVED"',
          '  while [ ! -f "$WD_TEST_RESUME" ]; do sleep 0.01; done',
          "fi",
          'printf "%s\\n" "$value"',
          "",
        ].join("\n"),
        { mode: 0o755 },
      );

      const runs: Promise<{ status: number | null; stderr: string }>[] = [];
      const start = (extra: Record<string, string>) => {
        const [executable, ...flags] = shell.argv;
        const child = spawn(executable as string, [...flags, w.launcher, "version", "--trust"], {
          cwd: w.dir,
          env: env(w, { WD_TEST_LOCK: lock, ...extra }),
          stdio: ["ignore", "ignore", "pipe"],
        });
        let stderr = "";
        child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
          stderr += chunk;
        });
        const done = new Promise<{ status: number | null; stderr: string }>((resolve, reject) => {
          child.once("error", reject);
          child.once("close", (status) => resolve({ status, stderr }));
        });
        runs.push(done);
        return { pid: String(child.pid), done };
      };
      const waitForPid = (path: string, pid: string) =>
        vi.waitFor(() => expect(readFileSync(path, "utf8").trim()).toBe(pid), { timeout: 15_000 });

      try {
        const owner = start({ WD_TEST_READY: ownerReady, WD_TEST_RESUME: ownerRelease });
        await waitForPid(ownerReady, owner.pid);
        const contender = start({ WD_TEST_OBSERVED: contenderRead, WD_TEST_RESUME: contenderResume });
        await waitForPid(contenderRead, owner.pid);
        writeFileSync(ownerRelease, "");
        const exited = await owner.done;
        expect(exited.status, exited.stderr).toBe(0);
        expect(() => process.kill(Number(owner.pid), 0)).toThrow(/ESRCH/);

        const successor = replace ? start({ WD_TEST_READY: successorReady, WD_TEST_RESUME: successorRelease }) : null;
        if (successor) await waitForPid(successorReady, successor.pid);
        writeFileSync(contenderResume, "");
        const result = await contender.done;
        if (successor) {
          expect(code(result), result.stderr).toBe("LAUNCHER_BUSY");
          expect(readlinkSync(lock)).toBe(successor.pid);
        } else {
          expect(result.status, result.stderr).toBe(0);
          expect(() => readlinkSync(lock)).toThrow(/ENOENT/);
        }
        expect(result.stderr).not.toContain("LAUNCHER_LOCK_STALE");
      } finally {
        for (const release of [ownerRelease, contenderResume, successorRelease]) writeFileSync(release, "");
        await Promise.allSettled(runs);
      }
    });

    it("returns LAUNCHER_BUSY for a live lock owner", () => {
      const { w } = fresh();
      const lock = join(w.data, "lock");
      symlinkSync(String(process.pid), lock);
      const result = run(w, shell, ["version", "--trust"]);
      expect(code(result)).toBe("LAUNCHER_BUSY");
      expect(readlinkSync(lock)).toBe(String(process.pid));
    });

    it("acquires the launcher lock and validates the root pin before opening a setup bundle", () => {
      const { w } = fresh();
      const bundle = join(w.dir, "release.wdb");
      mkdirSync(join(w.dir, "wdb"));
      writeFileSync(join(w.dir, "wdb", "format"), "wardensec-bundle 1\n");
      tar(bundle, w.dir, ["wdb"]);
      const tarLog = join(w.dir, "tar.log");
      writeFileSync(
        join(w.bin, "tar"),
        ["#!/bin/sh", 'printf "%s\\n" "$1" >>"$TAR_LOG"', `PATH=\${PATH#*:}`, "export PATH", 'exec tar "$@"', ""].join(
          "\n",
        ),
        { mode: 0o755 },
      );
      const opts = { env: { TAR_LOG: tarLog } };
      const lock = join(w.data, "lock");
      const rootPin = `--root-sha256=${sha(ROOT1)}`;
      const wrongPin = `--root-sha256=${"0".repeat(64)}`;

      for (const args of [[], ["receipt"]]) {
        symlinkSync(String(process.pid), lock);
        const busy = run(w, shell, [rootPin, "setup", ...args, "--bundle", bundle], opts);
        expect(code(busy)).toBe("LAUNCHER_BUSY");
        expect(existsSync(tarLog)).toBe(false);
        expect(readlinkSync(lock)).toBe(String(process.pid));
        rmSync(lock, { recursive: true });
        const wrongRoot = run(w, shell, [wrongPin, "setup", ...args, "--bundle", bundle], opts);
        expect(code(wrongRoot)).toBe("ROOT_PIN");
        expect(existsSync(tarLog)).toBe(false);
        expect(w.requests()).toEqual([]);
        expect(ran(w)).toBe(false);
      }
    });

    it("gives the image a terminal only when its own standard input and output are terminals", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"]).status).toBe(0);
      expect(argvOf(w)).toContain("-i");
      expect(argvOf(w)).not.toContain("-it");
      const pty = runAtTerminal(w, shell, ["setup"]);
      expect(pty.status, pty.stdout).toBe(0);
      expect(argvOf(w)).toContain("-it");
      expect(argvOf(w)).not.toContain("-i");
    });

    it("gives the image no terminal when its standard input is one but its standard output is captured", () => {
      const { w } = fresh();
      const captured = runAtTerminal(w, shell, ["setup"], { stdoutTo: join(w.dir, "captured-stdout") });
      expect(captured.status, captured.stdout).toBe(0);
      expect(argvOf(w)).toContain("-i");
      expect(argvOf(w)).not.toContain("-it");
    });

    it("runs the image as the caller: its uid and gid, 0:0 under rootless Docker, the host's ids under a remapping daemon", () => {
      const { w } = fresh();
      const userOf = () => {
        const argv = argvOf(w);
        return {
          user: argv[argv.indexOf("--user") + 1],
          userns: argv.includes("--userns") ? argv[argv.indexOf("--userns") + 1] : undefined,
        };
      };
      expect(run(w, shell, ["setup"]).status).toBe(0);
      expect(userOf()).toEqual({ user: CALLER, userns: undefined });
      // Docker Desktop's VM shares files without ownership, so the caller's own ids are the ones it runs.
      const desktop = "[name=seccomp,profile=unconfined name=cgroupns]";
      expect(run(w, shell, ["setup"], { env: { WD_SECURITY_OPTIONS: desktop } }).status).toBe(0);
      expect(userOf()).toEqual({ user: CALLER, userns: undefined });
      // Rootless Docker maps container uid 0, and only it, to the caller.
      const rootless = "[name=seccomp,profile=builtin name=rootless name=cgroupns]";
      expect(run(w, shell, ["setup"], { env: { WD_SECURITY_OPTIONS: rootless } }).status).toBe(0);
      expect(userOf()).toEqual({ user: "0:0", userns: undefined });
      // userns-remap maps every container uid into the subordinate range; this one container keeps the host's.
      const remap = "[name=apparmor name=seccomp,profile=builtin name=userns]";
      expect(run(w, shell, ["setup"], { env: { WD_SECURITY_OPTIONS: remap } }).status).toBe(0);
      expect(userOf()).toEqual({ user: CALLER, userns: "host" });
      expect(run(w, shell, ["setup"], { env: { WD_SECURITY_OPTIONS: "[]" } }).status).toBe(0);
      expect(userOf()).toEqual({ user: CALLER, userns: undefined });
      expect(code(run(w, shell, ["setup"], { env: { WD_SECURITY_OPTIONS: "" } }))).toBe("ENGINE_DOWN");
    });

    it("runs Podman with the caller's ids kept in its user namespace, and rootful Podman with the caller's ids", () => {
      const { w } = fresh();
      rmSync(join(w.bin, "docker"));
      stubEngine(w, "podman");
      const path = `${w.bin}:${pathWithout(w.dir, ["docker", "podman"])}`;
      const r = run(w, shell, ["setup"], { env: { PATH: path } });
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      const argv = argvOf(w);
      expect(argv.slice(argv.indexOf("--user"), argv.indexOf("--user") + 4)).toEqual([
        "--user",
        CALLER,
        "--userns",
        "keep-id",
      ]);
      // Podman names an image by its bare config digest.
      expect(argv).toContain(imageIds(V2, HOST_ARCH)[1].slice("sha256:".length));
      expect(run(w, shell, ["setup"], { env: { PATH: path, WD_PODMAN_ROOTLESS: "false" } }).status).toBe(0);
      expect(argvOf(w)).not.toContain("--userns");
      expect(argvOf(w)[argvOf(w).indexOf("--user") + 1]).toBe(CALLER);
      expect(code(run(w, shell, ["setup"], { env: { PATH: path, WD_PODMAN_ROOTLESS: "" } }))).toBe("ENGINE_DOWN");
    });

    it("passes the proxy by name and mounts the CA bundle the caller names, read-only, as Node's extra CAs", () => {
      const { w } = fresh();
      const ca = join(w.dir, "corp-ca.pem");
      writeFileSync(ca, "-----BEGIN CERTIFICATE-----\n");
      const proxy = { HTTPS_PROXY: "http://user:secret@proxy.example.com:3128", NO_PROXY: "169.254.169.254" };
      for (const name of ["NODE_EXTRA_CA_CERTS", "AWS_CA_BUNDLE"]) {
        const r = run(w, shell, ["setup"], { env: { ...proxy, [name]: ca } });
        expect(r.status, name).toBe(0);
        const argv = argvOf(w);
        expect(argv, name).toContain(`${ca}:/ca/extra-ca.pem:ro`);
        expect(argv, name).toContain("NODE_EXTRA_CA_CERTS=/ca/extra-ca.pem");
        expect(argv, name).toContain("--allow-fs-read=/ca");
        for (const p of ["HTTPS_PROXY", "NO_PROXY", "https_proxy"]) expect(argv[argv.indexOf(p) - 1], p).toBe("-e");
        expect(argv.join(" "), name).not.toContain("secret");
      }
      // NODE_EXTRA_CA_CERTS is Node's own name, so it wins when both are set.
      const other = join(w.dir, "other.pem");
      writeFileSync(other, "x\n");
      run(w, shell, ["setup"], { env: { NODE_EXTRA_CA_CERTS: ca, AWS_CA_BUNDLE: other } });
      expect(argvOf(w)).toContain(`${ca}:/ca/extra-ca.pem:ro`);
      run(w, shell, ["setup"]);
      expect(argvOf(w).filter((a) => a.includes("/ca/"))).toEqual([]);
      rmSync(join(w.dir, "engine", "argv"));
      for (const bad of [join(w.dir, "absent.pem"), join(w.dir, "a:b.pem"), w.dir]) {
        if (bad.endsWith("a:b.pem")) writeFileSync(bad, "x\n");
        expect(code(run(w, shell, ["setup"], { env: { NODE_EXTRA_CA_CERTS: bad } })), bad).toBe("CA_BUNDLE");
      }
      expect(ran(w)).toBe(false);
    });

    // the kube client tunnels only through the proxy the container is handed; one on this machine's own address
    // is reachable from the container only on this machine's network. Its notice goes to stderr: stdout stays the
    // container's own, so `footprint --json` still parses.
    it("hands the container every proxy variable by name, and shares this machine's network for a loopback proxy", () => {
      const { w } = fresh();
      const names = ["HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "HTTP_PROXY", "http_proxy"];
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const own = run(w, shell, ["footprint", "--json"]);
      expect(own.status).toBe(0);
      const far = { HTTPS_PROXY: "http://user:secret@proxy.example.com:3128", no_proxy: "169.254.169.254" };
      let r = run(w, shell, ["setup"], { env: far });
      expect(r.status).toBe(0);
      let argv = argvOf(w);
      for (const p of names) expect(argv[argv.indexOf(p) - 1], p).toBe("-e");
      expect(argv).not.toContain("--network");
      expect(`${r.stdout}${r.stderr}`).not.toContain("HTTPS proxy");
      expect(`${r.stdout}${r.stderr}${argv.join(" ")}`).not.toContain("secret");
      for (const notLocal of ["http://127.proxy.corp.example:3128", "http://localhost.corp.example:3128"]) {
        r = run(w, shell, ["setup"], { env: { HTTPS_PROXY: notLocal } });
        expect(argvOf(w), notLocal).not.toContain("--network");
      }
      const locals = ["http://127.0.0.1:38719", "http://u:secret@LocalHost:3128/", "http://[::1]:8080", "127.0.0.2"];
      for (const local of locals) {
        r = run(w, shell, ["setup"], { env: { https_proxy: local } });
        expect(r.status, local).toBe(0);
        argv = argvOf(w);
        expect(argv[argv.indexOf("--network") + 1], local).toBe("host");
        expect(argv.indexOf("--network"), local).toBeLessThan(argv.indexOf("--tmpfs"));
        expect(r.stderr, local).toContain("shares this machine's network");
        expect(r.stdout, local).not.toContain("HTTPS proxy");
        expect(`${r.stdout}${r.stderr}`, local).not.toContain("secret");
      }
      for (const env of [far, { HTTPS_PROXY: "http://127.0.0.1:38719" }]) {
        const json = run(w, shell, ["footprint", "--json"], { env });
        expect(json.status).toBe(0);
        expect(json.stdout).toBe(own.stdout);
      }
      const rootless = "[name=seccomp,profile=builtin name=rootless name=cgroupns]";
      r = run(w, shell, ["setup"], { env: { HTTPS_PROXY: "http://127.0.0.1:38719", WD_SECURITY_OPTIONS: rootless } });
      expect(argvOf(w)).not.toContain("--network");
      expect(r.stderr).toContain("rootless Docker's containers cannot reach");
      r = run(w, shell, ["setup"]);
      expect(argvOf(w)).not.toContain("--network");
      expect(`${r.stdout}${r.stderr}`).not.toContain("HTTPS proxy");
    });

    it("hands the image the expiry of the session it exported or assumed, and none for a key that has none", () => {
      const { w } = fresh();
      writeFileSync(
        join(w.dir, "aws.env"),
        readFileSync(join(w.dir, "aws.env"), "utf8").replace("2030-01-01T00:00:00+00:00", "2029-05-06T07:08:09+00:00"),
      );
      expect(run(w, shell, ["setup"]).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=2029-05-06T07:08:09+00:00");
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists" } }).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=2030-01-01T00:00:00+00:00");
      writeFileSync(
        join(w.dir, "aws.env"),
        `export AWS_ACCESS_KEY_ID=${EXPORTED.key}\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      );
      expect(run(w, shell, ["setup"]).status).toBe(0);
      expect(argvOf(w).filter((a) => a.startsWith("WARDEN_SESSION_EXPIRES"))).toEqual([]);
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).not.toContain("expir");
    });

    it("takes a static session token's expiry from the profile, marked as the profile's, when the AWS CLI exports none", () => {
      const { w } = fresh();
      const reads = () => awsLog(w).split("configure get x_security_token_expires --profile dev").length - 1;
      const cfg = { AWS_PROFILE: "dev", WD_CFG_KEY: "aws_session_expiration", WD_CFG_VALUE: "2029-05-06T07:08:09Z" };
      expect(run(w, shell, ["setup"], { env: cfg }).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=2030-01-01T00:00:00+00:00");
      expect(reads()).toBe(0);
      const exported = readFileSync(join(w.dir, "aws.env"), "utf8");
      writeFileSync(join(w.dir, "aws.env"), exported.replace(/^export AWS_CREDENTIAL_EXPIRATION=.*\n/m, ""));
      expect(run(w, shell, ["setup"], { env: cfg }).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=profile-file:2029-05-06T07:08:09Z");
      expect(awsLog(w)).toContain("dev | configure get aws_session_expiration --profile dev");
      expect(reads()).toBe(1);
      const pwned = join(w.dir, "pwned");
      const hostile = [
        "soon",
        "----------",
        "-2029-05-06T07:08:09Z",
        "2029-05-06T07:08:09Z x",
        '"2029-05-06T07:08:09Z"',
        `$(touch ${pwned})`,
        "2029-05-06T07:08:09Z\n2029-05-06T07:08:09Z",
        `2029-05-06T07:08:09.${"1".repeat(30)}Z`,
      ];
      for (const v of hostile) {
        expect(run(w, shell, ["setup"], { env: { ...cfg, WD_CFG_VALUE: v } }).status, v).toBe(0);
        expect(argvOf(w), v).toContain("WARDEN_SESSION_EXPIRES=unknown");
      }
      expect(reads()).toBe(1 + hostile.length);
      expect(run(w, shell, ["setup"], { env: { ...cfg, AWS_PROFILE: `d$(touch ${pwned})` } }).status).toBe(0);
      expect(awsLog(w)).toContain(`configure get aws_session_expiration --profile d$(touch ${pwned})`);
      expect(existsSync(pwned)).toBe(false);
      // No AWS_PROFILE: keys in the environment are what the AWS CLI exported, so no profile's note is theirs.
      const bare = { WD_CFG_KEY: cfg.WD_CFG_KEY, WD_CFG_VALUE: cfg.WD_CFG_VALUE };
      const noProfile = () => awsLog(w).split(" | configure get aws_session_expiration\n").length - 1;
      expect(run(w, shell, ["setup"], { env: { ...bare, AWS_ACCESS_KEY_ID: "AKIAENVIRONMENT0001" } }).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=unknown");
      expect(noProfile()).toBe(0);
      expect(run(w, shell, ["setup"], { env: bare }).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=profile-file:2029-05-06T07:08:09Z");
      expect(noProfile()).toBe(1);
      writeFileSync(
        join(w.dir, "aws.env"),
        exported.replace(/^export AWS_(SESSION_TOKEN|CREDENTIAL_EXPIRATION)=.*\n/gm, ""),
      );
      expect(run(w, shell, ["setup"], { env: cfg }).status).toBe(0);
      expect(reads()).toBe(1 + hostile.length);
    });

    const readers = [
      ["whoami"],
      ["plan"],
      ["show", "--step", "A02", "--long"],
      ["answers", "--expert"],
      ["receipt"],
    ] as const;
    const agePrefix = `RELEASE_TOO_YOUNG: ${YOUNG.name} is installable from ${YOUNG_ONLY_AT(YOUNG)}.`;
    const earlyCommand = (command: string) => `warden --root-sha256=${sha(ROOT1)} ${command} --to ${YOUNG.name} --now`;
    const pins = (w: World) =>
      ["planning-release", "installer-release"].map((name) => {
        const path = join(w.data, "estate", name);
        return existsSync(path) ? readFileSync(path) : undefined;
      });

    const recordSetupMounts = (w: World) => {
      const docker = join(w.bin, "docker");
      const mounts = join(w.dir, "engine", "mounts");
      writeFileSync(
        docker,
        readFileSync(docker, "utf8").replace(
          "  run)\n",
          '  run)\n    for a; do case $a in *:/release:ro) printf "%s\\n" "$a" >>"$WD_ENGINE/mounts" ;; esac; done\n',
        ),
      );
      return mounts;
    };

    it("names the wait and early setup command when the prior release was withdrawn", () => {
      const { w } = fresh({
        publish: [V2, YOUNG],
        next: { withdraw: [V2.seq], minimum: YOUNG.seq },
      });
      const waiting = run(w, shell, ["setup"]);
      expect(code(waiting)).toBe("RELEASE_TOO_YOUNG");
      expect(waiting.stderr).toBe(
        `RELEASE_TOO_YOUNG: An earlier release was withdrawn. ${YOUNG.name} is installable from ${YOUNG_ONLY_AT(YOUNG)}. Continue early only with approval.\nNext:\n  ${earlyCommand("setup")}\n`,
      );
      expect(ran(w)).toBe(false);

      const afterFloor = Date.parse(YOUNG_ONLY_AT(YOUNG)) / 1000 + 1;
      writeFileSync(
        join(w.bin, "date"),
        `#!/bin/sh\nif [ "$*" = "-u +%s" ]; then echo ${afterFloor}; else exec /bin/date "$@"; fi\n`,
        { mode: 0o755 },
      );
      const ready = run(w, shell, ["setup"]);
      expect(ready.status, ready.stderr).toBe(0);
      expect(ready.stdout).toContain(`Verified Warden ${YOUNG.name}`);
    });

    it("gives no release date or early command when the index is empty", () => {
      const { w } = fresh({ publish: [] });
      const result = run(w, shell, ["setup"]);
      expect(code(result)).toBe("NO_RELEASE");
      expect(result.stderr).toBe("NO_RELEASE: No stable release is installable yet.\nNext:\n  warden releases\n");
      expect(ran(w)).toBe(false);
    });

    it.each([
      ["setup", ["setup"]],
      ["base-update", ["base-update"]],
      ["bundle fetch", ["bundle", "fetch"]],
      ["upgrade", ["upgrade", "--bundle", "missing.wdb"]],
      ["uninstall", ["uninstall"]],
    ])("refuses unnamed early approval for %s before fetching or opening a bundle", (_command, args) => {
      const { w } = fresh();
      const result = run(w, shell, [...args, "--now"]);
      expect(code(result)).toBe("USAGE");
      expect(result.stderr).toContain("--now needs the release named.");
      expect(result.stderr).toContain("Next:\n  warden ");
      expect(result.stderr).not.toMatch(/<(?:release|file|code)>/);
      expect(w.requests()).toEqual([]);
      expect(ran(w)).toBe(false);
    });

    it("leads an unnamed offline plan to help without inventing a bundle target", () => {
      const { w } = fresh();
      const bundle = join(w.dir, "Bob's bundle.wdb");
      const result = run(w, shell, ["upgrade", "--plan", "--bundle", bundle, "--now"]);
      expect(code(result)).toBe("USAGE");
      expect(result.stderr).toContain("Next:\n  warden help upgrade\n");
      expect(result.stderr).not.toContain("<release>");
      expect(w.requests()).toEqual([]);
    });

    it("names a release from the already verified index without making a request", () => {
      const { w } = fresh({ stored: { serial: 5, prev: sha("previous index"), releases: [V2] } });
      const result = run(w, shell, ["setup", "--now"]);
      expect(code(result)).toBe("USAGE");
      expect(result.stderr).toContain(`Next:\n  warden --root-sha256=${sha(ROOT1)} setup --to ${V2.name} --now\n`);
      expect(w.requests()).toEqual([]);
    });

    it("allows read-only caller inspection inside the 72-hour window without pinning a release", () => {
      const { w } = fresh({ publish: [YOUNG] });
      const r = run(w, shell, ["setup", "whoami", "--now"]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toContain("Caller:");
      expect(pins(w)).toEqual([undefined, undefined]);
    });

    it("requires the age floor for every other unpinned setup verb after early whoami cached a young release", () => {
      const { w } = fresh({ publish: [YOUNG] });
      const engineRuns = recordSetupMounts(w);
      const early = run(w, shell, ["setup", "whoami", "--to", YOUNG.name, "--now"]);
      expect(early.status, early.stderr).toBe(0);
      expect(early.stdout).toContain("Caller:");
      expect(argvOf(w)).not.toContain("--now");
      expect(argvOf(w)).not.toContain("--to");
      expect(pins(w)).toEqual([undefined, undefined]);
      const before = readFileSync(engineRuns);
      for (const args of [[], ...readers.filter(([r]) => r !== "whoami"), ["do", "--step", "A02"], ["go"]] as const) {
        const verb = args[0];
        const reader = readers.some(([r]) => r === verb) && verb !== "whoami";
        const command = earlyCommand("setup");
        const hint = `Continue early only with approval.${reader ? " Then repeat this command." : ""}\nNext:\n  ${command}`;
        const readerHint = `With approval to use it early, run setup first, then repeat this command.\nNext:\n  ${command}`;
        for (const named of [false, true]) {
          const r = run(w, shell, ["setup", ...args, ...(named ? ["--to", YOUNG.name] : [])]);
          expect(r.status).toBe(75);
          expect(r.stdout).toBe("");
          const guidance = named
            ? reader
              ? readerHint
              : "Run the same command then.\nNext:\n  warden releases"
            : hint;
          expect(r.stderr).toBe(`${agePrefix} ${guidance}\n`);
        }
        expect(code(run(w, shell, ["setup", ...args, "--now"]))).toBe("USAGE");
        if (verb === "receipt")
          expect(code(run(w, shell, ["setup", ...args, "--to", YOUNG.name, "--now"]))).toBe("USAGE");
      }
      expect(readFileSync(engineRuns)).toEqual(before);
      expect(pins(w)).toEqual([undefined, undefined]);
    });

    it("selects the mature release for flagless readers and preserves both kinds of approved pin", () => {
      const { w } = fresh({ publish: [V2, YOUNG] });
      const mounts = recordSetupMounts(w);
      expect(run(w, shell, ["setup", "whoami", "--to", YOUNG.name, "--now"]).status).toBe(0);
      function expectReadersOn(name: string) {
        for (const args of readers) {
          writeFileSync(mounts, "");
          const r = run(w, shell, ["setup", ...args], { env: { WD_LOCAL_EXIT: "0" } });
          expect(r.status, r.stderr).toBe(0);
          expect(readFileSync(mounts, "utf8")).toBe(`${join(w.data, "releases", name)}:/release:ro\n`);
        }
      }
      expectReadersOn(V2.name);
      for (const [index, name] of ["planning-release", "installer-release"].entries()) {
        const marker = join(w.data, "estate", name);
        writeFileSync(marker, `${YOUNG.name}\n`);
        const before = pins(w);
        expectReadersOn(YOUNG.name);
        const r = run(w, shell, ["setup", "whoami", "--to", YOUNG.name]);
        expect(r.status, r.stderr).toBe(0);
        expect(argvOf(w)).toContain(`${join(w.data, "releases", YOUNG.name)}:/release:ro`);
        expect(pins(w)).toEqual(before);
        const refused = run(w, shell, ["setup", "whoami", "--to", "v9.0.0"]);
        expect(code(refused)).toBe(index === 0 ? "RELEASE_UNKNOWN" : "RELEASE_PINNED");
        expect(pins(w)).toEqual(before);
        rmSync(marker);
      }
      // Under pinned Bash this took 64.1 s. Each reader and both install pins require a fresh command.
    }, 195_000);

    it("lists early-release options for setup, bundled receipts and caller inspection", () => {
      const { w } = fresh({ publish: [YOUNG] });
      const r = run(w, shell, ["help", "setup", "--all"]);
      expect(r.status, r.stderr).toBe(0);
      for (const [verb] of readers) {
        const line = r.stdout.split("\n").find((line) => line.includes(`setup ${verb} --to <release>`));
        expect(line).toBeDefined();
        expect(line).toContain("[--now]");
        expect(line).toContain("--bundle <file>");
      }
    });

    it("lists the young release without opting in to run it", () => {
      const { w } = fresh({ publish: [YOUNG] });
      const r = run(w, shell, ["releases"]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toContain(YOUNG.name);
      expect(existsSync(join(w.data, "releases", YOUNG.name))).toBe(false);
    });

    it.each([
      [10, 80, 10],
      [80, 10, 10],
      [80, 80, 80],
      [72, 80, 72],
    ])("checks the later clock with signed age %i and published age %i", (signed, published, later) => {
      const hour = 3_600_000;
      const release = { ...YOUNG, date: ago(signed * hour) };
      const { w } = fresh({ publish: [release] });
      w.put(`${release.name}/release.txt.headers`, `Warden-Published-At: ${ago(published * hour)}\r\n`);
      writeFileSync(
        join(w.bin, "date"),
        `#!/bin/sh\ncase "$*" in "-u +%s") echo ${Date.parse(ago(0)) / 1000} ;; "-u +%Y-%m-%dT%H:%M:%SZ") echo ${ago(0)} ;; *) exec /bin/date "$@" ;; esac\n`,
        { mode: 0o755 },
      );
      const result = run(w, shell, ["setup"]);
      if (later < 72) {
        expect(code(result)).toBe("RELEASE_TOO_YOUNG");
        expect(result.stderr).toContain(`is installable from ${ago((later - 72) * hour)}.`);
      } else {
        expect(result.status, result.stderr).toBe(0);
        expect(result.stdout).toContain(`Verified Warden ${release.name}`);
      }
    });

    it.each(["", "2001-02-29T00:00:00Z"])("refuses a defective signed date (%j)", (date) => {
      const release = { ...YOUNG, date };
      const { w, next } = fresh({ publish: [release] });
      if (date === "") {
        const withoutDate = Buffer.from(next.toString().replace("  stable", " stable"));
        w.put("index.txt", withoutDate);
        w.sign("index.txt", withoutDate, w.relKeys, INDEX_NS, 11);
      }
      w.put(`${release.name}/release.txt.headers`, `Warden-Published-At: ${V2.date}\r\n`);
      const result = run(w, shell, ["setup"]);
      expect(code(result)).toBe("RELEASE_DATE_INVALID");
      expect(result.status).toBe(ExitCode.FAILED);
      expect(result.stderr).toContain("signed release date");
    });

    it.each([
      ["timezone offset", "2026-01-01T00:00:00+00:00", "RELEASE_DATE_INVALID"],
      ["lower-case t/z", "2026-01-01t00:00:00z", "RELEASE_DATE_INVALID"],
      ["fraction", "2026-01-01T00:00:00.000Z", "RELEASE_DATE_INVALID"],
      ["leap second", "2026-01-01T00:00:60Z", "RELEASE_DATE_INVALID"],
      ["month 13", "2026-13-01T00:00:00Z", "RELEASE_DATE_INVALID"],
      ["April 31", "2026-04-31T00:00:00Z", "RELEASE_DATE_INVALID"],
      ["pre-epoch", "1969-12-31T23:59:59Z", "RELEASE_DATE_INVALID"],
      ["five-digit year", "10000-01-01T00:00:00Z", "RELEASE_DATE_INVALID"],
      ["whitespace", " 2026-01-01T00:00:00Z", "INDEX_GRAMMAR"],
      ["digits only", "20260101000000", "RELEASE_DATE_INVALID"],
      ["overlong field", "1".repeat(128), "RELEASE_DATE_INVALID"],
      ["shell metacharacters", "$(false);&|", "RELEASE_DATE_INVALID"],
    ])("rejects a signed date with %s", (_label, date, refusal) => {
      const release = { ...YOUNG, date };
      const { w } = fresh({ publish: [release] });
      expect(code(run(w, shell, ["setup"]))).toBe(refusal);
    });

    it("uses a pinned older release's own age and retains its exact publication receipt", () => {
      const { w } = fresh({ publish: [V2, { ...YOUNG, date: "invalid" }] });
      const publication = ago(4 * DAY);
      w.put(`${V2.name}/release.txt.headers`, `Warden-Published-At: ${publication}\r\n`);
      expect(code(run(w, shell, ["setup"]))).toBe("RELEASE_DATE_INVALID");
      const result = run(w, shell, ["setup", "--to", V2.name]);
      expect(result.status, result.stderr).toBe(0);
      expect(readFileSync(join(w.data, "releases", V2.name, "publication.txt"), "utf8")).toBe(`${publication}\n`);
    });

    it("counts the age from the origin even when both signed dates are backdated", () => {
      const { w } = fresh({ publish: [V1, V2] });
      w.put(`${V2.name}/release.txt.headers`, `Warden-Published-At: ${YOUNG.date}\r\n`);
      expect(code(run(w, shell, ["setup", "--to", V2.name]))).toBe("RELEASE_TOO_YOUNG");
      expect(run(w, shell, ["setup"]).stdout).toContain(`Verified Warden ${V1.name}`);
    });

    it.each([
      "",
      "Warden-Published-At:\r\n",
      "Warden-Published-At: invalid\r\n",
      "Warden-Published-At: 2001-02-29T00:00:00Z\r\n",
      "Warden-Published-At: 9999-01-01T00:00:00Z\r\n",
      `Warden-Published-At: ${V2.date}\r\nWarden-Published-At: ${V2.date}\r\n`,
      // A header of an earlier response on the same connection (a proxy's) is not the release record's.
      `Warden-Published-At: ${V2.date}\r\n\r\nHTTP/2 200\r\n`,
    ])("refuses an unproven publication time (%j), and never falls back to an older release", (header) => {
      const { w } = fresh();
      w.put(`${V2.name}/release.txt.headers`, header);
      expect(code(run(w, shell, ["setup", "--to", V2.name]))).toBe("RELEASE_PUBLICATION_UNPROVEN");
      expect(code(run(w, shell, ["setup"]))).toBe("RELEASE_PUBLICATION_UNPROVEN");
      expect(awsLog(w)).toBe("");
      const early = run(w, shell, ["setup", "--to", V2.name, "--now"]);
      expect(early.status, early.stderr).toBe(0);
    });

    it("dates only the bytes the index names: another record behind the header stops with one hash refusal", () => {
      const { w } = fresh();
      w.put(`${V2.name}/release.txt`, "wardensec-release 2\nend\n");
      const want = `RELEASE_HASH: The release record for ${V2.name} does not match the signed index.\nNext:\n  Repeat this command once from another network. If it stops again, do not install this release. Send the code above to security@wardensec.ai.\n`;
      expect(run(w, shell, ["setup", "--to", V2.name]).stderr).toBe(want);
      expect(run(w, shell, ["setup"]).stderr).toBe(want.replace(` for ${V2.name}`, ""));
      expect(awsLog(w)).toBe("");
    });
  });
}

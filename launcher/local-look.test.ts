// biome-ignore lint/style/noRestrictedImports: test only, Ctrl-C needs the launcher in a process group of its own
import { spawn } from "node:child_process";
import { once } from "node:events";
import { existsSync, mkdirSync, readdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { recordCleanup } from "../src/setup/cleanup-receipt.js";
import { nodeNamesIo } from "../src/setup/names-io.js";
import { ago, DAY, env, HOST_ARCH, imageIds, launcherText, ROOT1, run, SHELLS, sha, trialPins } from "./fixture.js";
import { setupWorld } from "./setup-world.js";

const host = "console.log(JSON.stringify(process.argv.slice(2)))\n";
const viewer = "// viewer\n";
const release = {
  name: "v1.0.0",
  seq: 2,
  date: ago(10 * DAY),
  channel: "stable",
  launcher: `#!/bin/sh\n${trialPins(viewer, host)}\n`,
} as const;
const scope = ["--region", "us-east-1", "--expect-account", "000000000001", "--expect-partition", "aws"];
const PINS = /^set -eu; WD_TRIAL_HELPER_SHA256=[a-f0-9]{64} WD_TRIAL_HOST_SHA256=[a-f0-9]{64}$/m;
const TERMINAL = "{ [ -t 0 ] && [ -t 1 ]; } || wd_die TERMINAL_REQUIRED";

// The fixture release signs a tiny image. Stand in only for copying from
// that image and the two helpers. Run the built launcher and its trust checks.
function standInDocker(launcher: string): string {
  const docker = 'env -i PATH="$PATH" "$wd_docker" --host "$wd_socket" "$@"';
  expect(launcher).toContain(docker);
  return launcher.replace(
    docker,
    [
      'echo "$1" >>engine-steps',
      "case $1 in",
      "container) return 0 ;;",
      'create) echo "' + "b".repeat(64) + '" ;;',
      // Docker reports each copy on standard error, as the real engine does.
      'cp) cp "${2##*/}" "$3" && echo "Successfully copied 2.05kB to $3" >&2 ;;',
      'rm) echo "$*" >>removed ;;',
      '*) docker "$@" ;;',
      "esac",
    ].join("\n"),
  );
}

for (const shell of SHELLS) {
  it(`routes a verified first look and local readiness through the same image under ${shell.name}`, () => {
    // The selected release is newer than this launcher: its own launcher signs other helpers, and is only read.
    const newer = launcherText().replace(PINS, `${trialPins(viewer, host)}\n: >"$HOME/release-launcher-ran"`);
    expect(newer).not.toBe(launcherText());
    const w = setupWorld({ ...release, launcher: newer });
    writeFileSync(
      join(w.bin, "aws"),
      '#!/bin/sh\n[ "$*" = "configure export-credentials help" ] || exit 99\nprintf "%s | %s\\n" "$AWS_PROFILE" "$*" >>"$WD_AWS_LOG"\n',
    );
    writeFileSync(join(w.dir, "trial-host.mjs"), host);
    writeFileSync(join(w.dir, "trial-viewer.mjs"), viewer);
    const launcher = standInDocker(readFileSync(w.launcher, "utf8"));
    expect(launcher).not.toContain(sha(host));
    expect(launcher).not.toContain(sha(viewer));
    writeFileSync(w.launcher, launcher);
    for (const args of [["try"], ["post-quantum", "--local"]]) {
      const unpinned = run(w, shell, args);
      expect(unpinned.status).not.toBe(0);
      expect(unpinned.stderr).toContain("TERMINAL_REQUIRED");
      expect(existsSync(w.curlLog)).toBe(args[0] !== "try");
      const result = run(w, shell, [
        "--profile=team",
        ...args,
        ...scope,
        "--hosting",
        "eks",
        "--hint-cluster",
        "green",
        "--keep",
      ]);
      expect(result.status, result.stdout + result.stderr).toBe(0);
      expect(result.stdout + result.stderr).not.toContain("Successfully copied");
      const input = JSON.parse(result.stdout.trim().split("\n").at(-1) ?? "");
      expect(input).toEqual(
        expect.arrayContaining([
          `--image=${imageIds(release, HOST_ARCH)[1]}`,
          `--root-sha256=${sha(ROOT1)}`,
          "--resolve-source",
          "--release=v1.0.0",
          "--profile-name=team",
          "--region=us-east-1",
          "--expect-account=000000000001",
          "--expect-partition=aws",
          "--hosting=eks",
          "--hint-cluster=green",
          "--keep",
        ]),
      );
      expect(input.includes("--post-quantum")).toBe(args[0] === "post-quantum");
      const calls = readFileSync(join(w.dir, "aws.log"), "utf8").trim().split("\n");
      expect(calls.every((call) => call.endsWith("| configure export-credentials help"))).toBe(true);
      expect(existsSync(join(w.data, "estate", "answers.json"))).toBe(false);
    }
    expect(readFileSync(join(w.dir, "removed"), "utf8").trim().split("\n")).toHaveLength(2);

    // The account question, asked as at a terminal: the ID is taken as the AWS console shows it, and three wrong
    // entries stop the command before anything is read.
    expect(launcher).toContain(TERMINAL);
    writeFileSync(w.launcher, launcher.replace(TERMINAL, "true || wd_die TERMINAL_REQUIRED"));
    const question = "Enter the 12-digit ID of the AWS account to read in us-east-1 with profile team:";
    const typed = run(w, shell, ["--profile=team", "try", "--region", "us-east-1"], {
      input: "12345\n 0000-0000 0001\r\n",
    });
    expect(typed.status, typed.stdout + typed.stderr).toBe(0);
    expect(typed.stdout.split(question)).toHaveLength(3);
    expect(typed.stdout).toContain("That is not a 12-digit AWS account ID. Try again.");
    expect(JSON.parse(typed.stdout.trim().split("\n").at(-1) ?? "")).toEqual(
      expect.arrayContaining(["--expect-account=000000000001", "--expect-partition=aws", "--region=us-east-1"]),
    );
    const wrong = run(w, shell, ["try", "--region", "us-east-1"], { input: "one\n12\n1234567890123\nlate\n" });
    expect(wrong.status).toBe(64);
    expect(wrong.stdout.split("with your default AWS sign-in:")).toHaveLength(4);
    expect(wrong.stderr).toContain("USAGE: An AWS account ID has 12 digits, such as 1234-5678-9012. Nothing was read.");
    expect(readFileSync(join(w.dir, "removed"), "utf8").trim().split("\n")).toHaveLength(3);
    expect(existsSync(join(w.home, "release-launcher-ran"))).toBe(false);
  }, 120000);

  it.each(["trial-host.mjs", "trial-viewer.mjs"])(
    `refuses a copied %s that differs from the selected release's hash under ${shell.name}`,
    (file) => {
      const w = setupWorld(release);
      writeFileSync(join(w.bin, "aws"), '#!/bin/sh\n[ "$*" = "configure export-credentials help" ]\n');
      const copied = { "trial-host.mjs": host, "trial-viewer.mjs": viewer, [file]: `${host}// changed\n` };
      for (const [name, body] of Object.entries(copied)) writeFileSync(join(w.dir, name), body);
      // This launcher's own hashes match the changed copy, so only the release's can refuse it.
      const own = trialPins(copied["trial-viewer.mjs"], copied["trial-host.mjs"]);
      writeFileSync(w.launcher, standInDocker(readFileSync(w.launcher, "utf8")).replace(PINS, own));
      const changed = run(w, shell, ["try", ...scope]);
      expect(changed.status, changed.stdout + changed.stderr).toBe(1);
      expect(changed.stderr).toContain(
        "FILE_HASH: The local look helpers do not match the ones release v1.0.0 signed.",
      );
      expect(changed.stdout).not.toContain("--resolve-source");
      expect(readFileSync(join(w.dir, "engine-steps"), "utf8")).toMatch(/^cp\ncp\nrm$/m);
    },
    120000,
  );

  // Ctrl-C reaches the whole foreground group: the launcher, any shell in between and the host. The host takes a
  // moment to clean up, and only its status says whether that worked.
  it.each([
    [130, "a stopped look"],
    [1, "a cleanup that failed"],
  ])(
    `ends with the host's own status %i after Ctrl-C (%s) under ${shell.name}`,
    async (status) => {
      const body = [
        'import { writeFileSync } from "node:fs";',
        'process.on("SIGINT", () => setTimeout(() => {',
        '  writeFileSync("host-ended", process.env.DOCKER_HOST);',
        `  process.exit(${status});`,
        "}, 300));",
        "setTimeout(() => process.exit(99), 30_000);",
        'console.log("host ready");',
      ].join("\n");
      const w = setupWorld({ ...release, launcher: `#!/bin/sh\n${trialPins(viewer, body)}\n` });
      writeFileSync(join(w.bin, "aws"), '#!/bin/sh\n[ "$*" = "configure export-credentials help" ]\n');
      writeFileSync(join(w.dir, "trial-host.mjs"), body);
      writeFileSync(join(w.dir, "trial-viewer.mjs"), viewer);
      writeFileSync(w.launcher, standInDocker(readFileSync(w.launcher, "utf8")));
      const [command = "", ...pre] = shell.argv;
      const child = spawn(command, [...pre, w.launcher, "try", ...scope], { cwd: w.dir, env: env(w), detached: true });
      let said = "";
      const hear = (chunk: Buffer) => {
        const before = said.includes("host ready");
        said += chunk.toString();
        if (!before && said.includes("host ready") && child.pid) process.kill(-child.pid, "SIGINT");
      };
      child.stdout.on("data", hear);
      child.stderr.on("data", hear);
      const [code, signal] = await once(child, "close");
      expect({ code, signal }, said).toEqual({ code: status, signal: null });
      expect(readFileSync(join(w.dir, "host-ended"), "utf8")).toMatch(/^unix:\/\//);
      expect(existsSync(join(w.data, "lock"))).toBe(false);
      expect(readdirSync(w.tmp)).toEqual([]);
    },
    120_000,
  );

  const line = trialPins(viewer, host);
  it.each([
    ["no hash line", "set -eu"],
    ["two hash lines", `${line}\n${line}`],
    ["two different hash lines", `${line}\n${trialPins(host, viewer)}`],
    ["a short hash", line.slice(0, -1)],
    ["a long hash", `${line}0`],
    ["an uppercase hash", line.replace(sha(viewer), sha(viewer).toUpperCase())],
    ["one hash", line.replace(/ WD_TRIAL_HOST_SHA256=.*/, "")],
    ["text after the hashes", `${line}; true`],
    ["text before the line", `: ${line}`],
    ["a carriage return", `${line}\r`],
  ])(
    `refuses a release with %s before the account question under ${shell.name}`,
    (_name, text) => {
      const w = setupWorld({ ...release, launcher: `#!/bin/sh\n${text}\n` });
      writeFileSync(join(w.bin, "aws"), '#!/bin/sh\n[ "$*" = "configure export-credentials help" ]\n');
      const launcher = standInDocker(readFileSync(w.launcher, "utf8"));
      expect(launcher).toContain(TERMINAL);
      writeFileSync(w.launcher, launcher.replace(TERMINAL, "true || wd_die TERMINAL_REQUIRED"));
      const result = run(w, shell, ["try", "--region", "us-east-1"], { input: "000000000001\n" });
      expect(result.status, result.stdout + result.stderr).toBe(1);
      expect(result.stderr).toContain("FILE_HASH: This release does not include signed local look helpers.");
      expect(result.stdout).not.toContain("Enter the 12-digit ID");
      expect(readFileSync(join(w.dir, "engine-steps"), "utf8")).not.toMatch(/^(container|create|cp)$/m);
    },
    120000,
  );

  it.each([
    ["create", "INT"],
    ["trial-host.mjs", "TERM"],
    ["trial-viewer.mjs", "HUP"],
    ["trial-host.mjs", "INT"],
    ["create", "failed"],
    ["trial-viewer.mjs", "failed"],
    ["rm", "stuck"],
    ["container", "occupied"],
  ])(
    `cleans up only its own helper on %s (%s) under ${shell.name}`,
    (step, fault) => {
      const w = setupWorld(release);
      writeFileSync(join(w.bin, "aws"), '#!/bin/sh\n[ "$*" = "configure export-credentials help" ]\n');
      const launcher = readFileSync(w.launcher, "utf8").replace(
        'env -i PATH="$PATH" "$wd_docker" --host "$wd_socket" "$@"',
        [
          'echo "$*" >>calls',
          "case $1 in",
          'container) if [ "$WD_FAULT" = occupied ]; then echo occupied; elif [ -f present ]; then cat present; fi; return 0 ;;',
          'create) echo "$3" >present; echo "' + "b".repeat(64) + '" ;;',
          'cp) : >"$3" ;;',
          'rm) [ "$WD_FAULT" = stuck ] || rm -f present; return 0 ;;',
          '*) docker "$@"; return ;;',
          "esac",
          'case "$*" in "$WD_STEP "* | *"/$WD_STEP "*) [ "$WD_FAULT" != failed ] || return 1; kill -"$WD_FAULT" "$$" ;; esac',
        ].join("\n"),
      );
      writeFileSync(w.launcher, launcher);
      const result = run(w, shell, ["try", ...scope], { env: { WD_STEP: step, WD_FAULT: fault } });
      const calls = readFileSync(join(w.dir, "calls"), "utf8");
      expect(result.status).not.toBe(0);
      if (fault === "occupied") {
        expect(calls).not.toMatch(/^(create|rm) /m);
        return;
      }
      const name = /^create --name (wd-trial-helpers-[a-f0-9]{32}) /m.exec(calls)?.[1];
      expect(name, calls).toBeDefined();
      expect(calls).toContain("--tmpfs /tmp:ro,nosuid,nodev,noexec");
      expect(calls).toContain(`rm -v ${name}\n`);
      expect(calls.trim().split("\n").at(-1)).toMatch(/^container ls /);
      expect(existsSync(join(w.dir, "present"))).toBe(fault === "stuck");
      if (fault === "stuck") expect(result.stderr).toContain("IMAGE_LOAD");
      expect(existsSync(join(w.data, "lock"))).toBe(false);
    },
    120_000,
  );

  it(`checks the release before the account question and offers --now for a young one under ${shell.name}`, () => {
    const w = setupWorld({ ...release, date: ago(DAY) });
    writeFileSync(join(w.bin, "aws"), '#!/bin/sh\n[ "$*" = "configure export-credentials help" ] || exit 99\n');
    const terminal = "{ [ -t 0 ] && [ -t 1 ]; } || wd_die TERMINAL_REQUIRED";
    const original = readFileSync(w.launcher, "utf8");
    expect(original).toContain(terminal);
    writeFileSync(
      w.launcher,
      original
        .replace('env -i PATH="$PATH" "$wd_docker" --host "$wd_socket" "$@"', "true")
        .replace(terminal, "true || wd_die TERMINAL_REQUIRED"),
    );
    for (const args of [["try"], ["post-quantum", "--local"]]) {
      const early = `  warden --profile=team --root-sha256=${sha(ROOT1)} ${args.join(" ")} --to v1.0.0 --region us-east-1 --now\n`;
      const asked = run(w, shell, ["--profile=team", ...args, "--region", "us-east-1"], { input: "000000000001\n" });
      expect(asked.status).toBe(75);
      expect(asked.stdout).not.toContain("Enter the 12-digit ID");
      expect(asked.stderr).toMatch(
        /^RELEASE_TOO_YOUNG: v1\.0\.0 is installable from \S+Z\. Continue early only with approval\.\nNext:\n/,
      );
      expect(asked.stderr.split("Next:\n")[1]).toBe(early);
      const named = run(w, shell, ["--profile=team", ...args, "--to", "v1.0.0", "--region", "us-east-1"]);
      expect(named.status).toBe(75);
      expect(named.stderr).toMatch(
        /^RELEASE_TOO_YOUNG: v1\.0\.0 is installable from \S+Z\. Run the same command then, or use it early with --now\.\nNext:\n/,
      );
      expect(named.stderr.split("Next:\n")[1]).toBe(early);
    }
  }, 120000);

  it.each(["rootless", "userns"])(`rejects %s before downloading the trial under ${shell.name}`, (mode) => {
    const w = setupWorld(release);
    writeFileSync(join(w.bin, "docker"), `#!/bin/sh\ncase "$*" in *SecurityOptions*) echo "[name=${mode}]" ;; esac\n`);
    const result = run(w, shell, ["--profile=team", "try", ...scope]);
    expect(result.stderr).toContain("ENGINE_DOWN");
    expect(result.stderr).toMatch(/warden --profile=team .*setup/);
    expect(existsSync(w.curlLog)).toBe(false);
  });

  it(`shows a missing Region example with the selected profile under ${shell.name}`, () => {
    const w = setupWorld(release);
    writeFileSync(join(w.bin, "docker"), "#!/bin/sh\nexit 0\n");
    writeFileSync(join(w.bin, "aws"), '#!/bin/sh\n[ "$*" = "configure export-credentials help" ]\n');
    const result = run(w, shell, ["--profile=team", "try"], { env: { AWS_DEFAULT_REGION: "", AWS_REGION: "" } });
    expect(result.stderr).toContain("warden --profile=team try --region us-east-1");
    expect(existsSync(w.curlLog)).toBe(false);
  });

  it(`checks each local prerequisite before release access under ${shell.name}`, () => {
    const w = setupWorld(release);
    const original = readFileSync(w.launcher, "utf8").replace(
      'env -i PATH="$PATH" "$wd_docker" --host "$wd_socket" "$@"',
      "true",
    );
    for (const [from, to, message] of [
      ["case $(uname -s) in\n    Linux) ;;", "case Darwin in\n    Linux) ;;", "On macOS, save your answers"],
      ["wd_docker=$(command -v docker)", "wd_docker=$(false)", "Install Docker on PATH"],
      ["node -p 'process.versions.node'", "false", "Node.js 22.21 or later"],
      ["node -p 'process.versions.node'", "echo 22.20.9", "Node.js 22.21 or later"],
      [
        'if [ -S "$wd_path" ] && [ ! -w "$wd_path" ]; then\n    wd_die ENGINE_DOWN',
        "if true; then\n    wd_die ENGINE_DOWN",
        "Permission denied at the selected Docker socket",
      ],
      ["wd_trial_docker() { true;", "wd_trial_docker() { false;", "Start the Docker daemon"],
      ["command -v aws", "false", "Install AWS CLI v2 on PATH"],
      ["aws configure export-credentials help", "false", "configure export-credentials"],
    ] as const) {
      expect(original).toContain(from);
      writeFileSync(w.launcher, original.replace(from, to));
      for (const args of [["try"], ["post-quantum", "--local"]]) {
        const result = run(w, shell, [...args, ...scope]);
        expect(result.stderr, message).toContain(message);
        if (to.includes("Darwin"))
          expect(result.stderr).toContain("Warden makes no AWS changes until you approve the plan.");
        expect(result.status).toBe(to.includes("Darwin") ? 1 : 65);
        expect(result.stdout).toContain("Checking prerequisites...");
        expect(existsSync(w.curlLog)).toBe(false);
      }
    }
  }, 120000);

  it(`keeps the pinned scope when handing a local look to macOS setup under ${shell.name}`, () => {
    const w = setupWorld(release);
    writeFileSync(join(w.bin, "uname"), "#!/bin/sh\necho Darwin\n", { mode: 0o755 });
    const result = run(w, shell, [
      "--profile=team",
      "try",
      ...scope,
      "--hosting",
      "eks",
      "--hint-cluster",
      "green",
      "--to",
      release.name,
      "--now",
      "--keep",
    ]);
    expect(result.stderr).toContain("ARCH:");
    expect(result.stderr.split("Next:\n")[1]?.trim()).toBe(
      `warden --profile=team setup --to ${release.name} --hosting eks --region us-east-1 --expect-account 000000000001 --expect-partition aws --hint-cluster green --now`,
    );
    expect(existsSync(w.curlLog)).toBe(false);
  });

  it(`pins the local Docker endpoint without sending the provider environment under ${shell.name}`, () => {
    const w = setupWorld(release);
    const host = "unix:///work/test user/.docker/run/docker.sock";
    writeFileSync(
      join(w.bin, "docker"),
      '#!/bin/sh\n[ -z "$AWS_PROFILE$NODE_OPTIONS$DOCKER_CONTEXT" ] || exit 1\nprintf "%s\\n" "$@" >engine-call\nexit 1\n',
      { mode: 0o755 },
    );
    const result = run(w, shell, ["--profile=team", "try", ...scope], {
      env: { DOCKER_HOST: host, DOCKER_CONTEXT: "other" },
    });
    expect(result.stderr).toContain("Start the Docker daemon");
    expect(readFileSync(join(w.dir, "engine-call"), "utf8").split("\n").slice(0, 3)).toEqual(["--host", host, "info"]);
    const remote = run(w, shell, ["try", ...scope], { env: { DOCKER_HOST: "tcp://example.invalid:2375" } });
    expect(remote.stderr).toContain("local Unix socket");
  });

  it(`gives a single local cleanup command and shared requirements under ${shell.name}`, () => {
    const w = setupWorld(release);
    for (const args of [
      ["try", "--cleanup"],
      ["post-quantum", "--local", "--clear"],
    ]) {
      const result = run(w, shell, args);
      expect(result.status).toBe(64);
      expect(result.stderr.split("Next:\n")).toEqual([expect.any(String), "  warden try --clear\n"]);
      expect(result.stderr).not.toContain("uninstall");
    }
    for (const command of ["try", "post-quantum"]) {
      const text = run(w, shell, ["help", command]).stdout;
      for (const word of [
        "does not scan this machine",
        "Linux",
        "Docker on PATH",
        "Node.js 22.21+",
        "AWS CLI",
        "Finish",
        "Enter",
        "--expect-account",
        "--expect-partition",
        "--region",
        "--keep",
        "--hint-cluster",
      ])
        expect(text).toContain(word);
      if (command === "post-quantum") expect(text).not.toContain("--clear");
      expect(text).not.toContain("remove it..");
      for (const line of text.split("\n")) expect(line.length, line).toBeLessThanOrEqual(80);
    }
    expect(run(w, shell, ["help"]).stdout).toMatch(
      /^ {2}try +Check AWS load balancer and CloudFront TLS from Linux\n {2}setup +Start setup and save your answers\n {2}setup plan +Preview the saved answers$/m,
    );
    expect(run(w, shell, ["help", "setup", "--all"]).stdout).toContain("--hosting eks --hint-cluster");
  });

  it(`clears a kept look after an upgrade without running the old helper under ${shell.name}`, () => {
    const w = setupWorld(release);
    expect(run(w, shell, ["try", "--clear"]).stdout).toContain("no local snapshot");
    const dir = join(w.data, "trial");
    const saved = join(dir, "snapshot.json");
    mkdirSync(dir, { mode: 0o700 });
    writeFileSync(saved, "kept", { mode: 0o600 });
    writeFileSync(join(w.data, "trial-host.mjs"), "throw Error('unverified helper ran')");
    const journalDir = join(w.data, "estate");
    mkdirSync(journalDir, { recursive: true });
    writeFileSync(join(journalDir, "install-id"), "abcdefgh\n");
    recordCleanup({ journalDir }, nodeNamesIo());
    expect(run(w, shell, ["uninstall", "--cleanup"]).stderr).toContain("warden try --clear");
    const cleared = run(w, shell, ["try", "--clear"]);
    expect(cleared.status, cleared.stderr).toBe(0);
    expect(cleared.stdout).toContain("Removed the local snapshot.");
    expect(existsSync(saved)).toBe(false);
    expect(existsSync(w.curlLog)).toBe(false);
    expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
    const cleanup = run(w, shell, ["uninstall", "--cleanup"]);
    expect(cleanup.status, cleanup.stderr).toBe(0);
    expect(existsSync(dir)).toBe(false);
  });

  it(`checks Docker for a stopped look before clearing it under ${shell.name}`, () => {
    const w = setupWorld(release);
    const dir = join(w.data, "trial");
    const id = "a".repeat(32);
    const marker = join(dir, "session.active");
    const log = join(w.dir, "trial-docker.log");
    const socket = { env: { DOCKER_HOST: "unix:///var/run/docker.sock" } };
    const docker = (body: string) =>
      writeFileSync(join(w.bin, "docker"), `#!/bin/sh\necho "$DOCKER_CONFIG|$*" >>'${log}'\n${body}\n`, {
        mode: 0o755,
      });
    mkdirSync(join(marker, id), { recursive: true, mode: 0o700 });
    writeFileSync(join(dir, "snapshot.json"), "kept", { mode: 0o600 });

    docker("exit 1");
    const refused = run(w, shell, ["try", "--clear"], socket);
    expect(refused.status).not.toBe(0);
    expect(refused.stderr).toContain("Check the Docker daemon");
    expect(existsSync(join(marker, id))).toBe(true);
    expect(existsSync(join(dir, "snapshot.json"))).toBe(true);

    docker("exit 0");
    const cleared = run(w, shell, ["try", "--clear"], socket);
    expect(cleared.status, cleared.stderr).toBe(0);
    expect(cleared.stdout).toContain("Removed the local snapshot.");
    expect(readdirSync(dir)).toEqual([]);
    const calls = readFileSync(log, "utf8").trim().split("\n");
    expect(calls.some((call) => call.includes("container ls --all"))).toBe(true);
    // Each call gets an empty config directory inside the look's own folder, never the person's Docker config.
    for (const call of calls) expect(call.startsWith(`${dir}/docker-`), call).toBe(true);
  });

  it(`keeps live and linked snapshots during an upgrade under ${shell.name}`, () => {
    for (const linked of [true, false]) {
      const w = setupWorld(release);
      const dir = join(w.data, "trial");
      mkdirSync(dir, { mode: 0o700 });
      const saved = join(dir, "snapshot.json");
      const other = join(w.dir, "other");
      writeFileSync(other, "untouched", { mode: 0o600 });
      if (linked) symlinkSync(other, saved);
      else {
        writeFileSync(saved, "kept", { mode: 0o600 });
        mkdirSync(join(dir, `viewer-${process.pid}-${"a".repeat(32)}.active`));
      }
      const refused = run(w, shell, ["try", "--clear"]);
      expect(refused.status).not.toBe(0);
      expect(existsSync(saved)).toBe(true);
      expect(readFileSync(other, "utf8")).toBe("untouched");
    }
  });
}

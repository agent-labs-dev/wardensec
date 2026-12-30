// biome-ignore lint/style/noRestrictedImports: replay the launcher's own shell commands through its argument parser.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { ago, DAY, env, type Rel, run, SHELLS, serveIndex, sha, type World, world } from "./fixture.js";

const release: Rel = { name: "v1.2.3", seq: 1, date: ago(5 * DAY), channel: "stable" };
const scratch: World[] = [];
function fresh(young = false) {
  const w = world();
  scratch.push(w);
  const r = young ? { ...release, date: ago(3600000) } : release;
  w.publish(r, { minLauncher: 3 });
  serveIndex(w, { serial: 6, prev: sha(readFileSync(join(w.data, "trust/index.txt"))), releases: [r] });
  return w;
}
afterEach(() => {
  for (const w of scratch.splice(0)) rmSync(w.dir, { recursive: true, force: true });
});

it.skipIf(spawnSync("zsh", ["--version"]).status !== 0)(
  "keeps admission state local when sh persists function assignments",
  () => {
    const w = fresh();
    const dir = join(w.data, "releases", release.name);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "release.txt"), "");
    const script = readFileSync(w.launcher, "utf8");
    const target = script.slice(script.indexOf("wd_move_target() {"), script.indexOf("wd_cmd_eks_access() {"));
    const probe = spawnSync(
      "zsh",
      [
        "--emulate",
        "sh",
        "-ec",
        `
${target}
wd_data=$1 wd_to=$2 wd_bundle_file='' wd_plan_ref='' wd_age='' wd_x_exp=2099-01-01T00:00:00Z
wd_online() { wd_unchecked=1; wd_fresh=1; }
wd_local() { :; }
wd_admit() { :; }
wd_say() { :; }
wd_move_target
[ -z "$wd_plan_ref" ]
`,
        "warden",
        w.data,
        release.name,
      ],
      { encoding: "utf8" },
    );
    expect(probe.status, probe.stderr).toBe(0);
  },
);

const next = (text: string) => text.split("Next:\n")[1]?.trim() ?? "";
const argv = (w: World) => readFileSync(join(w.dir, "engine/argv"), "utf8").trim().split("\n");
for (const shell of SHELLS) {
  describe(shell.name, () => {
    const replay = (w: World, line: string) =>
      spawnSync(shell.argv[0] as string, [...shell.argv.slice(1), "-c", `warden() { "$WD_BIN" "$@"; }\n${line}`], {
        cwd: w.dir,
        env: env(w, { WD_BIN: w.launcher, WD_ROLE: "exists" }),
        encoding: "utf8",
        timeout: 60000,
      });

    it("replays a targeted offline receipt with the same archive and explicit approval", () => {
      const w = fresh();
      const pack = run(w, shell, ["bundle", "fetch", "--to", release.name]);
      expect(pack.status, pack.stderr).toBe(0);
      const file = join(w.dir, `warden-${release.name}.wdb`);
      const requests = w.requests();
      const args = ["setup", "receipt", "--to", release.name, "--bundle", file];
      const refused = run(w, shell, args);
      expect(refused.stderr).toContain("RELEASE_PUBLICATION_UNPROVEN");
      const line = next(refused.stderr);
      expect(line).toContain(`setup receipt --to ${release.name} --bundle '${file}' --now`);
      const r = replay(w, line);
      expect(r.status, r.stderr).toBe(0);
      expect(argv(w).slice(-2)).toEqual(["setup", "receipt"]);
      expect(run(w, shell, ["setup", "receipt", "--bundle", file, "--now"]).status).toBe(64);
      expect(w.requests()).toEqual(requests);
    }, 120000);

    const moves = [["rollback"], ["setup", "eks-access"]];
    for (const command of moves) {
      const move = [...command, "--to", release.name];
      it.each([
        ["revocation", "RELEASE_REVOKED"],
        ["withdrawal", "RELEASE_WITHDRAWN"],
        ["minimum", "RELEASE_BELOW_MINIMUM"],
      ] as const)(`checks a live %s before cached ${command.join(" ")}`, (_change, code) => {
        const w = fresh();
        const newer = { ...release, name: "v1.2.4", seq: 2 };
        w.publish(newer, { minLauncher: 3 });
        const releases = [release, newer];
        const initial = serveIndex(w, {
          serial: 6,
          prev: sha(readFileSync(join(w.data, "trust/index.txt"))),
          releases,
        });
        expect(run(w, shell, ["setup", "--to", release.name], { env: { WD_A02_DONE: "yes" } }).status).toBe(0);
        expect(run(w, shell, ["upgrade", "--to", newer.name], { env: { WD_UPGRADE_DONE: "yes" } }).status).toBe(0);
        const target = command[0] === "setup" && code !== "RELEASE_BELOW_MINIMUM" ? newer : release;
        const changed =
          code === "RELEASE_REVOKED"
            ? { revoke: releases.map((r) => r.name) }
            : code === "RELEASE_WITHDRAWN"
              ? { withdraw: [target.seq] }
              : { minimum: newer.seq };
        serveIndex(w, { serial: 7, prev: sha(initial), releases, ...changed }, { counter: 12 });
        rmSync(join(w.dir, "engine/argv"), { force: true });
        const before = w.requests().length;
        const result = run(w, shell, [...command, "--to", target.name]);
        expect(result.stderr).toContain(code);
        expect(
          w
            .requests()
            .slice(before)
            .some((r) => r.endsWith("/index.txt")),
        ).toBe(true);
        expect(existsSync(join(w.dir, "engine/argv"))).toBe(false);
      });

      it(`refreshes an expired index before cached ${command.join(" ")}`, () => {
        const w = fresh();
        const expired = serveIndex(w, {
          serial: 6,
          prev: sha(readFileSync(join(w.data, "trust/index.txt"))),
          releases: [release],
          expires: ago(DAY),
        });
        expect(run(w, shell, ["setup", "--to", release.name]).status).toBe(0);
        const current = serveIndex(w, { serial: 7, prev: sha(expired), releases: [release] }, { counter: 12 });
        const before = w.requests().length;
        const result = run(w, shell, move);
        expect(result.status, result.stderr).toBe(0);
        expect(
          w
            .requests()
            .slice(before)
            .some((r) => r.endsWith("/index.txt")),
        ).toBe(true);
        expect(readFileSync(join(w.data, "trust/index.txt"))).toEqual(current);
      });

      it(`checks live publication time for a bundled ${command.join(" ")} target`, () => {
        const w = fresh();
        const target = ["--to", release.name];
        expect(run(w, shell, ["bundle", "fetch", ...target]).status).toBe(0);
        const file = join(w.dir, `warden-${release.name}.wdb`);
        expect(run(w, shell, [...move, "--bundle", file, "--now"]).status).toBe(0);
        const receipt = join(w.data, "releases", release.name, "publication.txt");
        expect(existsSync(receipt)).toBe(false);
        const before = w.requests().length;
        const result = run(w, shell, move);
        expect(result.status, result.stderr).toBe(0);
        expect(
          w
            .requests()
            .slice(before)
            .some((r) => r.endsWith(`/${release.name}/release.txt`)),
        ).toBe(true);
        expect(readFileSync(receipt, "utf8").trim()).toBe(release.date);
        w.put(`${release.name}/release.txt.headers`, `Warden-Published-At: ${ago(DAY)}\r\n`);
        expect(run(w, shell, move).stderr).toContain("RELEASE_TOO_YOUNG");
      });
    }

    it.each(["setup", "base-update", "try"])("offers the pinned early command for %s with a bundle", (verb) => {
      const w = fresh();
      expect(run(w, shell, ["bundle", "fetch", "--to", release.name]).status).toBe(0);
      const file = join(w.dir, `warden-${release.name}.wdb`);
      const before = w.requests();
      rmSync(w.site, { recursive: true });
      const scope =
        verb === "try"
          ? ["--region", "us-east-1", "--expect-account", "000000000001", "--expect-partition", "aws", "--keep"]
          : verb === "base-update"
            ? ["--plan"]
            : ["--hosting", "eks"];
      if (verb === "try")
        writeFileSync(
          w.launcher,
          readFileSync(w.launcher, "utf8").replace(
            'env -i PATH="$PATH" "$wd_docker" --host "$wd_socket" "$@"',
            'docker "$@"',
          ),
        );
      const result = run(w, shell, ["--profile=team", verb, ...scope, "--bundle", file]);
      expect(result.stderr).toContain("RELEASE_PUBLICATION_UNPROVEN");
      const line = next(result.stderr);
      expect(line).toContain(`${verb} --to ${release.name} --bundle '${file}' ${scope.join(" ")} --now`);
      expect(line).toContain("--profile=team");
      expect(w.requests()).toEqual(before);
    });

    it("runs org with an equals release pin before or after the target", () => {
      const w = fresh();
      const pin = `--to=${release.name}`;
      const targets = ["000000000001", "ou-aaaa-bbbbbbbb"];
      const admin = run(w, shell, ["org", pin, "--admin-door"]);
      expect(admin.status, admin.stderr).toBe(0);
      expect(argv(w).slice(-3)).toEqual(["setup", "org", "--admin-door"]);
      const count = run(w, shell, ["org", ...targets, pin]);
      expect(count.status, count.stderr).toBe(0);
      expect(argv(w).slice(-4)).toEqual(["setup", "org", ...targets]);
    });

    it("verifies offline archives and consumes early approval before dispatching setup and organization commands", () => {
      const w = fresh(true);
      const target = ["--to", release.name];
      const pack = run(w, shell, ["bundle", "fetch", ...target, "--now"]);
      expect(pack.status, pack.stderr).toBe(0);
      const file = join(w.dir, `warden-${release.name}.wdb`);
      const options = ["--bundle", file, "--now"];
      const before = w.requests();
      rmSync(w.site, { recursive: true });
      for (const args of [["--admin-door"], ["000000000001", "ou-aaaa-bbbbbbbb"]]) {
        expect(run(w, shell, ["org", ...options, ...args]).stderr).toContain("--now needs");
        const r = run(w, shell, ["org", ...options, ...target, ...args]);
        expect(r.status, r.stderr).toBe(0);
        expect(argv(w).slice(-args.length - 2)).toEqual(["setup", "org", ...args]);
      }
      for (const [verb, ...rest] of [
        ["answers", "--footprint-size", "small"],
        ["plan"],
        ["show", "--step", "A02", "--parameter", "Label=urn:--now"],
        ["do", "--step", "A02", "--yes"],
        ["whoami"],
        ["go"],
      ] as const) {
        if (verb === "show") writeFileSync(join(w.data, "estate", "installer-release"), release.name);
        const cmd = ["setup", verb];
        expect(run(w, shell, [...cmd, ...options, ...rest]).stderr).toContain("--now needs");
        expect(run(w, shell, [...cmd, ...options, "--to", "v1.2.4", ...rest]).stderr).toContain("RELEASE_PINNED");
        const r = run(w, shell, [...cmd, ...target, ...options, ...rest]);
        expect(r.status, verb + r.stderr).toBe(0);
        const expected = verb === "whoami" ? cmd : [...cmd, ...target, ...rest];
        expect(argv(w).slice(-expected.length)).toEqual(expected);
      }
      expect(w.requests()).toEqual(before);
    }, 120000);

    it("keeps early access review, rollback and removal offline with the exact verified bundle", () => {
      const w = fresh(true);
      const target = ["--to", release.name];
      const pack = run(w, shell, ["bundle", "fetch", ...target, "--now"]);
      expect(pack.status, pack.stderr).toBe(0);
      const file = join(w.dir, `warden-${release.name}.wdb`);
      const bundle = ["--bundle", file];
      const record = join(w.data, "releases", release.name);
      const digest = sha(readFileSync(join(record, "release.txt")));
      const requests = w.requests();
      rmSync(w.site, { recursive: true });
      rmSync(record, { recursive: true });
      const access = ["setup", "eks-access"];
      const review = ["--plan-sha", "b".repeat(64), "--parameter", "WatchInsideEks=ARN"];
      for (const flags of [bundle, ["--now"]]) {
        expect(run(w, shell, [...access, ...flags]).status).toBe(64);
      }
      const wrong = run(w, shell, [...access, "--to", "v1.2.4", ...bundle, "--now"]);
      expect(wrong.stderr).toContain("RELEASE_PINNED");
      const blocked = run(w, shell, [...access, ...target, ...bundle, ...review]);
      expect(blocked.stderr).toContain("RELEASE_PUBLICATION_UNPROVEN");
      expect(next(blocked.stderr)).toContain(`setup eks-access --to ${release.name} --bundle '${file}'`);
      const fromBundle = run(w, shell, [...access, ...bundle, ...target, "--now", ...review]);
      expect(fromBundle.status, fromBundle.stderr).toBe(0);
      expect(argv(w).slice(-8)).toEqual([...access, ...target, ...review]);
      expect(w.requests()).toEqual(requests);
      const cached = run(w, shell, [...access, ...target, "--now"]);
      expect(cached.stderr).toContain("Could not check wardensec.ai for a withdrawal");
      expect(cached.status, cached.stderr).toBe(0);
      expect(argv(w).slice(-4)).toEqual([...access, ...target]);
      expect(run(w, shell, [...access, ...target]).stderr).toContain("RELEASE_PUBLICATION_UNPROVEN");
      for (const source of [bundle, []]) {
        const before = w.requests();
        const rollback = run(w, shell, ["rollback", ...target, ...source, "--now"]);
        if (source.length) expect(w.requests()).toEqual(before);
        else expect(rollback.stderr).toContain("Could not check wardensec.ai for a withdrawal");
        expect(rollback.status, rollback.stderr).toBe(0);
        expect(argv(w).slice(-6)).toEqual(["setup", "rollback", ...target, "--target-sha", digest]);
      }
      rmSync(record, { recursive: true });
      const estate = join(w.data, "estate", "abcdefgh");
      mkdirSync(estate, { recursive: true });
      const adopt = (value: string) =>
        writeFileSync(
          join(estate, "adopted"),
          `wardensec-adopted 1\ninstall abcdefgh\nrelease ${release.name}\nsha256 ${value}\nrecorded ${ago(0)}\nend\n`,
        );
      adopt("0".repeat(64));
      const beforeRemoval = w.requests();
      const mismatch = run(w, shell, ["uninstall", "--preview", ...bundle]);
      expect(mismatch.stderr).toContain("RELEASE_PINNED");
      expect(existsSync(record)).toBe(false);
      adopt(digest);
      const preview = run(w, shell, ["uninstall", "--preview", ...bundle]);
      expect(preview.status, preview.stderr).toBe(0);
      expect(argv(w).slice(-3)).toEqual(["setup", "uninstall", "--preview"]);
      expect(w.requests()).toEqual(beforeRemoval);
      expect(beforeRemoval.slice(requests.length).every((request) => request.endsWith("/index.txt"))).toBe(true);
    }, 180000);

    it("refuses early receipt approval without a bundle even with a release", () => {
      const w = fresh();
      const requests = w.requests();
      const r = run(w, shell, ["setup", "receipt", "--to", release.name, "--now"]);
      expect(r.status, r.stderr).toBe(64);
      expect(r.stderr).toContain("USAGE: --now requires an offline --bundle");
      expect(w.requests()).toEqual(requests);
    });

    it("keeps private CA guidance when fetching a move target fails", () => {
      const w = fresh();
      rmSync(w.site, { recursive: true });
      for (const command of moves) {
        const result = run(w, shell, [...command, "--to", release.name]);
        expect(result.stderr).toContain("INDEX_FETCH");
        expect(result.stderr).toContain("NODE_EXTRA_CA_CERTS");
      }
    });

    it("stages all bytes when the input filesystem returns short reads", () => {
      const w = fresh();
      expect(run(w, shell, ["bundle", "fetch", "--to", release.name]).status).toBe(0);
      const file = join(w.dir, "input.license");
      const bytes = "short reads".repeat(100);
      writeFileSync(file, bytes);
      const script = readFileSync(w.launcher, "utf8");
      const hook = "const [source, target, command] = process.argv.slice(2);";
      expect(script).toContain(hook);
      writeFileSync(
        w.launcher,
        script.replace(
          hook,
          `${hook}
const read = fs.readSync;
fs.readSync = (fd, data, offset = 0, length = data.length) => read(fd, data, offset, Math.min(length, 7), null);`,
        ),
      );
      const result = run(w, shell, ["license", "check", file]);
      expect(result.status, result.stderr).toBe(0);
      expect(readFileSync(join(w.dir, "engine/input"), "utf8")).toBe(bytes);
    });

    it.each([
      ["Darwin", ".colima/default"],
      ["Darwin", ".rd"],
      ["Darwin", ".lima/default/sock"],
      ["Linux", ".docker/desktop"],
      ["Linux", "run"],
    ])("probes past stale sockets on %s for %s", async (os, live) => {
      const w = fresh();
      writeFileSync(
        join(w.bin, "uname"),
        `#!/bin/sh\nif [ "$1" = -s ]; then echo ${os}; else exec /usr/bin/uname "$@"; fi\n`,
        { mode: 0o755 },
      );
      const sockets = [".docker/run", live].map((dir) => join(w.home, dir, "docker.sock"));
      const servers = sockets.map(() => createServer());
      try {
        for (const [i, path] of sockets.entries()) {
          mkdirSync(join(path, ".."), { recursive: true });
          await new Promise<void>((resolve, reject) => servers[i]?.once("error", reject).listen(path, resolve));
        }
        const docker = join(w.bin, "docker");
        writeFileSync(
          docker,
          readFileSync(docker, "utf8").replace(
            "#!/bin/sh",
            `#!/bin/sh
printf '%s\\n' "$DOCKER_HOST" >>"$WD_ENGINE/probes"
[ "$DOCKER_HOST" = "unix://$HOME/${live}/docker.sock" ] || exit 1`,
          ),
        );
        const result = run(w, shell, ["setup", "--to", release.name], {
          env: { XDG_RUNTIME_DIR: join(w.home, "run") },
        });
        expect(result.status, result.stderr).toBe(0);
        const probes = readFileSync(join(w.dir, "engine/probes"), "utf8").trim().split("\n");
        if (live !== "run") expect(probes).toContain(`unix://${sockets[0]}`);
        expect(probes.at(-1)).toBe(`unix://${sockets[1]}`);
      } finally {
        for (const server of servers) server.close();
      }
    });

    it("opens upgrade help with its purpose before the index requirement", () => {
      const r = run(fresh(), shell, ["help", "upgrade"]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout.replace(/\s+/g, " ")).toMatch(
        /^Move to a newer release \(this-account installs only\)\. The bundle or website must supply an index at least as new as the stored one\./,
      );
    });

    it("marks the account scope and the release move licence check in command help", () => {
      const w = fresh();
      for (const verb of ["upgrade", "rollback"]) {
        const help = run(w, shell, ["help", verb]);
        expect(help.status, help.stderr).toBe(0);
        expect(help.stdout.replace(/\s+/g, " ")).toContain(
          "--license only checks the file. Add the license in the console under Settings › License",
        );
      }
      const base = run(w, shell, ["help", "base-update"]);
      expect(base.status, base.stderr).toBe(0);
      expect(base.stdout).toMatch(/this-account installs only/i);
    });

    it("prints complete recovery and fresh and upgrade access forms", () => {
      const w = fresh();
      const topic = run(w, shell, ["setup", "recover", "--help"]).stdout;
      expect(topic).not.toMatch(/^ {2}warden setup recover$/m);
      const parent = run(w, shell, ["help", "setup", "--all"]).stdout;
      for (const form of ["recover --window", "recover --clear-stale-window", "window-status"]) {
        expect(topic).toContain(`warden setup ${form}`);
        expect(parent).toContain(`warden setup ${form}`);
      }
      expect(next(run(w, shell, ["setup", "recover"]).stderr)).toBe("warden help setup recover");
      expect(parent).toContain("setup eks-access [--plan-sha");
      expect(parent).toContain("setup eks-access --to <release>");
      expect(parent).toContain("Use --to only for an upgrade");
    });

    it("forwards all trailing license options after staging an absolute path", () => {
      const w = fresh();
      const prepared = run(w, shell, ["bundle", "fetch", "--to", release.name]);
      expect(prepared.status, prepared.stderr).toBe(0);
      const requests = w.requests();
      const cwd = join(w.dir, "work");
      mkdirSync(cwd);
      const file = join(cwd, "license.json");
      writeFileSync(file, "{}");
      for (const path of ["license.json", file]) {
        const tail = ["--hub", "123456789012", "--bogus"];
        const r = run(w, shell, ["license", "check", path, ...tail], { cwd });
        expect(r.status, r.stderr).toBe(0);
        expect(argv(w).slice(-6)).toEqual(["license", "check", "wd-license", ...tail]);
        expect(w.requests()).toEqual(requests);
      }
    }, 60000);

    it("keeps profile and preview on early base update and scope on terminal setup", () => {
      const w = fresh(true);
      const profile = "--profile=chosen";
      const base = run(w, shell, [profile, "base-update", "--plan"]);
      expect(next(base.stderr)).toMatch(/warden --profile=chosen .*base-update --to v1\.2\.3 --plan --now$/);
      const scope = [
        "--hosting",
        "eks",
        "--region",
        "us-west-2",
        "--expect-account",
        "000000000001",
        "--expect-partition",
        "aws",
        "--hint-cluster",
        "green",
      ];
      const early = run(w, shell, [profile, "setup", ...scope]);
      const line = next(early.stderr);
      expect(line).toContain(profile);
      expect(line).toContain(`setup --to ${release.name} ${scope.join(" ")} --now`);
      const accepted = run(w, shell, [profile, "setup", ...scope, "--to", release.name, "--now"], {
        env: { WD_LOCAL_EXIT: "0" },
      });
      expect(accepted.status, accepted.stderr).toBe(0);
      expect(accepted.stdout).toContain(line);
    }, 60000);

    it("keeps inventory and preview actions on the original host", () => {
      const w = fresh();
      for (const args of [
        ["footprint", "--after-uninstall"],
        ["uninstall", "--preview"],
      ]) {
        const r = run(w, shell, args);
        expect(r.status, r.stderr).toBe(65);
        expect(next(r.stderr)).toContain("setup machine with the original XDG_DATA_HOME");
      }
    });

    it("limits passkey guidance to bare recovery", () => {
      const w = fresh();
      for (const flag of ["--window", "--clear-stale-window", "--bogus"]) {
        const r = run(w, shell, ["recover", flag]);
        expect(r.status, r.stderr).toBe(64);
        expect(next(r.stderr)).toBe("warden help setup recover");
        expect(r.stderr).not.toContain("reinstall");
      }
      expect(run(w, shell, ["recover"]).stderr).toContain("passkey");
    });

    it("recommends preparing a verified release for offline setup verbs", () => {
      const w = fresh();
      rmSync(w.site, { recursive: true });
      for (const args of [["plan"], ["answers"], ["go"], ["show", "--step", "A02"], ["whoami"]]) {
        const r = run(w, shell, ["setup", ...args]);
        expect(r.stderr).toContain("INDEX_FETCH");
        expect(r.stderr).toContain("Store a verified release");
        expect(r.stderr).not.toContain("--bundle");
      }
      expect(run(w, shell, ["setup"]).stderr).toContain("--bundle");
    }, 60000);

    it("reports the chosen profile even when its Region cannot be read", () => {
      const w = fresh();
      const bin = join(w.bin, "aws");
      writeFileSync(
        bin,
        readFileSync(bin, "utf8").replace(
          "#!/bin/sh",
          '#!/bin/sh\nif [ "$1 $2" = "configure get" ]; then echo "The config profile could not be found" >&2; exit 255; fi',
        ),
      );
      for (const region of ["", "eu-west-1"]) {
        const r = run(w, shell, ["setup", "plan", "--profile=selected team"], {
          env: { AWS_REGION: region, WD_EXPORT_FAILS: "The config profile could not be found" },
        });
        expect(r.stderr).toContain("CREDENTIALS:");
        expect(r.stderr).toContain("aws sts get-caller-identity --profile 'selected team'");
      }
    }, 60000);

    it("rejects missing option values and invalid steps or hosting before fetch", () => {
      const w = fresh();
      for (const flag of ["--profile", "--root-sha256", "--bundle", "--license"]) {
        for (const words of [[flag], [`${flag}=`], [flag, "--now"]]) {
          const r = run(w, shell, ["setup", ...words]);
          expect(r.status, r.stderr).toBe(64);
          expect(r.stderr).toContain(`${flag} needs a value`);
        }
      }
      for (const verb of ["do", "show", "skip", "unskip"])
        expect(run(w, shell, ["setup", verb]).stderr).toContain("needs --step");
      expect(run(w, shell, ["setup", "plan", "--hosting", "typo"]).stderr).toContain("--hosting needs eks or ecs");
      expect(w.requests()).toEqual([]);
      expect(existsSync(join(w.dir, "aws.log"))).toBe(false);
    }, 60000);
  });
}

// biome-ignore lint/style/noRestrictedImports: test only. Verifies launcher stdout, stderr, argv and environment.
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  ago,
  DAY,
  env,
  type Rel,
  type Run,
  SHELLS,
  type Shell,
  serveIndex,
  sha,
  tree,
  type World,
  world,
} from "./fixture.js";

const CODE = "wdd-0123456789ABCDEFGHJKMNPQRS";
const LICENCE = "a fixture licence\n";
const RELEASE: Rel = { name: "v1.0.0", seq: 1, date: ago(10 * DAY), channel: "stable" };
const ORIGIN = "https://sandbox.invalid";
const worlds: World[] = [];

afterEach(() => {
  for (const w of worlds.splice(0)) rmSync(w.dir, { recursive: true, force: true });
});

function fresh(): World {
  const w = world();
  worlds.push(w);
  w.publish(RELEASE);
  const prev = sha(readFileSync(join(w.data, "trust", "index.txt")));
  serveIndex(w, { serial: 6, prev, releases: [RELEASE] });
  writeFileSync(
    w.launcher,
    readFileSync(w.launcher, "utf8").replace(
      "WD_BASE=https://wardensec.ai/releases/v1",
      `WD_BASE=${ORIGIN}/releases/v1`,
    ),
  );
  const curl = join(w.bin, "curl");
  writeFileSync(
    curl,
    readFileSync(curl, "utf8").replaceAll("https://wardensec.ai/releases/v1", `${ORIGIN}/releases/v1`),
  );

  const docker = join(w.bin, "docker");
  renameSync(docker, join(w.bin, "docker-base"));
  writeFileSync(
    docker,
    `#!/bin/sh
printf '%s\n' "$@" >>"$WD_ENGINE/all-argv"
env >>"$WD_ENGINE/environments"
case " $* " in
  *" --launcher-local-only "*) exec docker-base "$@" ;;
  *" --launcher-deployment "*)
    [ "\${WD_REDEEM_EXIT:-0}" = 0 ] || exit "$WD_REDEEM_EXIT"
    for arg; do
      case $arg in
        *:/journal) data=\${arg%:/journal} ;;
        *:/license/warden.license:ro) input=\${arg%:/license/warden.license:ro} ;;
      esac
    done
    IFS= read -r code <"$input" && [ "$code" = '${CODE.toLowerCase()}' ] || exit 91
    (umask 077; printf '%s' '${LICENCE}' >"$data/deployment.license")
    exit 0 ;;
  *" --launcher-placement-only "*) exit "\${WD_PLACEMENT_EXIT:-0}" ;;
esac
exec docker-base "$@"
`,
  );
  chmodSync(docker, 0o755);
  return w;
}

function setup(w: World, shell: Shell, args: string[], extra: Record<string, string> = {}): Run {
  const [cmd, ...pre] = shell.argv;
  const r = spawnSync(cmd as string, [...pre, "-x", w.launcher, "setup", ...args], {
    cwd: w.dir,
    env: env(w, { ...extra, wd_deployment: CODE }),
    encoding: "utf8",
    timeout: 120_000,
  });
  expect(r.error).toBeUndefined();
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

function expectNoCode(w: World, result: Run, input = CODE) {
  const texts = [result.stdout, result.stderr, ...w.requests()];
  for (const path of ["aws.log", "engine/all-argv", "engine/environments"]) {
    const file = join(w.dir, path);
    if (existsSync(file)) texts.push(readFileSync(file, "utf8"));
  }
  for (const text of texts) {
    expect(text).not.toContain(CODE);
    expect(text).not.toContain(input);
  }
}

for (const shell of SHELLS) {
  describe(`deployment setup under ${shell.name}`, () => {
    it("runs local preflight then passes the code through a private mount", () => {
      const w = fresh();
      const input = CODE.toLowerCase();
      const result = setup(w, shell, ["--region", "eu-west-1", "--deployment", input]);
      expect(result.status, result.stderr).toBe(0);
      expect(result.stderr).toContain("+ wd_fetched");
      expect(result.stderr).toContain("+ wd_session installer");
      expectNoCode(w, result, input);
      expect(w.requests().length).toBeGreaterThan(0);
      expect(w.requests().every((r) => r.includes(`${ORIGIN}/releases/v1/`))).toBe(true);

      const runs = readFileSync(join(w.dir, "engine/all-argv"), "utf8");
      const preflight = runs.indexOf("setup\n--region\neu-west-1\n--launcher-local-only\n");
      const redeem = runs.indexOf(
        `setup\n--region\neu-west-1\n--launcher-placement-only\n--launcher-deployment\n${ORIGIN}\n`,
      );
      expect(preflight).toBeGreaterThan(-1);
      const placement = runs.indexOf("setup\n--region\neu-west-1\n--launcher-placement-only\n");
      expect(placement).toBeGreaterThan(preflight);
      expect(redeem).toBeGreaterThan(placement);
      expect(runs).toMatch(/\/run\/\d+\/deployment-code:\/license\/warden\.license:ro\n/);
      expect(readFileSync(join(w.data, "estate/deployment.license"), "utf8")).toBe(LICENCE);
      expect(tree(join(w.data, "run")).size).toBe(0);
    });

    it("keeps an attached deployment value out of traces and engine arguments", () => {
      const w = fresh();
      const result = setup(w, shell, [`--deployment=${CODE.toLowerCase()}`]);
      expect(result.status).toBe(0);
      expectNoCode(w, result, CODE.toLowerCase());
    });

    it("mounts only the earlier deployment pair read-only for redemption", () => {
      const w = fresh();
      for (const name of ["deployment.license", "deployment.sha256"]) writeFileSync(join(w.data, name), "fixture");
      const result = setup(w, shell, ["--deployment", CODE.toLowerCase()]);
      expect(result.status, result.stderr).toBe(0);
      const argv = readFileSync(join(w.dir, "engine/all-argv"), "utf8").split("\n");
      for (const name of ["deployment.license", "deployment.sha256"]) {
        const mount = `${join(w.data, name)}:/license/${name}:ro`;
        expect(argv.filter((arg) => arg === mount)).toHaveLength(1);
      }
      expectNoCode(w, result);
    });

    it.each([
      [["--deployment", CODE.slice(0, -1)], "copy the deployment code"],
      [["--deployment", CODE.replace("0", "O")], "copy the deployment code"],
      [["--deployment"], "copy the deployment code"],
      [["--deployment", CODE, "--license", "local.license"], "use either --deployment"],
      [["--license", "local.license", "--deployment", CODE], "use either --deployment"],
    ])("rejects invalid options before fetching a release or running a container (%#)", (args, message) => {
      const w = fresh();
      const result = setup(w, shell, args);
      expect(result.status).toBe(64);
      expect(result.stderr).toContain(message);
      expect(w.requests()).toEqual([]);
      expect(existsSync(join(w.dir, "engine/all-argv"))).toBe(false);
      if (args[1] !== undefined) expectNoCode(w, result, args[0] === "--deployment" ? args[1] : CODE);
      else expectNoCode(w, result);
    });

    it("refuses an unmountable data path before starting a container", () => {
      const w = fresh();
      const alias = join(w.dir, "data,path");
      symlinkSync(dirname(w.data), alias);
      const result = setup(w, shell, ["--deployment", CODE], { XDG_DATA_HOME: alias });
      expect(result.status).toBe(65);
      expect(result.stderr).toContain("DATA_PATH");
      expect(existsSync(join(w.dir, "engine/all-argv"))).toBe(false);
      expectNoCode(w, result);
    });

    it("passes no deployment code to an image that refuses placement", () => {
      const w = fresh();
      const result = setup(w, shell, ["--deployment", CODE], { WD_PLACEMENT_EXIT: "65" });
      expect(result.status).toBe(65);
      const args = readFileSync(join(w.dir, "engine/all-argv"), "utf8");
      expect(args).toContain("--launcher-placement-only");
      expect(args).not.toContain("--launcher-deployment");
      expect(args).not.toContain("deployment-code");
      expect(tree(join(w.data, "run")).size).toBe(0);
      expectNoCode(w, result);
    });

    it("cleans up the code mount if the image refuses deployment setup", () => {
      const w = fresh();
      mkdirSync(join(w.data, "tmp"));
      writeFileSync(join(w.data, "tmp", "earlier"), "previous staging file\n");
      const result = setup(w, shell, ["--deployment", CODE], { WD_REDEEM_EXIT: "64" });
      expect(result.status).toBe(64);
      expect(readFileSync(join(w.dir, "engine/all-argv"), "utf8")).toContain("--launcher-local-only");
      expect(existsSync(join(w.data, "estate/deployment.license"))).toBe(false);
      expect(tree(join(w.data, "run")).size).toBe(0);
      expect(existsSync(join(w.data, "tmp"))).toBe(false);
      expect(tree(w.tmp).size).toBe(0);
      expectNoCode(w, result);
    });
  });
}

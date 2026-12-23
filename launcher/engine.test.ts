// biome-ignore lint/style/noRestrictedImports: test only. Builds a probe image and runs the launcher against a real engine
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { ROOT } from "../tools/launcher.js";
import {
  ago,
  BASE,
  DAY,
  HOST_ARCH,
  pathWithout,
  type Rel,
  ROOT1,
  run,
  SHELLS,
  serveIndex,
  sha,
  type World,
  world,
} from "./fixture.js";

// The launcher on a real Linux engine: a probe image built on the release's own runtime base stands in for the setup
// entry, and the launcher runs it with the generated run line, as the person running the test. The probe writes into
// the 700 estate/ the launcher made, reads the 600 session file and the CA bundle, and says which uid it ran as; the
// file it wrote must belong to the caller on the host. CI sets WD_ENGINE_REQUIRED to the engines its runner has, and
// there a missing engine fails instead of skipping.

const REQUIRED = (process.env.WD_ENGINE_REQUIRED ?? "").split(/\s+/).filter((e) => e !== "");
const UID = process.getuid?.() ?? -1;
const GID = process.getgid?.() ?? -1;

// The runtime base the release image is built on, by digest, from the Dockerfile itself.
const RUNTIME = /^ARG RUNTIME_IMAGE=(\S+)$/m.exec(readFileSync(join(ROOT, "Dockerfile"), "utf8"))?.[1] ?? "";

const PROBE = `const fs = require("node:fs");
const out = { uid: process.getuid(), gid: process.getgid(), args: process.argv.slice(2) };
if (out.args.includes("--launcher-local-only")) {
  if (fs.readFileSync(process.env.AWS_SHARED_CREDENTIALS_FILE, "utf8") !== "") process.exit(65);
  process.stdout.write("LOCAL_SESSION_EMPTY\\n");
  process.exit(79);
}
fs.mkdirSync("/journal/install", { recursive: true });
fs.writeFileSync("/journal/install/probe.json", JSON.stringify(out));
out.creds = fs.readFileSync(process.env.AWS_SHARED_CREDENTIALS_FILE, "utf8").split("\\n")[0];
out.caBytes = fs.readFileSync(process.env.NODE_EXTRA_CA_CERTS, "utf8").length;
out.expires = process.env.WARDEN_SESSION_EXPIRES;
try { fs.writeFileSync("/release/x", "x"); out.releaseWritable = true; } catch { out.releaseWritable = false; }
process.stdout.write("PROBE " + JSON.stringify(out) + "\\n");
`;

// Engine setups this machine cannot pass through to the launcher's own process.
const PASS = ["XDG_RUNTIME_DIR", "DOCKER_HOST", "CONTAINER_HOST", "DBUS_SESSION_BUS_ADDRESS"];

function usable(name: string): string | null {
  if (UID === 0) return "the launcher refuses to run as root (ROOT_USER), and this test runs as root";
  if (spawnSync("sh", ["-c", `command -v ${name}`]).status !== 0) return `${name} is not on PATH`;
  if (spawnSync(name, ["info"], { stdio: "ignore", timeout: 60_000 }).status !== 0)
    return `${name} info failed: the engine is not running or not reachable as this user`;
  return null;
}

const V: Rel = { name: "v1.1.0", seq: 2, date: ago(5 * DAY), channel: "stable" };
const worlds: { w: World; engine: string; env: Record<string, string> }[] = [];
afterAll(() => {
  for (const { w, engine, env } of worlds) {
    // Rootless Podman keeps its store under the world's HOME, with files owned by the caller's subordinate ids.
    if (engine === "podman")
      spawnSync("podman", ["unshare", "rm", "-rf", join(w.home, ".local", "share", "containers")], { env });
    rmSync(w.dir, { recursive: true, force: true });
  }
});

for (const engine of ["docker", "podman"] as const) {
  const why = usable(engine);
  if (why !== null && REQUIRED.includes(engine)) {
    it(`${engine} runs the setup image here (WD_ENGINE_REQUIRED names it)`, () => {
      expect.fail(why);
    });
  }
  describe.skipIf(why !== null)(
    `the launcher runs the setup image as the caller on ${engine}${why === null ? "" : ` (skipped: ${why})`}`,
    () => {
      it("writes the caller's 700 estate/, reads the 600 session and the CA bundle, and leaves the release read-only", () => {
        expect(RUNTIME).toMatch(/@sha256:[0-9a-f]{64}$/);
        const shell = SHELLS[0] as (typeof SHELLS)[number];
        const w = world();
        rmSync(join(w.bin, "docker"));
        const other = engine === "docker" ? "podman" : "docker";
        const extra: Record<string, string> = { PATH: `${w.bin}:${pathWithout(w.dir, [other])}` };
        for (const k of PASS) if (process.env[k] !== undefined) extra[k] = process.env[k] as string;
        const env = { ...process.env, HOME: w.home, ...extra };
        worlds.push({ w, engine, env });

        // The probe image, built where the launcher's engine will look for it.
        const ctx = join(w.dir, "probe");
        mkdirSync(ctx);
        writeFileSync(join(ctx, "main.js"), PROBE);
        writeFileSync(join(ctx, "Dockerfile"), `FROM ${RUNTIME}\nCOPY main.js /opt/wardensec/setup/main.js\n`);
        const tag = `localhost/wardensec-engine-probe:${sha(w.dir).slice(0, 12)}`;
        const built = spawnSync(engine, ["build", "-q", "-t", tag, ctx], { env, encoding: "utf8", timeout: 600_000 });
        expect(built.status, built.stderr).toBe(0);
        const id = spawnSync(engine, ["image", "inspect", "--format", "{{.Id}}", tag], { env, encoding: "utf8" });
        expect(id.status, id.stderr).toBe(0);
        const digest = `sha256:${id.stdout.trim().replace(/^sha256:/, "")}`;
        // The id this store reports in both places the launcher may read it: manifest (containerd) and config.
        w.publish(V, { images: { [HOST_ARCH]: [digest, digest] } });
        serveIndex(w, { serial: 6, prev: sha(readFileSync(join(w.data, "trust", "index.txt"))), releases: [V] });

        const ca = join(w.dir, "corp-ca.pem");
        copyFileSync("/etc/ssl/certs/ca-certificates.crt", ca);
        const r = run(w, shell, ["setup"], { env: { ...extra, NODE_EXTRA_CA_CERTS: ca } });
        spawnSync(engine, ["image", "rm", "-f", tag], { env, stdio: "ignore" });
        expect(r.stderr).toBe("");
        expect(r.status).toBe(0);
        expect(r.stdout.split("\n")).toContain("LOCAL_SESSION_EMPTY");
        const line = r.stdout.split("\n").find((l) => l.startsWith("PROBE ")) ?? "";
        const probe = JSON.parse(line.slice("PROBE ".length)) as Record<string, unknown>;
        expect(probe.args).toEqual(["setup"]);
        expect(probe.creds).toBe("[warden-session]");
        expect(probe.caBytes).toBeGreaterThan(0);
        expect(probe.expires).toBe("2030-01-01T00:00:00+00:00");
        expect(probe.releaseWritable).toBe(false);
        // Never root in the container, except where the engine maps root to the caller (rootless Docker).
        const rootless = spawnSync(engine, ["info", "--format", "{{.SecurityOptions}}"], { env, encoding: "utf8" });
        if (probe.uid === 0) expect(rootless.stdout).toContain("name=rootless");
        // What the container wrote is the caller's on the host, and estate/ is still the caller's alone.
        const estate = join(w.data, "estate");
        expect(statSync(estate).mode & 0o777).toBe(0o700);
        expect(statSync(estate).uid).toBe(UID);
        const wrote = statSync(join(estate, "install", "probe.json"));
        expect({ uid: wrote.uid, gid: wrote.gid }).toEqual({ uid: UID, gid: GID });
      });
    },
  );
}

describe("the alpha.4 installer pin and ECS applier recovery", () => {
  const alpha = "v0.1.0-alpha.4";
  const hasAlpha =
    spawnSync("git", ["-C", ROOT, "rev-parse", "--verify", `refs/tags/${alpha}`], {
      stdio: "ignore",
    }).status === 0;

  it.skipIf(!hasAlpha)(
    "selects the new administrator setup before the legacy ECS bootstrap closes",
    async () => {
      const { symlinkSync } = await import("node:fs");
      const { makeTempDir } = await import("../src/testing/__fixtures__/temp.js");
      const { latestBaseUpdateCommand } = await import("../src/release/command.js");
      const { goAccount } = await import("../src/setup/bootstrap/__fixtures__/go-account.js");
      const { hostingPolicyArns, deployPolicyArns } = await import("../src/install/deploy-window.js");
      const historical = makeTempDir("wd-alpha4-launcher-");
      const w = world();
      const h = goAccount(false, false, undefined, "ecs", [], {
        dns: "route53-here",
        protected: true,
        wholeWalk: true,
      });
      try {
        const snapshot = spawnSync(
          "sh",
          ["-c", 'git -C "$1" archive "$2" | tar -x -C "$3"', "archive", ROOT, alpha, historical],
          {
            encoding: "utf8",
          },
        );
        expect(snapshot.status, snapshot.stderr).toBe(0);
        symlinkSync(join(ROOT, "node_modules"), join(historical, "node_modules"), "dir");
        const built = spawnSync(process.execPath, ["--import", "tsx", "tools/launcher.ts", w.launcher], {
          cwd: historical,
          encoding: "utf8",
          timeout: 120_000,
        });
        expect(built.status, built.stderr).toBe(0);
        // Only the archived launcher reads the classical chain.
        const classical = "https://wardensec.ai/releases/";
        const curl = join(w.bin, "curl");
        writeFileSync(curl, readFileSync(curl, "utf8").replaceAll(BASE, classical));
        const old: Rel = { name: alpha, seq: 2, date: ago(10 * DAY), channel: "stable" };
        const next: Rel = { ...V, seq: 3 };
        w.publish(old, { minLauncher: 3 });
        w.publish(next, { minLauncher: 3 });
        serveIndex(w, {
          serial: 6,
          prev: sha(readFileSync(join(w.data, "trust", "index.txt"))),
          releases: [old, next],
        });
        mkdirSync(join(w.data, "estate"), { recursive: true });
        writeFileSync(join(w.data, "estate", "installer-release"), `${alpha}\n`);
        writeFileSync(join(w.data, "estate", "planning-release"), `${alpha}\n`);
        writeFileSync(join(w.data, "estate", "hosting.json"), '{"v":1,"hosting":"ecs"}');
        const shell = SHELLS[0] as (typeof SHELLS)[number];
        const launched = run(w, shell, latestBaseUpdateCommand(sha(ROOT1)).split(" ").slice(1));
        expect(launched.status, launched.stderr).toBe(0);
        expect(w.requests().some((q) => q.endsWith(`${classical}index.txt`))).toBe(true);
        expect(w.requests().every((q) => !q.includes(BASE))).toBe(true);
        const argv = readFileSync(join(w.dir, "engine/argv"), "utf8").split("\n");
        expect(argv).toContain(`${join(w.data, "releases", next.name)}:/release:ro`);
        expect(argv.slice(-3)).toEqual(["setup", "base-update", ""]);
        expect(readFileSync(join(w.dir, "aws.log"), "utf8")).not.toContain("assume-role");

        const plan = await h.run({ tty: true });
        const shaPlan = /--plan-sha\s+([0-9a-f]{64})/.exec(plan.text.replace(/\\\n */g, ""))?.[1];
        if (!shaPlan) throw new Error(plan.errors || "the ECS fixture did not produce a plan");
        const approved = await h.run({ sha: shaPlan });
        const setupError = readdirSync(h.root).find((name) => name.startsWith("setup-error-"));
        expect(approved.code, setupError ? readFileSync(join(h.root, setupError), "utf8") : approved.errors).toBe(75);
        const app = h.estate.stacks.get("wardensec-applier");
        if (!app) throw new Error("the applier fixture was not installed");
        const archive = `code/${app.parameters.ApplierZipSha256}`;
        expect(h.estate.deploymentArtifacts.delete(archive)).toBe(true);
        delete app.parameters.Hosting;
        app.parameters.ApplierZipSha256 = "a".repeat(64);
        const migrated = await h.run({ tty: true, baseUpdate: true });
        expect(migrated.code, migrated.errors + migrated.text).toBe(0);
        expect(h.estate.deploymentArtifacts.has(archive)).toBe(true);
        expect(h.estate.stacks.get("wardensec-applier")?.parameters.Hosting).toBe("ecs");
        expect(h.estate.stacks.get("wardensec-applier")?.status).toBe("UPDATE_COMPLETE");
        expect(h.estate.stacks.get("wardensec-gate")?.parameters.GateBootstrap).toBe("yes");
        expect(
          hostingPolicyArns(
            deployPolicyArns("aws", "123456789012"),
            { "wardensec:hosting": "ecs" },
            { hosting: "ecs" },
          ).every((arn) => arn.includes("Wardensec-Deploy-Ecs-")),
        ).toBe(true);
        const finished = await h.run({ sha: shaPlan, installer: true, approvedBootstrap: true });
        expect(finished.code, finished.errors).toBe(0);
        expect(h.estate.stacks.get("wardensec-gate")?.parameters.GateBootstrap).toBe("no");
      } finally {
        h.restore();
        rmSync(w.dir, { recursive: true, force: true });
        rmSync(historical, { recursive: true, force: true });
      }
    },
    180_000,
  );
});

// biome-ignore lint/style/noRestrictedImports: the test runs the built host entry as the release ships it.
import { spawnSync } from "node:child_process";
import { EventEmitter } from "node:events";
import { readFileSync } from "node:fs";
import { lstat, mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { fixture, manifest, release } from "../../src/trial/__fixtures__/snapshot.js";
import { type CaptureEngine, capturePorts } from "../../src/trial/capture-runtime.js";
import { readTrialSnapshot } from "../../src/trial/files.js";
import { type HostPorts, runTrial } from "../../src/trial/host.js";
import { main, viewerStarter } from "../../src/trial/host-entry.js";
import { captureRoles, expectedMounts } from "../../src/trial/isolation.js";
import { coveragePage } from "../../src/trial/viewer-page.js";
import { buildLauncher, checkLauncher } from "../launcher.js";
import {
  buildTrialHelpers,
  buildTrialViewer,
  extractTrialHelpers,
  ROOT,
  TRIAL_HOST_FILE,
  TRIAL_VIEWER_FILE,
  VIEWER_DIGEST_NAME,
} from "./trial-helper.js";

const built = buildTrialHelpers();

// The viewer runs after the broker is gone and holds nothing but the snapshot: no AWS client, no route out of the
// machine but its loopback listener, no process of its own to start.
const VIEWER_RUNTIME = ["node:crypto", "node:events", "node:fs", "node:fs/promises", "node:http", "node:path"];

describe("the local look's delivery", () => {
  it("binds both image helpers to the signed launcher, and refuses changed or missing digests", () => {
    const launcher = buildLauncher();
    const pin = `; WD_TRIAL_HELPER_SHA256=${built.viewer.sha256} WD_TRIAL_HOST_SHA256=${built.host.sha256}`;
    expect(launcher.split("\n").filter((line) => line === `set -eu${pin}`)).toHaveLength(1);
    for (const change of ["", `${pin}\n${pin}`, pin.replace(built.host.sha256, built.viewer.sha256)]) {
      expect(() => checkLauncher(launcher.replace(pin, change))).toThrow("LAUNCHER_TRIAL_DIGESTS");
    }
  });

  it("builds both helpers offline and carries them in the signed runtime image", () => {
    const dockerfile = readFileSync(join(ROOT, "Dockerfile"), "utf8");
    const build = dockerfile.split(" AS setup-build\n")[1]?.split(" AS test\n")[0];
    expect(build).toContain("RUN --network=none mkdir -p setup-dist/trial/");
    expect(build).toContain("npx tsx tools/release/trial-helper.ts setup-dist/trial");
    expect(dockerfile.split(" AS runtime\n")[1]).toContain("COPY --from=setup-build /app/setup-dist/ /opt/wardensec/");
  });

  it.each(["valid", "changed host", "changed viewer", "container remaining"] as const)(
    "stages a verified image helper pair before either can run (%s)",
    async (result) => {
      const base = makeTempDir("trial-image-helper-");
      const directory = join(base, "helpers");
      const image = `sha256:${"a".repeat(64)}`;
      let present = "";
      const commands: string[] = [];
      const extraction = extractTrialHelpers(
        {
          image,
          directory,
          viewerSha256: built.viewer.sha256,
          hostSha256: built.host.sha256,
        },
        async (args) => {
          const [verb, , selector] = args;
          commands.push(verb ?? "");
          if (verb === "image") return image;
          if (verb === "container") return present;
          if (verb === "create") {
            expect(args).toEqual(expect.arrayContaining(["--pull", "never", "--network", "none", image]));
            present = selector ?? "";
            return present;
          }
          if (verb === "rm") {
            if (result !== "container remaining") present = "";
            return "";
          }
          if (verb !== "cp" || !selector) throw new Error("unexpected engine operation");
          const viewer = args[1] === `${present}:/opt/wardensec/trial/${TRIAL_VIEWER_FILE}`;
          if (!viewer) expect(args[1]).toBe(`${present}:/opt/wardensec/trial/${TRIAL_HOST_FILE}`);
          const source = viewer ? built.viewer : built.host;
          const changed = result === (viewer ? "changed viewer" : "changed host");
          await writeFile(selector, changed ? Buffer.concat([source.bytes, Buffer.from("\n")]) : source.bytes, {
            mode: 0o644,
          });
          return "";
        },
      );
      if (result === "valid") {
        const paths = await extraction;
        expect(readFileSync(paths.host)).toEqual(built.host.bytes);
        expect(readFileSync(paths.viewer)).toEqual(built.viewer.bytes);
        expect((await lstat(directory)).mode & 0o777).toBe(0o700);
      } else {
        await expect(extraction).rejects.toThrow(
          result === "container remaining" ? "TRIAL_HELPER_CONTAINER" : "TRIAL_HELPER_TAMPERED",
        );
        await expect(lstat(directory)).rejects.toMatchObject({ code: "ENOENT" });
      }
      expect(commands).toEqual(["image", "container", "create", "cp", "cp", "rm", "container"]);
    },
  );
});

describe("the local look's host files", () => {
  it("are the same bytes on every build, with no path of the checkout in them", () => {
    const again = buildTrialHelpers();
    expect(again.viewer.sha256).toBe(built.viewer.sha256);
    expect(again.host.sha256).toBe(built.host.sha256);
    for (const bytes of [built.viewer.bytes, built.host.bytes]) {
      const text = bytes.toString("utf8");
      expect(text).not.toContain(ROOT);
      expect(text).not.toContain(ROOT.replace(/\/$/, ""));
    }
  });

  it("build the viewer from its own closure: Node's file, crypto and loopback modules and no AWS or process code", () => {
    expect(built.viewer.imports).toEqual(VIEWER_RUNTIME);
    expect(built.viewer.inputs).toContain("src/trial/viewer-process.ts");
    const outside = built.viewer.inputs.filter((input) =>
      /^src\/(?:aws|awslite|net|signer|gate|setup|console\/(?:server|auth|routes))|@aws-sdk|@kubernetes/.test(input),
    );
    expect(outside).toEqual([]);
  });

  it("compile the viewer's digest into the host entry, and nothing else differs between two digests", () => {
    expect(built.host.bytes.toString("utf8")).toContain(JSON.stringify(built.viewer.sha256));
    expect(built.host.bytes.toString("utf8")).not.toContain(VIEWER_DIGEST_NAME);
    expect(built.host.imports).toContain("node:child_process");
    expect(buildTrialViewer().sha256).toBe(built.viewer.sha256);
  });
});

async function placed() {
  const base = makeTempDir("trial-helper-");
  const directory = join(base, "trial");
  await mkdir(directory, { mode: 0o700 });
  await writeFile(join(base, TRIAL_VIEWER_FILE), built.viewer.bytes, { mode: 0o644 });
  await writeFile(join(base, TRIAL_HOST_FILE), built.host.bytes, { mode: 0o644 });
  return { base, directory };
}

function hostPorts(started: string[]): HostPorts {
  const start = viewerStarter();
  return {
    preflight: () => Promise.resolve(),
    plan: (id) => ({ id, containers: [], channels: [], credentials: "" }),
    capture: () => {
      const { report, evidence } = fixture();
      return Promise.resolve({ bytes: Buffer.from(JSON.stringify(report)), evidence });
    },
    teardown: () => Promise.resolve(),
    readback: () => Promise.resolve({ containers: [], channels: [], credentials: "removed" }),
    startViewer: (entry) => {
      started.push(entry);
      return start(entry);
    },
    signals: new EventEmitter(),
  };
}

describe("the built viewer helper", () => {
  it("opens the snapshot as the release builds it, started with no environment", async () => {
    const { base, directory } = await placed();
    const started: string[] = [];
    const result = await runTrial(
      {
        directory,
        retain: false,
        release,
        manifest,
        helper: { file: join(base, TRIAL_VIEWER_FILE), sha256: built.viewer.sha256 },
        staging: join(base, "staging"),
      },
      hostPorts(started),
    );
    if (result.kind !== "open") throw result.error;
    expect(started).toHaveLength(1);
    expect(await result.viewer.close()).toBe("closed");
    await expect(lstat(result.file)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it.each([
    [
      "one changed byte",
      (bytes: Buffer) => {
        const copy = Buffer.from(bytes);
        copy[100] = (copy[100] ?? 0) ^ 1;
        return copy;
      },
    ],
    ["a byte added", (bytes: Buffer) => Buffer.concat([bytes, Buffer.from("\n")])],
    ["the host entry in its place", () => built.host.bytes],
  ])("refuses a packaged helper with %s before it starts anything", async (_name, tamper) => {
    const { base, directory } = await placed();
    await writeFile(join(base, TRIAL_VIEWER_FILE), tamper(built.viewer.bytes));
    const started: string[] = [];
    const result = await runTrial(
      {
        directory,
        retain: false,
        release,
        manifest,
        helper: { file: join(base, TRIAL_VIEWER_FILE), sha256: built.viewer.sha256 },
        staging: join(base, "staging"),
      },
      hostPorts(started),
    );
    expect(result).toMatchObject({ kind: "refused", error: { code: "TRIAL_HELPER" } });
    if (result.kind === "refused") expect(result.error.message).toContain("TRIAL_HELPER_TAMPERED");
    expect(started).toEqual([]);
  });

  it("runs as the built host entry, which refuses a run of this build before it starts anything", async () => {
    const { base, directory } = await placed();
    const node = process.execPath;
    const host = join(base, TRIAL_HOST_FILE);
    const clear = spawnSync(node, [host, "--clear", `--directory=${directory}`], { encoding: "utf8", env: {} });
    expect([clear.status, clear.stdout]).toEqual([0, "There is no local snapshot to remove.\n"]);
    const run = spawnSync(
      node,
      [host, `--directory=${directory}`, `--helper=${join(base, TRIAL_VIEWER_FILE)}`, "--release=v0.0.0-test"],
      { encoding: "utf8", env: {} },
    );
    expect(run.status).toBe(1);
    expect(run.stderr).toMatch(/^TRIAL_PREFLIGHT: /);
  });
});

it.each([false, true])(
  "seals checked capture after readback and holds on a remaining container (%s)",
  async (present) => {
    const { base, directory } = await placed();
    const marker = join(directory, "session.active");
    const started: string[] = [];
    const events: string[] = [];
    const credentialBytes = Buffer.from("synthetic");
    const engine: CaptureEngine = {
      preflight() {
        events.push("preflight");
        return Promise.resolve();
      },
      async start() {
        expect((await lstat(marker)).isDirectory()).toBe(true);
        events.push("start");
      },
      isolation(plan) {
        events.push("check");
        return Promise.resolve({
          seccomp: "builtin",
          engineMode: "remapped",
          containers: captureRoles.map((role, index) => ({
            role,
            uid: 65000 + index,
            uidMap: [{ inside: 0, outside: 100_000, count: 65536 }],
            capabilities: [0n, 0n, 0n, 0n, 0n],
            noNewPrivileges: true,
            seccomp: 2,
            privileged: false,
            readOnlyRoot: true,
            pidNamespace: "private",
            ipcNamespace: "private",
            mounts: expectedMounts(plan.id, role),
            network: role === "relay" ? "bridge" : "none",
            publishedPorts: false,
            cleanEnvironment: true,
            credentialsOnStdin: role === "broker",
            logsDisabled: true,
          })),
        });
      },
      inventory(_plan, session) {
        expect(session.toString()).toBe("synthetic");
        events.push("broker");
        const { report, evidence } = fixture();
        return Promise.resolve({ bytes: Buffer.from(JSON.stringify(report)), evidence });
      },
      teardown() {
        events.push("teardown");
        return Promise.resolve();
      },
      async readback(plan) {
        expect((await lstat(marker)).isDirectory()).toBe(true);
        events.push("readback");
        return {
          containers: plan.containers.map((name) => ({ name, state: present ? "present" : "removed" })),
          channels: plan.channels.map((path) => ({ path, listening: false, socket: "unlinked" })),
          credentials: "removed",
        };
      },
    };
    const result = await runTrial(
      {
        directory,
        retain: true,
        release,
        manifest,
        helper: { file: join(base, TRIAL_VIEWER_FILE), sha256: built.viewer.sha256 },
        staging: join(base, "staging"),
      },
      {
        ...hostPorts(started),
        ...capturePorts(
          engine,
          () => {
            events.push("resolve");
            return Promise.resolve(credentialBytes);
          },
          1001,
        ),
      },
    );
    expect(events).toEqual(["preflight", "start", "check", "resolve", "check", "broker", "teardown", "readback"]);
    expect(credentialBytes).toEqual(Buffer.alloc(credentialBytes.length));
    if (present) {
      expect(result).toMatchObject({ kind: "refused", held: true, error: { code: "TRIAL_TEARDOWN_UNVERIFIED" } });
      expect(started).toEqual([]);
      expect((await lstat(marker)).isDirectory()).toBe(true);
      await expect(lstat(join(directory, "snapshot.json"))).rejects.toMatchObject({ code: "ENOENT" });
      return;
    }
    if (result.kind !== "open") throw result.error;
    try {
      expect(started).toHaveLength(1);
      await expect(lstat(marker)).rejects.toMatchObject({ code: "ENOENT" });
      const snapshot = await readTrialSnapshot(directory, release, manifest);
      expect(snapshot?.isolation).toBe("remapped");
      if (snapshot === null) throw new Error("snapshot absent");
      expect(coveragePage("fixture", snapshot)).toContain("Remapped engine user namespace");
    } finally {
      await result.viewer.close();
    }
    const messages: string[] = [];
    expect(
      await main(["--clear", `--directory=${directory}`], {
        out: (line) => messages.push(line),
        err: (line) => messages.push(line),
      }),
    ).toBe(0);
    expect(messages).toEqual(["Removed the local snapshot."]);
    await expect(lstat(result.file)).rejects.toMatchObject({ code: "ENOENT" });
  },
);

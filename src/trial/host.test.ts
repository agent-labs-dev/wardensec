// biome-ignore lint/style/noRestrictedImports: test only, each real shell parses the printed line
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { existsSync, readFileSync } from "node:fs";
import { chmod, lstat, mkdir, readdir, readFile, rm, symlink, unlink, writeFile } from "node:fs/promises";
import { request } from "node:http";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { workstation } from "../../tools/release/launcher-cleanup.js";
import { recordCleanup } from "../setup/cleanup-receipt.js";
import { nodeNamesIo } from "../setup/names-io.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { sealedFixture } from "./__fixtures__/sealed.js";
import { deniedFixture, fixture, manifest, release } from "./__fixtures__/snapshot.js";
import * as files from "./files.js";
import { holdTrialSession, publishTrialSnapshot } from "./files.js";
import {
  type Captured,
  clearTrial,
  HostInterrupted,
  type HostPorts,
  HostRefused,
  holdViewer,
  otherAccount,
  type RunPlan,
  runTrial,
  type TeardownReadback,
  type TrialInput,
  teardownProblems,
  type ViewerChild,
} from "./host.js";
import {
  afterViewer,
  main,
  productionPorts,
  requireExpectedAccount,
  resolveTrialSource,
  trialHandover,
  viewerStarter,
} from "./host-entry.js";
import { trialSigner } from "./host-seal.js";

const viewerEntry = fileURLToPath(new URL("./viewer-process.ts", import.meta.url));
const helperBytes = Buffer.from("// a stand-in for the bundled viewer helper\n");
const helperSha256 = createHash("sha256").update(helperBytes).digest("hex");

const overSsh = (port: string) => [
  "You are connected over SSH, so the link below opens only on this server.",
  "On your own computer, run this first. Replace YOUR_SSH_HOST with the host you use:",
  `  ssh -L ${port}:127.0.0.1:${port} YOUR_SSH_HOST`,
  "Keep both ports the same. If that port is busy, close this report and run warden try again.",
  "",
];

class Signals extends EventEmitter {
  emitSignal(signal: "SIGINT" | "SIGTERM") {
    this.emit(signal);
  }
}

const clean = (plan: RunPlan): TeardownReadback => ({
  containers: plan.containers.map((name) => ({ name, state: "removed" })),
  channels: plan.channels.map((path) => ({ path, listening: false, socket: "unlinked" })),
  credentials: "removed",
});

async function world(name: string) {
  const base = makeTempDir(`trial-host-${name}-`);
  const directory = join(base, "trial");
  await mkdir(directory, { mode: 0o700 });
  const helper = join(base, "trial-viewer.mjs");
  await writeFile(helper, helperBytes, { mode: 0o644 });
  const input: TrialInput = {
    directory,
    retain: false,
    release,
    manifest,
    helper: { file: helper, sha256: helperSha256 },
    staging: join(base, "staging"),
  };
  return { base, directory, helper, input };
}

const sessionHeld = (directory: string) =>
  lstat(join(directory, "session.active")).then(
    () => true,
    () => false,
  );

function ports(directory: string, overrides: Partial<HostPorts> = {}) {
  const events: string[] = [];
  const started: string[] = [];
  const signals = new Signals();
  const real = viewerStarter(["--import", "tsx"]);
  const base: HostPorts = {
    preflight: () => {
      events.push("preflight");
      return Promise.resolve();
    },
    plan: (id) => ({
      id,
      containers: [`wardensec-trial-${id}-broker`, `wardensec-trial-${id}-relay`, `wardensec-trial-${id}-worker`],
      channels: [join(directory, "..", `run-${id}`, "broker.sock")],
      credentials: join(directory, "..", `run-${id}`, "credentials"),
    }),
    capture: async () => {
      events.push(`capture marker=${await sessionHeld(directory)}`);
      const { report, evidence } = fixture();
      return { bytes: Buffer.from(JSON.stringify(report)), evidence } satisfies Captured;
    },
    teardown: () => {
      events.push("teardown");
      return Promise.resolve();
    },
    readback: async (plan) => {
      events.push(`readback marker=${await sessionHeld(directory)}`);
      return clean(plan);
    },
    startViewer: (entry) => {
      events.push(
        `viewer marker=${existsSync(join(directory, "session.active"))} snapshot=${existsSync(join(directory, "snapshot.json"))}`,
      );
      started.push(entry);
      return real(viewerEntry);
    },
    signals,
    ...overrides,
  };
  return { ports: base, events, started, signals };
}

function get(url: string) {
  return new Promise<number>((resolve, reject) => {
    const outgoing = request(url, { agent: false }, (incoming) => {
      incoming.resume();
      resolve(incoming.statusCode ?? 0);
    });
    outgoing.on("error", reject);
    outgoing.end();
  });
}

describe("one local look on the host", () => {
  it.each([
    ["ENOSPC", "Free some space"],
    ["EDQUOT", "Free some space"],
    ["EACCES", "Cannot write"],
    ["EPERM", "Cannot write"],
    ["EROFS", "Cannot write"],
    ["EIO", "report EIO"],
    ["TRIAL_SNAPSHOT_EXISTS", "warden try --clear"],
    ["TRIAL_DIRECTORY_NOT_PRIVATE", "report TRIAL_DIRECTORY_NOT_PRIVATE"],
    ["TRIAL_PRIVATE_DETAIL", "report TRIAL_PUBLISH"],
    ["private output", "report TRIAL_PUBLISH"],
  ])("gives safe guidance for publication failure %s", async (code, advice) => {
    const { directory, input } = await world("publish");
    const { ports: host, started } = ports(directory);
    const failure = code.startsWith("E") ? Object.assign(new Error("private output"), { code }) : new Error(code);
    vi.spyOn(files, "publishTrialSnapshot").mockRejectedValueOnce(failure);
    const result = await runTrial(input, host);
    if (result.kind !== "refused") throw Error("unexpected viewer");
    expect(result.error.code).toBe("TRIAL_PUBLISH");
    expect(result.error.message).toContain(advice);
    expect(result.error.message).not.toMatch(/private output|TRIAL_PRIVATE_DETAIL/);
    expect(started).toEqual([]);
  });

  it("tears down and reads back the run before it releases the marker, publishes, and starts the checked helper", async () => {
    const { directory, input } = await world("order");
    const { ports: host, events, started } = ports(directory);
    let staged: Buffer | undefined;
    const startViewer = host.startViewer;
    host.startViewer = (entry) => {
      void readFile(entry).then((bytes) => {
        staged = bytes;
      });
      return startViewer(entry);
    };
    const result = await runTrial(input, host);
    if (result.kind !== "open") throw result.error;
    expect(events).toEqual([
      "preflight",
      "capture marker=true",
      "teardown",
      "readback marker=true",
      "viewer marker=false snapshot=true",
    ]);
    expect(await sessionHeld(directory)).toBe(false);
    expect(started).toHaveLength(1);
    expect(started[0]?.startsWith(input.staging)).toBe(true);
    expect(staged).toEqual(helperBytes);
    // The private copy is gone once the viewer has answered.
    await expect(readdir(input.staging)).rejects.toMatchObject({ code: "ENOENT" });
    expect(await get(result.viewer.url.split("#")[0] ?? "")).toBe(200);
    expect(await result.viewer.close()).toBe("closed");
    await expect(lstat(result.file)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it.each<[string, (plan: RunPlan) => TeardownReadback]>([
    [
      "a container still present",
      (plan) => ({ ...clean(plan), containers: [{ name: plan.containers[0] ?? "", state: "present" }] }),
    ],
    [
      "a container that could not be read",
      (plan) => ({
        ...clean(plan),
        containers: clean(plan).containers.map((row) => ({ ...row, state: "unread" as const })),
      }),
    ],
    [
      "a container missing from the readback",
      (plan) => ({ ...clean(plan), containers: clean(plan).containers.slice(1) }),
    ],
    [
      "a channel still listening",
      (plan) => ({ ...clean(plan), channels: clean(plan).channels.map((row) => ({ ...row, listening: true })) }),
    ],
    [
      "a socket still present",
      (plan) => ({
        ...clean(plan),
        channels: clean(plan).channels.map((row) => ({ ...row, socket: "present" as const })),
      }),
    ],
    [
      "a socket that could not be read",
      (plan) => ({
        ...clean(plan),
        channels: clean(plan).channels.map((row) => ({ ...row, socket: "unread" as const })),
      }),
    ],
    ["a channel missing from the readback", (plan) => ({ ...clean(plan), channels: [] })],
    ["credentials still present", (plan) => ({ ...clean(plan), credentials: "present" })],
    ["credentials that could not be read", (plan) => ({ ...clean(plan), credentials: "unread" })],
  ])("keeps the marker and opens no viewer when the readback shows %s", async (_name, readback) => {
    const { directory, input } = await world("held");
    const { ports: host, started } = ports(directory, { readback: async (plan) => readback(plan) });
    const result = await runTrial(input, host);
    expect(result).toMatchObject({ kind: "refused", held: true, error: { code: "TRIAL_TEARDOWN_UNVERIFIED" } });
    expect(await sessionHeld(directory)).toBe(true);
    expect(await readdir(directory)).toEqual(["session.active"]);
    expect(started).toEqual([]);
  });

  it.each([
    ["the readback fails", { readback: () => Promise.reject(new Error("engine gone")) }],
    [
      "the teardown fails and a container stays",
      {
        teardown: () => Promise.reject(new Error("engine gone")),
        readback: async (plan: RunPlan) => ({
          ...clean(plan),
          containers: [{ name: plan.containers[0] ?? "", state: "present" as const }],
        }),
      },
    ],
  ])("keeps the marker when %s", async (_name, overrides) => {
    const { directory, input } = await world("unread");
    const { ports: host, started } = ports(directory, overrides);
    const result = await runTrial(input, host);
    expect(result).toMatchObject({ kind: "refused", held: true, error: { code: "TRIAL_TEARDOWN_UNVERIFIED" } });
    expect(await sessionHeld(directory)).toBe(true);
    expect(started).toEqual([]);
  });

  it("records the run before capture and refuses recovery while the owner is alive", async () => {
    const { directory, input } = await world("crash");
    const id = "a".repeat(32);
    let inside: string[] = [];
    let rechecked = 0;
    const recover = () => {
      rechecked++;
      return Promise.resolve([]);
    };
    const { ports: host } = ports(directory, {
      recover,
      plan: () => ({ id: `wd-trial-${id}`, containers: [], channels: [], credentials: "" }),
      capture: async () => {
        inside = await readdir(join(directory, "session.active"));
        try {
          await clearTrial(directory, recover);
        } catch {
          inside.push("busy");
        }
        throw new Error("stopped");
      },
    });
    expect(await runTrial(input, host)).toMatchObject({ kind: "refused", held: false });
    expect(inside).toEqual([id, "busy"]);
    expect(rechecked).toBe(0);
    expect(await readdir(directory)).toEqual([]);
  });

  it("refuses unsupported hybrid signing before capture", async () => {
    const { directory, input } = await world("signer");
    const { ports: host, events } = ports(directory, {
      signer: () => {
        throw new Error("unsupported");
      },
    });
    expect(await runTrial(input, host)).toMatchObject({ kind: "refused", error: { code: "TRIAL_PREFLIGHT" } });
    expect(events).toEqual(["preflight"]);
    expect(await readdir(directory)).toEqual([]);
  });

  it("names every row a readback leaves, and none of a clean one", () => {
    const plan: RunPlan = { id: "x", containers: ["a", "b"], channels: ["/run/x.sock"], credentials: "/run/c" };
    expect(teardownProblems(plan, clean(plan))).toEqual([]);
    expect(teardownProblems(plan, { containers: [], channels: [], credentials: "unread" })).toEqual([
      "container a unread",
      "container b unread",
      "channel /run/x.sock unread",
      "credentials unread",
    ]);
  });

  it.each(["fails", "is interrupted"])(
    "reads the run back and releases the marker when the capture %s, and saves nothing",
    async (how) => {
      const { directory, input } = await world("capture");
      const { ports: host, events, started, signals } = ports(directory, {});
      host.capture = (_plan, signal) =>
        new Promise<Captured>((_resolve, reject) => {
          events.push("capture");
          if (how === "fails") reject(new Error("worker exited"));
          else {
            signal.addEventListener("abort", () => reject(new Error("aborted")), { once: true });
            setImmediate(() => signals.emitSignal("SIGINT"));
          }
        });
      const result = await runTrial(input, host);
      expect(result).toMatchObject({ kind: "refused", held: false, error: { code: "TRIAL_CAPTURE" } });
      expect(events).toEqual(["preflight", "capture", "teardown", "readback marker=true"]);
      expect(await readdir(directory)).toEqual([]);
      expect(started).toEqual([]);
      expect(signals.listenerCount("SIGINT")).toBe(0);
    },
  );

  // The terminal sends Ctrl-C to the Docker and AWS CLI calls too, so each fails with its own advice.
  it.each([
    ["a stopped Docker call", new HostRefused("TRIAL_CAPTURE", ["Check docker info."])],
    ["a stopped isolation check", new HostRefused("TRIAL_ISOLATION", ["Check Docker permissions."])],
    ["a capture that finished anyway", undefined],
  ])("says the read was stopped, and blames nothing else, after %s", async (_name, failure) => {
    const { directory, input } = await world("stopped");
    const { ports: host, signals } = ports(directory, {});
    const { capture } = host;
    host.capture = (plan, signal) => {
      signals.emitSignal("SIGINT");
      return failure ? Promise.reject(failure) : capture(plan, signal);
    };
    const result = await runTrial(input, host);
    if (result.kind !== "refused") throw new Error("the stopped look opened");
    expect(result.error.message).toBe(
      "TRIAL_CAPTURE: The read did not finish. Its runtime was removed and checked, and no snapshot was saved. The read was stopped on request. Run warden try to start again.",
    );
    expect(await readdir(directory)).toEqual([]);
  });

  it.each(["teardown", "readback"] as const)(
    "keeps an earlier Docker failure when Ctrl-C arrives during %s",
    async (step) => {
      const { directory, input } = await world(`late-${step}`);
      const failure = new HostRefused("TRIAL_CAPTURE", ["Docker could not start a trial container."]);
      const { ports: host, signals } = ports(directory, { capture: () => Promise.reject(failure) });
      const { teardown, readback } = host;
      if (step === "teardown")
        host.teardown = (plan) => {
          signals.emitSignal("SIGINT");
          return teardown(plan);
        };
      else
        host.readback = (plan) => {
          signals.emitSignal("SIGINT");
          return readback(plan);
        };
      const result = await runTrial(input, host);
      if (result.kind !== "refused") throw new Error("the failed look opened");
      expect(result.error).toBe(failure);
      expect(result.error.message).not.toContain("stopped on request");
      expect(await readdir(directory)).toEqual([]);

      // With nothing wrong before it, the same Ctrl-C is what ended the look.
      const { report, evidence } = fixture();
      host.capture = () => Promise.resolve({ bytes: Buffer.from(JSON.stringify(report)), evidence });
      const stopped = await runTrial(input, host);
      expect(stopped).toMatchObject({ kind: "refused", error: { signal: "SIGINT" } });
      expect(await readdir(directory)).toEqual([]);
    },
  );

  it("still names the other account when a look is stopped after it was found", async () => {
    const { directory, input } = await world("stopped-account");
    const { ports: host, signals } = ports(directory, {});
    host.capture = () => {
      signals.emitSignal("SIGINT");
      return Promise.reject(otherAccount("000000000002", "000000000001"));
    };
    expect(await runTrial(input, host)).toMatchObject({ kind: "refused", error: { code: "TRIAL_ACCOUNT" } });
  });

  it("starts nothing when the preflight refuses, or while another look holds the marker", async () => {
    const { directory, input } = await world("preflight");
    const { ports: refusing, events } = ports(directory, { preflight: () => Promise.reject(new Error("no sign-in")) });
    expect(await runTrial(input, refusing)).toMatchObject({ kind: "refused", error: { code: "TRIAL_PREFLIGHT" } });
    expect(events).toEqual([]);
    expect(await sessionHeld(directory)).toBe(false);
    const other = await holdTrialSession(directory);
    try {
      const { ports: second, events: seen } = ports(directory);
      expect(await runTrial(input, second)).toMatchObject({ kind: "refused", error: { code: "TRIAL_IN_USE" } });
      expect(seen).toEqual(["preflight"]);
    } finally {
      await other();
    }
  });

  it.each([
    ["changed helper bytes", async (helper: string) => writeFile(helper, "// another file\n"), "TRIAL_HELPER_TAMPERED"],
    ["a missing helper", async (helper: string) => unlink(helper), "TRIAL_HELPER_MISSING"],
    ["a helper others can write", async (helper: string) => chmod(helper, 0o666), "TRIAL_HELPER_UNSAFE"],
  ])("starts no viewer with %s", async (_name, change, code) => {
    const { directory, helper, input } = await world("helper");
    await change(helper);
    const { ports: host, started } = ports(directory);
    const result = await runTrial(input, host);
    expect(result).toMatchObject({ kind: "refused", error: { code: "TRIAL_HELPER" } });
    if (result.kind === "refused") expect(result.error.message).toContain(code);
    expect(started).toEqual([]);
  });

  it("starts no viewer from a build that carries no signed helper digest", async () => {
    const { directory, input } = await world("unsigned");
    const { ports: host, started } = ports(directory);
    const result = await runTrial({ ...input, helper: { ...input.helper, sha256: undefined } }, host);
    expect(result).toMatchObject({ kind: "refused", error: { code: "TRIAL_HELPER" } });
    if (result.kind === "refused") expect(result.error.message).toContain("TRIAL_HELPER_UNSIGNED");
    expect(started).toEqual([]);
  });

  it("promises removal only when the viewer reports the snapshot cleared", async () => {
    const { directory, input } = await world("clear");
    const { ports: host } = ports(directory);
    const result = await runTrial({ ...input, retain: true }, host);
    if (result.kind !== "open") throw result.error;
    expect(await result.viewer.clear()).toBe("cleared");
    await expect(lstat(result.file)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it.each(["SIGINT", "SIGTERM"] as const)("closes the viewer on %s while it holds it open", async (signal) => {
    const { directory, input } = await world("signal");
    const { ports: host, signals } = ports(directory);
    const result = await runTrial(input, host);
    if (result.kind !== "open") throw result.error;
    const held = holdViewer(result.viewer, signals);
    signals.emitSignal(signal);
    expect(await held).toBe("closed");
    await expect(lstat(result.file)).rejects.toMatchObject({ code: "ENOENT" });
    expect(signals.listenerCount(signal)).toBe(0);
  });

  it("starts the viewer helper with no environment, so a helper that refuses any environment opens", async () => {
    const { directory, input } = await world("env");
    const child: ViewerChild = viewerStarter(["--import", "tsx"])(viewerEntry);
    const exited = new Promise<number | null>((resolve) => child.once("exit", (code) => resolve(code)));
    const messages: unknown[] = [];
    child.on("message", (message) => messages.push(message));
    const { report, evidence } = fixture();
    await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence);
    child.send({ directory: input.directory, release, manifest });
    while (messages.length === 0) await new Promise((resolve) => setTimeout(resolve, 20));
    expect(messages[0]).toMatchObject({ kind: "open" });
    child.send("close");
    expect(await exited).toBe(0);
  });
});

describe("the host entry", () => {
  it("hands only the selected release and confirmed scope to setup", () => {
    const root = "a".repeat(64);
    const binding = {
      version: 1,
      command: "try",
      scope: { account: "000000000001", partition: "aws", region: "us-east-1" },
      release: { ...release, release: "v1.2.3" },
    } as const;
    expect(
      trialHandover(binding, [`--root-sha256=${root}`, "--profile-name=team", "--bundle=local release", "--early"]),
    ).toBe(
      `warden --profile=team --root-sha256=${root} setup --to v1.2.3 --expect-account 000000000001 --expect-partition aws --region us-east-1 --bundle 'local release' --now`,
    );
    expect(
      trialHandover(binding, [
        `--root-sha256=${root}`,
        "--hosting=eks",
        "--hint-cluster=production",
        "--keep",
        "--resolve-source",
      ]),
    ).toBe(
      `warden --root-sha256=${root} setup --to v1.2.3 --expect-account 000000000001 --expect-partition aws --region us-east-1 --hosting eks --hint-cluster production`,
    );
    expect(() => trialHandover(binding, [])).toThrow();
  });
  it("removes a saved snapshot with --clear, says when there is none, and refuses while a look is live", async () => {
    const { directory } = await world("entry-clear");
    const lines: string[] = [];
    const io = { out: (line: string) => lines.push(line), err: (line: string) => lines.push(line) };
    expect(await main(["--clear", `--directory=${directory}`], io)).toBe(0);
    const { report, evidence } = fixture();
    const file = await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence, { retain: true });
    expect(await main(["--clear", `--directory=${directory}`], io)).toBe(0);
    await expect(lstat(file)).rejects.toMatchObject({ code: "ENOENT" });
    const other = await holdTrialSession(directory);
    try {
      expect(await main(["--clear", `--directory=${directory}`], io)).toBe(1);
    } finally {
      await other();
    }
    expect(lines).toEqual([
      "There is no local snapshot to remove.",
      "Removed the local snapshot.",
      expect.stringMatching(/^TRIAL_IN_USE: /),
    ]);
    expect(await clearTrial(directory)).toBe("nothing");
  });

  it("leaves a cleared look's directory for local cleanup to take, and a look of any kind to --clear", async () => {
    const data = join(makeTempDir("trial-cleanup-"), "warden");
    const estate = join(data, "estate");
    const directory = join(data, "trial");
    await mkdir(estate, { recursive: true });
    await mkdir(directory, { mode: 0o700 });
    await symlink("4242", join(data, "lock"));
    await writeFile(join(estate, "install-id"), "abcdefgh\n");
    recordCleanup({ journalDir: estate }, nodeNamesIo());
    const blocked: string[] = [];
    const inspect = () => {
      blocked.length = 0;
      return workstation(data, "", "4242", false, (reason, path) => blocked.push(`${reason} ${path}`));
    };
    const lines: string[] = [];
    const io = { out: (line: string) => lines.push(line), err: (line: string) => lines.push(line) };
    const clear = () => main(["--clear", `--directory=${directory}`], io);

    const { report, evidence } = fixture();
    const file = await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence, { retain: true });
    expect(inspect()).toBe(false);
    expect(blocked).toEqual(["unknown trial"]);
    // The command the refusal names, then the same check: nothing between them removes the directory by hand.
    expect(await clear()).toBe(0);
    await expect(lstat(file)).rejects.toMatchObject({ code: "ENOENT" });
    expect(await readdir(directory)).toEqual([]);
    expect(inspect(), blocked.join()).toBe(true);
    expect(await clear()).toBe(0);
    expect(inspect(), blocked.join()).toBe(true);
    expect(lines).toEqual(["Removed the local snapshot.", "There is no local snapshot to remove."]);

    // A look in progress, a file of any name and a link are each left to the look's own command.
    const live = await holdTrialSession(directory);
    expect(inspect()).toBe(false);
    expect(blocked).toEqual(["unknown trial"]);
    await live();
    for (const make of [
      (path: string) => writeFile(path, "mine\n"),
      (path: string) => symlink(estate, path),
      (path: string) => mkdir(path),
    ]) {
      const stray = join(directory, "notes");
      await make(stray);
      expect(inspect()).toBe(false);
      expect(blocked).toEqual(["unknown trial"]);
      expect(workstation(data, "", "4242", true)).toBe(false);
      await rm(stray, { recursive: true });
    }
    expect(existsSync(join(estate, "install-id"))).toBe(true);
    expect(workstation(data, "", "4242", true)).toBe(true);
    expect(existsSync(data)).toBe(false);
  });

  it("refuses an unbound run before it takes the marker or starts anything", async () => {
    const { directory, helper } = await world("entry-run");
    const lines: string[] = [];
    const io = { out: (line: string) => lines.push(line), err: (line: string) => lines.push(line) };
    const host = productionPorts(directory);
    const capture = host.capture;
    let captured = 0;
    host.capture = (plan, signal) => {
      captured++;
      return capture(plan, signal);
    };
    expect(await main([`--directory=${directory}`, `--helper=${helper}`, "--release=v0.0.0-test"], io, host)).toBe(1);
    expect(lines).toEqual([
      expect.stringMatching(
        /^TRIAL_PREFLIGHT: .*verified image and confirmed account and Region are required for a local look\.$/,
      ),
    ]);
    expect(captured).toBe(0);
    expect(await readdir(directory)).toEqual([]);
  });

  it.each([[[]], [["--keep", "--clear", "--directory=x"]], [["--directory=x", "--profile=x"]]])(
    "refuses unknown or conflicting words %j",
    async (argv) => {
      const lines: string[] = [];
      expect(await main(argv, { out: (line) => lines.push(line), err: (line) => lines.push(line) })).toBe(64);
      expect(lines).toEqual([expect.stringMatching(/^Usage: trial-host /)]);
    },
  );
});

describe("the host after a refused viewer, a bad plan or a duplicated readback", () => {
  it("removes an ephemeral snapshot when the viewer cannot start, and the next look opens", async () => {
    const { directory, input } = await world("viewer-throws");
    const { ports: failing } = ports(directory, {
      startViewer: () => {
        throw new Error("spawn failed");
      },
    });
    expect(await runTrial(input, failing)).toMatchObject({ kind: "refused", error: { code: "TRIAL_HELPER" } });
    expect(await readdir(directory)).toEqual([]);
    await expect(readdir(input.staging)).rejects.toMatchObject({ code: "ENOENT" });
    const { ports: working } = ports(directory);
    const next = await runTrial(input, working);
    if (next.kind !== "open") throw next.error;
    expect(await next.viewer.close()).toBe("closed");
  });

  it("removes an ephemeral snapshot when the helper changes after the capture, and keeps a retained one", async () => {
    for (const retain of [false, true]) {
      const { directory, helper, input } = await world(`helper-late-${retain}`);
      const { ports: host, started } = ports(directory);
      const capture = host.capture;
      host.capture = async (plan, signal) => {
        await writeFile(helper, "// changed after the first check\n");
        return capture(plan, signal);
      };
      const result = await runTrial({ ...input, retain }, host);
      expect(result).toMatchObject({ kind: "refused", error: { code: "TRIAL_HELPER" } });
      expect(started).toEqual([]);
      expect(await readdir(directory)).toEqual(retain ? ["snapshot.json"] : []);
    }
  });

  it("refuses a changed helper before it takes the marker or reads anything", async () => {
    const { directory, helper, input } = await world("helper-early");
    await writeFile(helper, "// another file\n");
    const { ports: host, events } = ports(directory);
    expect(await runTrial(input, host)).toMatchObject({ kind: "refused", error: { code: "TRIAL_HELPER" } });
    expect(events).toEqual(["preflight"]);
    expect(await readdir(directory)).toEqual([]);
  });

  it("leaves no marker when the run's plan cannot be made", async () => {
    const { directory, input } = await world("plan-throws");
    const { ports: host, events } = ports(directory, {
      plan: () => {
        throw new Error("no names");
      },
    });
    expect(await runTrial(input, host)).toMatchObject({ kind: "refused", error: { code: "TRIAL_PREFLIGHT" } });
    expect(await sessionHeld(directory)).toBe(false);
    expect(events).toEqual(["preflight"]);
  });

  it("reads every row a readback gives for one name, so a second row is never hidden by a first", () => {
    const plan: RunPlan = { id: "x", containers: ["a"], channels: ["/run/x.sock"], credentials: "/run/c" };
    const readback: TeardownReadback = {
      containers: [
        { name: "a", state: "removed" },
        { name: "a", state: "present" },
      ],
      channels: [
        { path: "/run/x.sock", listening: false, socket: "unlinked" },
        { path: "/run/x.sock", listening: false, socket: "unread" },
      ],
      credentials: "removed",
    };
    expect(teardownProblems(plan, readback)).toEqual(["container a present", "channel /run/x.sock unread"]);
  });
});

describe("the host entry's own paths", () => {
  const io = (lines: string[]) => ({
    out: (line: string) => lines.push(line),
    err: (line: string) => lines.push(line),
  });

  it("makes nothing when --clear names a directory that is not there", async () => {
    const missing = join(makeTempDir("trial-entry-missing-"), "trial");
    const lines: string[] = [];
    expect(await main(["--clear", `--directory=${missing}`], io(lines))).toBe(0);
    expect(lines).toEqual(["There is no local snapshot to remove."]);
    await expect(lstat(missing)).rejects.toMatchObject({ code: "ENOENT" });
  });

  it("stages the helper under a new private name inside the trial directory and removes it when the start fails", async () => {
    const { directory, helper } = await world("entry-staging");
    const entries: string[] = [];
    for (let run = 0; run < 2; run++) {
      const { ports: host } = ports(directory, {
        startViewer: (entry) => {
          entries.push(entry);
          throw new Error("spawn failed");
        },
      });
      const lines: string[] = [];
      const argv = [`--directory=${directory}`, `--helper=${helper}`, "--release=v0.0.0-test"];
      expect(await main(argv, io(lines), host, helperSha256)).toBe(1);
      expect(lines).toEqual([expect.stringMatching(/^TRIAL_HELPER: /)]);
      expect(await readdir(directory)).toEqual([]);
    }
    expect(entries).toHaveLength(2);
    for (const entry of entries)
      expect(entry).toMatch(new RegExp(`^${directory}/helper-[0-9a-f]{32}/viewer-[0-9a-f]{32}\\.mjs$`));
    expect(entries[0]?.split("/").at(-2)).not.toBe(entries[1]?.split("/").at(-2));
  });

  it.each([
    ["cleared", false, false, 0, ["Report closed and deleted."]],
    [
      "unopened",
      false,
      false,
      0,
      [
        "The link was not opened within 2 minutes, so the viewer closed and the local snapshot was removed. Run the same command again for a new link.",
      ],
    ],
    [
      "unopened",
      true,
      true,
      0,
      [
        "The link was not opened within 2 minutes, so the viewer closed. The kept snapshot remains on disk and blocks a new capture until it expires. To remove it now, run warden try --clear. Then repeat the original command.",
      ],
    ],
    ["ended", false, true, 1, [expect.stringMatching(/still on disk\. Run warden try --clear\.$/)]],
    ["ended", true, true, 1, ["The local viewer stopped before it closed."]],
    ["ended", false, false, 1, ["The local viewer stopped before it closed."]],
    ["cleanup-failed", false, true, 1, [expect.stringMatching(/Run warden try --clear\.$/)]],
    ["closed", false, false, 0, ["Report closed and deleted."]],
    ["closed", true, true, 0, ["Report closed. It is still saved on this machine."]],
  ] as const)("ends %s (kept %s, snapshot left %s) with exit %i", async (end, retain, left, code, words) => {
    const { directory } = await world("entry-end");
    if (left) {
      const { report, evidence } = fixture();
      await publishTrialSnapshot(directory, Buffer.from(JSON.stringify(report)), evidence, { retain });
    }
    const lines: string[] = [];
    expect(await afterViewer(end, directory, retain, io(lines))).toBe(code);
    expect(lines).toEqual(words);
  });

  it("fails and names --clear when the viewer is killed and leaves an ephemeral snapshot", async () => {
    const { directory, input } = await world("killed");
    const { ports: host } = ports(directory);
    const start = host.startViewer;
    host.startViewer = (entry) => {
      const child = start(entry);
      child.on("message", (message) => {
        if (typeof message === "object" && message !== null && "kind" in message && message.kind === "open")
          setTimeout(() => child.kill("SIGKILL"), 50);
      });
      return child;
    };
    const result = await runTrial(input, host);
    if (result.kind !== "open") throw result.error;
    const end = await holdViewer(result.viewer, host.signals);
    expect(end).toBe("ended");
    const lines: string[] = [];
    expect(await afterViewer(end, directory, false, io(lines))).toBe(1);
    expect(lines).toEqual([expect.stringMatching(/still on disk\. Run warden try --clear\.$/)]);
    expect(await clearTrial(directory)).toBe("cleared");
  });
});

describe("receipt delivery to the viewer", () => {
  const { body, bytes, evidence } = sealedFixture();
  const binding = { version: 1, command: "try", scope: body.snapshot.scope, release } as const;
  const capture = () => Promise.resolve({ bytes, evidence, transcript: body.transcript });
  const plan = () => ({ id: body.run, containers: [], channels: [], credentials: "" });

  it.each(["live", "expired", "corrupt"])("checks a %s saved snapshot before capture", async (state) => {
    const { directory, input } = await world("saved");
    const now = Date.now();
    const file = await publishTrialSnapshot(directory, bytes, evidence, {
      now: state === "expired" ? now - 86400000 : now,
      retain: true,
      seal: { run: body.run, transcript: body.transcript, signer: trialSigner() },
    });
    if (state === "corrupt") await writeFile(file, "broken");
    const before = await readFile(file);
    const lines: string[] = [];
    const host = ports(directory, { now: () => now });
    if (state === "live") {
      const timeout: string[] = [];
      expect(
        await afterViewer("unopened", directory, true, {
          out: (line) => timeout.push(line),
          err: (line) => timeout.push(line),
        }),
      ).toBe(0);
      expect(timeout.join(" ")).toMatch(/blocks a new capture until it expires.*warden try --clear/);
    }
    const result = await runTrial({ ...input, progress: (line) => lines.push(line) }, host.ports);
    if (result.kind === "open") await result.viewer.close();
    expect(await sessionHeld(directory)).toBe(false);
    if (state === "expired") {
      expect(result.kind).toBe("open");
      expect(lines).toEqual(["Removed the expired local snapshot."]);
      expect(host.events).toContain("capture marker=true");
      expect(existsSync(file)).toBe(false);
    } else {
      expect(host.events).toEqual(["preflight"]);
      if (result.kind !== "refused") throw new Error("capture was not blocked");
      expect(result.error.message).toContain(file);
      expect(result.error.message).toContain("warden try --clear");
      expect(result.error.message).toContain(state === "live" ? "still available" : "Cannot read");
      expect(await readFile(file)).toEqual(before);
      if (state === "live") {
        expect(result.error.message).toContain("until it expires");
        expect(await clearTrial(directory)).toBe("cleared");
        expect(existsSync(file)).toBe(false);
      }
    }
  });

  it("installs the real signer on production ports", () => {
    const production = productionPorts(makeTempDir("trial-host-ports-"), binding, `sha256:${"a".repeat(64)}`);
    expect(production.signer).toBe(trialSigner);
  });
  it("publishes v2 through runTrial and sends verification material only to the viewer", async () => {
    const { directory, input } = await world("signed");
    const signer = trialSigner();
    const { ports: host } = ports(directory, { plan, capture, signer: () => signer });
    const start = host.startViewer;
    let supplied = false;
    const secret = "macKey" in signer.keys && Buffer.isBuffer(signer.keys.macKey) ? signer.keys.macKey : undefined;
    let stored = false;
    host.startViewer = (entry) => {
      const child = start(entry);
      const send = child.send.bind(child);
      child.send = (message) => {
        if (typeof message === "object" && message !== null && "keys" in message) {
          supplied = message.keys === signer.keys;
          if (secret) {
            supplied = supplied && secret.length === 32 && secret.some((byte) => byte !== 0);
            const file = readFileSync(join(directory, "snapshot.json"));
            stored =
              file.includes(secret) ||
              file.includes(secret.toString("base64")) ||
              file.includes(JSON.stringify(secret));
          }
        }
        return send(message);
      };
      return child;
    };
    const result = await runTrial(input, host);
    if (result.kind !== "open") throw result.error;
    try {
      expect(supplied).toBe(true);
      expect(stored).toBe(false);
      const envelope = JSON.parse((await readFile(result.file, "utf8")).slice(65));
      expect(envelope.version).toBe(2);
      expect(envelope.body.transcript).toBe(body.transcript);
      expect(Object.keys(envelope.signatures).sort()).toEqual(["classical", secret ? "tag" : "pq"]);
      expect(await get(result.viewer.url.split("#")[0] ?? "")).toBe(200);
    } finally {
      await result.viewer.close();
    }
    if (secret) expect(secret.every((byte) => byte === 0)).toBe(true);
  });
  it("refuses a transcript without a signer before any file or viewer", async () => {
    const { directory, input } = await world("downgrade");
    const { ports: host, started } = ports(directory, { plan, capture });
    const result = await runTrial(input, host);
    if (result.kind === "open") await result.viewer.close();
    expect(result).toMatchObject({ kind: "refused", error: { code: "TRIAL_PUBLISH" } });
    expect(started).toEqual([]);
    expect(await readdir(directory)).toEqual([]);
  });
  it("clears the ephemeral key after an aborted capture", async () => {
    const { directory, input } = await world("wipe");
    const signer = trialSigner();
    const { ports: host } = ports(directory, {
      plan,
      capture: () => Promise.reject(new Error("stopped")),
      signer: () => signer,
    });
    expect(await runTrial(input, host)).toMatchObject({ kind: "refused", error: { code: "TRIAL_CAPTURE" } });
    if ("macKey" in signer.keys && Buffer.isBuffer(signer.keys.macKey))
      expect(signer.keys.macKey.every((byte) => byte === 0)).toBe(true);
  });
});

describe("host scope, preflight and cleanup", () => {
  const root = `--root-sha256=${"a".repeat(64)}`;
  const args = (directory: string, helper: string) => [
    `--directory=${directory}`,
    `--helper=${helper}`,
    "--release=v1.2.3",
    `--image=sha256:${"a".repeat(64)}`,
    "--expect-account=000000000001",
    "--expect-partition=aws",
    "--region=us-east-1",
  ];
  it("names only the services it reads in GovCloud", async () => {
    const { directory, helper } = await world("gov");
    const lines: string[] = [];
    const { ports: host } = ports(directory, { capture: () => Promise.reject(new Error("stop")) });
    const argv = args(directory, helper).slice(0, -2);
    await main(
      [...argv, root, "--region=us-gov-west-1", "--expect-partition=aws-us-gov"],
      { out: (line) => lines.push(line), err: () => undefined },
      host,
      helperSha256,
    );
    expect(lines).toContain("Reading load balancers in us-gov-west-1, account 0000-0000-0001.");
    expect(lines.join(" ")).not.toMatch(/CloudFront|Distribution|ConnectionGroup|Origin/);
  });

  it.each([
    { extra: [] },
    { extra: ["--root-sha256=wrong"] },
    { extra: [root, "--profile-name=bad\u0001"] },
    { extra: [root], release: "--release=dev" },
  ])("reports bad handover arguments as usage before preflight %j", async ({ extra, release }) => {
    const { directory, helper } = await world("root");
    const { ports: host, events } = ports(directory);
    const errors: string[] = [];
    const result = await main(
      [...args(directory, helper).map((arg) => (arg.startsWith("--release=") && release ? release : arg)), ...extra],
      { out: () => undefined, err: (line) => errors.push(line) },
      host,
      helperSha256,
    );
    expect(result).toBe(64);
    expect(errors.join(" ")).toContain("--root-sha256");
    expect(errors.join(" ")).not.toContain("use its directory");
    expect(events).toEqual([]);
  });
  it("rejects a profile with spaces before directory or session work", async () => {
    const { directory, helper } = await world("profile");
    const errors: string[] = [];
    const host = ports(directory);
    expect(
      await main(
        [...args(directory, helper), root, "--profile-name=bad name"],
        {
          out: () => undefined,
          err: (line) => errors.push(line),
        },
        host.ports,
        helperSha256,
      ),
    ).toBe(64);
    expect(errors.join(" ")).toContain("Invalid AWS profile name");
    expect(host.events).toEqual([]);
  });

  it.each(["Enter", "Finish", "SIGINT"])("ends the real viewer with %s and releases its marker", async (action) => {
    const { directory, helper } = await world("finish");
    const input = Object.assign(new PassThrough(), { isTTY: true });
    const lines: string[] = [];
    const host = ports(directory, {
      capture: () => {
        const { report, evidence } = fixture();
        const pinned = { ...release, release: "v1.2.3" };
        return Promise.resolve({
          bytes: Buffer.from(JSON.stringify({ ...report, release: pinned })),
          evidence: { ...evidence, release: pinned },
        });
      },
    });
    let finish: Promise<void> | undefined;
    let asked = 0;
    let stillThere: boolean | undefined;
    const code = await main(
      [
        ...args(directory, helper),
        root,
        "--profile-name=team",
        ...(action === "Enter" ? ["--keep", "--hosting=eks", "--hint-cluster=green"] : []),
      ],
      {
        input,
        // Finish is reached over SSH: the browser is on another machine.
        env: action === "Finish" ? { SSH_CONNECTION: "198.51.100.7 50123 203.0.113.9 22" } : {},
        out: (line) => {
          lines.push(line);
          if (line === "The report is still open. Press Enter when you are done.") {
            // An empty answer kept the report. The next Enter asks again, and this time the answer is yes.
            stillThere = existsSync(join(directory, "snapshot.json"));
            setImmediate(() => input.write("\n"));
          }
          if (line.startsWith("Close the report")) setImmediate(() => input.write(asked++ === 0 ? "\n" : "y\n"));
          if (!line.startsWith("  http://127.0.0.1:")) return;
          const link = new URL(line.trim());
          if (action === "Enter") setImmediate(() => input.write("\n"));
          else if (action === "SIGINT") setImmediate(() => host.signals.emitSignal("SIGINT"));
          else
            finish = (async () => {
              const headers = { Origin: link.origin, "Sec-Fetch-Site": "same-origin" };
              const exchanged = await fetch(new URL("exchange", link), {
                method: "POST",
                headers,
                body: link.hash.slice(1),
              });
              const cookie = exchanged.headers.get("set-cookie")?.split(";")[0] ?? "";
              const result = await fetch(new URL("finish", link), {
                method: "POST",
                headers: { ...headers, cookie },
              });
              expect(result.status).toBe(204);
            })();
        },
        err: (line) => lines.push(line),
      },
      host.ports,
      helperSha256,
    );
    await finish;
    expect(lines).toContain("When you are done, click Finish in the report or press Enter here.");
    expect(lines.filter((line) => line === "Close the report? It stays saved on this machine. [y/N]")).toHaveLength(
      action === "Enter" ? 2 : 0,
    );
    expect(stillThere).toBe(action === "Enter" ? true : undefined);
    expect(lines).toContain(
      action === "Enter" ? "Report closed. It is still saved on this machine." : "Report closed and deleted.",
    );
    expect(code).toBe(action === "SIGINT" ? 130 : 0);
    // The label has its own row and the command the next, so the command is copied whole. Without a hosting choice
    // the default is said, with the flag that changes it.
    const command = `  warden --profile=team ${root} setup --to v1.2.3 --expect-account 000000000001 --expect-partition aws --region us-east-1`;
    const start = lines.indexOf("Start setup:");
    expect(lines.slice(start < 0 ? lines.length : start)).toEqual(
      action === "SIGINT"
        ? []
        : action === "Enter"
          ? ["Start setup:", `${command} --hosting eks --hint-cluster green`]
          : [
              "Start setup:",
              command,
              "Setup installs on ECS Fargate by default. To install on an EKS cluster you run, add --hosting eks.",
            ],
    );
    expect(lines.filter((line) => line.includes("Start setup:"))).toHaveLength(action === "SIGINT" ? 0 : 1);
    const link = lines.indexOf("Open the report (works once, for 2 minutes):");
    const port = new URL((lines[link + 1] ?? "").trim()).port;
    const tunnel = overSsh(port);
    if (action === "Finish") {
      expect(lines.slice(link - tunnel.length, link)).toEqual(tunnel);
      // The line is a command as printed: each shell parses it without running it, and it holds no redirection.
      for (const shell of [
        ["sh", "-n"],
        ["bash", "--posix", "-n"],
      ] as const) {
        const parsed = spawnSync(shell[0], shell.slice(1), { input: `${tunnel[2]}\n`, encoding: "utf8" });
        expect(parsed.status, `${shell[0]}: ${parsed.stderr}`).toBe(0);
        const old = spawnSync(shell[0], shell.slice(1), { input: "ssh -L 1:127.0.0.1:1 <this host>\n" });
        expect(old.status, shell[0]).not.toBe(0);
      }
      expect(tunnel[2]).toMatch(/^ {2}ssh -L \d+:127\.0\.0\.1:\d+ [A-Z_]+$/);
    } else expect(lines.join("\n")).not.toContain("ssh -L");
    expect(await readdir(directory)).toEqual(action === "Enter" ? ["snapshot.json"] : []);
    expect(input.listenerCount("data")).toBe(0);
  });

  it.each([
    ["Ctrl-C", 130, "SIGINT", new HostRefused("TRIAL_CAPTURE", ["Check docker info."])],
    ["Ctrl-C that only Docker saw", 130, undefined, new HostInterrupted()],
    ["Ctrl-C that only a bare child saw", 130, undefined, Object.assign(new Error("private"), { code: 130 })],
    ["a termination request", 1, "SIGTERM", new HostRefused("TRIAL_CAPTURE", ["Check docker info."])],
    ["a Docker failure", 1, undefined, new HostRefused("TRIAL_CAPTURE", ["Check docker info."])],
  ] as const)("ends a read with the exit code of what stopped it: %s", async (_name, code, signal, failure) => {
    const { directory, helper } = await world("exit-code");
    const errors: string[] = [];
    const host = ports(directory, {
      capture: () => {
        if (signal) host.signals.emitSignal(signal);
        return Promise.reject(failure);
      },
    });
    const io = { out: () => undefined, err: (line: string) => errors.push(line) };
    expect(await main([...args(directory, helper), root], io, host.ports, helperSha256)).toBe(code);
    const stopped = code === 130 || signal !== undefined;
    expect(errors.join(" ")).toContain(stopped ? "The read was stopped on request." : "Check docker info.");
    if (stopped) expect(errors.join(" ")).not.toMatch(/docker|private/i);
  });

  it.each([true, false])(
    "shows the read running and takes the line away before anything else (read %s)",
    async (ok) => {
      const { directory, helper } = await world("progress");
      const order: string[] = [];
      const host = ports(directory, {
        capture: (_plan, _signal, signedIn) => {
          order.push("sign-in");
          signedIn?.();
          if (!ok) return Promise.reject(new Error("stop"));
          const { report, evidence } = fixture();
          const pinned = { ...release, release: "v1.2.3" };
          return Promise.resolve({
            bytes: Buffer.from(JSON.stringify({ ...report, release: pinned })),
            evidence: { ...evidence, release: pinned },
          });
        },
        teardown: () => {
          order.push("teardown");
          return Promise.resolve();
        },
      });
      await main(
        [...args(directory, helper), root],
        {
          input: Object.assign(new PassThrough(), { isTTY: false }),
          env: {},
          terminal: { write: (text) => order.push(text.replace("\r\x1b[2K", "<erase>")) },
          out: (line) => {
            order.push(line);
            if (line.startsWith("  http://127.0.0.1:")) setImmediate(() => host.signals.emitSignal("SIGINT"));
          },
          err: () => order.push("refused"),
        },
        host.ports,
        helperSha256,
      );
      const steps = order.slice(order.indexOf("sign-in"), order.indexOf(ok ? "" : "refused"));
      // A slow machine may draw a line again; the order of the steps is what matters.
      expect(steps.filter((step, at) => at === 0 || !/ [1-9]\d*s$/.test(step))).toEqual(
        ok
          ? ["sign-in", "<erase>Reading... 0s", "<erase>", "<erase>Preparing the report... 0s", "teardown", "<erase>"]
          : ["sign-in", "<erase>Reading... 0s", "<erase>", "teardown"],
      );
    },
  );

  it.each([
    ["Enter was pressed", true, false],
    ["Ctrl+D was pressed", true, true],
    ["a piped input ended", false, true],
  ])("keeps the report when %s before the link was on screen", async (_name, isTTY, ends) => {
    const { directory, helper } = await world("early-enter");
    const input = Object.assign(new PassThrough(), { isTTY });
    const lines: string[] = [];
    let kept: boolean | undefined;
    const host = ports(directory, {
      capture: () => {
        input.write("\n\n");
        if (ends) input.end();
        const { report, evidence } = fixture();
        const pinned = { ...release, release: "v1.2.3" };
        return Promise.resolve({
          bytes: Buffer.from(JSON.stringify({ ...report, release: pinned })),
          evidence: { ...evidence, release: pinned },
        });
      },
    });
    const code = await main(
      [...args(directory, helper), root],
      {
        input,
        env: {},
        out: (line) => {
          lines.push(line);
          if (!line.startsWith("  http://127.0.0.1:")) return;
          setTimeout(() => {
            kept = existsSync(join(directory, "snapshot.json"));
            host.signals.emitSignal("SIGINT");
          }, 1000);
        },
        err: (line) => lines.push(line),
      },
      host.ports,
      helperSha256,
    );
    expect(kept, lines.join("\n")).toBe(true);
    expect(code).toBe(130);
    expect(lines.join("\n")).not.toContain("[y/N]");
    // Enter is offered only where it can still answer.
    expect(lines).toContain(`When you are done, click Finish in the report${ends ? "" : " or press Enter here"}.`);
    expect(lines).not.toContain("Start setup:");
  });

  it("names the permissions a denied look needs, and offers setup only after a new look", async () => {
    const { directory, helper } = await world("denied");
    const lines: string[] = [];
    const host = ports(directory, {
      capture: () => {
        const { report, evidence } = deniedFixture();
        const pinned = { ...release, release: "v1.2.3" };
        return Promise.resolve({
          bytes: Buffer.from(JSON.stringify({ ...report, release: pinned })),
          evidence: { ...evidence, release: pinned },
        });
      },
    });
    const input = Object.assign(new PassThrough(), { isTTY: true });
    const code = await main(
      [...args(directory, helper), root],
      {
        input,
        env: {},
        out: (line) => {
          lines.push(line);
          if (line.startsWith("  http://127.0.0.1:")) setImmediate(() => input.write("\n"));
          if (line.startsWith("Close the report")) setImmediate(() => input.write("y\n"));
        },
        err: (line) => lines.push(line),
      },
      host.ports,
      helperSha256,
    );
    expect(code, lines.join("\n")).toBe(0);
    const asked = lines.filter((line) => /^ {2}(?:elasticloadbalancing|cloudfront):[A-Za-z]+$/.test(line));
    expect(asked).toHaveLength(12);
    expect(lines.indexOf(asked.at(-1) ?? "")).toBeLessThan(
      lines.indexOf("Open the report (works once, for 2 minutes):"),
    );
    expect(lines).toContain("Nothing was read. Fix that and look again, or start setup:");
    expect(lines).not.toContain("Start setup:");
  });

  it("ends a link nobody opened with what happened and how to get a new one, and no setup command", async () => {
    const { directory, helper } = await world("unopened");
    const lines: string[] = [];
    // A viewer whose link ran out: it opens, then reports the end the real viewer reports after two unused minutes.
    const child = Object.assign(new EventEmitter(), {
      connected: true,
      send(message: unknown) {
        if (typeof message !== "object") return true;
        setImmediate(() => {
          child.emit("message", { kind: "open", url: "http://127.0.0.1:45678/run/#token" });
          setImmediate(() => {
            child.emit("message", { kind: "unopened" });
            child.emit("exit", 0, null);
          });
        });
        return true;
      },
      disconnect: () => undefined,
      kill: () => true,
    }) satisfies ViewerChild;
    const host = ports(directory, { startViewer: () => child });
    const code = await main(
      [...args(directory, helper), root, "--profile-name=team"],
      {
        input: Object.assign(new PassThrough(), { isTTY: false }),
        env: { SSH_CONNECTION: "198.51.100.7 50123 203.0.113.9 22" },
        out: (line) => lines.push(line),
        err: (line) => lines.push(`error: ${line}`),
      },
      host.ports,
      helperSha256,
    );
    expect(code).toBe(0);
    expect(lines.slice(lines.indexOf(overSsh("45678")[0] ?? ""))).toEqual([
      ...overSsh("45678"),
      "Open the report (works once, for 2 minutes):",
      "  http://127.0.0.1:45678/run/#token",
      "",
      "When you are done, click Finish in the report.",
      "The link was not opened within 2 minutes, so the viewer closed and the local snapshot was removed. Run the same command again for a new link.",
    ]);
  });

  it("stops a sign-in in another account before any inventory read, naming both accounts and the profile flag", async () => {
    const refusal =
      "TRIAL_ACCOUNT: This AWS sign-in is in a different account, so no inventory was read. It is in account 111111111111, not 000000000001. Check the account ID, or choose another profile with --profile=<name>.";
    expect(() => requireExpectedAccount("111111111111", "000000000001")).toThrow(refusal);
    // The same account passes, and so does a session that names none: the broker's first read holds that one.
    expect(requireExpectedAccount("000000000001", "000000000001")).toBeUndefined();
    expect(requireExpectedAccount(null, "000000000001")).toBeUndefined();
    expect(requireExpectedAccount("111111111111", undefined)).toBeUndefined();

    // The AWS CLI's own answer, from a stand-in on PATH that names the account as the real one does.
    const bin = makeTempDir("trial-host-aws-");
    const exported = (account?: string) =>
      JSON.stringify({
        Version: 1,
        AccessKeyId: "ASIAFIXTUREKEY000001",
        SecretAccessKey: "example-secret-example-secret",
        SessionToken: "example-token-example-token",
        Expiration: "2099-01-01T00:00:00Z",
        ...(account === undefined ? {} : { AccountId: account }),
      });
    const answer = async (account?: string) => {
      await writeFile(join(bin, "aws"), `#!/bin/sh\nprintf '%s' '${exported(account)}'\n`, { mode: 0o755 });
      return resolveTrialSource("team", new AbortController().signal, "000000000001");
    };
    vi.stubEnv("PATH", `${bin}:${process.env.PATH ?? ""}`);
    try {
      await expect(answer("111111111111")).rejects.toThrow(refusal);
      expect((await answer("000000000001")).toString()).toBe(exported("000000000001"));
      expect((await answer()).toString()).toBe(exported());
    } finally {
      vi.unstubAllEnvs();
    }

    // The look ends on that refusal: the runtime is torn down and read back, and no snapshot or viewer follows.
    const { directory, helper } = await world("account");
    const host = ports(directory, {
      capture: () => {
        requireExpectedAccount("111111111111", "000000000001");
        return Promise.reject(new Error("unreachable"));
      },
    });
    const errors: string[] = [];
    expect(
      await main(
        [...args(directory, helper), root],
        { out: () => undefined, err: (line) => errors.push(line) },
        host.ports,
        helperSha256,
      ),
    ).toBe(1);
    expect(errors).toEqual([refusal]);
    expect(host.events.filter((event) => !event.startsWith("readback"))).toEqual(["preflight", "teardown"]);
    expect(host.started).toEqual([]);
    expect(await readdir(directory)).toEqual([]);

    // A session that names no account passes the check above, and the broker's identity read finds the other account.
    // The look ends the same way, with both accounts and the profile flag, and says the one read that was made.
    const unnamed = await world("account-unnamed");
    const later = ports(unnamed.directory, {
      capture: () => {
        requireExpectedAccount(null, "000000000001");
        return Promise.reject(otherAccount("111111111111", "000000000001", true));
      },
    });
    const said: string[] = [];
    expect(
      await main(
        [...args(unnamed.directory, unnamed.helper), root],
        { out: () => undefined, err: (line) => said.push(line) },
        later.ports,
        helperSha256,
      ),
    ).toBe(1);
    expect(said).toEqual([
      "TRIAL_ACCOUNT: This AWS sign-in is in a different account, so no inventory was read. It is in account 111111111111, not 000000000001. AWS named it in the one identity check a look makes first; nothing else was asked of AWS. Check the account ID, or choose another profile with --profile=<name>.",
    ]);
    expect(later.events.filter((event) => !event.startsWith("readback"))).toEqual(["preflight", "teardown"]);
    expect(later.started).toEqual([]);
    expect(await readdir(unnamed.directory)).toEqual([]);
  });

  it("names the private directory and permission check when creation fails", async () => {
    const { directory, helper } = await world("directory-refused");
    const target = join(directory, "missing", "snapshot");
    const errors: string[] = [];
    expect(
      await main(
        [...args(target, helper), root],
        { out: () => undefined, err: (line) => errors.push(line) },
        ports(directory).ports,
        helperSha256,
      ),
    ).toBe(1);
    expect(errors.join(" ")).toContain(target);
    expect(errors.join(" ")).toContain("write permission");
    expect(errors.join(" ")).toContain("0700");
  });
  it("refuses a duplicate flag before opening the directory", async () => {
    const { directory } = await world("duplicate");
    expect(
      await main(["--clear", "--clear", `--directory=${directory}`], { out: () => undefined, err: () => undefined }),
    ).toBe(64);
  });
  it.each([
    [false, false],
    [true, false],
    [true, true],
  ])("discloses scope only after preflight succeeds (%s, AWS CLI sign-in %s)", async (success, signIn) => {
    const { directory, helper } = await world("disclosure");
    const order: string[] = [];
    const { ports: host } = ports(directory, {
      preflight: () => {
        order.push("preflight");
        return success ? Promise.resolve() : Promise.reject(new Error("refused"));
      },
      capture: () => {
        order.push("capture");
        return Promise.reject(new Error("stop"));
      },
    });
    expect(
      await main(
        [...args(directory, helper), root, ...(signIn ? ["--resolve-source", "--profile-name=team"] : [])],
        { out: (line) => order.push(line), err: () => undefined },
        host,
        helperSha256,
      ),
    ).toBe(1);
    expect(order).toEqual(
      success
        ? [
            "preflight",
            `Reading load balancers in us-east-1 and CloudFront across account 0000-0000-0001${signIn ? ", with profile team" : ""}.`,
            "Warden makes no AWS writes and sends us no findings or inventory.",
            ...(signIn ? ["The AWS CLI may run your configured sign-in helper or ask for an MFA code."] : []),
            "For the exact AWS reads, see warden help try.",
            "capture",
          ]
        : ["preflight"],
    );
  });
  it.each([false, true])(
    "preserves the teardown result when the owner marker cannot be released (clean %s)",
    async (cleanRun) => {
      const { directory, input } = await world("marker-error");
      const id = "e".repeat(32);
      const { ports: host } = ports(directory, {
        plan: () => ({ id: `wd-trial-${id}`, containers: ["worker"], channels: [], credentials: "" }),
        recover: () => Promise.resolve([]),
        readback: async (plan) => {
          await mkdir(join(directory, `viewer-${process.pid}-${id}.active`, "busy"));
          return cleanRun ? clean(plan) : { ...clean(plan), credentials: "unread" as const };
        },
      });
      const result = await runTrial(input, host);
      if (result.kind !== "refused") throw new Error("unexpected viewer");
      expect(result.error.code).toBe(cleanRun ? "TRIAL_MARKER_RELEASE" : "TRIAL_TEARDOWN_UNVERIFIED");
      expect(result.error.message).toContain("marker");
      expect(result.error.message).toContain("ENOTEMPTY");
      expect(result.error.message).toContain("--clear");
      if (!cleanRun) expect(result.error.detail).toContain("credentials unread");
    },
  );
});

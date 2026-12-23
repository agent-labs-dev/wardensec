import { describe, expect, it } from "vitest";
import { fixture, scope } from "./__fixtures__/snapshot.js";
import { dockerCapture } from "./capture-docker.js";
import { type CaptureEngine, capturePlan, capturePorts } from "./capture-runtime.js";
import { type ContainerIsolation, requireIsolation, type TrialIsolation } from "./isolation.js";

const uid = { relay: 65529, broker: 65530, worker: 65531 } as const;
const run = "look";
const caller = 1001;
const ids = ["relay", "broker", "worker"] as const;

function observation(): TrialIsolation {
  return {
    seccomp: "builtin",
    engineMode: "default",
    containers: ids.map((role) => ({
      role,
      uid: uid[role],
      uidMap: [{ inside: 0, outside: 0, count: 4294967295 }],
      capabilities: [0n, 0n, 0n, 0n, 0n],
      noNewPrivileges: true,
      seccomp: 2,
      privileged: false,
      readOnlyRoot: true,
      pidNamespace: "private",
      ipcNamespace: "private",
      mounts: [
        ...(role === "worker"
          ? []
          : [
              {
                kind: "volume",
                name: `${run}-relay`,
                target: "/opt/wardensec/trial/relay",
                writable: role === "relay",
              },
            ]),
        ...(role === "relay"
          ? []
          : [
              {
                kind: "volume",
                name: `${run}-worker`,
                target: "/opt/wardensec/trial/worker",
                writable: role === "broker",
              },
            ]),
        { kind: "tmpfs", name: "", target: "/tmp", writable: false },
      ],
      network: role === "relay" ? "bridge" : "none",
      publishedPorts: false,
      cleanEnvironment: true,
      credentialsOnStdin: role === "broker",
      logsDisabled: true,
    })),
  };
}

const changed = (patch: Partial<ContainerIsolation>, role: ContainerIsolation["role"] = "worker") => {
  const input = observation();
  return { ...input, containers: input.containers.map((row) => (row.role === role ? { ...row, ...patch } : row)) };
};

describe("isolation readback before credential delivery", () => {
  it.each([
    ["host root", "root", () => changed({ uid: 0 })],
    ["same host user", "users", () => changed({ uid: caller })],
    ["duplicate user", "users", () => changed({ uid: uid.broker })],
    ["a capability", "permissions", () => changed({ capabilities: [0n, 0n, 1n, 0n, 0n] })],
    ["new privileges", "permissions", () => changed({ noNewPrivileges: false })],
    ["seccomp off", "permissions", () => changed({ seccomp: 0 })],
    ["custom seccomp", "permissions", () => ({ ...observation(), seccomp: "custom" })],
    ["privileged", "permissions", () => changed({ privileged: true })],
    ["writable root", "filesystem", () => changed({ readOnlyRoot: false })],
    [
      "host mount",
      "filesystem",
      () => changed({ mounts: [{ kind: "bind", name: "", target: "/host", writable: false }] }),
    ],
    ["shared PID", "filesystem", () => changed({ pidNamespace: "host" })],
    ["shared IPC", "filesystem", () => changed({ ipcNamespace: "host" })],
    ["networked worker", "network", () => changed({ network: "bridge" })],
    ["networked broker", "network", () => changed({ network: "bridge" }, "broker")],
    ["published relay port", "network", () => changed({ publishedPorts: true }, "relay")],
    ["relay credential input", "network", () => changed({ credentialsOnStdin: true }, "relay")],
    ["injected environment", "network", () => changed({ cleanEnvironment: false }, "relay")],
    ["broker logs enabled", "network", () => changed({ logsDisabled: false }, "broker")],
    ["unproved rootless claim", "mode", () => ({ ...observation(), engineMode: "rootless" })],
    ["missing container", "unread", () => ({ ...observation(), containers: observation().containers.slice(1) })],
  ] as const)("refuses %s with a specific reason", async (_label, reason, report) => {
    const deliveries: string[] = [];
    const engine: CaptureEngine = {
      preflight: () => Promise.resolve(),
      start: () => Promise.resolve(),
      isolation: () => Promise.resolve(report()),
      inventory: () => {
        deliveries.push("broker received a session");
        return Promise.reject(new Error("attempted capture"));
      },
      teardown: () => Promise.resolve(),
      readback: () => Promise.resolve({ containers: [], channels: [], credentials: "removed" }),
    };
    const ports = capturePorts(
      engine,
      () => {
        deliveries.push("session resolved");
        return Promise.resolve(Buffer.from("synthetic"));
      },
      caller,
    );
    await expect(
      ports.capture(
        {
          ...capturePlan("a".repeat(32)),
          id: run,
        },
        new AbortController().signal,
      ),
    ).rejects.toThrow(`TRIAL_ISOLATION_${reason.toUpperCase()}`);
    expect(deliveries).toEqual([]);
  });

  it("records whether the actual mapping is default or remapped", () => {
    expect(requireIsolation(observation(), run, caller)).toEqual("default");
    const report = observation();
    expect(
      requireIsolation(
        {
          ...report,
          engineMode: "remapped",
          containers: report.containers.map((row) => ({
            ...row,
            uidMap: [{ inside: 0, outside: 100_000, count: 65536 }],
          })),
        },
        run,
        caller,
      ),
    ).toEqual("remapped");
  });
});

it("treats failed engine reads and surviving channel volumes as possible credential residue", async () => {
  const plan = capturePlan("a".repeat(32));
  const binding = { version: 1, command: "try", release: fixture().report.release, scope } as const;
  const outcomes = [
    { containers: "", volumes: "", credentials: "removed" },
    { containers: plan.containers[1], volumes: "", credentials: "unread" },
    { containers: "", volumes: plan.channels[0], credentials: "unread" },
    { containers: null, volumes: "", credentials: "unread" },
    { containers: "", volumes: "unexpected engine reply", credentials: "unread" },
  ] as const;
  for (const row of outcomes) {
    const engine = dockerCapture(`sha256:${"b".repeat(64)}`, binding, ([kind]) => {
      const reply = kind === "container" ? row.containers : row.volumes;
      return reply == null ? Promise.reject(new Error("engine unavailable")) : Promise.resolve(Buffer.from(reply));
    });
    const readback = await engine.readback(plan);
    expect(readback.credentials).toBe(row.credentials);
    expect(readback.containers[1]?.state).toBe(
      row.containers === null ? "unread" : row.containers === plan.containers[1] ? "present" : "removed",
    );
  }
});

import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { lstat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { describe, expect, it, vi } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { manifest, release, scope } from "./__fixtures__/snapshot.js";
import {
  dockerCapture,
  dockerClient,
  dockerIsolation,
  localDocker,
  observeWorkerAttachment,
  recoverDockerCapture,
} from "./capture-docker.js";
import { loadBrokerSession, readRoleProbe } from "./capture-process.js";
import { capturePlan, capturePorts } from "./capture-runtime.js";
import { reserveTrialRun } from "./files.js";
import { type HostPorts, runTrial } from "./host.js";
import { main } from "./host-entry.js";
import { brokerAccountRefusal, brokerIdentityRefusal, WORKER_READY } from "./ipc.js";
import { type CaptureRole, captureRoles, requireIsolation } from "./isolation.js";

vi.mock("./capture-binding.js", () => ({ captureBinding: vi.fn() }));
vi.mock("./artifacts.js", async (load) => {
  const actual = await load<typeof import("./artifacts.js")>();
  const { productionManifest: manifest } = actual;
  return {
    ...actual,
    productionManifest: {
      ...manifest,
      operations: manifest.operations.map((op) => (op.phase === "inventory" ? { ...op, commands: ["try"] } : op)),
    },
  };
});

const image = `sha256:${"a".repeat(64)}`;
const plan = capturePlan("b".repeat(32));
const binding = { version: 1, command: "try", release, scope } as const;
const config = JSON.stringify({ run: plan.id, binding });
const users = { relay: 65529, broker: 65530, worker: 65531 };
const paths = {
  relay: "/opt/wardensec/trial/relay",
  worker: "/opt/wardensec/trial/worker",
} as const;
const standardSecurity = ["name=seccomp,profile=builtin", "name=cgroupns"];
const mountLine = (path: string, mode: "ro" | "rw", kind: string) => `8 1 0:8 / ${path} ${mode} - ${kind} local rw`;

// Canonical paths, modes and filesystem kinds from the default Linux engine.
const systemMounts = [
  ["/", "ro", "overlay"],
  ["/proc", "rw", "proc"],
  ["/dev", "rw", "tmpfs"],
  ["/dev/pts", "rw", "devpts"],
  ["/sys", "ro", "sysfs"],
  ["/sys/fs/cgroup", "ro", "cgroup2"],
  ["/dev/mqueue", "rw", "mqueue"],
  ["/dev/shm", "rw", "tmpfs"],
  ["/tmp", "ro", "tmpfs"],
  ["/etc/hostname", "ro", "ext4"],
  ["/etc/hosts", "ro", "ext4"],
  ["/etc/resolv.conf", "ro", "ext4"],
  ["/proc/bus", "ro", "proc"],
  ["/proc/fs", "ro", "proc"],
  ["/proc/irq", "ro", "proc"],
  ["/proc/sys", "ro", "proc"],
  ["/proc/sysrq-trigger", "ro", "proc"],
  ["/proc/acpi", "ro", "tmpfs"],
  ["/proc/interrupts", "rw", "tmpfs"],
  ["/proc/kcore", "rw", "tmpfs"],
  ["/proc/keys", "rw", "tmpfs"],
  ["/proc/latency_stats", "rw", "tmpfs"],
  ["/proc/scsi", "ro", "tmpfs"],
  ["/proc/sched_debug", "rw", "tmpfs"],
  ["/sys/devices/system/cpu/cpu17/thermal_throttle", "ro", "tmpfs"],
  ["/sys/fs/cgroup/memory", "ro", "cgroup"],
  ["/sys/fs/cgroup/cpu,cpuacct", "ro", "cgroup"],
  ["/sys/fs/cgroup/name=systemd", "ro", "cgroup"],
  ["/proc/timer_list", "rw", "tmpfs"],
  ["/sys/firmware", "ro", "tmpfs"],
] as const;

// Docker inspect and mountinfo shapes, with fixture names and the runtime image's user and paths.
function observation(role: CaptureRole) {
  const network = role === "relay" ? "bridge" : "none";
  const volumes: { Type: string; Name: string | undefined; Destination: string; RW: boolean }[] = [
    ...(role === "worker"
      ? []
      : [{ Type: "volume", Name: plan.channels[0], Destination: paths.relay, RW: role === "relay" }]),
    ...(role === "relay"
      ? []
      : [{ Type: "volume", Name: plan.channels[1], Destination: paths.worker, RW: role === "broker" }]),
  ];
  const row = {
    Image: image,
    Path: "/nodejs/bin/node",
    Args: ["./dist/trial/capture-process.js", role, config],
    State: { Running: true, Pid: 250, ExitCode: 0 },
    Config: {
      Tty: false,
      OpenStdin: role === "broker",
      User: `${users[role]}:65528`,
      Env: ["HOME=/", "NODE_ENV=production"],
    },
    HostConfig: {
      Privileged: false,
      ReadonlyRootfs: true,
      PidMode: "",
      IpcMode: "private",
      CapDrop: ["ALL"],
      CapAdd: null as string[] | null,
      SecurityOpt: ["no-new-privileges=true"],
      Runtime: "runc",
      PidsLimit: 64,
      Memory: 268435456,
      MemorySwap: 268435456,
      Binds: null as string[] | null,
      VolumesFrom: null as string[] | null,
      Devices: [] as unknown[],
      DeviceRequests: null as unknown[] | null,
      DeviceCgroupRules: null as string[] | null,
      GroupAdd: null as string[] | null,
      Tmpfs: { "/tmp": "ro,nosuid,nodev,noexec,size=65536" } as Record<string, string>,
      ExtraHosts: null as string[] | null,
      Dns: null as string[] | null,
      DnsOptions: [] as string[],
      DnsSearch: [] as string[],
      PortBindings: {} as Record<string, unknown>,
      PublishAllPorts: false,
      NetworkMode: network,
      LogConfig: { Type: "none" },
    },
    Mounts: volumes,
    NetworkSettings: { Networks: { [network]: {} }, Ports: {} as Record<string, unknown> },
  };
  const proc = {
    status: [
      `Uid:\t${Array(4).fill(users[role]).join("\t")}`,
      ...["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"].map((key) => `${key}:\t0000000000000000`),
      "NoNewPrivs:\t1",
      "Seccomp:\t2",
    ].join("\n"),
    uidMap: "         0          0 4294967295\n",
    mounts: [
      ...systemMounts.map(([path, mode, kind]) => mountLine(path, mode, kind)),
      ...volumes.map((v) => mountLine(v.Destination, v.RW ? "rw" : "ro", "ext4")),
    ].join("\n"),
  };
  return { row, proc };
}

type Observation = ReturnType<typeof observation>;
type Edit = (value: Observation) => void;

function verify(change: Edit = () => undefined) {
  const containers = captureRoles.map((role) => {
    const value = observation(role);
    if (role === "worker") change(value);
    return dockerIsolation([value.row], value.proc, role, image, config);
  });
  return requireIsolation({ seccomp: "builtin", engineMode: "default", containers }, plan.id, 1001);
}

describe("Docker process readback", () => {
  it("qualifies the three default-Docker roles from inspect and role-process data", () => {
    expect(verify()).toBe("default");
  });

  it.each([
    ["/proc/sched_debug", "ro", "ext4"],
    ["/sys/devices/system/cpu/cpu0/thermal_throttle", "rw", "tmpfs"],
    ["/sys/devices/system/cpu/cpu0/thermal_throttle", "ro", "sysfs"],
    ["/sys/devices/system/cpu/cpuX/thermal_throttle", "ro", "tmpfs"],
    ["/sys/fs/cgroup/memory", "rw", "cgroup"],
    ["/sys/fs/cgroup/memory", "ro", "ext4"],
    ["/sys/fs/cgroup/memory/sub", "ro", "cgroup"],
    ["/sys/unexpected", "ro", "tmpfs"],
  ] as const)("refuses an unexpected kernel mount %s %s %s", (path, mode, kind) => {
    expect(() =>
      verify(({ proc }) => {
        proc.mounts += `\n${mountLine(path, mode, kind)}`;
      }),
    ).toThrow(`Unexpected mount at ${path}`);
  });

  it("withholds mount source and unsafe paths", () => {
    const read = () =>
      verify(({ proc }) => {
        proc.mounts += "\n8 1 0:8 /private /sys/private\\040path ro - ext4 private rw";
      });
    expect(read).toThrow("TRIAL_ISOLATION_FILESYSTEM");
    expect(read).not.toThrow("private");
  });

  const cases: [string, Edit, string][] = [
    [
      "privileged container",
      ({ row }) => {
        row.HostConfig.Privileged = true;
      },
      "PERMISSIONS",
    ],
    [
      "capabilities not explicitly dropped",
      ({ row }) => {
        row.HostConfig.CapDrop = [];
      },
      "PERMISSIONS",
    ],
    [
      "capability added by the engine",
      ({ row }) => {
        row.HostConfig.CapAdd = ["SYS_ADMIN"];
      },
      "PERMISSIONS",
    ],
    [
      "effective capability present",
      ({ proc }) => {
        proc.status = proc.status.replace("CapEff:\t0000000000000000", "CapEff:\t0000000000000001");
      },
      "PERMISSIONS",
    ],
    [
      "missing capabilities field",
      ({ proc }) => {
        proc.status = proc.status.replace("CapBnd", "unexpected");
      },
      "CAPS",
    ],
    [
      "kernel allows new privileges",
      ({ proc }) => {
        proc.status = proc.status.replace("NoNewPrivs:\t1", "NoNewPrivs:\t0");
      },
      "PERMISSIONS",
    ],
    [
      "engine does not request no-new-privileges",
      ({ row }) => {
        row.HostConfig.SecurityOpt = [];
      },
      "PERMISSIONS",
    ],
    [
      "seccomp disabled in role",
      ({ proc }) => {
        proc.status = proc.status.replace("Seccomp:\t2", "Seccomp:\t0");
      },
      "PERMISSIONS",
    ],
    [
      "host bind",
      ({ row }) => {
        row.HostConfig.Binds = ["/fixture:/external"];
      },
      "FILESYSTEM",
    ],
    [
      "mount inherited from another container",
      ({ row }) => {
        row.HostConfig.VolumesFrom = ["fixture"];
      },
      "FILESYSTEM",
    ],
    [
      "engine device attached",
      ({ row }) => {
        row.HostConfig.Devices = [{}];
      },
      "FILESYSTEM",
    ],
    [
      "engine device request",
      ({ row }) => {
        row.HostConfig.DeviceRequests = [{}];
      },
      "FILESYSTEM",
    ],
    [
      "engine device cgroup rule",
      ({ row }) => {
        row.HostConfig.DeviceCgroupRules = ["a *:* rwm"];
      },
      "FILESYSTEM",
    ],
    [
      "supplementary group",
      ({ row }) => {
        row.HostConfig.GroupAdd = ["0"];
      },
      "FILESYSTEM",
    ],
    [
      "extra tmpfs",
      ({ row }) => {
        row.HostConfig.Tmpfs["/additional"] = "ro";
      },
      "FILESYSTEM",
    ],
    [
      "root configured writable",
      ({ row }) => {
        row.HostConfig.ReadonlyRootfs = false;
      },
      "FILESYSTEM",
    ],
    [
      "root mounted writable",
      ({ proc }) => {
        proc.mounts = proc.mounts.replace(" / / ro ", " / / rw ");
      },
      "FILESYSTEM",
    ],
    [
      "host processes shared",
      ({ row }) => {
        row.HostConfig.PidMode = "host";
      },
      "FILESYSTEM",
    ],
    [
      "host IPC shared",
      ({ row }) => {
        row.HostConfig.IpcMode = "host";
      },
      "FILESYSTEM",
    ],
    [
      "mount below the inspect list",
      ({ proc }) => {
        proc.mounts += `\n${mountLine("/unexpected", "ro", "tmpfs")}`;
      },
      "FILESYSTEM",
    ],
    [
      "a visible stacked volume disagrees with inspect",
      ({ proc }) => {
        proc.mounts += `\n${mountLine(paths.worker, "rw", "ext4")}`;
      },
      "FILESYSTEM",
    ],
    [
      "kernel mount disagrees with inspect",
      ({ proc }) => {
        proc.mounts = proc.mounts.replace(`${paths.worker} ro`, `${paths.worker} rw`);
      },
      "FILESYSTEM",
    ],
    [
      "unexpected volume source",
      ({ row }) => {
        row.Mounts[0] = { Type: "volume", Name: "different", Destination: paths.worker, RW: false };
      },
      "FILESYSTEM",
    ],
    [
      "unexpected mount type",
      ({ row }) => {
        row.Mounts[0] = { Type: "bind", Name: plan.channels[1], Destination: paths.worker, RW: false };
      },
      "FILESYSTEM",
    ],
    [
      "missing volume",
      ({ row }) => {
        row.Mounts = [];
      },
      "FILESYSTEM",
    ],
    [
      "the temporary mount is another filesystem",
      ({ row, proc }) => {
        row.Mounts.push({ Type: "tmpfs", Name: undefined, Destination: "/tmp", RW: false });
        proc.mounts = proc.mounts.replace("/tmp ro - tmpfs", "/tmp ro - ext4");
      },
      "FILESYSTEM",
    ],
    [
      "truncated kernel mount row",
      ({ proc }) => {
        proc.mounts += `\n12 1 0:8 / ${paths.worker} ro`;
      },
      "FILESYSTEM",
    ],
    [
      "nonstandard OCI runtime",
      ({ row }) => {
        row.HostConfig.Runtime = "another";
      },
      "RUNTIME",
    ],
    [
      "client proxy",
      ({ row }) => {
        row.Config.Env.push("HTTPS_PROXY=private");
      },
      "PROXY",
    ],
    [
      "unlimited processes",
      ({ row }) => {
        row.HostConfig.PidsLimit = -1;
      },
      "PERMISSIONS",
    ],
    [
      "unlimited memory",
      ({ row }) => {
        row.HostConfig.Memory = 0;
      },
      "PERMISSIONS",
    ],
    [
      "unlimited swap",
      ({ row }) => {
        row.HostConfig.MemorySwap = -1;
      },
      "PERMISSIONS",
    ],
    [
      "network changed",
      ({ row }) => {
        row.HostConfig.NetworkMode = "bridge";
      },
      "NETWORK",
    ],
    [
      "second network attached",
      ({ row }) => {
        row.NetworkSettings.Networks = { none: {}, bridge: {} };
      },
      "NETWORK",
    ],
    [
      "extra hosts",
      ({ row }) => {
        row.HostConfig.ExtraHosts = ["example.test:192.0.2.1"];
      },
      "NETWORK",
    ],
    [
      "extra DNS servers",
      ({ row }) => {
        row.HostConfig.Dns = ["192.0.2.1"];
      },
      "NETWORK",
    ],
    [
      "extra DNS options",
      ({ row }) => {
        row.HostConfig.DnsOptions = ["rotate"];
      },
      "NETWORK",
    ],
    [
      "extra search suffix",
      ({ row }) => {
        row.HostConfig.DnsSearch = ["example.test"];
      },
      "NETWORK",
    ],
    [
      "all ports published",
      ({ row }) => {
        row.HostConfig.PublishAllPorts = true;
      },
      "NETWORK",
    ],
    [
      "port binding configured",
      ({ row }) => {
        row.HostConfig.PortBindings["443/tcp"] = [];
      },
      "NETWORK",
    ],
    [
      "port exposed by the network",
      ({ row }) => {
        row.NetworkSettings.Ports["443/tcp"] = [];
      },
      "NETWORK",
    ],
    [
      "unknown variable",
      ({ row }) => {
        row.Config.Env.push("PROXY=fixture");
      },
      "NETWORK",
    ],
    [
      "standard variable changed",
      ({ row }) => {
        row.Config.Env[0] = "HOME=/other";
      },
      "NETWORK",
    ],
    [
      "duplicate variable",
      ({ row }) => {
        row.Config.Env.push("HOME=/");
      },
      "NETWORK",
    ],
    [
      "terminal allocated",
      ({ row }) => {
        row.Config.Tty = true;
      },
      "NETWORK",
    ],
    [
      "worker stdin open",
      ({ row }) => {
        row.Config.OpenStdin = true;
      },
      "NETWORK",
    ],
    [
      "engine retains logs",
      ({ row }) => {
        row.HostConfig.LogConfig.Type = "json-file";
      },
      "NETWORK",
    ],
    [
      "process stopped",
      ({ row }) => {
        row.State.Running = false;
      },
      "PROCESS",
    ],
    [
      "PID missing",
      ({ row }) => {
        row.State.Pid = 0;
      },
      "PROCESS",
    ],
    [
      "image changed",
      ({ row }) => {
        row.Image = "different";
      },
      "PROCESS",
    ],
    [
      "entrypoint changed",
      ({ row }) => {
        row.Path = "/other";
      },
      "PROCESS",
    ],
    [
      "entry arguments changed",
      ({ row }) => {
        row.Args[1] = "relay";
      },
      "PROCESS",
    ],
    [
      "engine user changed",
      ({ row }) => {
        row.Config.User = "0:0";
      },
      "PROCESS",
    ],
    [
      "UID states disagree",
      ({ proc }) => {
        proc.status = proc.status.replace("Uid:\t65531", "Uid:\t0");
      },
      "USER",
    ],
    [
      "user namespace unreadable",
      ({ proc }) => {
        proc.uidMap = "0 0";
      },
      "USER_MAP",
    ],
  ];
  it.each(cases)("refuses %s", (_name, edit, reason) => {
    expect(() => verify(edit)).toThrow(new RegExp(`_${reason}(?::|$)`));
  });
});

type Run = NonNullable<Parameters<typeof dockerCapture>[2]>;
const bytes = (value: unknown) => Buffer.from(JSON.stringify(value));

function daemon() {
  const containers = new Set<string>();
  const volumes = new Set<string>();
  const calls: string[][] = [];
  const model = {
    options: [...standardSecurity],
    info: image,
    badVolume: { Driver: "local", Scope: "local", Options: null } as {
      Driver: string;
      Scope: string;
      Options: Record<string, string> | null;
    },
    override: undefined as
      | ((args: readonly string[], opts: Parameters<Run>[1]) => Promise<Buffer> | undefined)
      | undefined,
  };
  const run: Run = (args, opts) => {
    calls.push([...args]);
    const overridden = model.override?.(args, opts);
    if (overridden) return overridden;
    const [verb, action, name = ""] = args;
    const roleName = verb === "exec" ? action : name;
    const role = captureRoles.find((value) => roleName === `${plan.id}-${value}`) ?? "worker";
    const { row, proc } = observation(role);
    if (verb === "info") return Promise.resolve(bytes(model.options));
    if (verb === "image") return Promise.resolve(Buffer.from(model.info));
    if (verb === "container" && action === "inspect") return Promise.resolve(bytes([row]));
    if (verb === "exec") return Promise.resolve(bytes(proc));
    if (verb === "container" && action === "ls") return Promise.resolve(Buffer.from([...containers].join("\n")));
    if (verb === "volume" && action === "ls") return Promise.resolve(Buffer.from([...volumes].join("\n")));
    if (verb === "volume" && action === "inspect")
      return Promise.resolve(bytes(plan.channels.map((Name) => ({ Name, ...model.badVolume }))));
    if (verb === "volume" && action === "create") volumes.add(args.at(-1) ?? "");
    else if (verb === "create") containers.add(name);
    else if (verb === "rm") containers.delete(name);
    else if (verb === "volume" && action === "rm") volumes.delete(name);
    else if (verb !== "start") return Promise.reject(new Error("unexpected command"));
    return Promise.resolve(Buffer.alloc(0));
  };
  return { model, calls, containers, volumes, run, engine: dockerCapture(image, binding, run) };
}

const signal = () => new AbortController().signal;

describe("Docker capture lifecycle", () => {
  it.each(["builtin", "default"])("recognizes the engine's %s seccomp profile", async (profile) => {
    const d = daemon();
    d.model.options = ["name=apparmor,profile=default", "name=seccomp,profile=" + profile, "name=cgroupns"];
    await expect(d.engine.preflight()).resolves.toBeUndefined();
  });

  it.each([
    ["unconfined seccomp", ["name=seccomp,profile=unconfined"], /no active seccomp profile.*warden setup/],
    ["custom seccomp path", ["name=seccomp,profile=/custom.json"], /different.*seccomp-profile.*warden setup/],
    ["missing seccomp", ["name=apparmor,profile=default"], /no active seccomp profile/],
    ["ambiguous seccomp", [...standardSecurity, "name=seccomp,profile=default"], /ambiguous profile/],
    ["custom seccomp", ["name=seccomp,profile=custom"], /different.*seccomp-profile/],
    ["remapped Docker", [...standardSecurity, "name=userns"], /remapped.*not yet supported/i],
    ["rootless Docker", [...standardSecurity, "name=rootless"], /rootless.*not yet supported/i],
  ] as const)("refuses %s before starting capture", async (_name, options, message) => {
    const d = daemon();
    d.model.options = [...options];
    await expect(d.engine.preflight()).rejects.toThrow(message);
    expect(d.calls.map(([verb]) => verb)).toEqual(["image", "info"]);
  });

  it.each([
    ["image", "No such image", "verified local image"],
    ["image", "TRIAL_LOCAL_SOCKET", "local socket"],
    ["info", "Permission denied", "docker info"],
  ])("gives fixed preflight advice for %s failures (%s)", async (verb, cause, advice) => {
    const d = daemon();
    d.model.override = ([command]) =>
      command === verb ? Promise.reject(new Error(`${cause} private engine detail`)) : undefined;
    const result = d.engine.preflight();
    await expect(result).rejects.toMatchObject({ code: "TRIAL_PREFLIGHT" });
    await expect(result).rejects.toThrow(advice);
    await expect(result).rejects.not.toThrow("private engine detail");
  });

  it("refuses another image ID", async () => {
    const d = daemon();
    d.model.info = `sha256:${"b".repeat(64)}`;
    await expect(d.engine.preflight()).rejects.toThrow(/image/i);
  });

  it("creates roles with bounded resources, isolated networks and no inherited credentials", async () => {
    const d = daemon();
    await d.engine.preflight();
    await d.engine.start(plan, signal());
    const expected = [
      ["relay", "bridge", [`type=volume,src=${plan.channels[0]},dst=${paths.relay}`]],
      [
        "broker",
        "none",
        [
          `type=volume,src=${plan.channels[0]},dst=${paths.relay},readonly`,
          `type=volume,src=${plan.channels[1]},dst=${paths.worker}`,
        ],
      ],
      ["worker", "none", [`type=volume,src=${plan.channels[1]},dst=${paths.worker},readonly`]],
    ] as const;
    for (const [role, network, mounts] of expected) {
      const command = d.calls.find(([verb, , name]) => verb === "create" && name === `${plan.id}-${role}`);
      expect(command).toEqual(
        expect.arrayContaining([
          "--pull",
          "never",
          "--read-only",
          "--cap-drop",
          "ALL",
          "--pids-limit",
          "64",
          "--memory",
          "256m",
          "--memory-swap",
          "256m",
          "--log-driver",
          "none",
          ...mounts,
        ]),
      );
      expect(command?.[command.indexOf("--network") + 1]).toBe(network);
      expect(command?.[command.indexOf("--runtime") + 1]).toBe("runc");
      expect(command?.includes("--interactive")).toBe(role === "broker");
    }
    expect(requireIsolation(await d.engine.isolation(plan, signal()), plan.id, 1001)).toBe("default");
    await d.engine.teardown(plan);
    expect(d.calls.filter(([verb]) => verb === "rm")).toEqual(plan.containers.map((name) => ["rm", "--force", name]));
    expect(d.calls.filter(([verb, action]) => verb === "volume" && action === "rm")).toEqual(
      plan.channels.map((name) => ["volume", "rm", name]),
    );
    expect((await d.engine.readback(plan)).credentials).toBe("removed");
  });

  it.each(["bindings", "driver", "scope"])("refuses volumes with unexpected %s before probing", async (kind) => {
    const d = daemon();
    if (kind === "driver") d.model.badVolume.Driver = "another";
    else if (kind === "scope") d.model.badVolume.Scope = "global";
    else d.model.badVolume.Options = { o: "bind", device: "/fixture" };
    const ports = capturePorts(d.engine, () => Promise.reject(new Error("unexpected credentials")), 1001);
    await expect(ports.capture(plan, signal())).rejects.toThrow("TRIAL_ISOLATION_UNREAD");
    expect(d.calls.some(([verb]) => verb === "exec")).toBe(false);
  });

  const steps = [
    "info",
    "volume inspect",
    ...captureRoles.flatMap((role) => [`container inspect ${plan.id}-${role}`, `exec ${plan.id}-${role}`]),
  ];
  it.each(steps)("refuses a malformed %s reply before resolving credentials", async (step) => {
    const d = daemon();
    d.model.override = (args) => {
      const command = args.join(" ");
      return command === step || command.startsWith(`${step} `) ? Promise.resolve(Buffer.from("{")) : undefined;
    };
    const resolve = vi.fn(() => Promise.reject(new Error("unexpected credentials")));
    const ports = capturePorts(d.engine, resolve, 1001);
    await expect(ports.capture(plan, signal())).rejects.toThrow("TRIAL_ISOLATION_UNREAD");
    expect(resolve).not.toHaveBeenCalled();
  });

  it.each([
    `volume create --driver local --label ai.wardensec.trial.run=${plan.id} ${plan.id}-relay`,
    `create --name ${plan.id}-broker`,
    `start ${plan.id}-worker`,
  ])("reads clean after teardown even when %s failed before credentials", async (step) => {
    const d = daemon();
    d.model.override = (args) =>
      args.join(" ").startsWith(step) ? Promise.reject(new Error("engine timed out")) : undefined;
    await expect(d.engine.start(plan, signal())).rejects.toThrow("Docker could not");
    expect((await d.engine.readback(plan)).credentials).toBe("unread");
    await d.engine.teardown(plan);
    expect((await d.engine.readback(plan)).credentials).toBe("removed");
  });

  it.each(["create", "start", "volume create", "container inspect", "exec"])(
    "reports Docker %s failures before sign-in",
    async (command) => {
      for (const killed of [true, false]) {
        const d = daemon();
        const slow = command === "create" || command === "start";
        let timeout: number | undefined;
        d.model.override = (args, options) => {
          if (!args.join(" ").startsWith(command)) return;
          timeout = options?.timeout;
          return Promise.reject(Object.assign(new Error("private detail"), { killed }));
        };
        const resolve = vi.fn(() => Promise.resolve(Buffer.alloc(0)));
        const pending = capturePorts(d.engine, resolve, 1001).capture(plan, signal());
        await expect(pending).rejects.toThrow(killed ? `more than ${slow ? 60 : 10} seconds` : "Docker could not");
        await expect(pending).rejects.not.toThrow(/private detail|HTTPS|socket/);
        if (slow) expect(timeout).toBe(60_000);
        expect(resolve).not.toHaveBeenCalled();
      }
    },
  );

  // The child's end is the only sign of the Ctrl-C here: no signal reaches the host.
  it.each([
    ["exit 130", { code: 130 }],
    ["SIGINT", { code: null, signal: "SIGINT" }],
  ])("keeps a Docker call ended by %s an interruption, whichever call it was", async (_name, end) => {
    const stopped = () => Promise.reject(Object.assign(new Error("private detail"), end));
    for (const command of ["volume ls", "volume create", "create", "start", "container inspect", "exec", "attach"]) {
      const d = daemon();
      d.model.override = (args) => (args.join(" ").startsWith(command) ? stopped() : undefined);
      const pending = capturePorts(d.engine, () => Promise.resolve(bytes({ fixture: true })), 1001).capture(
        plan,
        signal(),
      );
      await expect(pending, command).rejects.toMatchObject({ code: "TRIAL_CAPTURE", signal: "SIGINT" });
      await expect(pending, command).rejects.toThrow("The read was stopped on request.");
      await expect(pending, command).rejects.not.toThrow(/docker|private detail|HTTPS/i);
    }
    for (const command of ["image", "info"]) {
      const d = daemon();
      d.model.override = ([verb]) => (verb === command ? stopped() : undefined);
      await expect(d.engine.preflight(), command).rejects.toMatchObject({ code: "TRIAL_PREFLIGHT", signal: "SIGINT" });
    }
  });

  // Six container listings and two volume listings come before anything is made: a readback, then the names again.
  it.each([
    ...[1, 2, 3, 4, 5, 6].map((nth) => ["container ls", nth] as const),
    ...[1, 2].map((nth) => ["volume ls", nth] as const),
  ])("makes nothing after Ctrl-C ends only %s number %i", async (command, nth) => {
    for (const end of [{ code: 130 }, { code: null, signal: "SIGINT" }]) {
      const d = daemon();
      let seen = 0;
      d.model.override = (args) =>
        args.join(" ").startsWith(command) && ++seen === nth
          ? Promise.reject(Object.assign(new Error("private detail"), end))
          : undefined;
      await expect(d.engine.start(plan, signal())).rejects.toMatchObject({ code: "TRIAL_CAPTURE", signal: "SIGINT" });
      expect(d.calls.filter(([, action]) => action !== "ls")).toEqual([]);
      await d.engine.teardown(plan);
      expect((await d.engine.readback(plan)).credentials).toBe("removed");
    }
  });

  it("keeps an ambiguous mutation unverified until teardown has been attempted", async () => {
    const d = daemon();
    d.model.override = ([verb, action]) =>
      verb === "volume" && action === "create" ? Promise.reject(new Error("engine timed out")) : undefined;
    await expect(d.engine.start(plan, signal())).rejects.toThrow("Docker could not");
    expect((await d.engine.readback(plan)).credentials).toBe("unread");
  });
});

describe("the role process", () => {
  it("probes PID 1 rather than the exec process", async () => {
    const proc = observation("broker").proc;
    const read = vi.fn((path: string) => {
      const fields: Record<string, string> = {
        "/proc/1/status": proc.status,
        "/proc/1/uid_map": proc.uidMap,
        "/proc/1/mountinfo": proc.mounts,
      };
      const value = fields[path];
      return value === undefined ? Promise.reject(new Error("unexpected process")) : Promise.resolve(value);
    });
    await expect(readRoleProbe(read)).resolves.toEqual(proc);
    expect(read.mock.calls.map(([path]) => path)).toEqual(["/proc/1/status", "/proc/1/uid_map", "/proc/1/mountinfo"]);
  });

  const longTerm = {
    Version: 1,
    AccessKeyId: "AKIAFIXTUREKEY000001",
    SecretAccessKey: "fixture-secret-marker-0123456789",
  };
  const temporary = {
    ...longTerm,
    AccessKeyId: "ASIAFIXTUREKEY000001",
    SessionToken: "fixture-session-token-marker-0123456789",
    Expiration: "2026-01-01T01:00:00Z",
  };
  it("accepts a long-term source in the broker and erases the buffer", () => {
    const input = bytes(longTerm);
    expect(loadBrokerSession(input, scope.account, new Date("2026-01-01T00:00:00Z")).accessKeyId).toBe(
      longTerm.AccessKeyId,
    );
    expect(input).toEqual(Buffer.alloc(input.length));
  });
  it("refuses the wrong account and erases the buffer", () => {
    const input = bytes({ ...temporary, AccountId: "000000000002" });
    expect(() => loadBrokerSession(input, scope.account, new Date("2026-01-01T00:00:00Z"))).toThrow(
      "TRIAL_SESSION_SCOPE",
    );
    expect(input).toEqual(Buffer.alloc(input.length));
  });
  it.each(["status", "uid_map", "mountinfo"])("refuses a failed role %s read", async (name) => {
    const read = (path: string) =>
      path.endsWith(`/${name}`) ? Promise.reject(new Error("role read refused")) : Promise.resolve("");
    await expect(readRoleProbe(read)).rejects.toThrow("role read refused");
  });

  it("accepts a scoped temporary session and erases the buffer", () => {
    const input = bytes({ ...temporary, AccountId: scope.account });
    expect(loadBrokerSession(input, scope.account, new Date("2026-01-01T00:00:00Z")).sessionToken).toBe(
      temporary.SessionToken,
    );
    expect(input).toEqual(Buffer.alloc(input.length));
  });
});

const digest = "a".repeat(64);
const evidence = {
  transcript: "b".repeat(128),
  attempts: [],
  localRefusals: [],
  receipts: [],
  ledger: { attemptCount: 0, attemptsSha256: digest, localRefusalCount: 0, localRefusalsSha256: digest },
};
const status = async (): Promise<void> => {
  await new Promise<void>((resolve) => setImmediate(resolve));
};

describe("Docker attach", () => {
  it("recognizes a readiness line only when the attached stream delivers the whole line", () => {
    const stream = new PassThrough();
    const attached = vi.fn();
    const invalid = vi.fn();
    observeWorkerAttachment(stream, attached, invalid);
    stream.write(WORKER_READY.slice(0, 3));
    expect(attached).not.toHaveBeenCalled();
    stream.write(WORKER_READY.slice(3));
    stream.end(WORKER_READY);
    expect(attached).toHaveBeenCalledOnce();
    expect(invalid).not.toHaveBeenCalled();
  });

  it("refuses an attached stream that starts with output other than readiness", () => {
    const stream = new PassThrough();
    const attached = vi.fn();
    const invalid = vi.fn();
    observeWorkerAttachment(stream, attached, invalid);
    stream.end("x".repeat(WORKER_READY.length));
    expect(attached).not.toHaveBeenCalled();
    expect(invalid).toHaveBeenCalledOnce();
  });

  it("waits for the actual worker attachment before sending the broker frame, then erases both buffers", async () => {
    const d = daemon();
    let notify: (() => void) | undefined;
    let finishWorker: ((value: Buffer) => void) | undefined;
    let frame: Buffer | undefined;
    d.model.override = ([verb, , worker], options) => {
      if (verb !== "attach") return undefined;
      if (worker === "--no-stdin") {
        expect(options?.input).toBeUndefined();
        notify = options?.onAttached;
        return new Promise((resolve) => {
          finishWorker = resolve;
        });
      }
      frame = options?.input;
      finishWorker?.(
        Buffer.from(`${WORKER_READY}${WORKER_READY}${JSON.stringify({ checks: [], transcript: evidence.transcript })}`),
      );
      return Promise.resolve(bytes(evidence));
    };
    const session = bytes({ fixture: true });
    const size = session.length;
    const capture = d.engine.inventory(plan, session, signal());
    await status();
    expect(d.calls.filter(([verb]) => verb === "attach")).toHaveLength(1);
    expect(notify).toBeTypeOf("function");
    notify?.();
    await expect(capture).resolves.toMatchObject({ evidence: { ledger: evidence.ledger } });
    expect(session).toEqual(Buffer.alloc(size));
    expect(frame).toEqual(Buffer.alloc(size + 4));
  });

  it("refuses a worker transcript that diverges from the broker", async () => {
    const d = daemon();
    let finish: ((value: Buffer) => void) | undefined;
    d.model.override = ([verb, , worker], options) => {
      if (verb !== "attach") return undefined;
      if (worker === "--no-stdin") {
        options?.onAttached?.();
        return new Promise((resolve) => {
          finish = resolve;
        });
      }
      finish?.(Buffer.from(WORKER_READY + JSON.stringify({ checks: [], transcript: "c".repeat(128) })));
      return Promise.resolve(bytes(evidence));
    };
    await expect(d.engine.inventory(plan, bytes({ fixture: true }), signal())).rejects.toThrow(
      "TRIAL_TRANSCRIPT_MISMATCH",
    );
  });

  async function attempt(said: string, served: boolean, region = scope.region) {
    const d = daemon();
    let workerStopped = false;
    let finish: ((value: Buffer) => void) | undefined;
    d.model.override = ([verb, , worker], options) => {
      if (verb !== "attach") return undefined;
      if (worker === "--no-stdin") {
        options?.onAttached?.();
        // A worker the broker never serves ends only when the host stops its attach.
        return new Promise((resolve, reject) => {
          finish = resolve;
          options?.signal?.addEventListener(
            "abort",
            () => {
              workerStopped = true;
              reject(new Error("stopped"));
            },
            { once: true },
          );
        });
      }
      if (served) finish?.(Buffer.from(WORKER_READY + JSON.stringify({ checks: [], transcript: "c".repeat(128) })));
      return Promise.resolve(Buffer.from(said));
    };
    const engine = dockerCapture(image, { ...binding, scope: { ...scope, region } }, d.run);
    const message = await engine.inventory(plan, bytes({ fixture: true }), signal()).then(
      () => "captured",
      (error: unknown) => (error instanceof Error ? error.message : "unknown"),
    );
    return { message, workerStopped };
  }

  it.each([
    ["expired", "revoked credentials"],
    ["denied", "AWS STS denied"],
    ["unavailable", "DNS, firewall and proxy"],
    ["timeout", "timed out"],
    ["throttled", "limiting identity checks"],
    ["protocol", "identity response could not be verified"],
  ] as const)("shows only fixed advice for a broker identity refusal (%s)", async (reason, detail) => {
    const result = await attempt(brokerIdentityRefusal(reason), false);
    expect(result.workerStopped).toBe(true);
    expect(result.message).toContain("TRIAL_CAPTURE");
    expect(result.message).toContain(detail);
  });

  it("suggests checking Region enablement only for an opt-in Region", async () => {
    const refused = brokerIdentityRefusal("expired");
    expect((await attempt(refused, false, "ap-southeast-4")).message).toMatch(/ap-southeast-4.*enabled.*renew/);
    expect((await attempt(refused, false, "us-east-1")).message).not.toContain("enabled");
  });

  it("never includes arbitrary broker output in refusal advice", async () => {
    for (const said of [
      { refused: "identity", reason: "private diagnostic" },
      { refused: "identity", reason: "denied", message: "private diagnostic" },
    ]) {
      const { message } = await attempt(JSON.stringify(said), true);
      expect(message).not.toContain("private diagnostic");
      expect(message).not.toContain("AWS STS denied");
      expect(message).not.toBe("captured");
    }
  });

  it("preserves the capture deadline across cancellation of both attachments", async () => {
    const d = daemon();
    d.model.override = () => Promise.reject(Object.assign(new Error("private message"), { killed: true }));
    const capture = d.engine.inventory(plan, bytes({ fixture: true }), signal());
    await expect(capture).rejects.toThrow("timed out");
    await expect(capture).rejects.not.toThrow("private message");
  });

  // The host stops the broker's attach because the worker's ended, so the broker's end says nothing of its own.
  it.each([
    ["exit 130", { code: 130 }],
    ["SIGINT", { code: null, signal: "SIGINT" }],
  ])("keeps a worker attach ended by %s an interruption when the broker ends with it", async (_name, end) => {
    const d = daemon();
    let brokerStopped = false;
    d.model.override = ([verb, , worker], options) => {
      if (verb !== "attach") return undefined;
      return new Promise((_resolve, reject) => {
        if (worker === "--no-stdin") {
          options?.onAttached?.();
          setImmediate(() => reject(Object.assign(new Error("private detail"), end)));
        } else
          options?.signal?.addEventListener("abort", () => {
            brokerStopped = true;
            reject(Object.assign(new Error("The operation was aborted"), { name: "AbortError", code: "ABORT_ERR" }));
          });
      });
    };
    const capture = d.engine.inventory(plan, bytes({ fixture: true }), signal());
    await expect(capture).rejects.toMatchObject({ code: "TRIAL_CAPTURE", signal: "SIGINT" });
    await expect(capture).rejects.toThrow("The read was stopped on request.");
    await expect(capture).rejects.not.toThrow(/docker|private detail|HTTPS/i);
    expect(brokerStopped).toBe(true);
  });

  it("keeps what the broker reported over a worker interrupted by the end of the capture", async () => {
    for (const [said, message, workerFirst] of [
      [brokerIdentityRefusal("denied"), "AWS STS denied", false],
      [brokerAccountRefusal("222222222222"), "It is in account 222222222222", false],
      [brokerAccountRefusal("222222222222"), "It is in account 222222222222", true],
    ] as const) {
      const d = daemon();
      let answer: (() => void) | undefined;
      const interrupted = Object.assign(new Error("private detail"), { code: 130 });
      d.model.override = ([verb, , worker], options) => {
        if (verb !== "attach") return undefined;
        return new Promise((resolve, reject) => {
          if (worker === "--no-stdin") {
            options?.onAttached?.();
            if (workerFirst) setImmediate(() => reject(interrupted));
            else options?.signal?.addEventListener("abort", () => reject(interrupted));
          } else {
            answer = () => resolve(Buffer.from(said));
            if (workerFirst) options?.signal?.addEventListener("abort", answer);
            else answer();
          }
        });
      };
      await expect(d.engine.inventory(plan, bytes({ fixture: true }), signal())).rejects.toThrow(message);
    }
  });

  it("names both accounts when the broker's identity read finds the session in another account", async () => {
    const other = scope.account === "111111111111" ? "222222222222" : "111111111111";
    // The broker's own words for it (ipc.ts), read back by the host: both accounts, the one read made, the profile flag.
    expect(await attempt(brokerAccountRefusal(other), false)).toEqual({
      message: `TRIAL_ACCOUNT: This AWS sign-in is in a different account, so no inventory was read. It is in account ${other}, not ${scope.account}. AWS named it in the one identity check a look makes first; nothing else was asked of AWS. Check the account ID, or choose another profile with --profile=<name>.`,
      workerStopped: true,
    });
    // Anything that is not exactly that refusal is no account refusal, and nothing in it is shown as an account.
    for (const said of [
      brokerAccountRefusal(scope.account),
      brokerAccountRefusal("1111"),
      brokerAccountRefusal(`${other}; rm -rf ~`),
      JSON.stringify({ refused: "account", account: other, note: "x" }),
      JSON.stringify({ refused: "other", account: other }),
      "not json",
    ]) {
      const { message } = await attempt(said, true);
      expect(message, said).not.toBe("captured");
      expect(message, said).not.toContain("TRIAL_ACCOUNT");
      expect(message, said).not.toContain("rm -rf");
    }
  });

  it("refuses worker output without readiness framing", async () => {
    const d = daemon();
    d.model.override = ([verb, , worker], options) => {
      if (verb !== "attach") return undefined;
      if (worker === "--no-stdin") {
        options?.onAttached?.();
        return Promise.resolve(bytes([]));
      }
      return Promise.resolve(bytes(evidence));
    };
    await expect(d.engine.inventory(plan, bytes({ fixture: true }), signal())).rejects.toThrow("TRIAL_ENGINE_ATTACH");
  });

  it("erases a malformed session before starting either attach", async () => {
    const d = daemon();
    const session = Buffer.from("{");
    await expect(d.engine.inventory(plan, session, signal())).rejects.toThrow();
    expect(session).toEqual(Buffer.alloc(1));
    expect(d.calls).toEqual([]);
  });

  it.each(["worker declines", "worker ends early", "broker declines", "malformed broker output"])(
    "erases the credential buffers when %s",
    async (failure) => {
      const d = daemon();
      let frame: Buffer | undefined;
      d.model.override = ([verb, , worker], options) => {
        if (verb !== "attach") return undefined;
        if (worker === "--no-stdin") {
          if (failure === "worker declines") return Promise.reject(new Error("attach failed"));
          if (failure !== "worker ends early") options?.onAttached?.();
          return Promise.resolve(bytes([]));
        }
        frame = options?.input;
        return failure === "broker declines" ? Promise.reject(new Error("attach failed")) : Promise.resolve(bytes({}));
      };
      const session = bytes({ fixture: true });
      const size = session.length;
      await expect(d.engine.inventory(plan, session, signal())).rejects.toThrow();
      expect(session).toEqual(Buffer.alloc(size));
      if (failure.startsWith("worker")) expect(frame).toBeUndefined();
      else expect(frame).toEqual(Buffer.alloc(size + 4));
    },
  );
});

describe("held marker recovery", () => {
  it.each(["daemon", "container", "volume", "unowned", "readback", "stuck", "clean"])(
    "clears only identified leftovers after a failed teardown (%s)",
    async (fault) => {
      const directory = makeTempDir("trial-docker-retry-");
      const marker = join(directory, "session.active");
      const id = plan.id.slice("wd-trial-".length);
      const held = await reserveTrialRun(directory, id);
      const d = daemon();
      await d.engine.start(plan, signal());
      const label = `ai.wardensec.trial.run=${plan.id}`;
      for (const args of d.calls.filter(([verb, action]) => verb === "create" || action === "create"))
        expect(args).toContain(label);
      const worker = `${plan.id}-worker`;
      d.model.override = (args) =>
        args.includes("rm") && args.includes(worker) ? Promise.reject(new Error("down")) : undefined;
      await d.engine.teardown(plan);
      await held(false);
      d.containers.add("unrelated");
      d.volumes.add("unrelated");
      d.calls.length = 0;
      let removing = false;
      d.model.override = ([kind, action]) => {
        if (action === "ls" && (fault === "daemon" || (removing && fault === "readback")))
          return Promise.reject(new Error("offline"));
        if (action === "inspect") {
          if (fault === kind) return Promise.resolve(Buffer.from("{"));
          const Labels = { "ai.wardensec.trial.run": fault === "unowned" && kind === "volume" ? "other" : plan.id };
          return Promise.resolve(
            bytes([
              kind === "container"
                ? { Name: `/${worker}`, Id: "f".repeat(64), Config: { Labels } }
                : { Name: worker, Labels },
            ]),
          );
        }
        if (kind === "rm" || action === "rm") {
          removing = true;
          if (fault === "stuck") return Promise.resolve(Buffer.alloc(0));
          if (kind === "rm") d.containers.delete(worker);
        }
        return undefined;
      };
      const recover: HostPorts["recover"] = (runId, clear) => recoverDockerCapture(runId, clear, d.run);
      const ports: HostPorts = {
        ...capturePorts(d.engine, () => Promise.reject(new Error("no session")), 1001),
        recover,
        signals: new EventEmitter(),
        startViewer: () => {
          throw new Error("no viewer");
        },
      };
      const lines: string[] = [];
      const io = { out: () => undefined, err: (line: string) => lines.push(line) };
      if (fault === "daemon") await expect(recover(id, false)).rejects.toThrow("Docker daemon");
      else expect((await recover(id, false)).length).toBeGreaterThan(0);
      expect(removing).toBe(false);
      const result = await main(["--clear", `--directory=${directory}`], io, ports);
      if (fault === "clean") {
        expect(result, lines.join(" ")).toBe(0);
        expect(d.containers).toEqual(new Set(["unrelated"]));
        expect(d.volumes).toEqual(new Set(["unrelated"]));
        expect(d.calls.filter((args) => args.includes("rm"))).toEqual([
          ["rm", "--force", "f".repeat(64)],
          ["volume", "rm", worker],
        ]);
        await expect(lstat(marker)).rejects.toMatchObject({ code: "ENOENT" });
      } else {
        expect(result).not.toBe(0);
        expect((await lstat(marker)).isDirectory()).toBe(true);
        expect(lines.join(" ")).toContain("Docker");
        if (!["readback", "stuck"].includes(fault)) expect(removing).toBe(false);
      }
    },
  );

  it.each(["--clear", "another look"])(
    "rechecks a persisted hold before %s and releases it only after clean absence",
    async (entry) => {
      const directory = makeTempDir("trial-docker-recovery-");
      const helper = join(directory, "viewer");
      const content = "fixture";
      await writeFile(helper, content, { mode: 0o600 });
      const d = daemon();
      d.model.override = ([verb, action, name]) =>
        (verb === "start" && action === `${plan.id}-worker`) || (verb === "rm" && name === `${plan.id}-worker`)
          ? Promise.reject(new Error("engine timed out"))
          : undefined;
      const resolve = vi.fn(() => Promise.reject(new Error("unexpected credentials")));
      const adapter = capturePorts(d.engine, resolve, 1001);
      const replay = daemon();
      replay.containers.add(`${plan.id}-worker`);
      const ports: HostPorts = {
        ...adapter,
        plan: () => plan,
        recover: async (id) => {
          expect(id).toBe("b".repeat(32));
          const row = await replay.engine.readback(plan);
          return row.containers.filter(({ state }) => state !== "removed").map(({ name }) => name);
        },
        startViewer: () => {
          throw new Error("unexpected viewer");
        },
        signals: new EventEmitter(),
      };
      const input = {
        directory,
        retain: false,
        release,
        manifest,
        staging: join(directory, "staging"),
        helper: { file: helper, sha256: createHash("sha256").update(content).digest("hex") },
      };
      await expect(runTrial(input, ports)).resolves.toMatchObject({ kind: "refused", held: true });
      const errors: string[] = [];
      const io = { out: () => undefined, err: (line: string) => errors.push(line) };
      const clear = () => main(["--clear", `--directory=${directory}`], io, ports);
      expect(await clear()).not.toBe(0);
      expect(errors.join(" ")).toContain(`${plan.id}-worker`);
      expect((await lstat(join(directory, "session.active"))).isDirectory()).toBe(true);
      replay.containers.clear();
      if (entry === "--clear") expect(await clear()).toBe(0);
      else {
        d.model.override = undefined;
        d.containers.clear();
        const result = await runTrial(input, ports);
        expect(result).toMatchObject({ kind: "refused", held: false, error: { code: "TRIAL_CAPTURE" } });
        expect(resolve).toHaveBeenCalledOnce();
      }
      await expect(lstat(join(directory, "session.active"))).rejects.toMatchObject({ code: "ENOENT" });
    },
  );
});

it("selects a local engine and keeps provider and runtime settings out of its environment", () => {
  const network = {
    PATH: "/snap/bin:/usr/bin",
    HTTPS_PROXY: "https://proxy.example.invalid",
    NO_PROXY: "localhost",
    AWS_CA_BUNDLE: "/etc/ca.pem",
    NODE_EXTRA_CA_CERTS: "/etc/extra.pem",
  };
  const host = "unix:///work/test user/.colima/default/docker.sock";
  expect(
    dockerClient(
      {
        ...network,
        DOCKER_HOST: host,
        DOCKER_CONTEXT: "other",
        HOME: "/home",
        NODE_OPTIONS: "--trace-warnings",
        AWS_PROFILE: "work",
      },
      "/private/config",
    ),
  ).toEqual({ host, env: { ...network, DOCKER_CONFIG: "/private/config" } });
  for (const remote of [
    "tcp://example.invalid:2375",
    "ssh://example.invalid",
    "unix://relative",
    "unix:///socket\nother",
  ])
    expect(() => dockerClient({ DOCKER_HOST: remote }, "/private/config")).toThrow("TRIAL_LOCAL_SOCKET");
});

it("runs the Docker client with an empty private config under the trial directory", async () => {
  const root = makeTempDir("trial-client-");
  await writeFile(
    join(root, "docker"),
    `#!/bin/sh
test -z "$(ls -A "$DOCKER_CONFIG")" || exit 1
stat -c '%a %n' "$DOCKER_CONFIG"`,
    { mode: 0o700 },
  );
  vi.stubEnv("PATH", `${root}:${process.env.PATH}`);
  vi.stubEnv("DOCKER_CONFIG", "/ignored");
  try {
    const response = (await localDocker(root)(["info"])).toString().trim();
    expect(response).toMatch(/^700 /);
    const path = response.slice(4);
    expect(path.startsWith(join(root, "docker-"))).toBe(true);
    await expect(lstat(path)).rejects.toMatchObject({ code: "ENOENT" });
  } finally {
    vi.unstubAllEnvs();
  }
});

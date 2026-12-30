// biome-ignore lint/style/noRestrictedImports: the host controls only its local engine, outside the scanner.
import { execFile } from "node:child_process";
import { mkdtemp, rmdir } from "node:fs/promises";
import { join } from "node:path";
import type { Readable } from "node:stream";
import { z } from "zod";
import { optInRegions, productionManifest } from "./artifacts.js";
import { captureBinding } from "./capture-binding.js";
import { type CaptureEngine, capturePlan } from "./capture-runtime.js";
import { type WireFailure, type WorkerBinding, wireFailures } from "./contract.js";
import {
  endedByInterrupt,
  type Gone,
  HostInterrupted,
  HostRefused,
  otherAccount,
  type RunPlan,
  type TeardownReadback,
  teardownProblems,
} from "./host.js";
import { encodeFrame, strictJson, WORKER_READY } from "./ipc.js";
import {
  type CaptureRole,
  type ContainerIsolation,
  captureRoles,
  expectedMounts,
  IsolationRefused,
  type Mount,
  socketDirectories,
} from "./isolation.js";
import { SOURCE_BYTES } from "./session.js";

// Only the host client inherits these network settings. The isolated roles
// keep the signed image environment and use the fixed direct TLS relay.
export function dockerClient(env: NodeJS.ProcessEnv, config: string) {
  const host = env.DOCKER_HOST || "unix:///var/run/docker.sock";
  if (!/^unix:\/\/\/[^?#]+$/.test(host) || /\p{Cc}/u.test(host)) throw new Error("TRIAL_LOCAL_SOCKET");
  const client: NodeJS.ProcessEnv = { DOCKER_CONFIG: config };
  for (const key of [
    "PATH",
    "HTTPS_PROXY",
    "HTTP_PROXY",
    "NO_PROXY",
    "https_proxy",
    "http_proxy",
    "no_proxy",
    "NODE_EXTRA_CA_CERTS",
    "AWS_CA_BUNDLE",
    "SSL_CERT_FILE",
    "CURL_CA_BUNDLE",
  ]) {
    if (env[key] !== undefined) client[key] = env[key];
  }
  return { host, env: client };
}
const node = "/nodejs/bin/node";
// Both start and exec use the verified image's working directory.
const captureProgram = "./dist/trial/capture-process.js";
const uid = { relay: 65529, broker: 65530, worker: 65531 } as const;
const gid = "65528";
const pidsLimit = 64;
const memoryLimit = 256 * 1024 * 1024;
const limit = productionManifest.limits.reportBytes;
const readyLine = Buffer.from(WORKER_READY);

type Run = (
  args: readonly string[],
  options?: { input?: Buffer; signal?: AbortSignal; timeout?: number; onAttached?: () => void },
) => Promise<Buffer>;

export function observeWorkerAttachment(stream: Readable, attached: () => void, invalid: () => void): void {
  const prefix = Buffer.alloc(readyLine.length);
  let count = 0;
  const receive = (chunk: Buffer) => {
    count += chunk.copy(prefix, count);
    if (count !== prefix.length) return;
    stream.off("data", receive);
    if (prefix.equals(readyLine)) attached();
    else invalid();
  };
  stream.on("data", receive);
}

const socketAdvice =
  "Check that Docker is running and that you can use its local socket. Run docker info to verify access.";
const imageAdvice = "Docker could not find the verified local image. Run warden try again to load it.";
const timeoutAdvice = "The local read timed out. Check direct HTTPS access to AWS and retry warden try.";
const dockerTimeout = (verb: string | undefined) => (verb === "create" || verb === "start" ? 60_000 : 10_000);

function engineFailure(verb: string | undefined, error: unknown, diagnostic = ""): HostRefused {
  if (error instanceof HostRefused) return error;
  const preflight = verb === "image" || verb === "info";
  const code = preflight ? "TRIAL_PREFLIGHT" : "TRIAL_CAPTURE";
  if (endedByInterrupt(error)) return new HostInterrupted(code);
  if (error instanceof Error) {
    if ("code" in error && error.code === "ENOENT")
      return new HostRefused(code, ["Docker was not found. Install Docker and check docker info before trying again."]);
    if (error.message === "TRIAL_LOCAL_SOCKET") return new HostRefused(code, [socketAdvice]);
    if (("killed" in error && error.killed) || ("code" in error && error.code === "ETIMEDOUT"))
      return new HostRefused(code, [
        verb === "attach"
          ? timeoutAdvice
          : `Docker took more than ${dockerTimeout(verb) / 1000} seconds to answer. Retry when Docker is less busy.`,
      ]);
  }
  if (
    verb === "image" &&
    /no such (?:image|object)|image .*not found/i.test(
      diagnostic || (error instanceof Error ? error.message.slice(0, 4096) : ""),
    )
  )
    return new HostRefused(code, [imageAdvice]);
  if (verb === "attach")
    return new HostRefused(code, [
      "The Docker capture stopped. Check docker info and direct HTTPS access to AWS, then retry warden try.",
    ]);
  if (verb === "create" || verb === "start")
    return new HostRefused(code, [
      `Docker could not ${verb} a trial container. Check free disk space, the default bridge network and the runc runtime, then retry.`,
    ]);
  if (verb === "volume")
    return new HostRefused(code, [
      "Docker could not prepare the trial volumes. Check free disk space and access to local volumes, then retry.",
    ]);
  if (verb === "inspect" || verb === "exec")
    return new HostRefused(code, [
      verb === "inspect"
        ? "Docker could not inspect the trial resources. Check Docker permissions and retry."
        : "Docker could not run the isolation checks. Check that Docker can run commands inside containers, then retry.",
    ]);
  return new HostRefused(code, [socketAdvice]);
}

// Docker falls back to the user's config even without HOME. Give every invocation
// a fresh private directory, including stale-run readback and cleanup.
export function localDocker(directory: string): Run {
  return async (args, options) => {
    const config = await mkdtemp(join(directory, "docker-"));
    try {
      return await runDocker(config, args, options);
    } finally {
      await rmdir(config);
    }
  };
}

function runDocker(config: string, args: Parameters<Run>[0], options: Parameters<Run>[1]): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    let client: ReturnType<typeof dockerClient>;
    try {
      client = dockerClient(process.env, config);
    } catch (error) {
      reject(engineFailure(args[0], error));
      return;
    }
    const child = execFile(
      "docker",
      ["--host", client.host, ...args],
      {
        env: client.env,
        encoding: "buffer",
        maxBuffer: limit + (options?.onAttached ? 64 * 1024 : 0),
        timeout: options?.timeout ?? dockerTimeout(args[0]),
        signal: options?.signal,
      },
      (error, stdout, stderr) => {
        // Only engine diagnostics from the image lookup may select advice. Never display provider or container text.
        if (error) {
          stdout.fill(0);
          reject(
            engineFailure(
              args[1] === "inspect" && args[0] !== "image" ? "inspect" : args[0],
              error,
              args[0] === "image" ? stderr.subarray(0, 4096).toString() : "",
            ),
          );
        } else resolve(stdout);
        stderr.fill(0);
      },
    );
    if (options?.onAttached && child.stdout) {
      observeWorkerAttachment(child.stdout, options.onAttached, () => child.kill());
    }
    child.stdin?.on("error", () => undefined);
    child.stdin?.end(options?.input);
  });
}

const nullableList = z.array(z.unknown()).nullable();
const inspect = z.tuple([
  z.object({
    Image: z.string(),
    Path: z.string(),
    Args: z.array(z.string()),
    State: z.object({ Running: z.boolean(), Pid: z.number().int(), ExitCode: z.number().int() }),
    Config: z.object({
      Tty: z.boolean(),
      OpenStdin: z.boolean(),
      User: z.string(),
      Env: z.array(z.string()),
    }),
    HostConfig: z.object({
      Privileged: z.boolean(),
      Runtime: z.string(),
      PidsLimit: z.number().int().nullable(),
      Memory: z.number().int(),
      MemorySwap: z.number().int(),
      ReadonlyRootfs: z.boolean(),
      PidMode: z.string(),
      IpcMode: z.string(),
      CapDrop: z.array(z.string()),
      CapAdd: nullableList,
      SecurityOpt: z.array(z.string()),
      Binds: nullableList,
      VolumesFrom: nullableList,
      Devices: nullableList,
      DeviceRequests: nullableList,
      DeviceCgroupRules: nullableList,
      GroupAdd: nullableList,
      Tmpfs: z.record(z.string(), z.string()),
      ExtraHosts: nullableList,
      Dns: nullableList,
      DnsOptions: nullableList,
      DnsSearch: nullableList,
      PortBindings: z.record(z.string(), z.unknown()).nullable(),
      PublishAllPorts: z.boolean(),
      NetworkMode: z.string(),
      LogConfig: z.object({ Type: z.string() }),
    }),
    Mounts: z.array(
      z.object({ Type: z.string(), Name: z.string().optional(), Destination: z.string(), RW: z.boolean() }),
    ),
    NetworkSettings: z.object({
      Networks: z.record(z.string(), z.unknown()),
      Ports: z.record(z.string(), z.unknown()).nullable(),
    }),
  }),
]);

const probe = z.object({ status: z.string(), uidMap: z.string(), mounts: z.string() });
const transcript = z.string().regex(/^[a-f0-9]{128}$/);
const workerOutput = z.strictObject({ checks: z.array(z.unknown()), transcript });
const ledger = z.strictObject({
  transcript,
  attempts: z.array(z.unknown()),
  localRefusals: z.array(z.unknown()),
  receipts: z.array(z.unknown()),
  ledger: z.strictObject({
    attemptCount: z.number().int().nonnegative(),
    attemptsSha256: z.string(),
    localRefusalCount: z.number().int().nonnegative(),
    localRefusalsSha256: z.string(),
  }),
});

const standardEnvironment: Readonly<Record<string, string>> = {
  PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
  HOME: "/",
  SSL_CERT_FILE: "/etc/ssl/certs/ca-certificates.crt",
  NODE_ENV: "production",
  TMPDIR: "/tmp",
  WARDEN_CONFIG: "/etc/wardensec/config.yaml",
};
const tmpfs = "ro,nosuid,nodev,noexec,size=65536";
const arrayEmpty = (value: readonly unknown[] | null) => value === null || value.length === 0;

function decode(bytes: Buffer): unknown {
  return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

const identityAdvice: Record<WireFailure, string> = {
  expired:
    "AWS rejected this sign-in. Renew expired or revoked credentials and check the profile selected for warden try.",
  denied:
    "AWS STS denied the identity check. Verify the selected profile with aws sts get-caller-identity before retrying.",
  unavailable:
    "The local read could not reach AWS STS directly. Check DNS, firewall and proxy rules, and whether a private certificate authority intercepts HTTPS.",
  timeout: timeoutAdvice,
  throttled: "AWS STS is limiting identity checks. Wait a moment and retry warden try.",
  protocol:
    "The AWS identity response could not be verified. Check the selected profile and direct HTTPS access to AWS STS.",
};

const refusal = z.discriminatedUnion("refused", [
  z.strictObject({ refused: z.literal("account"), account: z.string().regex(/^[0-9]{12}$/) }),
  z.strictObject({ refused: z.literal("identity"), reason: z.enum(wireFailures) }),
]);

function brokerRefusal(bytes: Buffer, { account, region }: WorkerBinding["scope"]): HostRefused | null {
  if (bytes.length > 128) return null;
  try {
    const said = refusal.safeParse(strictJson(new TextDecoder("utf8", { fatal: true }).decode(bytes)));
    if (!said.success) return null;
    if (said.data.refused === "identity") {
      if (said.data.reason === "expired" && optInRegions.includes(region))
        return new HostRefused("TRIAL_CAPTURE", [
          `AWS rejected this sign-in in ${region}. Check that this Region is enabled for the account. If it is enabled, renew the sign-in and try again.`,
        ]);
      return new HostRefused("TRIAL_CAPTURE", [identityAdvice[said.data.reason]]);
    }
    return said.data.account === account ? null : otherAccount(said.data.account, account, true);
  } catch {
    return null;
  }
}

function workerPayload(bytes: Buffer) {
  let start = 0;
  while (bytes.subarray(start, start + readyLine.length).equals(readyLine)) start += readyLine.length;
  if (start === 0 || bytes.length - start > limit) throw new Error("TRIAL_ENGINE_ATTACH");
  return workerOutput.parse(strictJson(new TextDecoder("utf8", { fatal: true }).decode(bytes.subarray(start))));
}

function field(status: string, key: string): string {
  return (
    status
      .split("\n")
      .find((line) => line.startsWith(`${key}:\t`))
      ?.slice(key.length + 2)
      .trim() ?? ""
  );
}

// Docker's standard mounts and runc masks on the supported Linux backend.
const systemMounts = [
  "/",
  "/tmp",
  "/proc",
  "/sys",
  "/sys/fs/cgroup",
  "/dev",
  "/dev/pts",
  "/dev/mqueue",
  "/dev/shm",
  "/etc/hosts",
  "/etc/hostname",
  "/etc/resolv.conf",
  "/proc/bus",
  "/proc/fs",
  "/proc/irq",
  "/proc/sys",
  "/proc/sysrq-trigger",
  "/proc/acpi",
  "/proc/asound",
  "/proc/interrupts",
  "/proc/kcore",
  "/proc/keys",
  "/proc/latency_stats",
  "/proc/scsi",
  "/proc/timer_list",
  "/proc/timer_stats",
  "/sys/devices/virtual/powercap",
  "/sys/firmware",
];

function kernelMount(path: string, kind: string, readOnly: boolean) {
  if (path === "/proc/sched_debug") return kind === "tmpfs";
  if (!readOnly) return false;
  if (/^\/sys\/devices\/system\/cpu\/cpu\d+\/thermal_throttle$/.test(path)) return kind === "tmpfs";
  return kind === "cgroup" && /^\/sys\/fs\/cgroup\/(?!\.{1,2}$)[A-Za-z0-9_,=.-]+$/.test(path);
}

function mountStates(mountInfo: string, role: CaptureRole) {
  const allowed = new Set(systemMounts);
  if (role !== "worker") allowed.add(socketDirectories.relay);
  if (role !== "relay") allowed.add(socketDirectories.worker);
  const mounts = new Map<string, { kind: string; writable: boolean }>();
  for (const line of mountInfo.trimEnd().split("\n")) {
    const fields = line.split(" ");
    const path = fields[4];
    const end = fields.indexOf("-");
    const kind = fields[end + 1];
    const options = fields[5]?.split(",");
    if (
      end < 6 ||
      !kind ||
      !path ||
      !options ||
      options.includes("ro") === options.includes("rw") ||
      (!allowed.has(path) && !kernelMount(path, kind, options.includes("ro")))
    )
      throw new IsolationRefused("filesystem", path);
    // Later entries at the same path describe the visible top of a stack.
    mounts.set(path, { kind, writable: options.includes("rw") });
  }
  return mounts;
}

const roleArgs = (role: CaptureRole, config: string) => [captureProgram, role, config];

export function dockerIsolation(
  raw: unknown,
  proc: unknown,
  role: CaptureRole,
  image: string,
  config: string,
): ContainerIsolation {
  const [row] = inspect.parse(raw);
  const { HostConfig: host, Config: details, State: state, NetworkSettings: networking } = row;
  const { status, uidMap, mounts: mounted } = probe.parse(proc);
  if (
    !state.Running ||
    state.Pid <= 0 ||
    row.Image !== image ||
    row.Path !== node ||
    JSON.stringify(row.Args) !== JSON.stringify(roleArgs(role, config)) ||
    details.User !== `${uid[role]}:${gid}`
  )
    throw new Error("TRIAL_ENGINE_PROCESS");

  const ids = field(status, "Uid").split(/\s+/);
  if (ids.length !== 4 || !ids.every((id) => /^\d+$/.test(id) && id === ids[0])) throw new Error("TRIAL_ENGINE_USER");
  const capabilities = ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"].map((key) => {
    const value = field(status, key);
    if (!/^[0-9a-f]{16}$/.test(value)) throw new Error("TRIAL_ENGINE_CAPS");
    return BigInt(`0x${value}`);
  });
  const mountedPaths = mountStates(mounted, role);
  const root = mountedPaths.get("/");
  const temp = mountedPaths.get("/tmp");
  const mounts: Mount[] = row.Mounts.map(({ Type, Name, Destination, RW }) => {
    if (mountedPaths.get(Destination)?.writable !== RW) throw new IsolationRefused("filesystem", Destination);
    return { kind: Type, name: Name ?? "", target: Destination, writable: RW };
  });
  if (!mounts.some(({ target }) => target === "/tmp") && Object.hasOwn(host.Tmpfs, "/tmp") && temp?.kind === "tmpfs")
    mounts.push({ kind: "tmpfs", name: "", target: "/tmp", writable: temp.writable });
  if (host.Runtime !== "runc") throw new IsolationRefused("runtime");
  if (details.Env.some((value) => /^(?:https?|ftp|no|all)_proxy=/i.test(value))) throw new IsolationRefused("proxy");
  const cleanMounts =
    temp?.kind === "tmpfs" &&
    Object.keys(host.Tmpfs).length === 1 &&
    host.Tmpfs["/tmp"] === tmpfs &&
    [host.Binds, host.VolumesFrom, host.Devices, host.DeviceRequests, host.DeviceCgroupRules, host.GroupAdd].every(
      arrayEmpty,
    );
  const expectedNetwork = role === "relay" ? "bridge" : "none";
  const environmentKeys = new Set<string>();
  const cleanEnvironment = details.Env.every((value) => {
    const [key = ""] = value.split("=", 1);
    if (
      !Object.hasOwn(standardEnvironment, key) ||
      value !== `${key}=${standardEnvironment[key]}` ||
      environmentKeys.has(key)
    )
      return false;
    environmentKeys.add(key);
    return true;
  });
  const allowedNetwork =
    host.NetworkMode === expectedNetwork &&
    JSON.stringify(Object.keys(networking.Networks)) === JSON.stringify([expectedNetwork]) &&
    [host.ExtraHosts, host.Dns, host.DnsOptions, host.DnsSearch].every(arrayEmpty);
  return {
    role,
    uid: Number(ids[0]),
    uidMap: uidMap
      .trim()
      .split("\n")
      .map((line) => {
        const values = line.trim().split(/\s+/);
        if (values.length !== 3 || !values.every((value) => /^\d+$/.test(value)))
          throw new Error("TRIAL_ENGINE_USER_MAP");
        return { inside: Number(values[0]), outside: Number(values[1]), count: Number(values[2]) };
      }),
    capabilities,
    noNewPrivileges: field(status, "NoNewPrivs") === "1" && host.SecurityOpt.join(",") === "no-new-privileges=true",
    seccomp: Number(field(status, "Seccomp")),
    privileged:
      host.Privileged ||
      host.CapDrop.join(",") !== "ALL" ||
      !arrayEmpty(host.CapAdd) ||
      host.PidsLimit !== pidsLimit ||
      host.Memory !== memoryLimit ||
      host.MemorySwap !== memoryLimit,
    readOnlyRoot: host.ReadonlyRootfs && root?.writable === false && cleanMounts,
    pidNamespace: host.PidMode === "" ? "private" : host.PidMode,
    ipcNamespace: host.IpcMode,
    mounts,
    network: allowedNetwork ? expectedNetwork : "unexpected",
    publishedPorts:
      host.PublishAllPorts ||
      Object.keys(host.PortBindings ?? {}).length > 0 ||
      Object.keys(networking.Ports ?? {}).length > 0,
    cleanEnvironment: cleanEnvironment && !details.Tty,
    credentialsOnStdin: details.OpenStdin,
    logsDisabled: host.LogConfig.Type === "none",
  };
}

const runLabel = "ai.wardensec.trial.run";
const labelFor = (plan: RunPlan) => `${runLabel}=${plan.id}`;

function containerArgs(plan: RunPlan, role: CaptureRole, image: string, config: string): string[] {
  const mounts = expectedMounts(plan.id, role)
    .filter(({ kind }) => kind === "volume")
    .flatMap(({ name, target, writable }) => [
      "--mount",
      `type=volume,src=${name},dst=${target}${writable ? "" : ",readonly"}`,
    ]);
  return [
    "create",
    "--name",
    `${plan.id}-${role}`,
    "--label",
    labelFor(plan),
    "--pull",
    "never",
    "--runtime",
    "runc",
    "--user",
    `${uid[role]}:${gid}`,
    "--read-only",
    "--ipc",
    "private",
    "--cgroupns",
    "private",
    "--cap-drop",
    "ALL",
    "--security-opt",
    "no-new-privileges=true",
    "--log-driver",
    "none",
    "--ulimit",
    "core=0:0",
    "--pids-limit",
    String(pidsLimit),
    "--memory",
    `${memoryLimit / (1024 * 1024)}m`,
    "--memory-swap",
    `${memoryLimit / (1024 * 1024)}m`,
    "--tmpfs",
    `/tmp:${tmpfs}`,
    "--network",
    role === "relay" ? "bridge" : "none",
    "--entrypoint",
    node,
    "-e",
    "HOME=/",
    ...(role === "broker" ? ["--interactive"] : []),
    ...mounts,
    image,
    ...roleArgs(role, config),
  ];
}

async function resourceState(run: Run, kind: "container" | "volume", name: string): Promise<Gone> {
  const args = kind === "container" ? ["ls", "--all"] : ["ls"];
  try {
    const bytes = await run([kind, ...args, "--format", kind === "container" ? "{{.Names}}" : "{{.Name}}"]);
    const names = bytes.toString("utf8").split("\n").filter(Boolean);
    if (!names.every((name) => /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(name))) return "unread";
    return names.includes(name) ? "present" : "removed";
  } catch {
    return "unread";
  }
}

async function readDockerCapture(run: Run, plan: RunPlan, pendingMutation: boolean): Promise<TeardownReadback> {
  const containers = await Promise.all(
    plan.containers.map(async (name) => ({
      name,
      state: await resourceState(run, "container", name),
    })),
  );
  const channels = await Promise.all(
    plan.channels.map(async (path) => {
      const state = await resourceState(run, "volume", path);
      return { path, listening: state === "present", socket: state === "removed" ? ("unlinked" as const) : state };
    }),
  );
  // An ambiguous mutation might still be completing at the engine. Retain the marker in that case.
  const brokerGone = containers.find(({ name }) => name === `${plan.id}-broker`)?.state === "removed";
  const gone = !pendingMutation && brokerGone && channels.every(({ socket }) => socket === "unlinked");
  return { containers, channels, credentials: gone ? "removed" : "unread" };
}

// A stale marker names the only candidates. Confirm ownership of the entire set before removing any of it.
// Containers are removed by immutable ID so a replacement cannot inherit an earlier inspection.
export async function recoverDockerCapture(runId: string, clear: boolean, run: Run): Promise<string[]> {
  const plan = capturePlan(runId);
  const read = async () => {
    const state = await readDockerCapture(run, plan, false);
    if (state.containers.some((c) => c.state === "unread") || state.channels.some((c) => c.socket === "unread"))
      throw new HostRefused("TRIAL_TEARDOWN_UNVERIFIED", [
        "Check the Docker daemon and socket access, then run warden try --clear.",
      ]);
    return state;
  };
  const before = await read();
  const problems = teardownProblems(plan, before);
  if (!clear || !problems.length) return problems;
  const containers: string[] = [];
  const volumes: string[] = [];
  const Labels = z.object({ [runLabel]: z.literal(plan.id) });
  try {
    for (const { name, state } of before.containers) {
      if (state !== "present") continue;
      const [row] = z
        .tuple([
          z.object({
            Name: z.literal(`/${name}`),
            Id: z.string().regex(/^[a-f0-9]{64}$/),
            Config: z.object({ Labels }),
          }),
        ])
        .parse(decode(await run(["container", "inspect", name])));
      containers.push(row.Id);
    }
    for (const { path, socket } of before.channels) {
      if (socket !== "present") continue;
      z.tuple([z.object({ Name: z.literal(path), Labels })]).parse(decode(await run(["volume", "inspect", path])));
      volumes.push(path);
    }
  } catch {
    throw new HostRefused("TRIAL_TEARDOWN_UNVERIFIED", [
      ...problems,
      "Could not confirm Docker resource ownership. Check the named resources and their run labels before removing anything.",
    ]);
  }
  for (const id of containers) await run(["rm", "--force", id]).catch(() => undefined);
  for (const name of volumes) await run(["volume", "rm", name]).catch(() => undefined);
  const remaining = teardownProblems(plan, await read());
  if (remaining.length)
    throw new HostRefused("TRIAL_TEARDOWN_UNVERIFIED", [
      ...remaining,
      "Docker still reports trial resources. Check removal permissions and whether the volumes are in use.",
    ]);
  return [];
}

export function dockerCapture(image: string, worker: WorkerBinding, execute: Run): CaptureEngine {
  let interrupted: HostInterrupted | undefined;
  const run: Run = (args, options) =>
    execute(args, options).catch((error: unknown) => {
      const failure = engineFailure(args[1] === "inspect" && args[0] !== "image" ? "inspect" : args[0], error);
      if (failure instanceof HostInterrupted) interrupted ??= failure;
      throw failure;
    });
  const config = (plan: RunPlan) => JSON.stringify({ run: plan.id, binding: worker });
  const uncertain = new Set<string>();
  const owned = new Set<string>();
  const readback = (plan: RunPlan) => readDockerCapture(run, plan, uncertain.has(plan.id));
  const security = async () => {
    const options = z.array(z.string()).parse(decode(await run(["info", "--format", "{{json .SecurityOptions}}"])));
    const seccomp = options.filter((item) => item === "name=seccomp" || item.startsWith("name=seccomp,"));
    return {
      seccomp:
        seccomp.length === 1 &&
        (seccomp[0] === "name=seccomp,profile=builtin" || seccomp[0] === "name=seccomp,profile=default")
          ? "builtin"
          : seccomp.length === 0 || seccomp[0] === "name=seccomp,profile=unconfined"
            ? "disabled"
            : "custom",
      engineMode: options.includes("name=rootless")
        ? "rootless"
        : options.includes("name=userns")
          ? "remapped"
          : "default",
    };
  };
  return {
    async preflight() {
      if (!productionManifest.operations.some((op) => op.phase === "inventory" && op.commands.includes(worker.command)))
        throw new HostRefused("TRIAL_PREFLIGHT", [
          "This build's signed read list admits no inventory for a local look.",
        ]);
      if (process.platform !== "linux" || !/^sha256:[a-f0-9]{64}$/.test(image))
        throw new HostRefused("TRIAL_PREFLIGHT", [
          "The local look requires a verified image on a supported local engine.",
        ]);
      const id = await run(["image", "inspect", "--format", "{{.Id}}", image]).catch((error: unknown) => {
        throw engineFailure("image", error);
      });
      const engine = await security().catch((error: unknown) => {
        throw engineFailure("info", error);
      });
      if (id.toString("utf8").trim() !== image)
        throw new HostRefused("TRIAL_PREFLIGHT", ["The local image no longer matches the verified image."]);
      if (engine.engineMode !== "default")
        throw new HostRefused("TRIAL_PREFLIGHT", [
          `${engine.engineMode === "rootless" ? "Rootless" : "Remapped"} Docker is not yet supported for the local look.`,
        ]);
      if (engine.seccomp !== "builtin")
        throw new HostRefused("TRIAL_PREFLIGHT", [
          `The local look needs Docker's default seccomp profile. ${engine.seccomp === "disabled" ? "This engine has no active seccomp profile." : "This engine reports a different or ambiguous profile."} Check seccomp-profile in the Docker daemon settings or use warden setup.`,
        ]);
    },
    async start(plan, signal) {
      captureBinding(JSON.parse(config(plan)));
      // A readback reports a failed listing as unread, so a stop during it is taken from the call itself. It counts
      // whichever listing it ended, also one that leaves the credentials row clean.
      const before = await readback(plan);
      if (interrupted) throw interrupted;
      if (before.credentials !== "removed")
        throw new HostRefused("TRIAL_PREFLIGHT", ["The trial's local channels could not be reserved."]);
      const absent = await Promise.all(plan.containers.map((name) => resourceState(run, "container", name)));
      if (absent.some((state) => state !== "removed")) throw interrupted ?? new Error("TRIAL_ENGINE_NAME");
      owned.add(plan.id);
      const mutate = async (args: string[]) => {
        signal.throwIfAborted();
        uncertain.add(plan.id);
        await run(args, { timeout: dockerTimeout(args[0]) });
        uncertain.delete(plan.id);
      };
      for (const name of plan.channels)
        await mutate(["volume", "create", "--driver", "local", "--label", labelFor(plan), name]);
      for (const role of captureRoles) {
        await mutate(containerArgs(plan, role, image, config(plan)));
        await mutate(["start", `${plan.id}-${role}`]);
      }
    },
    async isolation(plan, signal) {
      const engine = await security();
      const volumes = z
        .array(
          z.object({
            Name: z.string(),
            Driver: z.literal("local"),
            Scope: z.literal("local"),
            Options: z.record(z.string(), z.string()).nullable(),
          }),
        )
        .parse(decode(await run(["volume", "inspect", ...plan.channels], { signal })));
      if (
        volumes.length !== plan.channels.length ||
        plan.channels.some(
          (name) =>
            volumes.filter((volume) => volume.Name === name && !Object.keys(volume.Options ?? {}).length).length !== 1,
        )
      )
        throw new Error("TRIAL_ENGINE_VOLUME");
      const containers: ContainerIsolation[] = [];
      for (const role of captureRoles) {
        const name = `${plan.id}-${role}`;
        const inspected = decode(await run(["container", "inspect", name], { signal }));
        const proc = decode(await run(["exec", name, node, captureProgram, "probe"], { signal }));
        containers.push(dockerIsolation(inspected, proc, role, image, config(plan)));
      }
      return { ...engine, containers };
    },
    async inventory(plan, session, signal) {
      let frame: Buffer;
      try {
        frame = encodeFrame(decode(session), SOURCE_BYTES + 1024);
      } finally {
        session.fill(0);
      }
      try {
        const args = ["attach", "--sig-proxy=false"];
        const timeout = productionManifest.limits.inventoryMs + 20_000;
        const stopped = new AbortController();
        const attachSignal = AbortSignal.any([signal, stopped.signal]);
        let onAttached: () => void = () => undefined;
        let attachMissing: (error: Error) => void = () => undefined;
        const attached = new Promise<void>((resolve, reject) => {
          onAttached = resolve;
          attachMissing = reject;
        });
        const attachFailed = () => new Error("TRIAL_ENGINE_ATTACH");
        let first: HostRefused | undefined;
        const workerRead = run([...args, "--no-stdin", `${plan.id}-worker`], {
          signal: attachSignal,
          timeout,
          onAttached,
        }).then(
          (bytes) => {
            attachMissing(attachFailed());
            return bytes;
          },
          (error: unknown) => {
            const failure = engineFailure("attach", error);
            first ??= failure;
            attachMissing(failure);
            stopped.abort();
            throw failure;
          },
        );
        const brokerRead = attached
          .then(() => {
            attachSignal.throwIfAborted();
            return run([...args, `${plan.id}-broker`], { input: frame, signal: attachSignal, timeout });
          })
          .then((bytes) => {
            const failure = brokerRefusal(bytes, worker.scope);
            if (failure !== null) throw failure;
            return bytes;
          })
          .catch((error: unknown) => {
            const failure = engineFailure("attach", error);
            first ??= failure;
            stopped.abort();
            throw failure;
          });
        const [workerResult, brokerResult] = await Promise.allSettled([workerRead, brokerRead]);
        const refusal =
          brokerResult.status === "rejected" && brokerResult.reason instanceof HostRefused
            ? brokerResult.reason
            : undefined;
        // A stop that ended one attachment first also ended the other. Only a sign-in in another account outranks it.
        if (first instanceof HostInterrupted && refusal?.code !== "TRIAL_ACCOUNT") throw first;
        // The broker's refusal is the cause. The worker it never served only ended with it.
        if (refusal) throw refusal;
        if (workerResult.status === "rejected" && workerResult.reason instanceof HostRefused) throw workerResult.reason;
        if (workerResult.status !== "fulfilled" || brokerResult.status !== "fulfilled")
          throw new Error("TRIAL_ENGINE_ATTACH");
        const workerBytes = workerResult.value;
        const brokerBytes = brokerResult.value;
        const {
          ledger: evidence,
          transcript,
          ...rows
        } = ledger.parse(strictJson(new TextDecoder("utf8", { fatal: true }).decode(brokerBytes)));
        const output = workerPayload(workerBytes);
        if (output.transcript !== transcript) throw new Error("TRIAL_TRANSCRIPT_MISMATCH");
        const bytes = Buffer.from(
          JSON.stringify({
            ...worker,
            ...rows,
            observedAt: new Date().toISOString(),
            checks: output.checks,
          }),
        );
        return {
          bytes,
          transcript,
          evidence: {
            release: worker.release,
            manifestSha256: worker.release.manifestSha256,
            manifest: productionManifest,
            admittedScopes: [worker.scope],
            ledger: evidence,
          },
        };
      } finally {
        frame.fill(0);
      }
    },
    async teardown(plan) {
      if (!owned.delete(plan.id)) return;
      for (const name of plan.containers) await run(["rm", "--force", name]).catch(() => undefined);
      for (const name of plan.channels) await run(["volume", "rm", name]).catch(() => undefined);
      // Start failed before a session could be sent. The following readback
      // still has to prove the containers and channels are gone.
      uncertain.delete(plan.id);
    },
    readback,
  };
}

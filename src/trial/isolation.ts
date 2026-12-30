export const captureRoles = ["relay", "broker", "worker"] as const;
export type CaptureRole = (typeof captureRoles)[number];
export type IsolationMode = "default" | "remapped" | "rootless";

export interface Mount {
  readonly kind: string;
  readonly name: string;
  readonly target: string;
  readonly writable: boolean;
}

interface UidRange {
  readonly inside: number;
  readonly outside: number;
  readonly count: number;
}

export interface ContainerIsolation {
  readonly role: CaptureRole;
  readonly uid: number;
  readonly uidMap: readonly UidRange[];
  readonly capabilities: readonly bigint[];
  readonly noNewPrivileges: boolean;
  readonly seccomp: number;
  readonly privileged: boolean;
  readonly readOnlyRoot: boolean;
  readonly pidNamespace: string;
  readonly ipcNamespace: string;
  readonly mounts: readonly Mount[];
  readonly network: string;
  readonly publishedPorts: boolean;
  readonly cleanEnvironment: boolean;
  readonly credentialsOnStdin: boolean;
  readonly logsDisabled: boolean;
}

export interface TrialIsolation {
  readonly seccomp: string;
  readonly engineMode: string;
  readonly containers: readonly ContainerIsolation[];
}

export const socketDirectories = {
  worker: "/opt/wardensec/trial/worker",
  relay: "/opt/wardensec/trial/relay",
} as const;

export function expectedMounts(run: string, role: CaptureRole): Mount[] {
  const mounts: Mount[] = [{ kind: "tmpfs", name: "", target: "/tmp", writable: false }];
  if (role !== "worker")
    mounts.push({ kind: "volume", name: `${run}-relay`, target: socketDirectories.relay, writable: role === "relay" });
  if (role !== "relay")
    mounts.push({
      kind: "volume",
      name: `${run}-worker`,
      target: socketDirectories.worker,
      writable: role === "broker",
    });
  return mounts;
}

const words = {
  unread: "The three running containers could not all be checked.",
  root: "A trial process can act as the machine's root user.",
  users: "The trial containers need separate users, all different from your user.",
  permissions: "A trial container has extra privileges or lacks the engine's default system-call filter.",
  filesystem: "A trial container has unexpected mounts or shares a process or IPC namespace.",
  runtime:
    "The local look needs the runc runtime. Check Docker's runtime settings with docker info or use warden setup.",
  proxy:
    "Docker added proxy settings to a trial container. Check Docker's client proxy configuration or use warden setup.",
  seccomp:
    "The local look needs Docker's default seccomp profile. Check the daemon's seccomp-profile setting or use warden setup.",
  network: "A trial container has unexpected network access, credential input, environment or logging.",
  mode: "The engine's user namespace mode disagrees with the running containers.",
} as const;

export class IsolationRefused extends Error {
  constructor(
    readonly reason: keyof typeof words,
    path?: string,
  ) {
    // Only the kernel mount point may be named. Never include a host source, options or escaped path.
    const detail =
      reason === "filesystem" && path && /^\/(?:proc|sys|dev)\/[a-zA-Z0-9_,=./-]{1,160}$/.test(path)
        ? ` Unexpected mount at ${path}.`
        : "";
    super(`TRIAL_ISOLATION_${reason.toUpperCase()}: ${words[reason]}${detail}`);
  }
}

function mapUid(ranges: readonly UidRange[], uid: number): number | undefined {
  if (!Number.isSafeInteger(uid) || uid < 0 || uid >= 4294967295) return undefined;
  if (
    ranges.some(
      ({ inside, outside, count }) =>
        ![inside, outside, count].every(Number.isSafeInteger) ||
        inside < 0 ||
        outside < 0 ||
        count < 1 ||
        inside + count > 4294967295 ||
        outside + count > 4294967295,
    )
  )
    return undefined;
  const matches = ranges.filter(({ inside, count }) => uid >= inside && uid < inside + count);
  const [row] = matches;
  return row && matches.length === 1 ? row.outside + (uid - row.inside) : undefined;
}

function sameMounts(actual: readonly Mount[], expected: readonly Mount[]): boolean {
  return (
    actual.length === expected.length &&
    expected.every(
      (want) =>
        actual.filter(
          (got) =>
            got.kind === want.kind &&
            got.name === want.name &&
            got.target === want.target &&
            got.writable === want.writable,
        ).length === 1,
    )
  );
}

export function requireIsolation(report: TrialIsolation, run: string, caller: number): IsolationMode {
  if (
    report.containers.length !== captureRoles.length ||
    captureRoles.some((role) => report.containers.filter((row) => row.role === role).length !== 1)
  )
    throw new IsolationRefused("unread");

  const hostUsers = new Set<number>();
  const users = new Set<number>();
  const remapped = new Set<boolean>();
  if (report.seccomp !== "builtin") throw new IsolationRefused("seccomp");
  for (const row of report.containers) {
    const user = mapUid(row.uidMap, row.uid);
    const root = mapUid(row.uidMap, 0);
    if (user === undefined || root === undefined) throw new IsolationRefused("unread");
    if (user === 0) throw new IsolationRefused("root");
    if (row.uid === 0 || user === caller || hostUsers.has(user) || users.has(row.uid))
      throw new IsolationRefused("users");
    hostUsers.add(user);
    users.add(row.uid);
    remapped.add(root !== 0);

    if (
      row.capabilities.length !== 5 ||
      row.capabilities.some((value) => value !== 0n) ||
      !row.noNewPrivileges ||
      row.seccomp !== 2 ||
      row.privileged
    )
      throw new IsolationRefused("permissions");
    if (
      !row.readOnlyRoot ||
      row.pidNamespace !== "private" ||
      row.ipcNamespace !== "private" ||
      !sameMounts(row.mounts, expectedMounts(run, row.role))
    )
      throw new IsolationRefused("filesystem");
    if (
      row.network !== (row.role === "relay" ? "bridge" : "none") ||
      row.publishedPorts ||
      !row.cleanEnvironment ||
      row.credentialsOnStdin !== (row.role === "broker") ||
      !row.logsDisabled
    )
      throw new IsolationRefused("network");
  }
  const mode = report.engineMode;
  if (
    remapped.size !== 1 ||
    (mode === "default" && !remapped.has(false)) ||
    ((mode === "remapped" || mode === "rootless") && !remapped.has(true)) ||
    (mode !== "default" && mode !== "remapped" && mode !== "rootless")
  )
    throw new IsolationRefused("mode");
  return mode;
}

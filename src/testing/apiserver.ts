// Test-only: a local Kubernetes API server for the admission and RBAC envtests.

import { type ChildProcess, execFile, spawn } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { accessSync, constants, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { request as httpsRequest } from "node:https";
import { createServer } from "node:net";
import { isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { httpsTransport, type Transport } from "../awslite/http.js";
import { makeTempDir } from "./__fixtures__/temp.js";

export type EnvtestBinary = "kube-apiserver" | "etcd";
export type EnvtestPins = Record<EnvtestBinary, string>;
const BINARIES: readonly EnvtestBinary[] = ["kube-apiserver", "etcd"];

export type HarnessCode =
  | "PINS_UNREADABLE"
  | "BINARIES_MISSING"
  | "BINARY_VERSION_MISMATCH"
  | "PROCESS_EXITED"
  | "APISERVER_NOT_READY"
  | "BAD_TOKEN"
  | "UNKNOWN_KIND"
  | "NOT_EVENTUALLY"
  | "BAD_IDENTITY";

export class ApiServerHarnessError extends Error {
  constructor(
    readonly code: HarnessCode,
    detail: string,
  ) {
    super(`${code}: ${detail}`);
    this.name = "ApiServerHarnessError";
  }
}

export type EnvtestSet = "newest" | "oldest";
const SECTION: Record<EnvtestSet, string> = { newest: "# envtest", oldest: "# envtest-oldest" };

/** The `# envtest` (newest) or `# envtest-oldest` section of deps.allowlist: one exact version per binary. */
export function envtestPins(allowlist: string, set: EnvtestSet = "newest"): EnvtestPins {
  const lines = allowlist.split("\n").map((l) => l.trim());
  const at = lines.indexOf(SECTION[set]);
  if (at < 0) throw new ApiServerHarnessError("PINS_UNREADABLE", `deps.allowlist has no ${SECTION[set]} section`);
  const out: Partial<EnvtestPins> = {};
  for (const line of lines.slice(at + 1)) {
    if (line.startsWith("# envtest")) break;
    if (line === "" || line.startsWith("#")) continue;
    const m = /^(kube-apiserver|etcd)@([0-9]+\.[0-9]+\.[0-9]+)$/.exec(line);
    if (!m) throw new ApiServerHarnessError("PINS_UNREADABLE", "an # envtest line is not <binary>@<exact version>");
    const name = m[1] as EnvtestBinary;
    if (out[name] !== undefined) throw new ApiServerHarnessError("PINS_UNREADABLE", `${name} pinned twice`);
    out[name] = m[2] as string;
  }
  for (const name of BINARIES) {
    if (out[name] === undefined) throw new ApiServerHarnessError("PINS_UNREADABLE", `${name} is not pinned`);
  }
  return out as EnvtestPins;
}

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
/** The repository's pins for the set WD_ENVTEST_SET names; newest by default. */
export function repositoryPins(env: Record<string, string | undefined> = process.env): EnvtestPins {
  const set: EnvtestSet = env.WD_ENVTEST_SET === "oldest" ? "oldest" : "newest";
  return envtestPins(readFileSync(join(ROOT, "deps.allowlist"), "utf8"), set);
}

type Env = Record<string, string | undefined>;
export type Availability = { ok: true; dir: string } | { ok: false; reason: string };

function executable(path: string): boolean {
  try {
    if (!statSync(path).isFile()) return false;
    accessSync(path, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/** Whether WD_ENVTEST_BIN names an absolute directory holding both executables. Versions are checked at start. */
export function envtestAvailability(env: Env = process.env): Availability {
  const dir = env.WD_ENVTEST_BIN;
  if (dir === undefined || dir === "") return { ok: false, reason: "WD_ENVTEST_BIN is not set" };
  if (!isAbsolute(dir)) return { ok: false, reason: "WD_ENVTEST_BIN is not an absolute path" };
  for (const name of BINARIES) {
    if (!executable(join(dir, name))) return { ok: false, reason: `WD_ENVTEST_BIN holds no executable ${name}` };
  }
  return { ok: true, dir };
}

/**
 * What an envtest file does here: run; skip, saying why in its title; or fail, when WD_ENVTEST_REQUIRED=1 says this
 * environment must prove it (the start then refuses with BINARIES_MISSING).
 */
export function envtestPlan(env: Env = process.env): { mode: "run" | "skip" | "fail"; reason: string } {
  const a = envtestAvailability(env);
  if (a.ok) return { mode: "run", reason: "" };
  return { mode: env.WD_ENVTEST_REQUIRED === "1" ? "fail" : "skip", reason: a.reason };
}

const CHILD_ENV = { PATH: "/usr/bin:/bin" } as const;

function versionOf(path: string): Promise<string> {
  return new Promise((resolve) => {
    execFile(path, ["--version"], { env: { ...CHILD_ENV }, timeout: 10_000 }, (err, stdout) =>
      resolve(err ? "" : String(stdout)),
    );
  });
}

/** Refuses unless each binary reports exactly its pinned version. */
export async function verifyBinaries(dir: string, pins: EnvtestPins): Promise<void> {
  const api = /^Kubernetes v(\S+)$/m.exec(await versionOf(join(dir, "kube-apiserver")))?.[1];
  if (api !== pins["kube-apiserver"]) {
    throw new ApiServerHarnessError("BINARY_VERSION_MISMATCH", `kube-apiserver is not ${pins["kube-apiserver"]}`);
  }
  const etcd = /^etcd Version: (\S+)$/m.exec(await versionOf(join(dir, "etcd")))?.[1];
  if (etcd !== pins.etcd) throw new ApiServerHarnessError("BINARY_VERSION_MISMATCH", `etcd is not ${pins.etcd}`);
}

export interface Ports {
  etcdClient: number;
  etcdPeer: number;
  apiserver: number;
}
export interface Files {
  workDir: string;
  certDir: string;
  etcdData: string;
  tokenFile: string;
  serviceAccountKey: string;
}

export function etcdArgs(p: Ports, f: Files): string[] {
  const client = `http://127.0.0.1:${p.etcdClient}`;
  const peer = `http://127.0.0.1:${p.etcdPeer}`;
  return [
    "--name=envtest",
    `--data-dir=${f.etcdData}`,
    `--listen-client-urls=${client}`,
    `--advertise-client-urls=${client}`,
    `--listen-peer-urls=${peer}`,
    `--initial-advertise-peer-urls=${peer}`,
    `--initial-cluster=envtest=${peer}`,
    "--unsafe-no-fsync=true",
    "--log-level=error",
  ];
}

export function apiServerArgs(p: Ports, f: Files): string[] {
  return [
    "--advertise-address=127.0.0.1",
    // 1.37 refuses a loopback advertise address with an endpoint reconciler; a one-node server has no peers.
    "--endpoint-reconciler-type=none",
    "--bind-address=127.0.0.1",
    `--secure-port=${p.apiserver}`,
    `--cert-dir=${f.certDir}`,
    `--etcd-servers=http://127.0.0.1:${p.etcdClient}`,
    "--service-cluster-ip-range=10.0.0.0/24",
    "--service-account-issuer=https://kubernetes.default.svc",
    `--service-account-key-file=${f.serviceAccountKey}`,
    `--service-account-signing-key-file=${f.serviceAccountKey}`,
    `--token-auth-file=${f.tokenFile}`,
    "--anonymous-auth=false",
    "--authorization-mode=RBAC",
    // No controller manager runs, so no default ServiceAccount exists for the plugin to find.
    "--disable-admission-plugins=ServiceAccount",
    // As EKS runs it: a privileged pod is the admission policies' to refuse, not the flag's.
    "--allow-privileged=true",
    "--enable-priority-and-fairness=false",
    "--profiling=false",
  ];
}

export const ADMIN_USER = "envtest-admin";

/** The token file: one admin, in `system:masters`, under a 64-hex token. */
export function tokenFileText(token: string): string {
  if (!/^[0-9a-f]{64}$/.test(token)) throw new ApiServerHarnessError("BAD_TOKEN", "the admin token is not 64 hex");
  return `${token},${ADMIN_USER},${ADMIN_USER},"system:masters"\n`;
}

type PortReservation = { port: number; release: () => Promise<void> };

function reservePort(): Promise<PortReservation> {
  return new Promise((resolve, reject) => {
    const s = createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => {
      const addr = s.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({
        port,
        release: () => new Promise<void>((done, fail) => s.close((err) => (err ? fail(err) : done()))),
      });
    });
  });
}

export interface Identity {
  user: string;
  groups?: readonly string[];
  arn?: string;
}
export interface KubeResponse {
  status: number;
  body: unknown;
}
export interface RequestOptions {
  patchType?: "json-patch+json" | "merge-patch+json" | "strategic-merge-patch+json" | "apply-patch+yaml";
  as?: Identity;
  dryRun?: boolean;
}
export interface AccessAttributes {
  verb: string;
  resource: string;
  group?: string;
  subresource?: string;
  name?: string;
  namespace?: string;
}
export type KubeObject = {
  apiVersion?: unknown;
  kind?: unknown;
  metadata?: { name?: unknown; namespace?: unknown; [k: string]: unknown };
  [k: string]: unknown;
};

export interface StartOptions {
  binDir?: string;
  pins?: EnvtestPins;
  /** Where the private work directory is created (default: the OS temporary directory). */
  parentDir?: string;
  readyTimeoutMs?: number;
  reader?: { token: string; group: string };
}

const live = new Set<ChildProcess>();
let exitHook = false;
function killGroup(child: ChildProcess, signal: NodeJS.Signals): void {
  const pid = child.pid;
  if (pid === undefined) return;
  if (process.platform !== "win32") {
    try {
      process.kill(-pid, signal);
      return;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ESRCH") return;
    }
  }
  child.kill(signal);
}

function groupAlive(pid: number): boolean {
  if (process.platform === "win32") return false;
  try {
    process.kill(-pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ESRCH";
  }
}

function track(child: ChildProcess): void {
  live.add(child);
  child.once("close", () => live.delete(child));
  if (!exitHook) {
    exitHook = true;
    process.once("exit", () => {
      for (const c of live) killGroup(c, "SIGKILL");
    });
  }
}

function stopChild(child: ChildProcess): Promise<void> {
  const pid = child.pid;
  if (pid === undefined) return Promise.resolve();
  const exited = () => child.exitCode !== null || child.signalCode !== null;
  if (exited() && !groupAlive(pid)) return Promise.resolve();
  return new Promise((resolve) => {
    let done = false;
    let killed = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolve();
    };
    const waitGroup = () => {
      if (done) return;
      if (!groupAlive(pid)) {
        finish();
        return;
      }
      if (!killed) {
        killed = true;
        killGroup(child, "SIGKILL");
      }
      setTimeout(waitGroup, 10);
    };
    const timer = setTimeout(() => {
      killed = true;
      killGroup(child, "SIGKILL");
    }, 5_000);
    if (exited()) {
      waitGroup();
      return;
    }
    child.once("exit", waitGroup);
    killGroup(child, "SIGTERM");
  });
}

interface ProcessHealth {
  stopping: Set<ChildProcess>;
  failure: () => ApiServerHarnessError | undefined;
}

/** A running local API server. */
export class ApiServer {
  private readonly discovery = new Map<string, Map<string, { name: string; namespaced: boolean }>>();
  private stopped = false;

  constructor(
    readonly url: string,
    private readonly caPem: string,
    private readonly token: string,
    private readonly children: readonly ChildProcess[],
    private readonly workDir: string,
    private readonly health?: ProcessHealth,
  ) {}

  servingPair(): { cert: string; key: string } {
    const dir = join(this.workDir, "certs");
    return {
      cert: readFileSync(join(dir, "apiserver.crt"), "utf8"),
      key: readFileSync(join(dir, "apiserver.key"), "utf8"),
    };
  }

  /** One request as the admin, or as the identity the admin impersonates. JSON in, JSON (or text) out. */
  request(method: string, path: string, body?: unknown, opts: RequestOptions = {}): Promise<KubeResponse> {
    const u = new URL(path, this.url);
    if (opts.dryRun) u.searchParams.set("dryRun", "All");
    const headers: Record<string, string | string[]> = {
      Authorization: `Bearer ${this.token}`,
      Accept: "application/json",
    };
    if (opts.as) {
      headers["Impersonate-User"] = opts.as.user;
      if (opts.as.arn !== undefined) headers["Impersonate-Extra-arn"] = opts.as.arn;
      if (opts.as.groups && opts.as.groups.length > 0) headers["Impersonate-Group"] = [...opts.as.groups];
    }
    const payload = body === undefined ? undefined : JSON.stringify(body);
    if (payload !== undefined) {
      headers["Content-Type"] =
        method === "PATCH" && opts.patchType ? "application/" + opts.patchType : "application/json";
      headers["Content-Length"] = String(Buffer.byteLength(payload));
    }
    return new Promise((resolve, reject) => {
      const req = httpsRequest(
        { host: "127.0.0.1", port: Number(u.port), path: `${u.pathname}${u.search}`, method, headers, ca: this.caPem },
        (res) => {
          const chunks: Buffer[] = [];
          res.on("data", (c: Buffer) => chunks.push(c));
          res.on("end", () => {
            const text = Buffer.concat(chunks).toString("utf8");
            let parsed: unknown = text;
            try {
              parsed = JSON.parse(text);
            } catch {
              // text bodies (/readyz) stay text
            }
            resolve({ status: res.statusCode ?? 0, body: parsed });
          });
        },
      );
      req.setTimeout(30_000, () => req.destroy(new Error("request timed out")));
      req.on("error", reject);
      if (payload !== undefined) req.write(payload);
      req.end();
    });
  }

  /**
   * What the gate's Kubernetes client (src/install/kube/client.ts) needs to speak to this server as `as`: the real TLS
   * transport with this server's CA as the only root, the loopback host, and the admin token, with the impersonation
   * headers added to every request.
   */
  clientOptions(as: Identity): { transport: Transport; host: string; token: () => Promise<string> } {
    const port = Number(new URL(this.url).port);
    const inner = httpsTransport({ ca: this.caPem, port, maxSockets: 4 });
    const transport: Transport = (req) => {
      const headers: Record<string, string> = { ...req.headers, "impersonate-user": as.user };
      // The API server reads one group per Impersonate-Group line and the transport sends one line per name, so an
      // identity here holds at most one group (a joined line would read as one group with a comma in its name).
      const groups = as.groups ?? [];
      if (groups.length > 1) throw new ApiServerHarnessError("BAD_IDENTITY", "clientOptions takes at most one group");
      if (groups[0] !== undefined) headers["impersonate-group"] = groups[0];
      return inner({ ...req, headers });
    };
    const token = this.token;
    return { transport, host: "127.0.0.1", token: async () => token };
  }

  private async resource(apiVersion: string, kind: string): Promise<{ name: string; namespaced: boolean }> {
    let kinds = this.discovery.get(apiVersion);
    if (!kinds) {
      const path = apiVersion.includes("/") ? `/apis/${apiVersion}` : `/api/${apiVersion}`;
      const res = await this.request("GET", path);
      if (res.status !== 200) throw new ApiServerHarnessError("UNKNOWN_KIND", `no discovery for ${apiVersion}`);
      kinds = new Map();
      for (const r of (res.body as { resources: { name: string; kind: string; namespaced: boolean }[] }).resources) {
        if (!r.name.includes("/")) kinds.set(r.kind, { name: r.name, namespaced: r.namespaced });
      }
      this.discovery.set(apiVersion, kinds);
    }
    const r = kinds.get(kind);
    if (!r) throw new ApiServerHarnessError("UNKNOWN_KIND", `${apiVersion} has no kind ${kind}`);
    return r;
  }

  /** The collection path of a kind (and, with `name`, the object path). */
  async path(apiVersion: string, kind: string, namespace?: string, name?: string): Promise<string> {
    const r = await this.resource(apiVersion, kind);
    const base = apiVersion.includes("/") ? `/apis/${apiVersion}` : `/api/${apiVersion}`;
    const ns = r.namespaced ? `/namespaces/${encodeURIComponent(namespace ?? "default")}` : "";
    return `${base}${ns}/${r.name}${name === undefined ? "" : `/${encodeURIComponent(name)}`}`;
  }

  private static ident(obj: KubeObject): { apiVersion: string; kind: string; name: string; namespace?: string } {
    const { apiVersion, kind } = obj;
    const name = obj.metadata?.name;
    const namespace = obj.metadata?.namespace;
    if (typeof apiVersion !== "string" || typeof kind !== "string" || typeof name !== "string") {
      throw new ApiServerHarnessError("UNKNOWN_KIND", "an object without apiVersion, kind and metadata.name");
    }
    return { apiVersion, kind, name, ...(typeof namespace === "string" ? { namespace } : {}) };
  }

  async create(obj: KubeObject, opts: RequestOptions = {}): Promise<KubeResponse> {
    const id = ApiServer.ident(obj);
    return this.request("POST", await this.path(id.apiVersion, id.kind, id.namespace), obj, opts);
  }

  /** Replace an object with `obj`, carrying the stored resourceVersion forward. */
  async update(obj: KubeObject, opts: RequestOptions = {}): Promise<KubeResponse> {
    const id = ApiServer.ident(obj);
    const path = await this.path(id.apiVersion, id.kind, id.namespace, id.name);
    const current = await this.request("GET", path);
    if (current.status !== 200) return current;
    const rv = (current.body as { metadata: { resourceVersion: string } }).metadata.resourceVersion;
    const body = { ...obj, metadata: { ...(obj.metadata ?? {}), resourceVersion: rv } };
    return this.request("PUT", path, body, opts);
  }

  async get(apiVersion: string, kind: string, name: string, namespace?: string): Promise<KubeResponse> {
    return this.request("GET", await this.path(apiVersion, kind, namespace, name));
  }

  async delete(
    apiVersion: string,
    kind: string,
    name: string,
    namespace?: string,
    opts: RequestOptions = {},
  ): Promise<KubeResponse> {
    return this.request("DELETE", await this.path(apiVersion, kind, namespace, name), undefined, opts);
  }

  /** Whether RBAC allows `who` the access (a SubjectAccessReview, asked as the admin). */
  async can(who: Identity, a: AccessAttributes): Promise<boolean> {
    const res = await this.request("POST", "/apis/authorization.k8s.io/v1/subjectaccessreviews", {
      apiVersion: "authorization.k8s.io/v1",
      kind: "SubjectAccessReview",
      spec: {
        user: who.user,
        groups: [...(who.groups ?? []), "system:authenticated"],
        resourceAttributes: {
          verb: a.verb,
          resource: a.resource,
          group: a.group ?? "",
          ...(a.subresource ? { subresource: a.subresource } : {}),
          ...(a.name ? { name: a.name } : {}),
          ...(a.namespace ? { namespace: a.namespace } : {}),
        },
      },
    });
    if (res.status !== 201) throw new ApiServerHarnessError("UNKNOWN_KIND", `SubjectAccessReview ${res.status}`);
    return (res.body as { status?: { allowed?: boolean } }).status?.allowed === true;
  }

  /** Poll `probe` until it returns a value. */
  async eventually<T>(probe: () => Promise<T | undefined>, timeoutMs = 30_000, intervalMs = 200): Promise<T> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const v = await probe();
      if (v !== undefined) return v;
      if (Date.now() > deadline) throw new ApiServerHarnessError("NOT_EVENTUALLY", `no answer in ${timeoutMs} ms`);
      await new Promise((r) => setTimeout(r, intervalMs));
    }
  }

  async stop(): Promise<void> {
    if (this.stopped) return;
    this.stopped = true;
    // The API server first, so it does not log its store vanishing.
    for (const c of this.children.slice().reverse()) {
      this.health?.stopping.add(c);
      await stopChild(c);
    }
    rmSync(this.workDir, { recursive: true, force: true });
    // Teardown must fail even if no request happened to observe the dead child.
    const failure = this.health?.failure();
    if (failure) throw failure;
  }
}

function readyz(url: string, ca: string, token: string): Promise<boolean> {
  return new Promise((resolve) => {
    const u = new URL("/readyz", url);
    const req = httpsRequest(
      { host: "127.0.0.1", port: Number(u.port), path: u.pathname, headers: { Authorization: `Bearer ${token}` }, ca },
      (res) => {
        res.resume();
        resolve(res.statusCode === 200);
      },
    );
    req.setTimeout(2_000, () => req.destroy());
    req.on("error", () => resolve(false));
    req.end();
  });
}

/** Start the pinned local API server. Refuses (and leaves no process or file) unless it is ready in time. */
export async function startApiServer(opts: StartOptions = {}): Promise<ApiServer> {
  let binDir = opts.binDir;
  if (binDir === undefined) {
    const a = envtestAvailability();
    if (!a.ok) throw new ApiServerHarnessError("BINARIES_MISSING", a.reason);
    binDir = a.dir;
  }
  const pins = opts.pins ?? repositoryPins();
  await verifyBinaries(binDir, pins);

  // A reservation cannot be handed to these binaries. Keep the selection distinct, then recover only from a
  // child actually losing the release-to-bind race. All attempts share one readiness budget.
  const deadline = Date.now() + (opts.readyTimeoutMs ?? 60_000);
  for (let attempt = 1; ; attempt++) {
    try {
      return await startAttempt(binDir, opts, deadline);
    } catch (err) {
      if (!(err instanceof BindCollision) || attempt >= 3 || Date.now() >= deadline) throw err;
    }
  }
}

class BindCollision extends ApiServerHarnessError {}

/**
 * A child's crash report: from its first `fatal error:` or `panic:` on, up to `limit` characters. Go prints the
 * failing goroutine's stack right after that line, and later output (the other goroutines) would push it out of the
 * bounded tail. `seen` is the stderr kept before `chunk`, so a marker split across two reads is still found.
 */
export function crashReport(
  report: string | undefined,
  seen: string,
  chunk: string,
  limit = 8_000,
): string | undefined {
  if (report !== undefined) return report.length < limit ? `${report}${chunk}`.slice(0, limit) : report;
  const text = `${seen}${chunk}`;
  const at = text.search(/fatal error:|panic:/);
  return at < 0 ? undefined : text.slice(at, at + limit);
}

async function startAttempt(binDir: string, opts: StartOptions, deadline: number): Promise<ApiServer> {
  const workDir = makeTempDir("wd-apiserver-", opts.parentDir);
  const files: Files = {
    workDir,
    certDir: join(workDir, "certs"),
    etcdData: join(workDir, "etcd"),
    tokenFile: join(workDir, "tokens.csv"),
    serviceAccountKey: join(workDir, "sa.key"),
  };
  const children: ChildProcess[] = [];
  const stderr = new Map<ChildProcess, string>();
  const bindCollisions = new Set<ChildProcess>();
  const crash = new Map<ChildProcess, string>();
  let ready = false;
  let unexpected:
    | { name: EnvtestBinary; code: number | null; signal: NodeJS.Signals | null; child: ChildProcess }
    | undefined;
  const health: ProcessHealth = {
    stopping: new Set(),
    failure: () => {
      if (!unexpected) return undefined;
      const { name, code, signal, child } = unexpected;
      const report = crash.get(child) ?? "";
      const tail = stderr.get(child) ?? "";
      const diagnostic = (report.includes(tail) ? report : [report, tail].join("\n")).trim();
      return new ApiServerHarnessError(
        "PROCESS_EXITED",
        `${name} exited after readiness (code ${String(code)}, signal ${String(signal)})${diagnostic ? `\n${diagnostic}` : ""}`,
      );
    },
  };
  const reservations = new Set<PortReservation>();
  const reserve = async () => {
    const reservation = await reservePort();
    reservations.add(reservation);
    return reservation;
  };
  const release = async (reservation: PortReservation) => {
    await reservation.release();
    reservations.delete(reservation);
  };
  const cleanup = async () => {
    for (const c of children.slice().reverse()) await stopChild(c);
    rmSync(workDir, { recursive: true, force: true });
  };
  try {
    mkdirSync(files.certDir, { mode: 0o700 });
    const token = randomBytes(32).toString("hex");
    const reader = opts.reader;
    let tokenFile = tokenFileText(token);
    if (reader !== undefined) {
      if (!/^[0-9a-f]{64}$/.test(reader.token) || !/^wardensec-reader-[a-z2-7]{8}$/.test(reader.group)) {
        throw new ApiServerHarnessError("BAD_IDENTITY", "the reader token or group is malformed");
      }
      tokenFile += `${reader.token},envtest-reader,envtest-reader,${reader.group}\n`;
    }
    writeFileSync(files.tokenFile, tokenFile, { mode: 0o600 });
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    writeFileSync(files.serviceAccountKey, privateKey.export({ type: "pkcs1", format: "pem" }), { mode: 0o600 });
    const client = await reserve();
    const peer = await reserve();
    const api = await reserve();
    const ports: Ports = { etcdClient: client.port, etcdPeer: peer.port, apiserver: api.port };

    let exited: { name: EnvtestBinary; code: number | null; child: ChildProcess } | undefined;
    let spawnError: Error | undefined;
    const run = (name: EnvtestBinary, args: string[]) => {
      const child = spawn(join(binDir, name), args, {
        cwd: workDir,
        env: { ...CHILD_ENV, HOME: workDir },
        stdio: ["ignore", "ignore", "pipe"],
        detached: process.platform !== "win32",
      });
      track(child);
      stderr.set(child, "");
      const ownedPorts = name === "etcd" ? [ports.etcdClient, ports.etcdPeer] : [ports.apiserver];
      const bindErrors = ownedPorts.map(
        (port) => new RegExp(`listen tcp(?:4|6)? 127\\.0\\.0\\.1:${port}: bind: address already in use`),
      );
      child.stderr?.on("data", (d: Buffer) => {
        const text = `${stderr.get(child) ?? ""}${d}`;
        // Remember a diagnostic even if later shutdown logs push it out of the bounded tail.
        if (bindErrors.some((pattern) => pattern.test(text))) bindCollisions.add(child);
        const report = crashReport(crash.get(child), stderr.get(child) ?? "", String(d));
        if (report !== undefined) crash.set(child, report);
        stderr.set(child, text.slice(-2_000));
      });
      child.once("error", (err) => {
        spawnError ??= err;
      });
      // Keep monitoring after /readyz succeeds; only our own stop signals are expected.
      child.once("exit", (code, signal) => {
        if (ready && !health.stopping.has(child)) unexpected ??= { name, code, signal, child };
      });
      // close follows stderr draining, so collision classification never races the final diagnostic.
      child.once("close", (code) => {
        exited ??= { name, code, child };
      });
      children.push(child);
      return child;
    };
    await release(client);
    await release(peer);
    run("etcd", etcdArgs(ports, files));
    await release(api);
    run("kube-apiserver", apiServerArgs(ports, files));

    const url = `https://127.0.0.1:${ports.apiserver}`;
    const certFile = join(files.certDir, "apiserver.crt");
    for (;;) {
      if (spawnError) throw spawnError;
      if (exited) {
        const ErrorType = bindCollisions.has(exited.child) ? BindCollision : ApiServerHarnessError;
        throw new ErrorType("PROCESS_EXITED", `${exited.name} exited (code ${String(exited.code)})`);
      }
      let ca: string | undefined;
      try {
        ca = readFileSync(certFile, "utf8");
      } catch {
        ca = undefined;
      }
      if (ca !== undefined && (await readyz(url, ca, token))) {
        ready = true;
        return new ApiServer(url, ca, token, children, workDir, health);
      }
      if (Date.now() > deadline) throw new ApiServerHarnessError("APISERVER_NOT_READY", "no ready answer in time");
      await new Promise((r) => setTimeout(r, 100));
    }
  } catch (err) {
    await cleanup();
    if (err instanceof ApiServerHarnessError && err.code === "PROCESS_EXITED") {
      const tail = [...stderr.values()].join("\n").trim().split("\n").slice(-5).join("\n");
      if (tail !== "") err.message += `\n${tail}`;
    }
    throw err;
  } finally {
    await Promise.all([...reservations].map((reservation) => reservation.release()));
  }
}

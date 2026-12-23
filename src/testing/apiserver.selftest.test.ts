import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { makeTempDir } from "./__fixtures__/temp.js";
import {
  type ApiServer,
  ApiServerHarnessError,
  apiServerArgs,
  crashReport,
  envtestAvailability,
  envtestPins,
  envtestPlan,
  etcdArgs,
  repositoryPins,
  startApiServer,
  tokenFileText,
  verifyBinaries,
} from "./apiserver.js";

// The local API server the admission and RBAC envtests run against. The first half
// holds the harness to its contract with stand-in binaries, so it is proven on every machine: the pins come from
// deps.allowlist, a binary of another version is refused, every address is loopback, the only credential is a per-start
// admin token, and a server that dies or never answers is a refusal that leaves no process and no files behind. The
// second half starts the pinned kube-apiserver and etcd and proves the harness drives a real one: RBAC decides for an
// impersonated identity, and a ValidatingAdmissionPolicy refuses what it should.

const ROOT = fileURLToPath(new URL("../..", import.meta.url));
const ALLOWLIST = readFileSync(join(ROOT, "deps.allowlist"), "utf8");
// The pins of the leg this run is: the newest supported apiserver, or WD_ENVTEST_SET=oldest (CI runs both).
const PINS = repositoryPins();

const scratch: string[] = [];
function tempDir(): string {
  const d = makeTempDir("wd-envtest-selftest-");
  scratch.push(d);
  return d;
}
afterAll(() => {
  for (const d of scratch) rmSync(d, { recursive: true, force: true });
});

/** A stand-in binary: prints `version` for --version, otherwise runs `body` (POSIX sh). */
function fake(dir: string, name: string, version: string, body: string): void {
  const text = `#!/bin/sh\nif [ "$1" = "--version" ]; then\n  printf '%s\\n' "${version}"\n  exit 0\nfi\n${body}\n`;
  writeFileSync(join(dir, name), text);
  chmodSync(join(dir, name), 0o755);
}
const apiVersionLine = (v: string) => `Kubernetes v${v}`;
const etcdVersionLine = (v: string) => `etcd Version: ${v}`;
// The stand-in etcd records its pid beside the work directory, so a test can see it was stopped.
const ETCD_RECORDS_PID = `for a in "$@"; do case "$a" in --data-dir=*) d="\${a#--data-dir=}";; esac; done
echo $$ > "$(dirname "$(dirname "$d")")/etcd.pid"
exec sleep 600`;

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

describe("the pins (deps.allowlist `# envtest`)", () => {
  it("are exactly kube-apiserver and etcd, by exact version, each under a reason line", () => {
    expect(Object.keys(PINS).sort()).toEqual(["etcd", "kube-apiserver"]);
    const lines = ALLOWLIST.split("\n");
    for (const [name, version] of Object.entries(PINS)) {
      expect(version).toMatch(/^[0-9]+\.[0-9]+\.[0-9]+$/);
      const at = lines.indexOf(`${name}@${version}`);
      expect(at).toBeGreaterThan(0);
      expect(lines[at - 1]?.startsWith(`# ${name}: `)).toBe(true);
    }
  });

  it("hold the OLDEST apiserver too, in `# envtest-oldest`, which WD_ENVTEST_SET=oldest selects", () => {
    const oldest = envtestPins(ALLOWLIST, "oldest");
    expect(oldest).toEqual({ "kube-apiserver": "1.32.0", etcd: "3.5.16" });
    expect(oldest).not.toEqual(envtestPins(ALLOWLIST));
    expect(repositoryPins({ WD_ENVTEST_SET: "oldest" })).toEqual(oldest);
    expect(repositoryPins({})).toEqual(envtestPins(ALLOWLIST));
    const lines = ALLOWLIST.split("\n");
    for (const [name, version] of Object.entries(oldest)) {
      const at = lines.indexOf(`${name}@${version}`);
      expect(at).toBeGreaterThan(0);
      expect(lines[at - 1]?.startsWith(`# ${name}: `)).toBe(true);
    }
  });

  it("refuses an allowlist without the section, or with a binary missing", () => {
    expect(() => envtestPins("# envtest\n# etcd: x\netcd@3.5.21\n# envtest-oldest\nkube-apiserver@1.32.0\n")).toThrow(
      /kube-apiserver/,
    );
    expect(() => envtestPins("# tools\ndash@0.5.12-2\n")).toThrow(ApiServerHarnessError);
    expect(() => envtestPins("# envtest\n# etcd: x\netcd@3.5.21\n")).toThrow(/kube-apiserver/);
  });
});

describe("where the binaries come from", () => {
  it("is WD_ENVTEST_BIN only, an absolute directory holding both executables", () => {
    expect(envtestAvailability({})).toEqual({ ok: false, reason: "WD_ENVTEST_BIN is not set" });
    expect(envtestAvailability({ WD_ENVTEST_BIN: "relative/bin" })).toEqual({
      ok: false,
      reason: "WD_ENVTEST_BIN is not an absolute path",
    });
    const dir = tempDir();
    fake(dir, "etcd", etcdVersionLine(PINS.etcd), "exit 0");
    expect(envtestAvailability({ WD_ENVTEST_BIN: dir })).toEqual({
      ok: false,
      reason: "WD_ENVTEST_BIN holds no executable kube-apiserver",
    });
    fake(dir, "kube-apiserver", apiVersionLine(PINS["kube-apiserver"]), "exit 0");
    expect(envtestAvailability({ WD_ENVTEST_BIN: dir })).toEqual({ ok: true, dir });
  });

  it("skips the envtests visibly when absent, and fails them when WD_ENVTEST_REQUIRED=1 (CI's envtest steps)", () => {
    expect(envtestPlan({})).toEqual({ mode: "skip", reason: "WD_ENVTEST_BIN is not set" });
    expect(envtestPlan({ WD_ENVTEST_REQUIRED: "1" })).toEqual({ mode: "fail", reason: "WD_ENVTEST_BIN is not set" });
    const dir = tempDir();
    fake(dir, "etcd", etcdVersionLine(PINS.etcd), "exit 0");
    fake(dir, "kube-apiserver", apiVersionLine(PINS["kube-apiserver"]), "exit 0");
    expect(envtestPlan({ WD_ENVTEST_BIN: dir })).toEqual({ mode: "run", reason: "" });
  });

  it("runs only the pinned versions", async () => {
    const dir = tempDir();
    fake(dir, "etcd", etcdVersionLine(PINS.etcd), "exit 0");
    fake(dir, "kube-apiserver", apiVersionLine(PINS["kube-apiserver"]), "exit 0");
    await expect(verifyBinaries(dir, PINS)).resolves.toBeUndefined();

    fake(dir, "kube-apiserver", apiVersionLine("1.32.9"), "exit 0");
    await expect(verifyBinaries(dir, PINS)).rejects.toMatchObject({ code: "BINARY_VERSION_MISMATCH" });
    fake(dir, "kube-apiserver", `${apiVersionLine(PINS["kube-apiserver"])}-dirty`, "exit 0");
    await expect(verifyBinaries(dir, PINS)).rejects.toMatchObject({ code: "BINARY_VERSION_MISMATCH" });
    fake(dir, "kube-apiserver", apiVersionLine(PINS["kube-apiserver"]), "exit 0");
    fake(dir, "etcd", "etcd, some other build", "exit 0");
    await expect(verifyBinaries(dir, PINS)).rejects.toMatchObject({ code: "BINARY_VERSION_MISMATCH" });
  });
});

describe("a crash report", () => {
  const stack = "goroutine 7 [running]:\nmain.lookup(...)\n";

  it("keeps the failing goroutine's stack after the fatal line, though the marker is split across reads", () => {
    let report: string | undefined;
    let seen = "";
    for (const chunk of ["I1127 log line\nfatal err", "or: concurrent map read and map write\n\n", stack]) {
      report = crashReport(report, seen, chunk);
      seen = `${seen}${chunk}`;
    }
    expect(report).toBe(`fatal error: concurrent map read and map write\n\n${stack}`);
  });

  it("is bounded, records only the first crash and nothing when there is none", () => {
    expect(crashReport(undefined, "", "ordinary log\n")).toBeUndefined();
    const first = crashReport(undefined, "", "panic: one\n", 20);
    expect(crashReport(first, "panic: one\n", `panic: two\n${"x".repeat(50)}`, 20)).toBe("panic: one\npanic: tw");
  });
});

describe("what the server is started with", () => {
  const ports = { etcdClient: 23791, etcdPeer: 23801, apiserver: 26443 };
  const files = {
    workDir: "/w",
    certDir: "/w/certs",
    etcdData: "/w/etcd",
    tokenFile: "/w/tokens.csv",
    serviceAccountKey: "/w/sa.key",
  };

  it("binds and dials loopback only", () => {
    for (const arg of [...etcdArgs(ports, files), ...apiServerArgs(ports, files)]) {
      for (const url of arg.match(/[a-z]+:\/\/[^,\s]+/g) ?? []) {
        if (url.startsWith("https://kubernetes.default.svc")) continue; // the token issuer name, never dialled
        expect(url, arg).toMatch(/^https?:\/\/127\.0\.0\.1:[0-9]+$/);
      }
    }
    const api = apiServerArgs(ports, files);
    expect(api).toContain("--bind-address=127.0.0.1");
    expect(api).toContain("--advertise-address=127.0.0.1");
    expect(api).toContain("--secure-port=26443");
    expect(api).toContain("--etcd-servers=http://127.0.0.1:23791");
  });

  it("authorizes by RBAC, with no anonymous requests and one token file as the only credential source", () => {
    const api = apiServerArgs(ports, files);
    expect(api).toContain("--authorization-mode=RBAC");
    expect(api).toContain("--anonymous-auth=false");
    expect(api).toContain("--token-auth-file=/w/tokens.csv");
    expect(api.filter((a) => /client-ca|oidc|webhook|basic-auth/.test(a))).toEqual([]);
  });

  it("writes every file it reads under its own work directory", () => {
    for (const arg of [...etcdArgs(ports, files), ...apiServerArgs(ports, files)]) {
      const value = arg.split("=")[1] ?? "";
      if (value.startsWith("/")) expect(value.startsWith("/w/"), arg).toBe(true);
    }
  });

  it("holds one admin, in system:masters, under a fresh random token", () => {
    const a = tokenFileText("a".repeat(64));
    expect(a).toBe(`${"a".repeat(64)},envtest-admin,envtest-admin,"system:masters"\n`);
    expect(() => tokenFileText("short")).toThrow(ApiServerHarnessError);
  });
});

describe("a server that does not come up is a refusal that leaves nothing behind", () => {
  let root = "";
  afterEach(() => {
    const pidFile = join(root, "etcd.pid");
    if (existsSync(pidFile)) {
      const pid = Number(readFileSync(pidFile, "utf8").trim());
      if (alive(pid)) process.kill(pid, "SIGKILL");
    }
  });

  it("refuses binaries of another version before starting anything", async () => {
    root = tempDir();
    const bin = join(root, "bin");
    mkdirSync(bin);
    fake(bin, "etcd", etcdVersionLine("3.4.0"), ETCD_RECORDS_PID);
    fake(bin, "kube-apiserver", apiVersionLine(PINS["kube-apiserver"]), "exec sleep 600");
    await expect(startApiServer({ binDir: bin, pins: PINS, parentDir: root })).rejects.toMatchObject({
      code: "BINARY_VERSION_MISMATCH",
    });
    expect(existsSync(join(root, "etcd.pid"))).toBe(false);
    expect(readdirSync(root)).toEqual(["bin"]);
  });

  it("names the process that exited, stops the other, and removes its work directory", async () => {
    root = tempDir();
    const bin = join(root, "bin");
    mkdirSync(bin);
    fake(bin, "etcd", etcdVersionLine(PINS.etcd), ETCD_RECORDS_PID);
    fake(bin, "kube-apiserver", apiVersionLine(PINS["kube-apiserver"]), "sleep 1; exit 3");
    const err = await startApiServer({ binDir: bin, pins: PINS, parentDir: root, readyTimeoutMs: 20_000 }).catch(
      (e: unknown) => e,
    );
    expect(err).toBeInstanceOf(ApiServerHarnessError);
    expect(err).toMatchObject({ code: "PROCESS_EXITED" });
    expect((err as Error).message).toContain("kube-apiserver exited");
    const pid = Number(readFileSync(join(root, "etcd.pid"), "utf8").trim());
    expect(alive(pid)).toBe(false);
    expect(readdirSync(root).sort()).toEqual(["bin", "etcd.pid"]);
  });

  it.each(["invalid flag", "listen tcp 127.0.0.2:12345: bind: address already in use"])(
    "does not retry an ordinary failure: %s",
    async (diagnostic) => {
      root = tempDir();
      const bin = join(root, "bin");
      mkdirSync(bin);
      fake(bin, "etcd", etcdVersionLine(PINS.etcd), ETCD_RECORDS_PID);
      fake(
        bin,
        "kube-apiserver",
        apiVersionLine(PINS["kube-apiserver"]),
        `echo attempt >> "${join(root, "attempts")}"
         echo '${diagnostic}' >&2
         exit 3`,
      );
      await expect(startApiServer({ binDir: bin, pins: PINS, parentDir: root })).rejects.toMatchObject({
        code: "PROCESS_EXITED",
        message: expect.stringContaining(diagnostic),
      });
      expect(readFileSync(join(root, "attempts"), "utf8")).toBe("attempt\n");
      expect(readdirSync(root).filter((name) => name.startsWith("wd-apiserver-"))).toEqual([]);
    },
  );

  it("gives up after its deadline when the server never answers", async () => {
    root = tempDir();
    const bin = join(root, "bin");
    mkdirSync(bin);
    fake(bin, "etcd", etcdVersionLine(PINS.etcd), ETCD_RECORDS_PID);
    fake(bin, "kube-apiserver", apiVersionLine(PINS["kube-apiserver"]), "exec sleep 600");
    await expect(
      startApiServer({ binDir: bin, pins: PINS, parentDir: root, readyTimeoutMs: 1_500 }),
    ).rejects.toMatchObject({ code: "APISERVER_NOT_READY" });
    const pid = Number(readFileSync(join(root, "etcd.pid"), "utf8").trim());
    expect(alive(pid)).toBe(false);
    expect(readdirSync(root).sort()).toEqual(["bin", "etcd.pid"]);
  });

  it("passes the children no inherited environment", async () => {
    root = tempDir();
    const bin = join(root, "bin");
    mkdirSync(bin);
    process.env.WD_SELFTEST_CANARY = "inherited";
    try {
      fake(bin, "etcd", etcdVersionLine(PINS.etcd), ETCD_RECORDS_PID);
      fake(bin, "kube-apiserver", apiVersionLine(PINS["kube-apiserver"]), `env > "${join(root, "env.txt")}"; exit 1`);
      await expect(startApiServer({ binDir: bin, pins: PINS, parentDir: root })).rejects.toMatchObject({
        code: "PROCESS_EXITED",
      });
      const env = readFileSync(join(root, "env.txt"), "utf8");
      expect(env).not.toContain("WD_SELFTEST_CANARY");
      expect(env).not.toMatch(/^AWS_/m);
    } finally {
      delete process.env.WD_SELFTEST_CANARY;
    }
  });
});

// Executable stand-ins use real TCP/HTTPS listeners. The parent wins the release-to-bind race via a file
// handshake, rather than forging a log line or mocking free-port selection.
function listenerBinary(
  bin: string,
  name: "etcd" | "kube-apiserver",
  root: string,
  stolen: string,
  failures: number,
): void {
  const script = `#!${process.execPath}
const fs = require('node:fs');
const net = require('node:net');
const https = require('node:https');
const cp = require('node:child_process');
const args = process.argv.slice(2);
let claim;
const name = ${JSON.stringify(name)}, root = ${JSON.stringify(root)};
if (args[0] === '--version') {
  console.log(${JSON.stringify(name === "etcd" ? etcdVersionLine(PINS.etcd) : apiVersionLine(PINS["kube-apiserver"]))});
  process.exit(0);
}
const arg = key => args.find(a => a.startsWith(key + '='))?.slice(key.length + 1);
const ports = name === 'etcd'
  ? [Number(new URL(arg('--listen-client-urls')).port), Number(new URL(arg('--listen-peer-urls')).port)]
  : [Number(arg('--secure-port'))];
fs.appendFileSync(root + '/starts', JSON.stringify({ name, pid: process.pid, ports, cwd: process.cwd() }) + '\\n');
function bind(server, port) {
  server.on('error', err => {
    if (err.code === 'EADDRINUSE' && claim?.port === port) {
      fs.writeFileSync(root + '/collision-' + claim.n, String(port));
    }
    console.error(err.code === 'EADDRINUSE'
      ? 'listen tcp 127.0.0.1:' + port + ': bind: address already in use'
      : String(err));
    process.exit(1);
  });
  server.listen(port, '127.0.0.1');
}
async function main() {
  if (name === ${JSON.stringify(stolen === "apiserver" ? "kube-apiserver" : "etcd")}) {
    const countFile = root + '/count';
    const n = fs.existsSync(countFile) ? Number(fs.readFileSync(countFile)) + 1 : 1;
    fs.writeFileSync(countFile, String(n));
    if (n <= ${failures}) {
      claim = { n, port: ports[${stolen === "etcdPeer" ? 1 : 0}] };
      const path = root + '/claim-' + n;
      // Publish the port only after it is written. An empty file would bind an unrelated port (0).
      fs.writeFileSync(path + '.tmp', String(claim.port));
      fs.renameSync(path + '.tmp', path);
      while (!fs.existsSync(root + '/go-' + n)) {
        if (fs.existsSync(root + '/claim-failed-' + n)) throw new Error('test listener could not claim port ' + claim.port);
        await new Promise(r => setTimeout(r, 5));
      }
    }
  }
  if (name === 'etcd') {
    for (const port of ports) bind(net.createServer(), port);
  } else {
    const dir = arg('--cert-dir');
    cp.execFileSync('/usr/bin/openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
      '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1',
      '-keyout', dir + '/apiserver.key', '-out', dir + '/apiserver.crt'], { stdio: 'ignore' });
    bind(https.createServer({ key: fs.readFileSync(dir + '/apiserver.key'), cert: fs.readFileSync(dir + '/apiserver.crt') },
      (req, res) => { res.writeHead(200); res.end('ok'); }), ports[0]);
  }
}
main().catch(err => { console.error(err); process.exit(2); });
`;
  writeFileSync(join(bin, name), script);
  chmodSync(join(bin, name), 0o755);
}

describe("loopback port ownership during startup", () => {
  async function race(stolen: string, failures: number): Promise<void> {
    const root = tempDir();
    const bin = join(root, "bin");
    mkdirSync(bin);
    listenerBinary(bin, "etcd", root, stolen, failures);
    listenerBinary(bin, "kube-apiserver", root, stolen, failures);
    const rivals: Server[] = [];
    let server: ApiServer | undefined;
    let next = 1;
    let claimError: unknown;
    const timer = setInterval(() => {
      const file = join(root, `claim-${next}`);
      if (!existsSync(file)) return;
      const n = next++;
      const port = Number(readFileSync(file, "utf8"));
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        claimError = new Error(`invalid claimed port: ${port}`);
        writeFileSync(join(root, `claim-failed-${n}`), "");
        return;
      }
      const rival = createServer((socket) => socket.destroy());
      rivals.push(rival);
      rival.once("error", (err) => {
        claimError = err;
        writeFileSync(join(root, `claim-failed-${n}`), "");
      });
      rival.listen(port, "127.0.0.1", () => writeFileSync(join(root, `go-${n}`), ""));
    }, 10);
    try {
      const start = startApiServer({ binDir: bin, pins: PINS, parentDir: root, readyTimeoutMs: 10_000 }).then(
        (started) => {
          server = started;
          return started;
        },
      );
      if (failures >= 3) {
        await expect(start).rejects.toMatchObject({
          code: "PROCESS_EXITED",
          message: expect.stringContaining("bind: address already in use"),
        });
      } else {
        server = await start;
        expect((await server.request("GET", "/readyz")).status).toBe(200);
        await server.stop();
      }
      expect(claimError).toBeUndefined();
      expect(
        readdirSync(root)
          .filter((name) => name.startsWith("collision-"))
          .sort(),
      ).toEqual(Array.from({ length: failures }, (_, i) => `collision-${i + 1}`));
      for (let n = 1; n <= failures; n++) {
        expect(readFileSync(join(root, `collision-${n}`), "utf8")).toBe(readFileSync(join(root, `claim-${n}`), "utf8"));
      }
      const starts = readFileSync(join(root, "starts"), "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as { name: string; pid: number; ports: number[]; cwd: string });
      expect(starts.filter((s) => s.name === "kube-apiserver")).toHaveLength(Math.min(failures + 1, 3));
      for (const start of starts) {
        expect(alive(start.pid)).toBe(false);
        expect(existsSync(start.cwd)).toBe(false);
      }
      for (const cwd of new Set(starts.map((s) => s.cwd))) {
        const ports = starts.filter((s) => s.cwd === cwd).flatMap((s) => s.ports);
        expect(ports).toHaveLength(3);
        expect(new Set(ports).size).toBe(3);
      }
      expect(readdirSync(root).filter((n) => n.startsWith("wd-apiserver-"))).toEqual([]);
    } finally {
      clearInterval(timer);
      await server?.stop();
      await Promise.all(rivals.map((rival) => new Promise<void>((resolve) => rival.close(() => resolve()))));
    }
  }

  it.each(["apiserver", "etcdClient", "etcdPeer"])(
    "recovers when a competing listener steals %s before the child binds",
    async (stolen) => {
      await race(stolen, 1);
    },
  );

  it("stops after three genuine bind collisions and cleans every attempt", async () => {
    await race("apiserver", 3);
  });

  it.each([
    ["stops on SIGTERM", false],
    ["stops via the 5-second SIGKILL fallback", true],
  ] as const)(
    "kills a blocked keygen writer in the apiserver process group before removing the work directory (%s)",
    async (_label, ignoreTerm) => {
      const root = tempDir();
      const bin = join(root, "bin");
      mkdirSync(bin);
      const startedFile = join(root, "keygen-started");
      const releaseFile = join(root, "keygen-release");
      const keygenPidFile = join(root, "keygen.pid");
      const apiPidFile = join(root, "apiserver.pid");
      const keygen = join(root, "fake-keygen");
      // Fake keygen blocks until released, then writes into the cert directory.
      writeFileSync(
        keygen,
        `#!${process.execPath}
const fs = require('node:fs');
${ignoreTerm ? "process.on('SIGTERM', () => {});" : ""}
fs.writeFileSync(${JSON.stringify(keygenPidFile)}, String(process.pid));
fs.writeFileSync(${JSON.stringify(startedFile)}, 'ready');
const dir = process.argv[2];
const poll = setInterval(() => {
  if (!fs.existsSync(${JSON.stringify(releaseFile)})) return;
  clearInterval(poll);
  fs.writeFileSync(dir + '/apiserver.key', 'late-key');
  fs.writeFileSync(dir + '/apiserver.crt', 'late-crt');
  process.exit(0);
}, 5);
`,
      );
      chmodSync(keygen, 0o755);
      // etcd waits for keygen to be actively running, then fails so cleanup runs while keygen is blocked.
      writeFileSync(
        join(bin, "etcd"),
        `#!${process.execPath}
const fs = require('node:fs');
if (process.argv[2] === '--version') { console.log(${JSON.stringify(etcdVersionLine(PINS.etcd))}); process.exit(0); }
const wait = setInterval(() => {
  if (!fs.existsSync(${JSON.stringify(startedFile)})) return;
  clearInterval(wait);
  process.exit(3);
}, 5);
`,
      );
      chmodSync(join(bin, "etcd"), 0o755);
      writeFileSync(
        join(bin, "kube-apiserver"),
        `#!${process.execPath}
const fs = require('node:fs');
const cp = require('node:child_process');
if (process.argv[2] === '--version') { console.log(${JSON.stringify(apiVersionLine(PINS["kube-apiserver"]))}); process.exit(0); }
${ignoreTerm ? "process.on('SIGTERM', () => {});" : ""}
fs.writeFileSync(${JSON.stringify(apiPidFile)}, String(process.pid));
const dir = process.argv.slice(2).find(a => a.startsWith('--cert-dir=')).slice('--cert-dir='.length);
cp.execFileSync(${JSON.stringify(keygen)}, [dir], { stdio: 'ignore' });
`,
      );
      chmodSync(join(bin, "kube-apiserver"), 0o755);
      try {
        await expect(
          startApiServer({ binDir: bin, pins: PINS, parentDir: root, readyTimeoutMs: 10_000 }),
        ).rejects.toMatchObject({ code: "PROCESS_EXITED" });
        const apiPid = Number(readFileSync(apiPidFile, "utf8").trim());
        const keygenPid = Number(readFileSync(keygenPidFile, "utf8").trim());
        expect(alive(apiPid)).toBe(false);
        expect(alive(keygenPid)).toBe(false);
        // Release after stop: a surviving writer would recreate files in certs.
        writeFileSync(releaseFile, "go");
        expect(readdirSync(root).filter((n) => n.startsWith("wd-apiserver-"))).toEqual([]);
      } finally {
        for (const f of [keygenPidFile, apiPidFile]) {
          if (!existsSync(f)) continue;
          const pid = Number(readFileSync(f, "utf8").trim());
          if (alive(pid)) process.kill(pid, "SIGKILL");
        }
      }
    },
    15_000,
  );
});

describe("process exits after readiness", () => {
  it.each([
    ["kube-apiserver", "SIGKILL"],
    ["etcd", "SIGTERM"],
  ] as const)("fails teardown with the unexpected %s %s and still cleans up", async (name, signal) => {
    const root = tempDir();
    const bin = join(root, "bin");
    mkdirSync(bin);
    listenerBinary(bin, "etcd", root, "", 0);
    listenerBinary(bin, "kube-apiserver", root, "", 0);
    const server = await startApiServer({ binDir: bin, pins: PINS, parentDir: root });
    try {
      expect((await server.request("GET", "/readyz")).status).toBe(200);
      const starts = readFileSync(join(root, "starts"), "utf8")
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as { name: string; pid: number; cwd: string });
      const child = starts.find((child) => child.name === name);
      if (!child) throw new Error(`no ${name} child was started`);
      process.kill(child.pid, signal);
      await vi.waitFor(() => expect(alive(child.pid)).toBe(false));
      await expect(server.stop()).rejects.toMatchObject({
        code: "PROCESS_EXITED",
        message: expect.stringContaining(`${name} exited after readiness (code null, signal ${signal})`),
      });
      for (const child of starts) {
        expect(alive(child.pid)).toBe(false);
        expect(existsSync(child.cwd)).toBe(false);
      }
      expect(starts.filter((child) => child.name === name)).toHaveLength(1);
    } finally {
      await server.stop();
    }
  });
});

const plan = envtestPlan();
describe.skipIf(plan.mode === "skip")(
  `on the pinned local API server${plan.mode === "skip" ? ` [skipped: ${plan.reason}]` : ""}`,
  () => {
    let server: ApiServer;
    beforeAll(async () => {
      server = await startApiServer();
    }, 120_000);
    afterAll(async () => {
      await server?.stop();
    });

    it("serves the pinned version, ready", async () => {
      expect((await server.request("GET", "/readyz")).status).toBe(200);
      const version = await server.request("GET", "/version");
      expect((version.body as { gitVersion: string }).gitVersion).toBe(`v${PINS["kube-apiserver"]}`);
    });

    it("decides by RBAC for an impersonated identity", async () => {
      const someone = { user: "envtest-someone", groups: ["envtest-group"] };
      await server.create({ apiVersion: "v1", kind: "Namespace", metadata: { name: "selftest" } });
      const cm = { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "x", namespace: "selftest" } };
      expect((await server.create(cm, { as: someone, dryRun: true })).status).toBe(403);
      expect(await server.can(someone, { verb: "create", resource: "configmaps", namespace: "selftest" })).toBe(false);
      await server.create({
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: "Role",
        metadata: { name: "cm-writer", namespace: "selftest" },
        rules: [{ apiGroups: [""], resources: ["configmaps"], verbs: ["create"] }],
      });
      await server.create({
        apiVersion: "rbac.authorization.k8s.io/v1",
        kind: "RoleBinding",
        metadata: { name: "cm-writer", namespace: "selftest" },
        roleRef: { apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "cm-writer" },
        subjects: [{ kind: "Group", name: "envtest-group" }],
      });
      // The RBAC authorizer learns of a new binding from its informer, a moment after the create is answered (seen on
      // the oldest supported apiserver), so the allowed answer is waited for rather than asked once.
      await server.eventually(async () =>
        (await server.can(someone, { verb: "create", resource: "configmaps", namespace: "selftest" }))
          ? true
          : undefined,
      );
      expect((await server.create(cm, { as: someone, dryRun: true })).status).toBe(201);
      // A dry run persists nothing.
      expect((await server.get("v1", "ConfigMap", "x", "selftest")).status).toBe(404);
    });

    it("enforces a ValidatingAdmissionPolicy once it is active", async () => {
      await server.create({
        apiVersion: "admissionregistration.k8s.io/v1",
        kind: "ValidatingAdmissionPolicy",
        metadata: { name: "selftest-policy" },
        spec: {
          failurePolicy: "Fail",
          matchConstraints: {
            resourceRules: [
              { apiGroups: [""], apiVersions: ["v1"], operations: ["CREATE"], resources: ["configmaps"] },
            ],
          },
          validations: [{ expression: "object.metadata.name != 'refuse-me'", message: "selftest refusal" }],
        },
      });
      await server.create({
        apiVersion: "admissionregistration.k8s.io/v1",
        kind: "ValidatingAdmissionPolicyBinding",
        metadata: { name: "selftest-policy" },
        spec: { policyName: "selftest-policy", validationActions: ["Deny"] },
      });
      const refused = { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "refuse-me", namespace: "selftest" } };
      const res = await server.eventually(async () => {
        const r = await server.create(refused, { dryRun: true });
        return r.status === 422 ? r : undefined;
      });
      expect(JSON.stringify(res.body)).toContain("selftest refusal");
      const admitted = { apiVersion: "v1", kind: "ConfigMap", metadata: { name: "fine", namespace: "selftest" } };
      expect((await server.create(admitted, { dryRun: true })).status).toBe(201);
    });
  },
);

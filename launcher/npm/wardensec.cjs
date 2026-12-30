#!/usr/bin/env node
"use strict";

// The npm entry to the Warden install. It carries the one released install.sh, byte for byte, and runs it with sh.
// It holds no verifier and no root of its own: install.sh checks every release against its built-in root, and the
// bytes it runs are the ones the public trust record names. This file only carries them. It opens no connection;
// the installer makes every fetch.

const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const crypto = require("node:crypto");
const childProcess = require("node:child_process");

// Filled in when the package is packed (tools/release/npm-pack.ts).
const BUILT_IN = { version: "@@VERSION@@", installerSha256: "@@INSTALLER_SHA256@@", rootSha256: "@@ROOT_SHA256@@" };

const TRUST_RECORD = "https://raw.githubusercontent.com/agent-labs-dev/warden-trust/main/hybrid/ROOTS.txt";
const CHECKED_INSTALL = "https://wardensec.ai/docs/verify-install";
const installLine = (e) =>
  [
    "(",
    `  dir=$(mktemp -d "\${TMPDIR:-/tmp}/wardensec.XXXXXXXXXX") &&`,
    `  trap 'rm -rf "$dir"' 0 &&`,
    '  cd "$dir" &&',
    "  curl -fsSL https://wardensec.ai/install -o install.sh &&",
    `  printf '%s  %s\\n' '${e.installerSha256}' install.sh | (`,
    "    if command -v shasum >/dev/null 2>&1; then",
    "      shasum -a 256 -c -",
    "    else",
    "      sha256sum -c -",
    "    fi",
    "  ) &&",
    `  sh install.sh --to=v${e.version} --root-sha256=${e.rootSha256}`,
    ")",
  ].join("\n");
const noShell = (e) =>
  `Warden installs from a POSIX shell (macOS, Linux, or WSL on Windows). Follow the checked install steps at ${CHECKED_INSTALL}, or run:\n${installLine(e)}\n`;

function defaults() {
  return {
    argv: process.argv.slice(2),
    platform: process.platform,
    sh: "/bin/sh",
    pkgDir: path.resolve(__dirname, ".."),
    tmp: os.tmpdir(),
    uid: typeof process.getuid === "function" ? process.getuid() : -1,
    version: BUILT_IN.version,
    installerSha256: BUILT_IN.installerSha256,
    rootSha256: BUILT_IN.rootSha256,
    execPath: process.execPath,
    environ: process.env,
    out: (s) => process.stdout.write(s),
    err: (s) => process.stderr.write(s),
  };
}

function helpText(e) {
  return [
    "Usage: npx wardensec --to=<release> --now",
    `Example: npx wardensec@${e.version} --to=v${e.version} --now`,
    "",
    "Installs the warden command. Then run warden setup.",
    "  --to=<release>       Install this release.",
    "  --now                Install it before its 72-hour wait ends. Needs --to.",
    "  --root-sha256=<hex>  Pin the trust root from your setup instructions.",
    "",
    `wardensec ${e.version} runs the Warden installer this package carries.`,
    `install.sh sha256 ${e.installerSha256}; compare it with the installer lines of ${TRUST_RECORD}`,
    "",
  ].join("\n");
}

// Keep the caller's CA bundle, but remove npm's project tools and Node settings before running install.sh.
function cleanEnv(environ, execPath) {
  const out = {};
  for (const [k, v] of Object.entries(environ)) {
    if (/^(npm_|NODE_|NODE$|INIT_CWD$)/i.test(k) && k.toUpperCase() !== "NODE_EXTRA_CA_CERTS") continue;
    out[k] = v;
  }
  const projectBin = (d) => /(^|[\\/])node_modules[\\/]\.bin[\\/]*$/i.test(path.normalize(d));
  const keys = Object.keys(out).filter((k) => k.toUpperCase() === "PATH");
  if (!keys.length && execPath) keys.push("PATH");
  for (const key of keys) {
    const dirs = (out[key] ?? "/usr/bin:/bin").split(path.delimiter).filter((d) => d && !projectBin(d));
    // An absolute invocation can leave node off PATH. Keep the user's existing tools ahead of its directory.
    if (execPath && path.isAbsolute(execPath) && !dirs.some((d) => executable(path.join(d, "node")))) {
      const dir = path.dirname(execPath);
      if (!projectBin(dir) && !dir.includes(path.delimiter)) dirs.push(dir);
    }
    out[key] = dirs.join(path.delimiter) || "/usr/bin:/bin";
  }
  return out;
}

function executable(file) {
  try {
    fs.accessSync(file, fs.constants.X_OK);
    return fs.statSync(file).isFile();
  } catch {
    return false;
  }
}

function privateDir(e) {
  const dir = fs.mkdtempSync(path.join(e.tmp, "wardensec-"));
  try {
    fs.chmodSync(dir, 0o700);
    const st = fs.lstatSync(dir);
    if (!st.isDirectory() || st.uid !== e.uid || (st.mode & 0o777) !== 0o700) throw new Error("not private");
  } catch (err) {
    fs.rmSync(dir, { recursive: true, force: true });
    throw err;
  }
  return dir;
}

/** Runs the package. Returns { code } or { signal }; the caller exits with it. */
async function main(env) {
  const e = { ...defaults(), ...env };
  if (e.argv.length === 1 && (e.argv[0] === "--help" || e.argv[0] === "--version")) {
    e.out(helpText(e));
    return { code: 0 };
  }
  if (e.platform === "win32" || !executable(e.sh)) {
    e.err(noShell(e));
    return { code: 1 };
  }
  let bytes;
  try {
    bytes = fs.readFileSync(path.join(e.pkgDir, "install.sh"));
  } catch {
    bytes = Buffer.alloc(0);
  }
  if (crypto.createHash("sha256").update(bytes).digest("hex") !== e.installerSha256) {
    e.err(
      `wardensec: the install.sh in this package does not match the sha256 it names; nothing ran. Reinstall the package or follow the checked install steps at ${CHECKED_INSTALL}. To retry this release, run:\n${installLine(e)}\n`,
    );
    return { code: 1 };
  }
  let dir, child, interrupted, deadline;
  const signals = ["SIGINT", "SIGTERM", "SIGHUP"];
  const signalGroup = (signal) => {
    try {
      process.kill(-child.pid, signal);
    } catch (err) {
      if (err.code !== "ESRCH") throw err;
    }
  };
  const forward = (signal) => {
    if (!child?.pid) return;
    interrupted ??= signal;
    signalGroup(signal);
    deadline ??= setTimeout(() => signalGroup("SIGKILL"), 2000);
  };
  for (const s of signals) process.on(s, forward);
  try {
    try {
      dir = privateDir(e);
    } catch {
      e.err("wardensec: could not make a private temporary directory; nothing ran.\n");
      return { code: 1 };
    }
    const file = path.join(dir, "install.sh");
    fs.writeFileSync(file, bytes, { flag: "wx", mode: 0o600 });
    // Keep the terminal descriptors, but give the shell and its downloads their own process group.
    // Ctrl-C reaches this process, which can signal that whole group without signalling the caller.
    child = childProcess.spawn(e.sh, [file, ...e.argv], {
      detached: true,
      stdio: "inherit",
      // Node copies its coverage setting back into a custom environment unless the key is explicit.
      env: { ...cleanEnv(e.environ, e.execPath), NODE_V8_COVERAGE: undefined },
    });
    const r = await new Promise((resolve) => {
      child.once("error", (error) => resolve({ error }));
      child.once("exit", (code, signal) => resolve({ code, signal }));
    });
    if (r.error) {
      e.err(`wardensec: could not start sh: ${r.error.message}\n`);
      return { code: 1 };
    }
    if (interrupted) {
      // The shell can exit while a background command that ignored the signal is still running.
      signalGroup("SIGKILL");
      return { signal: interrupted };
    }
    return r.signal ? { signal: r.signal } : { code: r.code ?? 1 };
  } finally {
    clearTimeout(deadline);
    try {
      if (dir) fs.rmSync(dir, { recursive: true, force: true });
    } finally {
      for (const s of signals) process.removeListener(s, forward);
    }
  }
}

/** Ends this process the way the installer ended: its exit code, or its signal re-raised. */
function finish(r, p) {
  if (r.signal) {
    p.kill(p.pid, r.signal);
    // A signal this process ignores (SIGPIPE) leaves it running: report what a shell reports, 128 plus the number.
    p.exitCode = 128 + (os.constants.signals[r.signal] || 0);
    return;
  }
  p.exitCode = r.code === undefined ? 1 : r.code;
}

if (require.main === module) main().then((result) => finish(result, process));

module.exports = { main, helpText, cleanEnv, finish, installLine };

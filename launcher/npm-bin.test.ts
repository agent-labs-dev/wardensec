// biome-ignore lint/style/noRestrictedImports: execute the printed recovery command under a real shell.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";

// The npm carrier (launcher/npm/wardensec.cjs) runs the installer it carries and nothing else. Here it runs against
// stub installers under the real /bin/sh; tools/release/npm-pack.test.ts runs the packed bin.

interface Env {
  argv?: string[];
  platform?: string;
  sh?: string;
  execPath?: string;
  pkgDir?: string;
  tmp?: string;
  uid?: number;
  environ?: Record<string, string>;
  version?: string;
  installerSha256?: string;
  rootSha256?: string;
  out?: (s: string) => void;
  err?: (s: string) => void;
}
type Result = { code?: number; signal?: string };
const SRC = join(import.meta.dirname, "npm", "wardensec.cjs");
const { main, cleanEnv, finish } = createRequire(import.meta.url)(SRC) as {
  main: (env?: Env) => Promise<Result>;
  cleanEnv: (environ: Record<string, string>, execPath?: string) => Record<string, string>;
  finish: (r: Result, p: { pid: number; exitCode?: number; kill: (pid: number, sig: string) => void }) => void;
};

const sha = (s: string) => createHash("sha256").update(s).digest("hex");
let work: string;
let n = 0;

beforeAll(() => {
  work = makeTempDir("wardensec-bin-test-");
});
afterAll(() => rmSync(work, { recursive: true, force: true }));

/** A package directory holding the stub installer, and the environment that runs it with captured output. */
function setup(script: string, extra: Env = {}) {
  n += 1;
  const pkgDir = join(work, `pkg${n}`);
  const tmp = join(work, `tmp${n}`);
  mkdirSync(pkgDir);
  mkdirSync(tmp);
  writeFileSync(join(pkgDir, "install.sh"), script);
  const out: string[] = [];
  const err: string[] = [];
  const env: Env = {
    ...(process.env.WD_BASH32_SH === undefined ? {} : { sh: process.env.WD_BASH32_SH }),
    pkgDir,
    tmp,
    uid: process.getuid?.() ?? -1,
    version: "9.9.9",
    installerSha256: sha(script),
    rootSha256: "b".repeat(64),
    out: (s) => out.push(s),
    err: (s) => err.push(s),
    ...extra,
  };
  return { env, out, err, tmp };
}

describe("wardensec.cjs", () => {
  it("answers --help and --version with a usage example and the installer hash, and runs nothing", async () => {
    for (const flag of ["--help", "--version"]) {
      const s = setup("echo ran >&2\n", { argv: [flag] });
      expect(await main(s.env)).toEqual({ code: 0 });
      expect(s.out.join("")).toBe(
        [
          "Usage: npx wardensec --to=<release> --now",
          "Example: npx wardensec@9.9.9 --to=v9.9.9 --now",
          "",
          "Installs the warden command. Then run warden setup.",
          "  --to=<release>       Install this release.",
          "  --now                Install it before its 72-hour wait ends. Needs --to.",
          "  --root-sha256=<hex>  Pin the trust root from your setup instructions.",
          "",
          "wardensec 9.9.9 runs the Warden installer this package carries.",
          `install.sh sha256 ${sha("echo ran >&2\n")}; compare it with the installer lines of https://raw.githubusercontent.com/agent-labs-dev/warden-trust/main/hybrid/ROOTS.txt`,
          "",
        ].join("\n"),
      );
      expect(readdirSync(s.tmp)).toEqual([]);
    }
  });

  it("passes --help to the installer when it is not the only argument", async () => {
    const s = setup('printf "%s\\n" "$@" > "$OUT"\n');
    const marker = join(work, "help-args");
    process.env.OUT = marker;
    try {
      expect(await main({ ...s.env, argv: ["--help", "--now"] })).toEqual({ code: 0 });
    } finally {
      delete process.env.OUT;
    }
    expect(readFileSync(marker, "utf8")).toBe("--help\n--now\n");
  });

  it("refuses on win32 with recovery instructions, and runs nothing", async () => {
    const s = setup("exit 0\n", { platform: "win32" });
    expect(await main(s.env)).toEqual({ code: 1 });
    expect(s.err.join("")).toContain("Warden installs from a POSIX shell (macOS, Linux, or WSL on Windows).");
    expect(s.err.join("")).toContain("https://wardensec.ai/docs/verify-install");
    expect(s.err.join("")).toContain(`--to=v9.9.9 --root-sha256=${"b".repeat(64)}`);
    expect(readdirSync(s.tmp)).toEqual([]);
  });

  it("refuses when /bin/sh is not executable", async () => {
    const s = setup("exit 0\n", { sh: join(work, "no-such-sh") });
    expect(await main(s.env)).toEqual({ code: 1 });
    expect(s.err.join("")).toContain("Warden installs from a POSIX shell (macOS, Linux, or WSL on Windows).");
    expect(s.err.join("")).toContain("https://wardensec.ai/docs/verify-install");
    expect(s.err.join("")).toContain(`--to=v9.9.9 --root-sha256=${"b".repeat(64)}`);
  });

  it("runs the printed recovery command only when the downloaded installer matches the package checksum", async () => {
    const good = 'printf "%s\\n" "$@" >"$MARKER"\n';
    const tampered = 'echo tampered >"$MARKER"\n';
    const s = setup(tampered, { installerSha256: sha(good) });
    expect(await main(s.env)).toEqual({ code: 1 });
    const prefix =
      "wardensec: the install.sh in this package does not match the sha256 it names; nothing ran. Reinstall the package or follow the checked install steps at https://wardensec.ai/docs/verify-install. To retry this release, run:";
    const [message] = s.err;
    expect(message).toContain(prefix);
    expect(message).not.toMatch(/\|\s*sh\b/);
    const command = message?.slice(prefix.length).trim() ?? "";

    const bin = join(s.tmp, "bin");
    const download = join(s.tmp, "download");
    const marker = join(s.tmp, "ran");
    mkdirSync(bin);
    writeFileSync(
      join(bin, "curl"),
      [
        "#!/bin/sh",
        'while [ "$#" -gt 0 ]; do',
        '  if [ "$1" = -o ]; then cp "$DOWNLOAD" "$2"; exit; fi',
        "  shift",
        "done",
        'cat "$DOWNLOAD"',
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    const recover = (bytes: string) => {
      writeFileSync(download, bytes);
      return spawnSync(process.env.WD_BASH32_SH ?? "/bin/sh", ["-c", command], {
        encoding: "utf8",
        cwd: s.tmp,
        env: { ...process.env, PATH: `${bin}:${process.env.PATH}`, TMPDIR: s.tmp, DOWNLOAD: download, MARKER: marker },
      });
    };

    const bad = recover(tampered);
    expect(bad.status, bad.stdout + bad.stderr).toBe(1);
    expect(bad.stdout).toContain("install.sh: FAILED");
    expect(existsSync(marker)).toBe(false);
    const ok = recover(good);
    expect(ok.status, ok.stdout + ok.stderr).toBe(0);
    expect(readFileSync(marker, "utf8")).toBe(`--to=v9.9.9\n--root-sha256=${s.env.rootSha256}\n`);
    expect(readdirSync(s.tmp).sort()).toEqual(["bin", "download", "ran"]);
  });

  it("refuses when install.sh is missing", async () => {
    const s = setup("exit 0\n");
    rmSync(join(s.env.pkgDir as string, "install.sh"));
    expect(await main(s.env)).toEqual({ code: 1 });
    expect(s.err.join("")).toContain("does not match the sha256 it names; nothing ran");
  });

  it("runs the installer from a private 0700 directory as a 0600 file, and removes both", async () => {
    const seen = join(work, "seen");
    const s = setup('d=$(dirname "$0"); ls -ldn "$d" "$0" > "$SEEN"; printf "%s\\n" "$0" >> "$SEEN"\n');
    process.env.SEEN = seen;
    try {
      expect(await main(s.env)).toEqual({ code: 0 });
    } finally {
      delete process.env.SEEN;
    }
    const lines = readFileSync(seen, "utf8").trim().split("\n");
    expect(lines[0]).toMatch(new RegExp(`^drwx------ \\d+ ${process.getuid?.() ?? 0} `));
    expect(lines[1]).toMatch(new RegExp(`^-rw------- \\d+ ${process.getuid?.() ?? 0} `));
    expect(lines[2]).toMatch(/\/wardensec-[A-Za-z0-9]+\/install\.sh$/);
    expect(readdirSync(s.tmp)).toEqual([]);
  });

  it("passes every argument verbatim: spaces, empty strings, and --", async () => {
    const seen = join(work, "args");
    const s = setup('for a in "$@"; do printf "[%s]\\n" "$a"; done > "$SEEN"\n');
    process.env.SEEN = seen;
    try {
      const argv = ["a", "b c", "", "--", "--now", "--root-sha256=ab", "-x", 'it\'s "q" $HOME *'];
      expect(await main({ ...s.env, argv })).toEqual({ code: 0 });
      expect(readFileSync(seen, "utf8")).toBe(`${argv.map((a) => `[${a}]`).join("\n")}\n`);
    } finally {
      delete process.env.SEEN;
    }
  });

  it("returns the installer's exit status, and cleans up after a non-zero one", async () => {
    for (const code of [0, 1, 3, 42]) {
      const s = setup(`exit ${code}\n`);
      expect(await main(s.env)).toEqual({ code });
      expect(readdirSync(s.tmp)).toEqual([]);
    }
  });

  it("reports the signal that ended the installer", async () => {
    const s = setup("kill -TERM $$\n");
    expect(await main(s.env)).toEqual({ signal: "SIGTERM" });
    expect(readdirSync(s.tmp)).toEqual([]);
  });

  it("cleans up the private directory and its signal handlers even when sh fails to start", async () => {
    const signals = ["SIGINT", "SIGTERM", "SIGHUP"] as const;
    const listeners = () => signals.map((signal) => process.listeners(signal));
    const before = listeners();
    await main(setup("exit 0\n").env);
    expect(listeners()).toEqual(before);
    const sh = join(work, "unavailable-shell");
    writeFileSync(sh, `#!${work}/absent\n`, { mode: 0o755 });
    const s = setup("exit 0\n", { sh });
    expect(await main(s.env)).toEqual({ code: 1 });
    expect(s.err.join("")).toContain("could not start sh");
    expect(readdirSync(s.tmp)).toEqual([]);
    expect(listeners()).toEqual(before);
  });

  it("makes no private directory when the temp location is not usable", async () => {
    const s = setup("exit 0\n", { tmp: join(work, "absent-dir") });
    expect(await main(s.env)).toEqual({ code: 1 });
    expect(s.err.join("")).toBe("wardensec: could not make a private temporary directory; nothing ran.\n");
    expect(existsSync(join(work, "absent-dir"))).toBe(false);
  });

  it("refuses a directory the current user does not own", async () => {
    const s = setup("exit 0\n", { uid: (process.getuid?.() ?? 0) + 1 });
    expect(await main(s.env)).toEqual({ code: 1 });
    expect(readdirSync(s.tmp)).toEqual([]);
  });

  it("runs the installer without the project's node_modules/.bin on PATH, so a planted ssh-keygen is not used", async () => {
    const s = setup(
      'command -v ssh-keygen > "$SEEN"; echo "$PATH" >> "$SEEN"; echo "[${npm_config_x-}${NODE_PATH-}]" >> "$SEEN"\n',
    );
    const seen = join(work, "planted");
    const bin = join(work, "repo", "node_modules", ".bin");
    mkdirSync(bin, { recursive: true });
    writeFileSync(join(bin, "ssh-keygen"), "#!/bin/sh\necho planted\n", { mode: 0o755 });
    const real = (process.env.PATH ?? "/usr/bin:/bin")
      .split(":")
      .filter((d) => !d.endsWith("/node_modules/.bin"))
      .join(":");
    const environ = {
      PATH: `${bin}:${join(work, "up", "node_modules", ".bin")}/:${real}`,
      SEEN: seen,
      npm_config_x: "1",
      NODE_PATH: "/evil",
    };
    expect(await main({ ...s.env, environ })).toEqual({ code: 0 });
    const [found, pathLine, vars] = readFileSync(seen, "utf8").trim().split("\n");
    expect(found).not.toContain("node_modules");
    expect(pathLine).toBe(real);
    expect(vars).toBe("[]");
  });

  it("keeps only the extra CA setting from Node and drops npm variables and project bins", () => {
    const out = cleanEnv({
      PATH: "/a/node_modules/.bin:/usr/bin:node_modules/.bin:/b/node_modules/.bin/:/not_node_modules/.bin2:/bin",
      HOME: "/h",
      npm_execpath: "x",
      NODE: "n",
      NODE_OPTIONS: "o",
      nOde_OpTions: "o",
      NPM_config_foo: "x",
      NODE_EXTRA_CA_CERTS: "/a/company ca.pem",
      node_extra_ca_certs: "/b/other.pem",
      Node_Extra_Ca_Certs_File: "x",
      INIT_CWD: "/c",
      LANG: "C",
    });
    expect(out).toEqual({
      PATH: "/usr/bin:/not_node_modules/.bin2:/bin",
      HOME: "/h",
      LANG: "C",
      NODE_EXTRA_CA_CERTS: "/a/company ca.pem",
      node_extra_ca_certs: "/b/other.pem",
    });
  });

  it("appends the invoking Node directory only when the cleaned PATH has no executable node", async () => {
    const first = join(work, "first");
    const last = join(work, "last");
    const bin = join(work, "app", "node_modules", ".bin");
    const runtime = join(work, "node runtime");
    for (const d of [first, last, bin, runtime]) mkdirSync(d, { recursive: true });
    const execPath = join(runtime, "node");
    writeFileSync(execPath, "#!/bin/sh\necho fallback\n", { mode: 0o755 });
    writeFileSync(join(bin, "node"), "#!/bin/sh\nexit 99\n", { mode: 0o755 });
    writeFileSync(join(first, "node"), "", { mode: 0o644 });
    const environ = { PATH: `${bin}:${first}:${last}`, SEEN: join(work, "node-path") };
    const s = setup('printf "%s\\n" "$PATH" > "$SEEN"; node >> "$SEEN"\n', { execPath, environ });
    expect(await main(s.env)).toEqual({ code: 0 });
    expect(readFileSync(environ.SEEN, "utf8")).toBe(`${first}:${last}:${runtime}\nfallback\n`);
    expect(cleanEnv(environ, join(bin, "node")).PATH).toBe(`${first}:${last}`);
    expect(cleanEnv(environ, "node").PATH).toBe(`${first}:${last}`);
    expect(cleanEnv({ PATH: bin }, execPath).PATH).toBe(runtime);
    writeFileSync(join(last, "node"), "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    expect(cleanEnv(environ, execPath).PATH).toBe(`${first}:${last}`);
  });

  it("exits 128 plus the signal number when the process survives re-raising an ignored signal", () => {
    const p: { pid: number; exitCode?: number; kill: (pid: number, sig: string) => void } = {
      pid: 7,
      kill: () => undefined,
    };
    finish({ signal: "SIGPIPE" }, p);
    expect(p.exitCode).toBe(141);
    finish({ signal: "SIGTERM" }, p);
    expect(p.exitCode).toBe(143);
    finish({ code: 3 }, p);
    expect(p.exitCode).toBe(3);
  });

  it("opens no connection: the source requires only the five local modules and calls no fetch", () => {
    const text = readFileSync(SRC, "utf8");
    const required = [...text.matchAll(/require\(\s*["']([^"']+)["']\s*\)/g)].map((m) => m[1]).sort();
    expect(required).toEqual(["node:child_process", "node:crypto", "node:fs", "node:os", "node:path"]);
    expect(text).not.toMatch(/\bimport\s*\(|\bfetch\s*\(|XMLHttpRequest|WebSocket|undici/);
    expect(text).not.toMatch(/require\(\s*["'](node:)?(http|https|http2|net|tls|dns|dgram)(\/[^"']*)?["']/);
    expect(statSync(SRC).isFile()).toBe(true);
  });
});

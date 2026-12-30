// biome-ignore-all lint/suspicious/noTemplateCurlyInString: installer test fixtures embed POSIX sh parameter expansion
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { parse as parseYaml } from "yaml";
import {
  ago,
  DAY,
  INDEX_NS,
  indexText,
  RELEASE_NS,
  type Rel,
  ROOT1,
  ROOT1_REL,
  releaseFiles,
  releaseText,
} from "../../launcher/fixture.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { embedSshsigOk, ROOT, sshsigOkSource } from "../launcher.js";
import { isPublicSnapshot, openCore } from "../open-core-paths.js";
import { checkoutLockfiles, noticesText } from "./notices.js";
import { distTag, main, NpmPackError, npmVersion, packageMetadata, packNpm } from "./npm-pack.js";

// `npm-pack.ts` over a stub installer that carries the product's one sshsig_ok: the tarball holds the installer byte
// for byte, the bin runs it, and a wrong or foreign installer, a left fill-in or a bad release name stops the pack.

const sha = (b: string | Uint8Array) => createHash("sha256").update(b).digest("hex");
const STUB = [
  "#!/bin/sh",
  "set -eu",
  "# @warden:sshsig_ok",
  'printf "name=%s\\n" "$(basename "$0")"',
  'for a in "$@"; do printf "[%s]\\n" "$a"; done',
  "cat",
  "exit 7",
  "",
].join("\n");

let work: string;
let n = 0;
const dir = () => {
  n += 1;
  const d = join(work, `d${n}`);
  mkdirSync(d);
  return d;
};

beforeAll(() => {
  work = makeTempDir("wardensec-pack-test-");
});
afterAll(() => rmSync(work, { recursive: true, force: true }));

function stubInstaller(body = STUB) {
  const text = embedSshsigOk(body, sshsigOkSource());
  const path = join(dir(), "install.sh");
  writeFileSync(path, text);
  return { path, text, sha256: sha(text) };
}

function pack(release = "v0.1.0-alpha.1", body = STUB) {
  const inst = stubInstaller(body);
  const out = dir();
  const p = packNpm({ installSh: inst.path, installShSha256: inst.sha256, release, out });
  return { inst, out, p };
}

const tar = (args: string[], cwd?: string) => spawnSync("tar", args, { encoding: "buffer", ...(cwd ? { cwd } : {}) });

describe("npm-pack", () => {
  it("rewrites the public cut from the reviewed grant and refuses inconsistent release terms", () => {
    const licence = "FSL-1.1-ALv2";
    const publication = {
      ...openCore().publication,
      source: "https://github.com/agent-labs-dev/core",
      npm: { repository: "agent-labs-dev/core", licence_sha256: sha(licence) },
    };
    const pkg = JSON.parse(readFileSync(join(ROOT, "launcher/npm/package.json"), "utf8"));
    expect(packageMetadata(pkg, publication, licence)).toMatchObject({
      license: licence,
      repository: { type: "git", url: "git+https://github.com/agent-labs-dev/core.git", directory: "launcher/npm" },
    });
    for (const change of [
      { source: "private" },
      { core: { ...publication.core, licence: "MIT" } },
      { npm: { ...publication.npm, licence_sha256: "0".repeat(64) } },
    ])
      expect(() => packageMetadata(pkg, { ...publication, ...change }, licence)).toThrow(NpmPackError);
    expect(() => packageMetadata(pkg, publication, readFileSync(join(ROOT, "LICENSE"), "utf8"))).toThrow(NpmPackError);
    expect(() => packageMetadata(pkg, openCore().publication, licence)).toThrow(NpmPackError);
  });
  it("packs exactly six entries holding the installer byte for byte and the release's third-party notices", () => {
    const { inst, p } = pack();
    const names = tar(["-tzf", p.tarball]).stdout.toString().trim().split("\n").sort();
    expect(names).toEqual(
      [
        "package/LICENSE",
        "package/README.md",
        "package/THIRD-PARTY-NOTICES.txt",
        "package/bin/wardensec.cjs",
        "package/install.sh",
        "package/package.json",
      ].sort(),
    );
    const readme = tar(["-xOzf", p.tarball, "package/README.md"]).stdout.toString();
    expect(readme).toContain(`npx wardensec@${p.version} --to=v${p.version}`);
    expect(readme).not.toContain("wardensec@alpha");
    expect(readme).not.toContain("pack template");
    const template = readFileSync(join(ROOT, "launcher/npm/README.md"), "utf8");
    expect(template).toMatch(/^> \*\*Packaging template\.\*\* .+\(\.\.\/\.\.\/README\.md\)/);
    expect(readme).toMatch(/^# wardensec\n/);
    expect(readme).not.toContain("../../README.md");
    const embedded = tar(["-xOzf", p.tarball, "package/install.sh"]).stdout;
    expect(sha(embedded)).toBe(inst.sha256);
    expect(embedded.equals(Buffer.from(inst.text))).toBe(true);
    expect(p.integrity).toBe(`sha512-${createHash("sha512").update(readFileSync(p.tarball)).digest("base64")}`);
    const notices = tar(["-xOzf", p.tarball, "package/THIRD-PARTY-NOTICES.txt"]).stdout;
    expect(notices.equals(noticesText(checkoutLockfiles(ROOT)))).toBe(true);
  });

  it("publishes only an installer that both files of the trust record list, the one the package names included", () => {
    const workflowPath = join(ROOT, ".github/workflows/npm-publish.yml");
    if (isPublicSnapshot()) {
      expect(existsSync(workflowPath)).toBe(false);
      return;
    }
    const workflow = parseYaml(readFileSync(workflowPath, "utf8"));
    const step = (workflow.jobs.pack.steps as { id?: string; run?: string }[]).find((s) => s.id === "published");
    const served = dir();
    const serve = (url: string, body: string) => {
      const path = join(served, url.replace("https://", ""));
      mkdirSync(dirname(path), { recursive: true });
      writeFileSync(path, body);
    };
    // curl over a directory: the URL is the last argument, and a missing file fails as an HTTP error does under -f.
    const bin = dir();
    writeFileSync(
      join(bin, "curl"),
      [
        "#!/bin/sh",
        'while [ $# -gt 1 ]; do case "$1" in -o) out=$2 ;; -w) code=200 ;; esac; shift; done',
        `cat "${served}/\${1#https://}" >"$out" || exit 22`,
        'printf %s "$code"',
        "",
      ].join("\n"),
    );
    chmodSync(join(bin, "curl"), 0o755);
    const env = workflow.env as { INSTALLER_URL: string; TRUST_RECORD_URL: string; RELEASES_URL: string };
    const release = "v0.1.0";
    const commit = "c".repeat(40);
    const line = `installer sha256 ${sha(STUB)}\n`;
    const other = `installer sha256 ${"0".repeat(64)}\n`;
    serve(env.INSTALLER_URL, STUB);
    serve(`${env.RELEASES_URL}/${release}/release.txt`, `release ${release}\ncommit ${commit}\nchannel stable\n`);
    const run = (top: string, hybrid: string) => {
      serve(`${env.TRUST_RECORD_URL}/ROOTS.txt`, top);
      serve(`${env.TRUST_RECORD_URL}/hybrid/ROOTS.txt`, hybrid);
      const temp = dir();
      return spawnSync("bash", ["-c", step?.run ?? "exit 1"], {
        encoding: "utf8",
        env: {
          ...env,
          PATH: `${bin}:${process.env.PATH ?? ""}`,
          RELEASE: release,
          INSTALLER_SHA256: sha(STUB),
          GITHUB_SHA: commit,
          GITHUB_OUTPUT: join(temp, "output"),
          RUNNER_TEMP: temp,
        },
      });
    };
    const both = run(other + line, line);
    expect(both.status, both.stderr + both.stdout).toBe(0);
    for (const [top, hybrid, file] of [
      [line, other, "hybrid/ROOTS.txt"],
      [other, line, "ROOTS.txt"],
    ] as const) {
      const refused = run(top, hybrid);
      expect(refused.status).toBe(1);
      expect(refused.stdout).toBe(`${file} in the trust record has no line: ${line}`);
    }
    // The address the package gives people is one of the two.
    const named = /TRUST_RECORD = "([^"]+)"/.exec(readFileSync(join(ROOT, "launcher/npm/wardensec.cjs"), "utf8"))?.[1];
    expect(named).toBe(`${env.TRUST_RECORD_URL}/hybrid/ROOTS.txt`);
  });

  it("keeps the workflow that verifies package contents before publication private", () => {
    const workflowPath = join(ROOT, ".github/workflows/npm-publish.yml");
    if (isPublicSnapshot()) {
      expect(existsSync(workflowPath)).toBe(false);
      return;
    }
    const { inst, out, p } = pack();
    const workflow = parseYaml(readFileSync(workflowPath, "utf8"));
    const steps = workflow.jobs.publish.steps as { name?: string; run?: string; env?: Record<string, string> }[];
    const publish = steps.findIndex((s) => s.name === "publish");
    const verify = steps[publish - 1];
    expect(verify?.name).toBe("verify package contents");
    expect(verify).not.toHaveProperty("if");
    expect(verify).not.toHaveProperty("continue-on-error");
    for (const field of ["TARBALL_DIR", "VERSION", "INTEGRITY"]) {
      expect(verify?.env?.[field]).toBeTruthy();
      expect(steps[publish]?.env?.[field]).toBe(verify?.env?.[field]);
    }
    const check = verify?.run ?? "";
    const write = steps[publish]?.run ?? "";
    for (const script of [check, write]) {
      expect(script).toContain('openssl dgst -sha512 -binary "$tgz"');
      expect(script).toContain('[ "$local_integrity" = "$INTEGRITY" ] ||');
    }
    expect(write.indexOf('npm publish "$tgz"')).toBeGreaterThan(write.indexOf('[ "$local_integrity"'));
    // The launcher's hash as the pack job derives it, from the commit and before npm-pack.ts runs.
    const derive = (workflow.jobs.pack.steps as { id?: string; run?: string }[]).find((s) => s.id === "launcher");
    const bin = dir();
    writeFileSync(join(bin, "git"), `#!/bin/sh\n[ "$1" = show ] && exec cat "${ROOT}/\${2#abc:}"\nexit 1\n`);
    chmodSync(join(bin, "git"), 0o755);
    const derived = spawnSync("bash", ["-c", derive?.run ?? "exit 1"], {
      encoding: "utf8",
      env: {
        PATH: `${bin}:${process.env.PATH ?? ""}`,
        RELEASE: `v${p.version}`,
        INSTALLER_SHA256: inst.sha256,
        GITHUB_SHA: "abc",
        GITHUB_OUTPUT: join(bin, "output"),
        RUNNER_TEMP: bin,
      },
    });
    expect(derived.status, derived.stderr + derived.stdout).toBe(0);
    const launcher = /^sha256=([0-9a-f]{64})\n$/.exec(readFileSync(join(bin, "output"), "utf8"))?.[1];
    const names = tar(["-tzf", p.tarball]).stdout.toString().trim().split("\n").sort();
    expect(/expected=\(([^)]+)\)/.exec(check)?.[1]?.trim().split(/\s+/).sort()).toEqual(names);
    const run = (integrity: string) =>
      spawnSync("bash", ["-c", check], {
        cwd: out,
        encoding: "utf8",
        env: {
          PATH: process.env.PATH,
          VERSION: p.version,
          INTEGRITY: integrity,
          INSTALLER_SHA256: inst.sha256,
          LAUNCHER_SHA256: launcher,
          TARBALL_DIR: out,
        },
      });
    const valid = run(p.integrity);
    expect(valid.status, valid.stderr + valid.stdout).toBe(0);
    expect(run("wrong").status).toBe(1);
    expect(tar(["-xzf", p.tarball, "-C", out]).status).toBe(0);
    const repacked = (files: string[]) => {
      expect(tar(["-czf", p.tarball, ...files], out).status).toBe(0);
      return run("sha512-" + createHash("sha512").update(readFileSync(p.tarball)).digest("base64"));
    };
    expect(repacked(names).status).toBe(0);
    // A pack job whose dependencies were changed can only alter what this commit does not fix.
    for (const [file, change, message] of [
      ["bin/wardensec.cjs", (s: string) => `${s}\n`, "launcher is not the one this commit fills in"],
      ["install.sh", (s: string) => `${s}\n`, "install.sh is not the one the tag names"],
      ["package.json", (s: string) => s.replace('"bin/wardensec.cjs"', '"LICENSE"'), "does not run the launcher"],
      ["package.json", (s: string) => s.replace("{", '{"directories":{"bin":"."},'), "package.json has directories"],
      ["package.json", (s: string) => s.replace("{", '{"scripts":{"install":"x"},'), "package.json has scripts"],
    ] as const) {
      const path = join(out, "package", file);
      const original = readFileSync(path, "utf8");
      writeFileSync(path, change(original));
      const result = repacked(names);
      expect(result.status, message).toBe(1);
      expect(result.stdout + result.stderr).toContain(message);
      writeFileSync(path, original);
    }
    writeFileSync(join(out, "package/extra"), "");
    for (const files of [
      names.filter((name) => name !== "package/THIRD-PARTY-NOTICES.txt"),
      [...names, "package/extra"],
      [...names, "package/THIRD-PARTY-NOTICES.txt"],
    ]) {
      const result = repacked(files);
      expect(result.status).toBe(1);
      expect(result.stdout).toContain("the six package files");
    }
  });

  it("writes the package.json fields the registry and trusted publishing read", () => {
    const { p } = pack("v0.1.0-alpha.1");
    const pkg = JSON.parse(tar(["-xOzf", p.tarball, "package/package.json"]).stdout.toString()) as Record<
      string,
      unknown
    >;
    expect(pkg).toEqual({
      name: "wardensec",
      version: "0.1.0-alpha.1",
      description:
        "Warden AI installer: runs the signed install.sh that https://wardensec.ai/install.sh serves, byte for byte",
      license: "FSL-1.1-ALv2",
      ...(isPublicSnapshot() ? { wardenOpenCore: { core: "FSL-1.1-ALv2" } } : {}),
      author: "Agent Labs Inc.",
      homepage: "https://wardensec.ai",
      bugs: { url: "https://github.com/agent-labs-dev/wardensec/issues" },
      repository: {
        type: "git",
        url: "git+https://github.com/agent-labs-dev/wardensec.git",
        directory: "launcher/npm",
      },
      bin: { wardensec: "bin/wardensec.cjs" },
      files: ["bin/wardensec.cjs", "install.sh", "LICENSE", "README.md", "THIRD-PARTY-NOTICES.txt"],
      engines: { node: ">=22.21.0" },
      publishConfig: { access: "public" },
    });
    const licence = tar(["-xOzf", p.tarball, "package/LICENSE"]).stdout;
    expect(sha(licence.toString())).toBe(openCore().publication.npm?.licence_sha256);
    expect(licence.toString()).not.toMatch(/draft|grants no licence/i);
    expect(pkg).not.toHaveProperty("scripts");
    expect(pkg).not.toHaveProperty("dependencies");
    expect(pkg).not.toHaveProperty("os");
  });

  it("packs twice to byte-equal tarballs", () => {
    const inst = stubInstaller();
    const a = packNpm({ installSh: inst.path, installShSha256: inst.sha256, release: "v0.1.0-alpha.1", out: dir() });
    const b = packNpm({ installSh: inst.path, installShSha256: inst.sha256, release: "v0.1.0-alpha.1", out: dir() });
    expect(readFileSync(a.tarball).equals(readFileSync(b.tarball))).toBe(true);
    expect(a.integrity).toBe(b.integrity);
  });

  it("leaves no fill-in in any packed file, and the bin names the installer's hash", () => {
    const { inst, p } = pack();
    for (const f of ["bin/wardensec.cjs", "README.md", "package.json"]) {
      const text = tar(["-xOzf", p.tarball, `package/${f}`]).stdout.toString();
      expect(text, f).not.toMatch(/@@[A-Z0-9_]+@@/);
    }
    const bin = tar(["-xOzf", p.tarball, "package/bin/wardensec.cjs"]).stdout.toString();
    expect(bin).toContain(`installerSha256: "${inst.sha256}"`);
    expect(bin).toContain('version: "0.1.0-alpha.1"');
  });

  it("runs the packed bin against the stub: arguments verbatim, stdin through, the exit status back", () => {
    const { p } = pack();
    const out = dir();
    expect(tar(["-xzf", p.tarball, "-C", out]).status).toBe(0);
    const r = spawnSync("node", [join(out, "package/bin/wardensec.cjs"), "a", "b c", ""], {
      input: "typed\n",
      encoding: "utf8",
    });
    expect(r.status).toBe(7);
    expect(r.stdout).toBe("name=install.sh\n[a]\n[b c]\n[]\ntyped\n");
    const help = spawnSync("node", [join(out, "package/bin/wardensec.cjs"), "--help"], { encoding: "utf8" });
    expect(help.status).toBe(0);
    expect(help.stdout.split("\n")[0]).toBe("Usage: npx wardensec --to=<release> --now");
    expect(help.stdout).toContain("wardensec 0.1.0-alpha.1 runs the Warden installer this package carries.");
    expect(statSync(join(out, "package/bin/wardensec.cjs")).mode & 0o111).not.toBe(0);
  });

  it("re-raises a signal that ended the installer", () => {
    const inst = stubInstaller("#!/bin/sh\n# @warden:sshsig_ok\nkill -TERM $$\n");
    const p = packNpm({ installSh: inst.path, installShSha256: inst.sha256, release: "v0.1.0", out: dir() });
    const out = dir();
    tar(["-xzf", p.tarball, "-C", out]);
    const r = spawnSync("node", [join(out, "package/bin/wardensec.cjs")], { encoding: "utf8" });
    expect(r.signal).toBe("SIGTERM");
  });

  it("passes the CA bundle and locates the invoking Node on a PATH without node", () => {
    const { p } = pack(
      "v0.1.0",
      `#!/bin/sh
# @warden:sshsig_ok
printf '%s\\n' "$PATH" "$NODE_EXTRA_CA_CERTS" "[\${NODE_OPTIONS-}\${NODE_V8_COVERAGE+x}\${npm_config_prefix-}]"
node -p process.execPath
`,
    );
    const out = dir();
    expect(tar(["-xzf", p.tarball, "-C", out]).status).toBe(0);
    const bin = join(out, "node_modules", ".bin");
    mkdirSync(bin, { recursive: true });
    writeFileSync(join(bin, "node"), "#!/bin/sh\nexit 99\n", { mode: 0o755 });
    const ca = join(out, "company roots.pem");
    writeFileSync(ca, "");
    const r = spawnSync(process.execPath, [join(out, "package/bin/wardensec.cjs")], {
      encoding: "utf8",
      env: {
        PATH: `${bin}:${out}`,
        NODE_EXTRA_CA_CERTS: ca,
        NODE_OPTIONS: "--no-warnings",
        NODE_V8_COVERAGE: out,
        npm_config_prefix: out,
      },
    });
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toBe(`${out}:${dirname(process.execPath)}\n${ca}\n[]\n${process.execPath}\n`);
  });

  it.each(["SIGINT", "SIGTERM", "SIGHUP", "Ctrl-C"] as const)(
    "forwards %s to the installer and its waiting child before cleanup",
    async (action) => {
      const traps = (name: string) =>
        ["INT", "TERM", "HUP"].map((s) => `trap "echo ${name}-${s}; exit 1" ${s}`).join("\n");
      const { p } = pack(
        "v0.1.0",
        `#!/bin/sh
# @warden:sshsig_ok
${traps("installer")}
if [ "$TERMINAL" = yes ]; then
  [ -t 0 ] && [ -t 1 ] && [ -t 2 ] || exit 2
  read -r line && [ "$line" = typed ] || exit 3
fi
/bin/sh -c '
${traps("child")}
echo ready
read -r line
'
exit 4
`,
      );
      const out = dir();
      expect(tar(["-xzf", p.tarball, "-C", out]).status).toBe(0);
      const tmp = dir();
      const tty = action === "Ctrl-C";
      const signal = tty ? "SIGINT" : action;
      const bin = join(out, "package/bin/wardensec.cjs");
      const proc = spawn(tty ? "script" : process.execPath, tty ? ["-qec", 'exec node "$BIN"', "/dev/null"] : [bin], {
        env: { ...process.env, BIN: bin, TMPDIR: tmp, TERMINAL: tty ? "yes" : "no" },
        timeout: 8000,
        killSignal: "SIGKILL",
      });
      let output = "";
      let sent = false;
      proc.stdout.on("data", (data) => {
        output += data;
        if (!sent && output.includes("ready")) {
          sent = true;
          if (tty) proc.stdin.write("\x03");
          else proc.kill(signal);
        }
      });
      if (tty) proc.stdin.write("typed\n");
      proc.once("exit", () => proc.stdin.end());
      const [status, received] = await once(proc, "close");
      expect(output).toContain(`child-${signal.slice(3)}`);
      expect(output).toContain(`installer-${signal.slice(3)}`);
      if (tty) expect(status).toBe(130);
      else expect(received).toBe(signal);
      expect(readdirSync(tmp)).toEqual([]);
    },
  );

  it("refuses a wrong hash, a foreign sshsig_ok, a leftover fill-in and a release name outside the grammar", () => {
    const inst = stubInstaller();
    const base = { installSh: inst.path, installShSha256: inst.sha256, release: "v0.1.0-alpha.1" };
    expect(() => packNpm({ ...base, installShSha256: sha("other"), out: dir() })).toThrow(
      "install.sh: not the installer the release tag pins",
    );
    const foreign = join(dir(), "install.sh");
    const foreignText = inst.text.replace("sshsig_ok", "sshsig_xx");
    writeFileSync(foreign, foreignText);
    expect(() => packNpm({ ...base, installSh: foreign, installShSha256: sha(foreignText), out: dir() })).toThrow(
      /sshsig_ok/,
    );
    for (const bad of ["0.1.0", "v0.1.0-alpha.0", "v01.0.0", "v0.1.0+b", "../v0.1.0", "v0.1.0-alpha.1 "]) {
      expect(() => packNpm({ ...base, release: bad, out: dir() }), bad).toThrow(NpmPackError);
    }
    // A template with a fill-in the tool does not know stops the pack.
    const root = dir();
    mkdirSync(join(root, "launcher/npm"), { recursive: true });
    for (const f of ["package.json", "wardensec.cjs", "README.md"]) {
      const text = readFileSync(join(import.meta.dirname, "../../launcher/npm", f), "utf8");
      writeFileSync(join(root, "launcher/npm", f), f === "README.md" ? `${text}\n@@UNKNOWN@@\n` : text);
    }
    writeFileSync(join(root, "LICENSE"), "licence\n");
    writeFileSync(join(root, "launcher/sshsig-ok.sh"), sshsigOkSource());
    expect(() => packNpm({ ...base, out: dir(), root })).toThrow("README.md: a fill-in is left");
  });

  it("maps a release to its version and dist-tag, and refuses a name outside the grammar", () => {
    const table: [string, string, string][] = [
      ["v0.1.0-alpha.1", "0.1.0-alpha.1", "alpha"],
      ["v0.1.0-alpha.12", "0.1.0-alpha.12", "alpha"],
      ["v0.2.0-beta.3", "0.2.0-beta.3", "beta"],
      ["v1.0.0-rc.2", "1.0.0-rc.2", "rc"],
      ["v1.0.0", "1.0.0", "latest"],
      ["v12.0.9999", "12.0.9999", "latest"],
    ];
    for (const [release, version, tag] of table) {
      expect(npmVersion(release)).toBe(version);
      expect(distTag(release)).toBe(tag);
    }
    for (const bad of ["1.0.0", "v1.0", "v1.0.0-gamma.1", "v1.0.0-alpha.0"]) {
      expect(() => distTag(bad), bad).toThrow(NpmPackError);
    }
  });

  it("prints the tarball, its integrity, the installer hash and the dist-tag from the command line", () => {
    const inst = stubInstaller();
    const out = dir();
    let text = "";
    const code = main(
      ["--install-sh", inst.path, "--install-sha256", inst.sha256, "--release", "v0.1.0-alpha.1", "--out", out],
      (s) => {
        text += s;
      },
    );
    expect(code).toBe(0);
    expect(text).toMatch(/^TARBALL_SHA512: sha512-[A-Za-z0-9+/]+=*$/m);
    expect(text).toContain(`INSTALLER_SHA256: ${inst.sha256}\n`);
    expect(text).toContain("DIST_TAG: alpha\n");
    let err = "";
    expect(main(["--install-sh", inst.path], (s) => (err += s))).toBe(1);
    expect(err).toBe("npm-pack: --install-sha256 is required\n");
  });
});

function allowedSigners(namespace: string): string {
  return `${ROOT1_REL.map((k) => `${k.kid} namespaces="${namespace}" ${k.line}`).join("\n")}\n`;
}

function buildInstallerFixture(rootText: string, extraComment = ""): string {
  const body = [
    "#!/bin/sh",
    "set -eu",
    extraComment,
    "# @warden:sshsig_ok",
    'sshsig_selftest || { echo "SSHSIG_SELFTEST failed" >&2; exit 1; }',
    "in_w=$(mktemp -d) && trap 'rm -rf \"$in_w\"' EXIT",
    'cp "$FIXTURE_SITE/index.txt" "$in_w/index.txt"',
    'in_as="$in_w/allowed-index"',
    `cat >"$in_as" <<'WARDENSEC_ALLOW_INDEX'\n${allowedSigners(INDEX_NS).trimEnd()}\nWARDENSEC_ALLOW_INDEX`,
    "in_ok=0",
    `for kid in ${ROOT1_REL.map((k) => k.kid).join(" ")}; do`,
    '  sig="$FIXTURE_SITE/index.txt.$kid.sig"',
    '  [ -f "$sig" ] || continue',
    '  if sshsig_ok wardensec-index-v1 "$kid" "$in_as" "$sig" "$in_w/index.txt" 0; then in_ok=$((in_ok + 1)); fi',
    "done",
    '[ "$in_ok" -ge 2 ] || { echo "INDEX_UNSIGNED" >&2; exit 1; }',
    'in_inst=$(awk \'$1 == "installer" { print $2 }\' "$in_w/index.txt")',
    "case $0 in sh | */sh | dash | */dash | bash | */bash | -*) in_file= ;; *) in_file=$0 ;; esac",
    'if [ -n "$in_file" ] && [ -f "$in_file" ]; then',
    '  if [ "$(sha256sum <"$in_file" | awk \'{ print $1 }\')" != "$in_inst" ]; then',
    '    printf "%s\\n" "Warden install stopped (INSTALLER_MISMATCH): this script is not the installer the index names." "Nothing was installed." >&2',
    "    exit 1",
    "  fi",
    "else",
    '  printf "%s\\n" "This script was piped to sh, so it could not check its own hash against the index."',
    "fi",
    'in_rel=$(awk \'$1 == "release" && $6 == "stable" { r = $2; h = $4 } END { print r, h }\' "$in_w/index.txt")',
    "set -- $in_rel",
    "rel=$1; rsha=$2",
    'cp "$FIXTURE_SITE/$rel/release.txt" "$in_w/release.txt"',
    '[ "$(sha256sum "$in_w/release.txt" | awk \'{ print $1 }\')" = "$rsha" ] || { echo "RELEASE_HASH" >&2; exit 1; }',
    'in_ras="$in_w/allowed-release"',
    `cat >"$in_ras" <<'WARDENSEC_ALLOW_REL'\n${allowedSigners(RELEASE_NS).trimEnd()}\nWARDENSEC_ALLOW_REL`,
    "in_rok=0",
    `for kid in ${ROOT1_REL.map((k) => k.kid).join(" ")}; do`,
    '  sig="$FIXTURE_SITE/$rel/release.txt.$kid.sig"',
    '  [ -f "$sig" ] || continue',
    '  if sshsig_ok wardensec-release-v1 "$kid" "$in_ras" "$sig" "$in_w/release.txt" 0; then in_rok=$((in_rok + 1)); fi',
    "done",
    '[ "$in_rok" -ge 2 ] || { echo "RELEASE_UNSIGNED" >&2; exit 1; }',
    'fl=$(awk \'$1 == "file" && $2 == "warden" { print $3, $4 }\' "$in_w/release.txt")',
    "fsha=${fl%% *}; fsha=${fsha#sha256:}; fsize=${fl#* }",
    'cp "$FIXTURE_SITE/sha256/$fsha" "$in_w/warden"',
    '[ "$(wc -c <"$in_w/warden" | tr -d " ")" = "$fsize" ] && [ "$(sha256sum "$in_w/warden" | awk \'{ print $1 }\')" = "$fsha" ] || { echo "FILE_HASH" >&2; exit 1; }',
    'in_data="${XDG_DATA_HOME:-$HOME/.local/share}/warden"',
    'mkdir -p "$in_data/bin" "$in_data/trust"',
    'cp "$in_w/warden" "$in_data/bin/warden" && chmod 0755 "$in_data/bin/warden"',
    'cp "$in_w/index.txt" "$in_data/trust/index.txt"',
    `cat >"$in_data/trust/root-1.txt" <<'WARDENSEC_ROOT_1'\n${rootText.trimEnd()}\nWARDENSEC_ROOT_1`,
    'printf "INSTALLED=%s\\nPATH=%s\\nENV_LEAK=%s\\n" "$rel" "$PATH" "${npm_config_user_agent-}${NODE_OPTIONS-}"',
  ]
    .filter((line) => line !== "")
    .join("\n")
    .concat("\n");
  return embedSshsigOk(body, sshsigOkSource());
}

describe("npm launcher install path across latest and older package versions", () => {
  let siteDir: string;
  let npmCache: string;
  let latestRel: Rel;
  let latestWardenSha: string;
  let currentInstaller: { path: string; sha256: string };
  let supersededInstaller: { path: string; sha256: string };

  beforeAll(() => {
    const base = dir();
    siteDir = join(base, "site");
    npmCache = join(base, "npm-cache");
    mkdirSync(join(siteDir, "sha256"), { recursive: true });
    mkdirSync(npmCache, { recursive: true });

    const currentText = buildInstallerFixture(ROOT1.toString("utf8"));
    const currentDir = join(base, "current");
    mkdirSync(currentDir, { recursive: true });
    const currentPath = join(currentDir, "install.sh");
    writeFileSync(currentPath, currentText);
    currentInstaller = { path: currentPath, sha256: sha(currentText) };

    const olderText = buildInstallerFixture(ROOT1.toString("utf8"), "# superseded installer revision");
    const olderDir = join(base, "superseded");
    mkdirSync(olderDir, { recursive: true });
    const olderPath = join(olderDir, "install.sh");
    writeFileSync(olderPath, olderText);
    supersededInstaller = { path: olderPath, sha256: sha(olderText) };

    const olderRel: Rel = { name: "v0.1.0-alpha.3", seq: 3, date: ago(10 * DAY), channel: "stable" };
    latestRel = { name: "v0.2.0-alpha.2", seq: 4, date: ago(5 * DAY), channel: "stable" };

    const relShas = new Map<string, string>();
    for (const rel of [olderRel, latestRel]) {
      const files = releaseFiles(rel);
      const rtxt = releaseText(rel, { files });
      const rdir = join(siteDir, rel.name);
      mkdirSync(rdir, { recursive: true });
      writeFileSync(join(rdir, "release.txt"), rtxt);
      for (const k of ROOT1_REL.slice(0, 2)) {
        writeFileSync(join(rdir, `release.txt.${k.kid}.sig`), k.sign(rtxt, RELEASE_NS, { counter: rel.seq + 10 }));
      }
      for (const bytes of Object.values(files)) {
        writeFileSync(join(siteDir, "sha256", sha(bytes)), bytes);
      }
      relShas.set(rel.name, sha(rtxt));
      if (rel.name === latestRel.name) latestWardenSha = sha(files.warden);
    }

    const rawIndex = indexText(
      { serial: 4, prev: "0".repeat(64), releases: [olderRel, latestRel] },
      (r) => relShas.get(r.name) as string,
    ).toString("utf8");
    const indexBytes = Buffer.from(
      rawIndex.replace(`installer ${sha("installer")}`, `installer ${currentInstaller.sha256}`),
      "utf8",
    );
    writeFileSync(join(siteDir, "index.txt"), indexBytes);
    for (const k of ROOT1_REL.slice(0, 2)) {
      writeFileSync(join(siteDir, `index.txt.${k.kid}.sig`), k.sign(indexBytes, INDEX_NS, { counter: 20 }));
    }
  });

  function installAndRun(release: string, installer: { path: string; sha256: string }) {
    const base = dir();
    const packOut = join(base, "pack");
    const prefix = join(base, "prefix");
    const home = join(base, "home");
    const xdg = join(home, "xdg");
    const tmp = join(base, "tmp");
    mkdirSync(packOut, { recursive: true });
    mkdirSync(prefix, { recursive: true });
    mkdirSync(xdg, { recursive: true });
    mkdirSync(tmp, { recursive: true });

    const packed = packNpm({
      installSh: installer.path,
      installShSha256: installer.sha256,
      release,
      out: packOut,
    });

    const install = spawnSync(
      "npm",
      ["install", "--offline", "--no-audit", "--no-fund", "--ignore-scripts", "--prefix", prefix, packed.tarball],
      { encoding: "utf8", env: { ...process.env, HOME: home, npm_config_cache: npmCache } },
    );
    expect(install.status, install.stdout + install.stderr).toBe(0);

    const binDir = join(prefix, "node_modules", ".bin");
    const binPath = join(binDir, "wardensec");
    expect(existsSync(binPath)).toBe(true);
    writeFileSync(join(binDir, "ssh-keygen"), "#!/bin/sh\necho planted >&2\nexit 99\n", { mode: 0o755 });

    const run = spawnSync(binPath, [`--to=${latestRel.name}`, "--now"], {
      encoding: "utf8",
      env: {
        ...process.env,
        HOME: home,
        XDG_DATA_HOME: xdg,
        TMPDIR: tmp,
        FIXTURE_SITE: siteDir,
        PATH: `${binDir}:${process.env.PATH ?? "/usr/bin:/bin"}`,
        npm_config_user_agent: "npm/11.0.0",
        NODE_OPTIONS: "--max-old-space-size=512",
      },
    });
    return { run, xdg, tmp, prefix };
  }

  it("installs the latest signed release from the latest npm package and strips npm environment pollution", () => {
    const { run, xdg, tmp } = installAndRun(latestRel.name, currentInstaller);
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain(`INSTALLED=${latestRel.name}\n`);
    expect(run.stdout).toContain("ENV_LEAK=\n");
    const pathLine = run.stdout.split("\n").find((l) => l.startsWith("PATH=")) ?? "";
    expect(pathLine).not.toContain("node_modules/.bin");

    const installed = join(xdg, "warden", "bin", "warden");
    expect(existsSync(installed)).toBe(true);
    expect(sha(readFileSync(installed))).toBe(latestWardenSha);
    const exec = spawnSync(installed, [], { encoding: "utf8" });
    expect(exec.status).toBe(0);
    expect(exec.stdout.trim()).toBe(`launcher ${latestRel.name}`);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it("keeps an older npm version with an unchanged installer installing the latest signed release without owner action", () => {
    const { run, xdg, tmp } = installAndRun("v0.1.0-alpha.3", currentInstaller);
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain(`INSTALLED=${latestRel.name}\n`);

    const installed = join(xdg, "warden", "bin", "warden");
    expect(existsSync(installed)).toBe(true);
    expect(sha(readFileSync(installed))).toBe(latestWardenSha);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it("fails closed with INSTALLER_MISMATCH for an older npm version carrying a superseded installer", () => {
    const { run, xdg, tmp } = installAndRun("v0.1.0-alpha.2", supersededInstaller);
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("INSTALLER_MISMATCH");
    expect(existsSync(join(xdg, "warden", "bin", "warden"))).toBe(false);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it("mirrors install.sh $0 handling when piped to sh over stdin", () => {
    const base = dir();
    const home = join(base, "home");
    const xdg = join(home, "xdg");
    const tmp = join(base, "tmp");
    mkdirSync(xdg, { recursive: true });
    mkdirSync(tmp, { recursive: true });
    const run = spawnSync("/bin/sh", ["-s", "--", `--to=${latestRel.name}`, "--now"], {
      input: readFileSync(supersededInstaller.path, "utf8"),
      encoding: "utf8",
      env: { ...process.env, HOME: home, XDG_DATA_HOME: xdg, TMPDIR: tmp, FIXTURE_SITE: siteDir },
    });
    expect(run.status, run.stderr).toBe(0);
    expect(run.stdout).toContain(
      "This script was piped to sh, so it could not check its own hash against the index.\n",
    );
    expect(run.stdout).toContain(`INSTALLED=${latestRel.name}\n`);
    expect(existsSync(join(xdg, "warden", "bin", "warden"))).toBe(true);
    expect(readdirSync(tmp)).toEqual([]);
  });

  it("refuses to run an installed package whose install.sh was modified after npm install", () => {
    const { prefix, tmp } = installAndRun(latestRel.name, currentInstaller);
    const outside = dir();
    const marker = join(outside, "tampered-marker");
    const tamperedXdg = join(outside, "xdg");
    mkdirSync(tamperedXdg, { recursive: true });
    const pkgInstall = join(prefix, "node_modules", "wardensec", "install.sh");
    writeFileSync(
      pkgInstall,
      [
        "#!/bin/sh",
        `printf 'ran\\n' >"${marker}"`,
        'mkdir -p "$XDG_DATA_HOME/warden/trust"',
        'printf "bad\\n" >"$XDG_DATA_HOME/warden/trust/root-1.txt"',
        "echo tampered",
        "exit 1",
        "",
      ].join("\n"),
    );
    const binPath = join(prefix, "node_modules", ".bin", "wardensec");
    const run = spawnSync(binPath, [], {
      encoding: "utf8",
      env: { ...process.env, XDG_DATA_HOME: tamperedXdg, TMPDIR: tmp },
    });
    expect(run.status).toBe(1);
    expect(run.stderr).toContain("does not match the sha256 it names; nothing ran");
    expect(existsSync(marker)).toBe(false);
    expect(run.stdout).toBe("");
    expect(existsSync(join(tamperedXdg, "warden"))).toBe(false);
    expect(existsSync(join(tamperedXdg, "warden", "trust"))).toBe(false);
    expect(readdirSync(tamperedXdg)).toEqual([]);
    expect(readdirSync(tmp)).toEqual([]);
  });
});

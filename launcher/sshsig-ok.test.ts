// biome-ignore lint/style/noRestrictedImports: test only. The shell verifier is exercised by running it under the real dash, bash --posix and ssh-keygen the test stage installs
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { join, relative } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { testKey } from "../src/release/__fixtures__/sshsig/keys.js";
import { signer } from "../src/release/__fixtures__/sshsig/sign.js";
import {
  armour,
  ED25519,
  encodeSshsig,
  keyId,
  parsePublicKeyLine,
  publicKeyBlob,
  SK_ED25519,
  signatureBlob,
  signedData,
  skSignedData,
} from "../src/release/sshsig.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import {
  embedSshsigOk,
  extractSshsigOk,
  SSHSIG_OK_MARKER,
  SSHSIG_OK_PATH,
  sshsigOkSha256,
  sshsigOkSource,
} from "../tools/launcher.js";
import { isAllowedTrackedSymlink } from "../tools/tracked-symlinks.js";

import { SHELLS as fixtureShells, type Shell } from "./fixture.js";

// Each case spawns real shells and ssh-keygen; a loaded CI runner must not turn that into a flaky timeout.
vi.setConfig({ testTimeout: 60_000 });

const ROOT = join(import.meta.dirname, "..");
const SRC = join(ROOT, SSHSIG_OK_PATH);
const FIX = join(ROOT, "src", "release", "__fixtures__", "sshsig");
const NS = "wardensec-release-v1";
const APP = "ssh:wardensec-release";
const MESSAGE = readFileSync(join(FIX, "message.txt"));
const SK_LINE = readFileSync(join(FIX, "sk.pub"), "utf8").trim();
const ED_LINE = readFileSync(join(FIX, "ed25519.pub"), "utf8").trim();
const SK_KID = kidOf(SK_LINE);
const ED_KID = kidOf(ED_LINE);

const SHELLS: Shell[] = fixtureShells.map(({ name, argv }) => ({ name, argv: [...argv, "-c"] }));
type Decoder = "-d" | "-D";
const DECODERS: Decoder[] = ["-d", "-D"];

let dir: string;
let shimD: string;
let shimNoDecoder: string;
let shimNoKeygen: string;

function kidOf(line: string): string {
  const k = parsePublicKeyLine(line);
  if (!k.ok) throw new Error(k.code);
  return keyId(k.key.raw);
}

function realTool(name: string): string {
  const r = spawnSync("sh", ["-c", `command -v ${name}`], { encoding: "utf8" });
  const p = r.stdout.trim();
  if (r.status !== 0 || p === "") throw new Error(`${name} is not on PATH`);
  return p;
}

function shim(name: string, files: Record<string, string>): string {
  const d = join(dir, name);
  mkdirSync(d);
  for (const [file, body] of Object.entries(files)) {
    writeFileSync(join(d, file), body);
    chmodSync(join(d, file), 0o755);
  }
  return d;
}

/** Runs `script` with the one source loaded, under `shell`, with `decoder` forced through a PATH shim when "-D". */
function run(
  shell: Shell,
  script: string,
  opts: { decoder?: Decoder; path?: string; args?: string[]; source?: boolean; tmp?: string } = {},
): { status: number | null; stdout: string; stderr: string } {
  const prefix = opts.source === false ? "" : `. '${SRC}'\n`;
  const extra = opts.path ?? (opts.decoder === "-D" ? shimD : undefined);
  const env = {
    ...process.env,
    PATH: extra ? `${extra}:${process.env.PATH}` : process.env.PATH,
    LC_ALL: "C",
    ...(opts.tmp ? { TMPDIR: opts.tmp } : {}),
  };
  const [cmd, ...pre] = shell.argv;
  const r = spawnSync(cmd as string, [...pre, prefix + script, "wd-test", ...(opts.args ?? [])], {
    env,
    cwd: dir,
    encoding: "utf8",
    timeout: 60_000,
  });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

function allowed(name: string, lines: { kid: string; line: string; ns?: string }[]): string {
  const p = join(dir, name);
  writeFileSync(p, lines.map((l) => `${l.kid} namespaces="${l.ns ?? NS}" ${l.line}\n`).join(""));
  return p;
}

function file(name: string, body: string | Buffer): string {
  const p = join(dir, name);
  writeFileSync(p, body);
  return p;
}

/** One verdict line: "ok <counter>" or "no <status> <code>". */
function verdictScript(ns: string, kid: string, a: string, sig: string, msg: string, min?: string): string {
  const m = min === undefined ? "" : ` '${min}'`;
  return `if sshsig_ok '${ns}' '${kid}' '${a}' '${sig}' '${msg}'${m}; then echo "ok $SSHSIG_COUNTER"; else r=$?; echo "no $r $SSHSIG_REFUSED"; fi`;
}

function verdict(
  shell: Shell,
  decoder: Decoder,
  v: { ns?: string; kid: string; a: string; sig: string; msg?: string; min?: string },
): string {
  const r = run(shell, verdictScript(v.ns ?? NS, v.kid, v.a, v.sig, v.msg ?? join(FIX, "message.txt"), v.min), {
    decoder,
  });
  expect(r.stderr).toBe("");
  return r.stdout.trim();
}

/** An sk signature with any field forced, signed so that the cryptography is valid for what the blob says. */
function forged(o: {
  label?: string;
  message?: Buffer;
  namespace?: string;
  hash?: "sha512" | "sha256";
  reserved?: Buffer;
  version?: number;
  flags?: number;
  counter?: number;
  tailSig?: Buffer;
}): { sig: Buffer; line: string; kid: string } {
  const k = testKey(o.label ?? "sshsig-test");
  const keyBlob = publicKeyBlob(SK_ED25519, k.raw, APP);
  const ns = o.namespace ?? NS;
  const hash = o.hash ?? "sha512";
  const msg = o.message ?? MESSAGE;
  const data =
    hash === "sha512"
      ? signedData(msg, ns)
      : Buffer.concat([
          Buffer.from("SSHSIG"),
          str(ns),
          str(o.reserved ?? Buffer.alloc(0)),
          str("sha256"),
          str(createHash("sha256").update(msg).digest()),
        ]);
  const signed =
    o.reserved !== undefined && hash === "sha512"
      ? Buffer.concat([
          Buffer.from("SSHSIG"),
          str(ns),
          str(o.reserved),
          str("sha512"),
          str(createHash("sha512").update(msg).digest()),
        ])
      : data;
  const flags = o.flags ?? 0x05;
  const counter = o.counter ?? 9;
  let sigBlob = signatureBlob(SK_ED25519, k.signRaw(skSignedData(APP, flags, counter, signed)), flags, counter);
  if (o.tailSig) sigBlob = Buffer.concat([sigBlob, o.tailSig]);
  const blob = encodeSshsig({
    keyBlob,
    namespace: ns,
    sigBlob,
    hash,
    ...(o.reserved !== undefined ? { reserved: o.reserved } : {}),
    ...(o.version !== undefined ? { version: o.version } : {}),
  });
  return { sig: blob, line: `${SK_ED25519} ${keyBlob.toString("base64")}`, kid: keyId(k.raw) };
}

function str(s: string | Buffer): Buffer {
  const b = typeof s === "string" ? Buffer.from(s) : s;
  const len = Buffer.alloc(4);
  len.writeUInt32BE(b.length, 0);
  return Buffer.concat([len, b]);
}

/** What ssh-keygen alone says, with no flag reader: the H1 gap the shell verifier closes. */
function keygenAlone(a: string, kid: string, sig: string, ns = NS): number | null {
  return spawnSync("ssh-keygen", ["-Y", "verify", "-f", a, "-I", kid, "-n", ns, "-s", sig], { input: MESSAGE }).status;
}

beforeAll(() => {
  dir = makeTempDir("wd-sshsig-ok-");
  const b64 = realTool("base64");
  shimD = shim("shim-D", {
    base64: `#!/bin/sh\ncase "$1" in -d) exit 1 ;; -D) shift; exec '${b64}' -d "$@" ;; esac\nexec '${b64}' "$@"\n`,
  });
  shimNoDecoder = shim("shim-none", {
    base64: `#!/bin/sh\ncase "$1" in -d|-D) exit 1 ;; esac\nexec '${b64}' "$@"\n`,
  });
  shimNoKeygen = shim("shim-nokeygen", { "ssh-keygen": "#!/bin/sh\nexit 127\n" });
});

afterAll(() => {
  rmSync(dir, { recursive: true, force: true });
});

function scanSshsigOk(root: string): { hits: string[]; unexpectedSymlinks: string[] } {
  const hits: string[] = [];
  const unexpectedSymlinks: string[] = [];
  const walk = (d: string): void => {
    for (const e of readdirSync(d)) {
      if (e === "node_modules" || e === ".git" || e === "dist" || e === "setup-dist") continue;
      const p = join(d, e);
      const rel = relative(root, p).replaceAll("\\", "/");
      const st = lstatSync(p);
      if (st.isSymbolicLink()) {
        if (isAllowedTrackedSymlink(rel, readlinkSync(p))) continue;
        unexpectedSymlinks.push(rel);
        continue;
      }
      if (st.isDirectory()) walk(p);
      else if (/\.(sh|ts|js|mjs)$/.test(e) || !e.includes(".")) {
        if (st.size < 2_000_000 && /^\s*sshsig_ok\s*\(\)/m.test(readFileSync(p, "latin1"))) hits.push(rel);
      }
    }
  };
  walk(root);
  return { hits, unexpectedSymlinks };
}

describe("the one source", () => {
  it("is launcher/sshsig-ok.sh, and nothing else in the repository defines sshsig_ok", () => {
    expect(SSHSIG_OK_PATH).toBe("launcher/sshsig-ok.sh");
    const { hits, unexpectedSymlinks } = scanSshsigOk(ROOT);
    expect(unexpectedSymlinks).toEqual([]);
    expect(hits).toEqual([SSHSIG_OK_PATH]);
  });

  it("skips only the allowlisted symlink and fails on any other symlink", () => {
    const fixture = makeTempDir("wd-sshsig-links-");
    try {
      mkdirSync(join(fixture, "launcher"), { recursive: true });
      mkdirSync(join(fixture, ".claude/skills/warden-install"), { recursive: true });
      mkdirSync(join(fixture, ".agents"), { recursive: true });
      writeFileSync(join(fixture, SSHSIG_OK_PATH), "sshsig_ok() { :; }\n");
      writeFileSync(join(fixture, ".claude/skills/warden-install/SKILL.md"), "# skill\n");
      symlinkSync("../.claude/skills", join(fixture, ".agents/skills"));
      expect(scanSshsigOk(fixture)).toEqual({ hits: [SSHSIG_OK_PATH], unexpectedSymlinks: [] });

      writeFileSync(join(fixture, "hidden.txt"), "sshsig_ok() { :; }\n");
      symlinkSync("../hidden.txt", join(fixture, "launcher/decoy.sh"));
      expect(scanSshsigOk(fixture).unexpectedSymlinks).toEqual(["launcher/decoy.sh"]);

      rmSync(join(fixture, "launcher/decoy.sh"));
      rmSync(join(fixture, ".agents/skills"));
      symlinkSync("../hidden.txt", join(fixture, ".agents/skills"));
      expect(scanSshsigOk(fixture).unexpectedSymlinks).toEqual([".agents/skills"]);
    } finally {
      rmSync(fixture, { recursive: true, force: true });
    }
  });

  it("carries the four self-test vectors byte for byte from the committed fixtures, over one sk key", () => {
    const src = sshsigOkSource();
    expect(src).toContain(`${SK_KID} namespaces="${NS}" ${SK_LINE}`);
    for (const f of ["05", "01", "04", "00"]) {
      expect(src).toContain(readFileSync(join(FIX, `sk-flags-${f}.sig`), "utf8"));
    }
    expect(src).toContain(`printf '%s\\n' '${MESSAGE.toString("utf8").trimEnd()}'`);
    expect(MESSAGE.toString("utf8")).toBe(`${MESSAGE.toString("utf8").trimEnd()}\n`);
  });

  it("is plain ASCII with LF endings and no shebang, so embedding it changes nothing around it", () => {
    const src = sshsigOkSource();
    expect(/[^\n\x20-\x7e]/.test(src)).toBe(false);
    expect(src.startsWith("#!")).toBe(false);
    expect(src.endsWith("\n")).toBe(true);
    expect(sshsigOkSha256(src)).toBe(createHash("sha256").update(src).digest("hex"));
  });

  it("keeps design section references out of public SSHSIG comments", () => {
    const comments = sshsigOkSource()
      .split("\n")
      .filter((line) => line.startsWith("#"))
      .join("\n");
    expect(comments).not.toMatch(/\bdistribution\s+\d|\b\d+\.\d+ (?:step\s+|L)\d/);
  });
});

describe("signature self-test", () => {
  for (const shell of SHELLS) {
    for (const decoder of DECODERS) {
      it(`passes under ${shell.name} with base64 ${decoder}, and leaves no directory behind`, () => {
        const tmp = join(dir, `tmp-${shell.name}-${decoder === "-D" ? "upper" : "lower"}`);
        mkdirSync(tmp);
        const r = run(shell, "set -eu\nsshsig_selftest && echo PASS", { decoder, tmp });
        expect([r.status, r.stdout.trim(), r.stderr]).toEqual([0, "PASS", ""]);
        expect(readdirSync(tmp)).toEqual([]);
      });
    }
  }

  it("fails, with the design's sentence, when ssh-keygen is missing", () => {
    for (const shell of SHELLS) {
      const r = run(shell, "set -eu\nif sshsig_require_selftest; then echo PASS; else echo FAIL; fi", {
        path: shimNoKeygen,
      });
      expect(r.stdout.trim()).toBe("FAIL");
      expect(r.stderr.trim()).toBe(
        "This machine's OpenSSH cannot verify security-key signatures the way Warden needs (8.2 or later is needed). Nothing was installed.",
      );
    }
  });

  it("fails when this machine's base64 decodes with neither -d nor -D", () => {
    for (const shell of SHELLS) {
      const r = run(shell, "if sshsig_selftest; then echo PASS; else echo FAIL; fi", { path: shimNoDecoder });
      expect([r.stdout.trim(), r.stderr]).toEqual(["FAIL", ""]);
    }
  });

  it("passes through sshsig_require_selftest silently on a good machine", () => {
    const r = run(SHELLS[0] as Shell, "set -eu\nsshsig_require_selftest\necho PASS");
    expect([r.status, r.stdout.trim(), r.stderr]).toEqual([0, "PASS", ""]);
  });
});

describe("verdicts on the committed vectors", () => {
  for (const shell of SHELLS) {
    for (const decoder of DECODERS) {
      it(`under ${shell.name} with base64 ${decoder}: only UP|UV with a counter above zero counts`, () => {
        const a = allowed(`a-${shell.name}-${decoder === "-D" ? "upper" : "lower"}`, [
          { kid: SK_KID, line: SK_LINE },
          { kid: ED_KID, line: ED_LINE },
        ]);
        const got = (f: string, kid = SK_KID): string => verdict(shell, decoder, { kid, a, sig: join(FIX, f) });
        expect(got("sk-flags-05.sig")).toBe("ok 7");
        expect(got("sk-flags-00.sig")).toBe("no 1 FLAGS");
        expect(got("sk-flags-01.sig")).toBe("no 1 FLAGS");
        expect(got("sk-flags-04.sig")).toBe("no 1 FLAGS");
        expect(got("sk-counter-0.sig")).toBe("no 1 COUNTER");
        // A software witness key has no flags and no counter; the reader is skipped for it.
        expect(got("ed25519.sig", ED_KID)).toBe("ok");
        // ssh-keygen alone accepts every one of them (H1).
        for (const f of ["sk-flags-00.sig", "sk-flags-01.sig", "sk-flags-04.sig", "sk-counter-0.sig"]) {
          expect([f, keygenAlone(a, SK_KID, join(FIX, f))]).toEqual([f, 0]);
        }
      });
    }
  }

  it("requires the counter above the stored one when one is given (an index)", () => {
    const a = allowed("a-min", [
      { kid: SK_KID, line: SK_LINE },
      { kid: ED_KID, line: ED_LINE },
    ]);
    const sig = join(FIX, "sk-flags-05.sig");
    for (const shell of SHELLS) {
      expect(verdict(shell, "-d", { kid: SK_KID, a, sig, min: "0" })).toBe("ok 7");
      expect(verdict(shell, "-d", { kid: SK_KID, a, sig, min: "6" })).toBe("ok 7");
      expect(verdict(shell, "-d", { kid: SK_KID, a, sig, min: "7" })).toBe("no 1 COUNTER_STALE");
      expect(verdict(shell, "-d", { kid: SK_KID, a, sig, min: "4294967295" })).toBe("no 1 COUNTER_STALE");
      // A stored counter that is not a plain decimal is the caller's error, never an octal surprise.
      for (const bad of ["07", "-1", "1e3", "", "4294967296", "x", "0x10", " 6"]) {
        expect([bad, verdict(shell, "-d", { kid: SK_KID, a, sig, min: bad })]).toEqual([bad, "no 2 ARGS"]);
      }
      // A witness key has no counter, so asking for one is the caller's error.
      expect(verdict(shell, "-d", { kid: ED_KID, a, sig: join(FIX, "ed25519.sig"), min: "1" })).toBe("no 2 ARGS");
    }
  });
});

describe("the class of the key that signed", () => {
  it("names a software key, the agent-held one included, and a security key, and nothing on a refusal", () => {
    const AGENT_LINE = readFileSync(join(FIX, "ed25519-agent.pub"), "utf8").trim();
    const AGENT_KID = kidOf(AGENT_LINE);
    const a = allowed("a-class", [
      { kid: SK_KID, line: SK_LINE },
      { kid: ED_KID, line: ED_LINE },
      { kid: AGENT_KID, line: AGENT_LINE },
    ]);
    const cls = (shell: Shell, kid: string, f: string) =>
      run(
        shell,
        `if sshsig_ok '${NS}' '${kid}' '${a}' '${join(FIX, f)}' '${join(FIX, "message.txt")}'; then echo "ok [$SSHSIG_CLASS]"; else echo "no [$SSHSIG_CLASS]"; fi`,
      ).stdout.trim();
    for (const shell of SHELLS) {
      expect(cls(shell, SK_KID, "sk-flags-05.sig")).toBe("ok [security_key]");
      expect(cls(shell, ED_KID, "ed25519.sig")).toBe("ok [software]");
      expect(cls(shell, AGENT_KID, "ed25519-agent.sig")).toBe("ok [software]");
      expect(cls(shell, SK_KID, "sk-flags-01.sig")).toBe("no []");
      expect(cls(shell, ED_KID, "sk-flags-05.sig")).toBe("no []");
    }
  });
});

describe("the key named, and only that key", () => {
  it("a signature file named for one key that holds another key's signature counts for nothing", () => {
    const other = signer("sshsig-other");
    const a = allowed("a-s4", [
      { kid: SK_KID, line: SK_LINE },
      { kid: other.kid, line: other.line },
    ]);
    const sig = file("s4.sig", other.sign(MESSAGE, NS, { counter: 3 }));
    expect(verdict(SHELLS[0] as Shell, "-d", { kid: other.kid, a, sig })).toBe("ok 3");
    expect(verdict(SHELLS[0] as Shell, "-d", { kid: SK_KID, a, sig })).toBe("no 1 KEY");
    // ssh-keygen alone refuses it too: the principal names one key and the signature carries another.
    expect(keygenAlone(a, SK_KID, sig)).not.toBe(0);
  });

  it("refuses as the caller's error a kid with no line, two lines, another namespace option or a bad shape", () => {
    const sig = join(FIX, "sk-flags-05.sig");
    const cases: [string, string, string][] = [
      ["none", SK_KID, allowed("a-none", [{ kid: ED_KID, line: ED_LINE }])],
      [
        "two",
        SK_KID,
        allowed("a-two", [
          { kid: SK_KID, line: SK_LINE },
          { kid: SK_KID, line: SK_LINE },
        ]),
      ],
      ["ns", SK_KID, allowed("a-ns", [{ kid: SK_KID, line: SK_LINE, ns: "wardensec-root-v1" }])],
      ["kid", "wdr-XYZ", allowed("a-kid", [{ kid: "wdr-XYZ", line: SK_LINE }])],
      ["type", SK_KID, file("a-type", `${SK_KID} namespaces="${NS}" ssh-rsa ${SK_LINE.split(" ")[1]}\n`)],
      ["mismatch", SK_KID, file("a-mm", `${SK_KID} namespaces="${NS}" ssh-ed25519 ${SK_LINE.split(" ")[1]}\n`)],
      ["missing", SK_KID, join(dir, "no-such-file")],
    ];
    for (const [name, kid, a] of cases) {
      expect([name, verdict(SHELLS[0] as Shell, "-d", { kid, a, sig })]).toEqual([name, "no 2 ARGS"]);
    }
    const a = allowed("a-good", [{ kid: SK_KID, line: SK_LINE }]);
    for (const ns of ["", "Warden", "a,b", 'x"y', "a b", "*"]) {
      expect([ns, verdict(SHELLS[0] as Shell, "-d", { ns, kid: SK_KID, a, sig })]).toEqual([ns, "no 2 ARGS"]);
    }
  });

  it("refuses the wrong namespace and a changed message", () => {
    const a = allowed("a-nsmsg", [
      { kid: SK_KID, line: SK_LINE, ns: "wardensec-root-v1" },
      { kid: ED_KID, line: ED_LINE },
    ]);
    const sig = join(FIX, "sk-flags-05.sig");
    expect(verdict(SHELLS[0] as Shell, "-d", { ns: "wardensec-root-v1", kid: SK_KID, a, sig })).toBe("no 1 STRUCTURE");
    const a2 = allowed("a-msg", [{ kid: SK_KID, line: SK_LINE }]);
    const msg = file("msg2", Buffer.concat([MESSAGE, Buffer.from("x")]));
    expect(verdict(SHELLS[0] as Shell, "-d", { kid: SK_KID, a: a2, sig, msg })).toBe("no 1 VERIFY");
  });
});

describe("what ssh-keygen accepts and the TypeScript verifier refuses, the shell refuses too", () => {
  const cases: { name: string; keygen?: "any"; make: () => { sig: Buffer | string; line: string; kid: string } }[] = [
    { name: "hash sha256", make: () => forged({ hash: "sha256" }) },
    {
      name: "armour 77 wide",
      make: () => {
        const f = forged({});
        return { ...f, sig: armour(f.sig, 77) };
      },
    },
    {
      name: "CRLF armour",
      // OpenSSH 10 reads CRLF armour; OpenSSH 9.2 (the test image) refuses it. Either way the shell must refuse.
      keygen: "any",
      make: () => {
        const f = forged({});
        return { ...f, sig: armour(f.sig).replace(/\n/g, "\r\n") };
      },
    },
    {
      name: "text after END",
      make: () => {
        const f = forged({});
        return { ...f, sig: `${armour(f.sig)}trailing\n` };
      },
    },
    {
      name: "NUL after END",
      make: () => {
        const f = forged({});
        return { ...f, sig: `${armour(f.sig).trimEnd()}\0junk\n` };
      },
    },
    {
      name: "blank body line",
      make: () => {
        const f = forged({});
        return { ...f, sig: armour(f.sig).replace("\n", "\n\n") };
      },
    },
  ];
  for (const c of cases) {
    it(c.name, () => {
      const f = c.make();
      const sig = file(`k-${c.name.replace(/\W/g, "_")}`, typeof f.sig === "string" ? f.sig : armour(f.sig));
      const a = allowed(`a-k-${c.name.replace(/\W/g, "_")}`, [{ kid: f.kid, line: f.line }]);
      if (c.keygen === "any") expect([0, 255]).toContain(keygenAlone(a, f.kid, sig));
      else expect(keygenAlone(a, f.kid, sig)).toBe(0);
      for (const shell of SHELLS) {
        expect(verdict(shell, "-d", { kid: f.kid, a, sig })).toMatch(/^no 1 (STRUCTURE|ARMOUR)$/);
      }
    });
  }

  it("a 76-wide armour, the widest allowed, still counts", () => {
    const f = forged({ counter: 12 });
    const sig = file("k-76", armour(f.sig, 76));
    const a = allowed("a-k-76", [{ kid: f.kid, line: f.line }]);
    expect(verdict(SHELLS[0] as Shell, "-D", { kid: f.kid, a, sig })).toBe("ok 12");
  });

  it("a non-empty reserved field, version 2, a trailing byte and an oversize file are refused", () => {
    const cases = [
      forged({ reserved: Buffer.from("x") }),
      forged({ version: 2 }),
      forged({ tailSig: Buffer.from([0]) }),
    ];
    for (const f of cases) {
      const sig = file("k-misc", armour(f.sig));
      const a = allowed("a-k-misc", [{ kid: f.kid, line: f.line }]);
      expect(verdict(SHELLS[0] as Shell, "-d", { kid: f.kid, a, sig })).toMatch(/^no 1 /);
    }
    const f = forged({});
    const a = allowed("a-k-big", [{ kid: f.kid, line: f.line }]);
    const big = file("k-big", armour(f.sig).padEnd(4097, "x"));
    expect(verdict(SHELLS[0] as Shell, "-d", { kid: f.kid, a, sig: big })).toBe("no 1 OVERSIZE");
    expect(verdict(SHELLS[0] as Shell, "-d", { kid: f.kid, a, sig: join(dir, "absent.sig") })).toBe("no 1 ARMOUR");
  });

  it("a non-canonical base64 tail is refused", () => {
    // A 22-character namespace leaves one byte in the last base64 quantum, so two characters of padding.
    const ns = "wardensec-release-v12";
    const f = forged({ namespace: ns });
    const text = armour(f.sig);
    const lines = text.split("\n");
    const last = lines[lines.length - 3] as string;
    // Set an unused low bit in the final base64 character before the padding.
    const body = last.replace(/=+$/, "");
    const pad = last.slice(body.length);
    expect(pad.length).toBeGreaterThan(0);
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const ch = body[body.length - 1] as string;
    const bumped = alphabet[alphabet.indexOf(ch) + 1] as string;
    lines[lines.length - 3] = body.slice(0, -1) + bumped + pad;
    const good = file("k-canon", text);
    const sig = file("k-noncanon", lines.join("\n"));
    const a = allowed("a-k-noncanon", [{ kid: f.kid, line: f.line, ns }]);
    expect(verdict(SHELLS[0] as Shell, "-d", { ns, kid: f.kid, a, sig: good })).toBe("ok 9");
    expect(verdict(SHELLS[0] as Shell, "-d", { ns, kid: f.kid, a, sig })).toBe("no 1 ARMOUR");
  });
});

describe("shell behavior", () => {
  it("runs under set -eu: a good verdict returns 0, and a refusal in a condition does not end the script", () => {
    const a = allowed("a-eu", [{ kid: SK_KID, line: SK_LINE }]);
    for (const shell of SHELLS) {
      const r = run(
        shell,
        [
          "set -eu",
          `sshsig_ok '${NS}' '${SK_KID}' '${a}' '${join(FIX, "sk-flags-05.sig")}' '${join(FIX, "message.txt")}'`,
          'echo "good $SSHSIG_COUNTER"',
          `sshsig_ok '${NS}' '${SK_KID}' '${a}' '${join(FIX, "sk-flags-00.sig")}' '${join(FIX, "message.txt")}' || echo "refused $SSHSIG_REFUSED"`,
          'echo "counter=[$SSHSIG_COUNTER]"',
        ].join("\n"),
      );
      expect([shell.name, r.status, r.stdout, r.stderr]).toEqual([
        shell.name,
        0,
        "good 7\nrefused FLAGS\ncounter=[]\n",
        "",
      ]);
    }
  });

  it("writes nothing to stdout or stderr on any path, so no input is ever echoed", () => {
    const a = allowed("a-quiet", [{ kid: SK_KID, line: SK_LINE }]);
    const evil = file("evil.sig", "-----BEGIN SSH SIGNATURE-----\n$(touch pwned)`id`\n-----END SSH SIGNATURE-----\n");
    for (const shell of SHELLS) {
      const r = run(
        shell,
        [
          ...["sk-flags-05.sig", "sk-flags-00.sig", "sk-counter-0.sig"].map(
            (f) => `sshsig_ok '${NS}' '${SK_KID}' '${a}' '${join(FIX, f)}' '${join(FIX, "message.txt")}' || :`,
          ),
          `sshsig_ok '${NS}' '${SK_KID}' '${a}' '${evil}' '${join(FIX, "message.txt")}' || :`,
          `sshsig_ok 'bad ns' '${SK_KID}' '${a}' '${evil}' '${join(FIX, "message.txt")}' || :`,
        ].join("\n"),
        { decoder: "-D" },
      );
      expect([r.status, r.stdout, r.stderr]).toEqual([0, "", ""]);
    }
    expect(readdirSync(dir).includes("pwned")).toBe(false);
  });

  it("a second call never inherits the first call's counter", () => {
    const a = allowed("a-reset", [{ kid: SK_KID, line: SK_LINE }]);
    const r = run(
      SHELLS[0] as Shell,
      [
        `sshsig_ok '${NS}' '${SK_KID}' '${a}' '${join(FIX, "sk-flags-05.sig")}' '${join(FIX, "message.txt")}'`,
        `sshsig_ok '${NS}' '${SK_KID}' '${a}' '${join(FIX, "sk-flags-01.sig")}' '${join(FIX, "message.txt")}' || echo "[$SSHSIG_COUNTER] $SSHSIG_REFUSED"`,
      ].join("\n"),
    );
    expect(r.stdout).toBe("[] FLAGS\n");
  });
});

describe("tools/launcher.ts embeds the one source", () => {
  const template = (body: string) => `#!/bin/sh\n# launcher head\n${body}\nmain() { :; }\n`;

  it("replaces the one marker line with the source, and the result runs the self-test under dash", () => {
    const out = embedSshsigOk(template(SSHSIG_OK_MARKER), sshsigOkSource());
    expect(out).not.toContain(`\n${SSHSIG_OK_MARKER}\n`);
    expect(out).toContain(sshsigOkSource());
    const p = file("embedded-script", `${out}sshsig_selftest && echo PASS\n`);
    for (const shell of SHELLS) {
      const r = run(shell, `. '${p}'`, { source: false });
      expect([shell.name, r.stdout.trim(), r.stderr]).toEqual([shell.name, "PASS", ""]);
    }
  });

  it("extract returns the embedded source and its hash, and refuses a block edited after embedding", () => {
    const src = sshsigOkSource();
    const out = embedSshsigOk(template(SSHSIG_OK_MARKER), src);
    expect(extractSshsigOk(out)).toEqual({ source: src, sha256: sshsigOkSha256(src) });
    expect(() => extractSshsigOk(out.replace("SSHSIG_REFUSED=FLAGS", "SSHSIG_REFUSED=FLAG"))).toThrow(
      /LAUNCHER_SSHSIG_OK_EDITED/,
    );
    expect(() => extractSshsigOk(template("# nothing"))).toThrow(/LAUNCHER_SSHSIG_OK_ABSENT/);
    expect(() => extractSshsigOk(out + out)).toThrow(/LAUNCHER_SSHSIG_OK_TWICE/);
  });

  it("refuses a template with no marker, two markers, or a marker that is not a whole line", () => {
    const src = sshsigOkSource();
    expect(() => embedSshsigOk(template("# none"), src)).toThrow(/LAUNCHER_MARKER_ABSENT/);
    expect(() => embedSshsigOk(template(`${SSHSIG_OK_MARKER}\n${SSHSIG_OK_MARKER}`), src)).toThrow(
      /LAUNCHER_MARKER_TWICE/,
    );
    expect(() => embedSshsigOk(template(`  ${SSHSIG_OK_MARKER}`), src)).toThrow(/LAUNCHER_MARKER_ABSENT/);
  });

  it("refuses a source that is not the committed one", () => {
    expect(() => embedSshsigOk(template(SSHSIG_OK_MARKER), `${sshsigOkSource()}# extra\n`)).toThrow(
      /LAUNCHER_SSHSIG_OK_SOURCE/,
    );
  });
});

describe("the TypeScript side agrees on the committed vectors (the differential test runs 500 more)", () => {
  it("ed25519 and sk keys from the fixtures carry the kids the self-test uses", () => {
    expect(SK_KID).toMatch(/^wdr-[0-9a-f]{16}$/);
    expect(ED_KID).toMatch(/^wdr-[0-9a-f]{16}$/);
    const ed = signer("x", ED25519);
    expect(ed.type).toBe(ED25519);
  });
});

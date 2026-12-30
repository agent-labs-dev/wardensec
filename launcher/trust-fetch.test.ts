// biome-ignore lint/style/noRestrictedImports: test only. The cases run real shells and launcher processes.
import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { canon } from "../src/authority/kernel/canon.js";
import type { Json } from "../src/authority/kernel/strictjson.js";
import { LAUNCHER_HELP, SETUP_SUBCOMMANDS } from "../src/cli/catalogue.js";
import { READ_COMMAND_SOURCES } from "../src/cli/words.js";
import { ExitCode } from "../src/model/exit.js";
import { rootText } from "../src/release/__fixtures__/roots.js";
import type { TestSigner } from "../src/release/__fixtures__/sshsig/sign.js";
import { ROOT_NAMESPACE } from "../src/release/root.js";
import { launcherTemplate } from "../tools/launcher.js";
import { launcherRunShell } from "../tools/setup-cmd.js";
import {
  ago,
  BASE,
  DAY,
  HOST_ARCH,
  INDEX_NS,
  type IndexSpec,
  imageIds,
  indexText,
  type Rel,
  ROOT1,
  ROOT1_REL,
  ROOT1_ROOT,
  ROOT2,
  ROOT2_REL,
  ROOT2_ROOT,
  releaseFiles,
  run,
  SHELLS,
  serveIndex,
  serveRoot2,
  sha,
  stubEngine,
  tar,
  tree,
  untar,
  type World,
  world,
} from "./fixture.js";
import {
  A02_DONE,
  ACT12,
  argvOf,
  awsLog,
  code,
  fresh,
  RC,
  ran,
  stateOf,
  storedSha,
  TOKEN,
  trustOf,
  V1,
  V2,
  worlds,
  YOUNG,
} from "./launcher-world.js";

// The launcher exercises trust and fetch under dash and bash --posix, with the real
// ssh-keygen, against a fixture site served by a stub curl that records every request. Every refusal leaves the
// stored trust exactly as it was.

// Every case spawns real shells and ssh-keygen, and afterAll removes every world they built; a loaded
// runner must turn neither into a timeout.
vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

const HISTORY_GENESIS: IndexSpec = { serial: 1, prev: "genesis", releases: [] };
let signedHistory: World | undefined;
function deepHistory(): World {
  if (signedHistory) return signedHistory;
  const w = world(HISTORY_GENESIS);
  worlds.push(w);
  for (const r of [V1, V2]) w.publish(r);
  let prev = sha(readFileSync(join(w.data, "trust", "index.txt")));
  for (let n = 2; n < 70; n++) {
    const log = indexText({ serial: n, prev, releases: [] }, (r) => sha(r.name));
    w.put(`log/${n}.txt`, log);
    w.sign(`log/${n}.txt`, log, w.relKeys, INDEX_NS, 10 + n);
    prev = sha(log);
  }
  serveIndex(w, { serial: 70, prev, releases: [V1, V2] }, { counter: 100 });
  signedHistory = w;
  return w;
}

// The served index's `prev` is the stored index's hash, and the stored index's bytes follow the run's clock. A tamper
// that writes a fixed digit into `prev` is therefore a no-op whenever the hash already holds that digit there: 1 run in
// 16, both shells at once, with the launcher rightly accepting the signed bytes it was served.
const HEX = "0123456789abcdef";
function prevDigitAt(index: Buffer, n: number): number {
  const p = index.indexOf("\nprev ");
  if (p < 0) throw new Error("no prev line");
  return p + "\nprev ".length + n;
}

/** INDEX with hex digit N of its `prev` replaced by the next hex digit: still well formed, never the signed bytes. */
function tamperPrev(index: Buffer, n: number): Buffer {
  const at = prevDigitAt(index, n);
  const d = HEX.indexOf(String.fromCharCode(index[at] ?? 0));
  if (d < 0) throw new Error(`no prev digit ${n}`);
  const out = Buffer.from(index);
  out[at] = HEX.charCodeAt((d + 1) % 16);
  return out;
}

/** A stored index (serial 5) whose hash holds DIGIT at hex position N: the next index's prev carries it there. */
function storedWithPrevDigit(n: number, digit: string): IndexSpec {
  for (let s = 0; s < 4096; s++) {
    const spec: IndexSpec = { serial: 5, prev: sha("4"), releases: [], issued: ago(10 * DAY + s * 1000) };
    if (sha(indexText(spec, () => ""))[n] === digit) return spec;
  }
  throw new Error(`no stored index with ${digit} at ${n}`);
}

it.skipIf(spawnSync("busybox", ["sh", "-c", ":"]).status !== 0)(
  "reads a stored withdrawal with BusyBox awk even without math support",
  () => {
    const w = world({ serial: 5, prev: sha("4"), releases: [V1], withdraw: [V1.seq] });
    worlds.push(w);
    const result = run(w, { name: "busybox sh", argv: ["busybox", "sh"] }, ["version", "--trust"]);
    expect(result.status, result.stderr).toBe(0);
    expect(result.stdout).toContain("index serial 5");
    expect(w.requests()).toEqual([]);
  },
);

it("pins the shipped launcher to the hybrid release origin", () => {
  expect(launcherTemplate().match(/^WD_BASE=.*$/gm)).toEqual(["WD_BASE=https://wardensec.ai/releases/v1"]);
});

for (const shell of SHELLS) {
  it(`preserves the session expiry recovery for each command phase under ${shell.name}`, () => {
    const { w } = fresh();
    writeFileSync(join(w.dir, "why"), "An error occurred (ExpiredToken) when calling AssumeRole\n");
    const launcher = readFileSync(new URL("./warden", import.meta.url), "utf8");
    const functionOf = (name: string) => {
      const start = launcher.indexOf(`\n${name}() {\n`);
      expect(start).toBeGreaterThanOrEqual(0);
      return launcher.slice(start, launcher.indexOf("\n}", start) + 2);
    };
    const original = readFileSync(new URL("./__fixtures__/session-refusal-main.sh", import.meta.url), "utf8");
    const current = functionOf("wd_session_refusal");
    const plan = sha("approved");
    const exercise = (refusal: string, command: string, approved: boolean, source: boolean) => {
      const script = [
        launcherRunShell(),
        functionOf("wd_die"),
        launcher.split("\n").find((line) => line.startsWith("wd_hex() ")),
        'wd_release_command() { printf "%s %s" warden "$1"; }',
        refusal,
        "wd_run=$1; wd_cmd=$2; wd_psha=$3; wd_approved_source=$4",
        'AWS_PROFILE=dev-admin; wd_pn="profile dev-admin"; wd_sso="aws sso login --profile=dev-admin"; wd_rel=v1.0.0',
        'wd_go_run="tmp.fixture:${5}"; wd_resume_opts=" --parameter CreateUnusedAccessAnalyzer=false"',
        'wd_session_refusal INSTALLER_ASSUME "AWS refused the installer role."',
      ].join("\n");
      const result = spawnSync(
        shell.argv[0] ?? "sh",
        [
          ...shell.argv.slice(1),
          "-c",
          script,
          "fixture",
          w.dir,
          command,
          approved ? plan : "",
          source ? "source" : "",
          approved ? "0" : "plan",
        ],
        { encoding: "utf8" },
      );
      return { status: result.status, stdout: result.stdout, stderr: result.stderr };
    };
    for (const approved of [false, true]) {
      expect(exercise(current, "upgrade", approved, true)).toEqual(exercise(original, "upgrade", approved, true));
    }
    expect(exercise(current, "setup", false, false)).toEqual(exercise(original, "setup", false, false));
    const resumed = exercise(current, "setup", true, true);
    expect(resumed.status).toBe(65);
    expect(resumed.stderr).toBe(
      `GO_SESSION_ENDED: The approved AWS session has ended. Sign in to AWS again, then resume.\nNext:\n  warden --profile=dev-admin setup go --plan-sha ${plan} --parameter CreateUnusedAccessAnalyzer=false\n`,
    );
  });
}

for (const shell of SHELLS) {
  describe(`launcher trust and fetch under ${shell.name}`, () => {
    it("reads the installed release from this machine", () => {
      const { w } = fresh();
      mkdirSync(join(w.data, "estate"), { recursive: true });
      writeFileSync(join(w.data, "estate", "installer-release"), `${V2.name}\n`);
      const version = run(w, shell, ["version"]);
      expect(version.status).toBe(0);
      expect(version.stdout.split("\n")[0]).toBe(`Installed release: ${V2.name}`);
      const releases = run(w, shell, ["releases"]);
      expect(releases.status).toBe(0);
      expect(releases.stdout.split("\n").filter((line) => line.endsWith("(installed)"))).toEqual([
        `  ${V2.name} seq ${V2.seq} stable ${V2.date} (installed)`,
      ]);
    });

    it("moves trust forward and lists releases in five lines or fewer", () => {
      const { w, next } = fresh();
      const r = run(w, shell, ["releases"]);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      expect(r.stdout).toMatch(/^index serial 6/);
      expect(r.stdout.trim().split("\n").length).toBeLessThanOrEqual(5);
      expect(r.stdout.trim().split(/\s+/).length).toBeLessThanOrEqual(30);
      expect(r.stdout).toContain("v1.1.0 seq 2 stable");
      expect(r.stdout).toContain("v1.2.0-rc.1 seq 3 candidate");
      expect(readFileSync(join(w.data, "trust", "index.txt"))).toEqual(next);
      const st = stateOf(w);
      expect(st).toMatch(/^root-serial 1\nindex-serial 6\n/);
      expect(st).toContain(`index-sha256 ${sha(next)}`);
      expect(st).toContain(`counter ${ROOT1_REL[0]?.kid} 11`);
      expect(st).toContain(`counter ${ROOT1_REL[1]?.kid} 11`);
      expect(st).toMatch(/first-seen 5 .*\nfirst-seen 6 \d{4}-/);
      expect(st).toContain("seen-seq 3");
    });

    it.each(["edge", "embers"])("keeps missing-argument %s to one diagnostic and a command", (verb) => {
      const { w } = fresh();
      const r = run(w, shell, [verb]);
      expect(r.status).toBe(64);
      expect(r.stderr.trimEnd()).toMatch(new RegExp(`^USAGE: [^\n]+\nNext:\n {2}warden help ${verb}$`));
      expect(r.stderr.trim().split(/\s+/).length).toBeLessThanOrEqual(23);
    });

    it("fetches only wardensec.ai/releases/v1 over HTTPS with the fixed flags, and no query", () => {
      const { w } = fresh();
      run(w, shell, ["setup"]);
      const reqs = w.requests();
      expect(reqs.length).toBeGreaterThan(0);
      for (const q of reqs) {
        // The publication receipt is the one fetch that keeps headers: small, ten seconds, the record's own GET.
        expect(q).toMatch(
          /^-q --proto =https --tlsv1\.2 --max-redirs 0 --connect-timeout 15 --speed-limit 1024 --speed-time 30 (--max-filesize 400000000 -fsS -A warden-launcher -w %\{http_code\} -o \S+ https:\/\/wardensec\.ai\/releases\/v1\/[a-z0-9./-]+|--max-filesize 65536 --max-time 10 -fsS -A warden-launcher -w %\{http_code\} -D \S+\/pub\.h -o \S+\/pub\.txt https:\/\/wardensec\.ai\/releases\/v1\/v[0-9a-z.-]+\/release\.txt)$/,
        );
        expect(q).not.toContain("?");
      }
      const paths = reqs.map((q) => q.slice(q.indexOf(BASE) + BASE.length)).filter((p) => !p.endsWith(".sig"));
      expect(paths).toEqual([
        "index.txt",
        // The index history behind it, back to a serial whose next does not name it (the fixture's stand-ins).
        "log/5.txt",
        "log/4.txt",
        // Publication receipt, independent release read and the release itself.
        "v1.1.0/release.txt",
        "v1.1.0/release.txt",
        "v1.1.0/release.txt",
        ...Object.entries(releaseFiles(V2))
          .filter(([n]) => n !== `image-linux-${process.arch === "arm64" ? "amd64" : "arm64"}.oci.tar`)
          .sort(([a], [b]) => (a < b ? -1 : 1))
          .map(([, b]) => `sha256/${sha(b)}`),
      ]);
    });

    it("refuses a tampered index, a single signature and a misnamed signature file, leaving the trust as it was", () => {
      for (const variant of ["tamper", "tamper-same-digit", "one", "misnamed", "stale-counter"] as const) {
        // tamper-same-digit pins the world that once served the signed index as the tampered one: prev digit 7 is "7".
        const { w, next } = fresh(variant === "tamper-same-digit" ? { stored: storedWithPrevDigit(7, "7") } : {});
        const [a, b] = ROOT1_REL;
        if (variant === "tamper-same-digit") {
          // The old tamper, writing "7" over that digit, serves the signed bytes here.
          const at = prevDigitAt(next, 7);
          expect(Buffer.concat([next.subarray(0, at), Buffer.from("7"), next.subarray(at + 1)]), variant).toEqual(next);
        }
        if (variant === "tamper" || variant === "tamper-same-digit") {
          const bad = tamperPrev(next, 7);
          // A tamper that leaves the signed bytes in place tests nothing.
          expect(bad.equals(next), variant).toBe(false);
          writeFileSync(join(w.site, "index.txt"), bad);
        }
        if (variant === "one") rmSync(join(w.site, `index.txt.${b?.kid}.sig`));
        if (variant === "misnamed") {
          // b's file holds a's signature: it counts for nothing, so only a counts.
          writeFileSync(join(w.site, `index.txt.${b?.kid}.sig`), readFileSync(join(w.site, `index.txt.${a?.kid}.sig`)));
        }
        if (variant === "stale-counter")
          serveIndex(
            w,
            { serial: 6, prev: sha(readFileSync(join(w.data, "trust", "index.txt"))), releases: [V1, V2, RC] },
            { counter: 10 },
          );
        const before = trustOf(w);
        const stBefore = stateOf(w);
        const r = run(w, shell, ["releases"]);
        // A refusal is its own stderr line, alone, with nothing listed: an exit code alone is not a refusal.
        expect(r.status, variant).toBe(1);
        expect(r.stdout, variant).toBe("");
        const detail =
          variant === "one"
            ? `Not enough valid signatures. Missing signatures for: ${b?.kid}`
            : `Signature for ${variant === "misnamed" ? b?.kid : a?.kid} does not verify.`;
        expect(r.stderr, variant).toContain(`INDEX_UNSIGNED: ${detail}`);
        expect(trustOf(w)).toEqual(before);
        expect(stateOf(w)).toBe(stBefore);
      }
    });

    it.each([
      ["future issue", 6, 1, ago(-DAY)],
      ["regressed issue", 6, 1, ago(20 * DAY)],
      ["older serial", 4, 1, ago(DAY)],
      ["same serial with other bytes", 5, 1, ago(DAY)],
      ["unauthenticated root", 6, 99, ago(DAY)],
    ] as const)("checks signatures first for %s in an unsigned index", (_label, serial, root, issued) => {
      const w = world();
      worlds.push(w);
      const before = trustOf(w);
      serveIndex(w, { serial, root, issued, prev: storedSha(w), releases: [] }, { keys: w.relKeys.slice(0, 1) });
      const r = run(w, shell, ["setup", "answers"]);
      expect(code(r)).toBe("INDEX_UNSIGNED");
      expect(r.stdout).toBe("");
      expect(ran(w)).toBe(false);
      expect(trustOf(w)).toEqual(before);
      expect(w.requests().some((request) => request.includes("/root/99.txt"))).toBe(false);
    });

    it.each(["absent", "unknown key", "wrong key under a trusted ID"] as const)(
      "names the observed signature evidence when it is %s",
      (kind) => {
        const w = world();
        worlds.push(w);
        const bytes = serveIndex(w, { serial: 6, prev: storedSha(w), issued: ago(-DAY), releases: [] }, { keys: [] });
        const signer = ROOT2_REL[0];
        const trusted = ROOT1_REL[0];
        if (!signer || !trusted) throw new Error("test signers missing");
        if (kind === "unknown key") w.sign("index.txt", bytes, [signer], INDEX_NS);
        if (kind === "wrong key under a trusted ID")
          w.put(`index.txt.${trusted.kid}.sig`, signer.sign(bytes, INDEX_NS));
        const before = trustOf(w);
        const result = run(w, shell, ["releases"]);
        const detail =
          kind === "wrong key under a trusted ID"
            ? `Signature for ${trusted.kid} does not verify.`
            : "No signature from a trusted release key was found.";
        expect(result.stderr).toBe(
          `INDEX_UNSIGNED: ${detail}\nNext:\n  Repeat this command once from another network. If it stops again, do not install this release. Send the code above to security@wardensec.ai.\n`,
        );
        expect(result.stdout).toBe("");
        expect(result.status).toBe(1);
        expect(trustOf(w)).toEqual(before);
      },
    );

    it("authenticates a threshold-one index with a trusted signature alongside an unknown one", () => {
      const trusted = ROOT1_REL[0];
      const unknown = ROOT2_REL[0];
      if (!trusted || !unknown) throw new Error("test signers missing");
      const w = world(undefined, {
        root: rootText({ serial: 1, root: ROOT1_ROOT, release: [trusted], witnesses: [], thresholds: [2, 1, 0] }),
        relKeys: [trusted],
      });
      worlds.push(w);
      serveIndex(w, { serial: 6, prev: storedSha(w), releases: [] }, { keys: [unknown, trusted] });
      const result = run(w, shell, ["releases"]);
      expect(result.status, result.stderr).toBe(0);
      expect(stateOf(w)).toContain("index-serial 6");
    });

    it("ignores signatures distrusted by the newest verified root before reading the index", () => {
      const w = world();
      worlds.push(w);
      const nextRoot = rootText({
        serial: 2,
        root: ROOT2_ROOT,
        release: ROOT2_REL,
        witnesses: [],
        thresholds: [2, 2, 0],
        distrust: ROOT1_REL.map((key) => key.kid),
      });
      w.put("root/2.txt", nextRoot);
      w.sign("root/2.txt", nextRoot, [...ROOT1_ROOT, ...ROOT2_ROOT], ROOT_NAMESPACE);
      serveIndex(w, { serial: 6, root: 2, prev: storedSha(w), releases: [] }, { keys: ROOT2_REL.slice(0, 2) });
      const move = run(w, shell, ["releases"]);
      expect(move.status, move.stderr).toBe(0);
      expect(stateOf(w)).toMatch(/^root-serial 2\n/);

      const before = trustOf(w);
      const untrusted = Buffer.from("not a signed index\n");
      w.put("index.txt", untrusted);
      w.sign("index.txt", untrusted, ROOT1_REL, INDEX_NS, 12);
      const result = run(w, shell, ["releases"]);
      expect(code(result)).toBe("INDEX_UNSIGNED");
      expect(result.stdout).toBe("");
      expect(trustOf(w)).toEqual(before);
    });

    it.each(["empty successor", "successor without the previous root's signatures"])(
      "reports an unsigned index first with an %s",
      (fault) => {
        const w = world();
        worlds.push(w);
        const before = trustOf(w);
        if (fault === "empty successor") w.put("root/2.txt", Buffer.alloc(0));
        else serveRoot2(w, { prev: [] });
        serveIndex(w, { serial: 6, prev: storedSha(w), releases: [], issued: ago(-DAY) }, { keys: [] });
        const result = run(w, shell, ["releases"]);
        expect(code(result)).toBe("INDEX_UNSIGNED");
        expect(result.stdout).toBe("");
        expect(trustOf(w)).toEqual(before);
      },
    );

    it.each([
      ["reversed", "withdraw 1\nwithdraw 2", "withdraw 2\nwithdraw 1"],
      ["duplicate", "withdraw 1\nwithdraw 2", "withdraw 1\nwithdraw 1"],
      ["unknown", "withdraw 2", "withdraw 3"],
      ["padded", "withdraw 2", "withdraw 02"],
      ["name", "withdraw 2", "withdraw v1.1.0"],
      ["extra field", "withdraw 2", "withdraw 2 now"],
      ["before revoke", "revoke v1.0.0 cve\nwithdraw 1", "withdraw 1\nrevoke v1.0.0 cve"],
      ["after minimum", "withdraw 2\nminimum 1", "minimum 1\nwithdraw 2"],
    ])("authenticates before refusing a malformed withdrawal (%s)", (_kind, from, to) => {
      const { w, next } = fresh({ publish: [V1, V2], next: { revoke: [V1.name], withdraw: [1, 2], minimum: 1 } });
      const before = trustOf(w);
      const bad = Buffer.from(next.toString().replace(from, to));
      expect(bad).not.toEqual(next);
      w.put("index.txt", bad);
      expect(code(run(w, shell, ["setup"]))).toBe("INDEX_UNSIGNED");
      w.sign("index.txt", bad, w.relKeys, INDEX_NS);
      expect(code(run(w, shell, ["setup"]))).toBe("INDEX_GRAMMAR");
      expect(trustOf(w)).toEqual(before);
      expect(existsSync(join(w.dir, "engine", "runs"))).toBe(false);
      w.put("index.txt", next);
      w.sign("index.txt", next, w.relKeys, INDEX_NS);
      expect(run(w, shell, ["releases"]).status).toBe(0);
    });

    it("rejects an invalid intermediate index before advancing trust", () => {
      const { w, stored } = fresh();
      const middle = indexText({ serial: 6, prev: sha(stored), releases: [], expires: ago(-83 * DAY) }, () => "");
      w.put("log/6.txt", middle);
      serveIndex(w, { serial: 7, prev: sha(middle), releases: [V2] });
      const before = trustOf(w);
      expect(code(run(w, shell, ["setup"]))).toBe("INDEX_HISTORY_FORKED");
      expect(trustOf(w)).toEqual(before);
      expect(existsSync(join(w.dir, "engine", "runs"))).toBe(false);
    });

    it("keeps the size rejection for a signed oversized index", () => {
      const w = world();
      worlds.push(w);
      const before = trustOf(w);
      const tooLong = Buffer.from(`wardensec-index 1\n${"x".repeat(65_536)}\nend\n`);
      w.put("index.txt", tooLong);
      w.sign("index.txt", tooLong, w.relKeys, INDEX_NS);
      expect(code(run(w, shell, ["releases"]))).toBe("INDEX_GRAMMAR");
      expect(trustOf(w)).toEqual(before);
    });

    it("never prints what it fetched when it refuses", () => {
      const { w } = fresh();
      const malformed = Buffer.from("wardensec-index 1\nserial $(touch pwned)\nend\n");
      w.put("index.txt", malformed);
      w.sign("index.txt", malformed, w.relKeys, INDEX_NS);
      const r = run(w, shell, ["releases"]);
      expect(code(r)).toBe("INDEX_GRAMMAR");
      expect(r.stderr + r.stdout).not.toContain("touch");
    });

    it("fetches every serial of a history gap and records when each was first seen", () => {
      const w = world();
      worlds.push(w);
      for (const r of [V1, V2]) w.publish(r);
      const stored = readFileSync(join(w.data, "trust", "index.txt"));
      const l6 = indexText({ serial: 6, prev: sha(stored), releases: [V1] }, (r) => w.relSha.get(r.name) ?? "");
      const l7 = indexText({ serial: 7, prev: sha(l6), releases: [V1, V2] }, (r) => w.relSha.get(r.name) ?? "");
      w.put("log/6.txt", l6);
      w.put("log/7.txt", l7);
      const next = serveIndex(w, { serial: 8, prev: sha(l7), releases: [V1, V2] });
      const r = run(w, shell, ["releases"]);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      expect(w.requests().some((q) => q.endsWith("/releases/v1/log/6.txt"))).toBe(true);
      expect(w.requests().some((q) => q.endsWith("/releases/v1/log/7.txt"))).toBe(true);
      expect(readFileSync(join(w.data, "trust", "index.txt"))).toEqual(next);
      const st = stateOf(w);
      for (const s of [6, 7, 8]) expect(st).toMatch(new RegExp(`\\nfirst-seen ${s} \\d{4}-`));
    });

    it("refuses a gap it cannot close, a broken prev chain, a dropped line and a lowered minimum", () => {
      const cases = ["missing", "bad-prev", "dropped", "minimum", "next-prev"] as const;
      for (const variant of cases) {
        const w = world({ serial: 5, prev: sha("4"), releases: [], minimum: 1 });
        worlds.push(w);
        for (const r of [V1, V2]) w.publish(r);
        const stored = readFileSync(join(w.data, "trust", "index.txt"));
        const l6 = indexText(
          { serial: 6, prev: variant === "bad-prev" ? sha("other") : sha(stored), releases: [V1, V2], minimum: 1 },
          (r) => w.relSha.get(r.name) ?? "",
        );
        if (variant !== "missing") w.put("log/6.txt", l6);
        serveIndex(w, {
          serial: 7,
          prev: variant === "next-prev" ? sha("x") : sha(l6),
          releases: variant === "dropped" ? [V2] : [V1, V2],
          minimum: variant === "minimum" ? 0 : 1,
        });
        const before = trustOf(w);
        const r = run(w, shell, ["releases"]);
        expect(r.status, variant).toBe(1);
        expect(code(r), variant).toBe("INDEX_HISTORY_FORKED");
        expect(r.stderr).toContain(`stored  serial 5 sha256 ${sha(stored)}`);
        expect(r.stderr).toMatch(/archive https:\/\/wardensec\.ai\/releases\/v1\/log\/[67]\.txt/);
        expect(trustOf(w)).toEqual(before);
      }
    });

    it("refuses a fork at the stored serial, naming both hashes, and an index older than the stored one", () => {
      const { w, stored } = fresh();
      const fork = serveIndex(w, { serial: 5, prev: sha("4"), releases: [V1] });
      const r = run(w, shell, ["releases"]);
      expect(code(r)).toBe("INDEX_HISTORY_FORKED");
      expect(r.stderr).toContain(sha(stored));
      expect(r.stderr).toContain(sha(fork));
      expect(r.stderr).toContain("archive https://wardensec.ai/releases/v1/log/5.txt");
      serveIndex(w, { serial: 4, prev: sha("3"), releases: [] });
      expect(code(run(w, shell, ["releases"]))).toBe("INDEX_ROLLED_BACK");
    });

    // Index 6 is the bad one: signed by root 1's release keys, and stored by this launcher unless `stored` is false.
    // Root 2 is signed by both roots and says what the case gives it. Index 7 recovers from index 5.
    const recovery = (
      o: {
        reset?: (five: string) => [number, string];
        next?: Partial<IndexSpec>;
        prevRoot?: TestSigner[];
        stored?: false;
      } = {},
    ) => {
      const w = world({ serial: 5, prev: sha("4"), releases: [], minimum: 1 });
      worlds.push(w);
      for (const r of [V1, V2]) w.publish(r);
      const five = storedSha(w);
      const bad = serveIndex(w, { serial: 6, prev: five, releases: [V1], revoke: [V1.name], minimum: 1 });
      if (o.stored !== false) {
        w.put("log/6.txt", bad);
        expect(run(w, shell, ["releases"]).status).toBe(0);
        expect(storedSha(w)).toBe(sha(bad));
      }
      const root = rootText({
        serial: 2,
        root: ROOT2_ROOT,
        release: ROOT2_REL,
        witnesses: [],
        thresholds: [2, 2, 0],
        ...(o.reset ? { reset: o.reset(five) } : {}),
      });
      w.put("root/2.txt", root);
      w.sign("root/2.txt", root, [...(o.prevRoot ?? ROOT1_ROOT), ...ROOT2_ROOT], ROOT_NAMESPACE);
      const serve = (spec: Partial<IndexSpec>, counter = 1) =>
        serveIndex(
          w,
          { serial: 7, root: 2, prev: five, releases: [V1, V2], minimum: 1, ...spec },
          { keys: ROOT2_REL.slice(0, 2), counter },
        );
      return { w, five, bad, root, serve, top: serve(o.next ?? {}) };
    };

    it("recovers a launcher that stored the index a signed root reset sets aside", () => {
      const { w, five, root, serve, top } = recovery({ reset: (h) => [5, h] });
      const r = run(w, shell, ["releases"]);
      expect(r.status, r.stderr).toBe(0);
      expect(readFileSync(join(w.data, "trust", "index.txt"))).toEqual(top);
      expect(readFileSync(join(w.data, "trust", "root-2.txt"))).toEqual(root);
      expect(stateOf(w)).toMatch(new RegExp(`^root-serial 2\\nindex-serial 7\\nindex-sha256 ${sha(top)}\\n`));
      // V1 is revoked only in the index set aside, so setup may use it again, and stages the history without index 6.
      const setup = run(w, shell, ["setup", "--to", V1.name, "--now"]);
      expect(setup.status, setup.stderr).toBe(0);
      const at = join(w.data, "releases", V1.name, "index");
      expect(existsSync(join(at, "5.txt"))).toBe(true);
      expect(existsSync(join(at, "6.txt"))).toBe(false);
      // The reset is spent: under the same root, the release keys alone cannot go back to index 5 again.
      const before = trustOf(w);
      serve({ serial: 8, prev: five }, 2);
      expect(code(run(w, shell, ["releases"]))).toBe("INDEX_HISTORY_FORKED");
      expect(trustOf(w)).toEqual(before);
      serve({ serial: 8, prev: sha(top) }, 3);
      expect(run(w, shell, ["releases"]).status).toBe(0);
      expect(stateOf(w)).toContain("index-serial 8");
    });

    it("refuses a second use of the reset, and keeps the revocation and minimum stored since", () => {
      const { w, five, serve, top } = recovery({ reset: (h) => [5, h] });
      expect(run(w, shell, ["releases"]).status).toBe(0);
      const revoked = { revoke: [V1.name], minimum: 2 };
      const eight = serve({ serial: 8, prev: sha(top), ...revoked }, 2);
      expect(run(w, shell, ["releases"]).status).toBe(0);
      expect(storedSha(w)).toBe(sha(eight));
      w.put("log/8.txt", eight);

      const before = trustOf(w);
      const again = serve({ serial: 9, prev: five }, 3);
      expect(code(run(w, shell, ["releases"]))).toBe("INDEX_HISTORY_FORKED");
      expect(run(w, shell, ["setup", "--to", V1.name, "--now"]).status).toBe(1);
      // Below a newer index that names it, it is refused the same way.
      w.put("log/9.txt", again);
      serve({ serial: 10, prev: sha(again) }, 4);
      expect(code(run(w, shell, ["releases"]))).toBe("INDEX_HISTORY_FORKED");
      expect(trustOf(w)).toEqual(before);

      const nine = serve({ serial: 9, prev: sha(eight), ...revoked }, 5);
      expect(run(w, shell, ["releases"]).status).toBe(0);
      expect(storedSha(w)).toBe(sha(nine));
    });

    it("lets an index extend the target it stored last, even one already under the root that names it", () => {
      const w = world({ serial: 5, prev: sha("4"), releases: [], minimum: 1 });
      worlds.push(w);
      for (const r of [V1, V2]) w.publish(r);
      const serve = (spec: IndexSpec, counter: number) =>
        serveIndex(w, { root: 2, minimum: 1, ...spec }, { keys: ROOT2_REL.slice(0, 2), counter });
      const target = serve({ serial: 6, prev: storedSha(w), releases: [V1] }, 1);
      const root = rootText({
        serial: 2,
        root: ROOT2_ROOT,
        release: ROOT2_REL,
        witnesses: [],
        thresholds: [2, 2, 0],
        reset: [6, sha(target)],
      });
      w.put("root/2.txt", root);
      w.sign("root/2.txt", root, [...ROOT1_ROOT, ...ROOT2_ROOT], ROOT_NAMESPACE);
      expect(run(w, shell, ["releases"]).status).toBe(0);
      expect(storedSha(w)).toBe(sha(target));
      const eight = serve({ serial: 8, prev: sha(target), releases: [V1, V2] }, 2);
      const r = run(w, shell, ["releases"]);
      expect(r.status, r.stderr).toBe(0);
      expect(storedSha(w)).toBe(sha(eight));
    });

    it("recovers across later indexes, and never needs the index the reset set aside", () => {
      const late = recovery({ reset: (h) => [5, h] });
      late.w.put("log/7.txt", late.top);
      const eight = late.serve({ serial: 8, prev: sha(late.top) }, 2);
      const r = run(late.w, shell, ["releases"]);
      expect(r.status, r.stderr).toBe(0);
      expect(storedSha(late.w)).toBe(sha(eight));
      expect(stateOf(late.w)).toMatch(/\nfirst-seen 7 .*\nfirst-seen 8 /);

      const good = recovery({ reset: (h) => [5, h], stored: false });
      expect(existsSync(join(good.w.site, "log", "6.txt"))).toBe(false);
      const g = run(good.w, shell, ["releases"]);
      expect(g.status, g.stderr).toBe(0);
      expect(storedSha(good.w)).toBe(sha(good.top));
    });

    it.each<[string, Parameters<typeof recovery>[0], string]>([
      ["no reset", {}, "INDEX_HISTORY_FORKED"],
      ["a reset to another hash", { reset: () => [5, sha("other")] }, "INDEX_HISTORY_FORKED"],
      ["the right hash at the wrong serial", { reset: (h) => [4, h] }, "INDEX_HISTORY_FORKED"],
      ["the right hash at a later serial", { reset: (h) => [9, h] }, "INDEX_HISTORY_FORKED"],
      [
        "a new index that does not name the target",
        { reset: (h) => [5, h], next: { prev: sha("other") } },
        "INDEX_HISTORY_FORKED",
      ],
      [
        "a new index that lowers the target's minimum",
        { reset: (h) => [5, h], next: { minimum: 0 } },
        "INDEX_HISTORY_FORKED",
      ],
      ["a new index at the stored serial", { reset: (h) => [5, h], next: { serial: 6 } }, "INDEX_HISTORY_FORKED"],
      ["a reset the stored root did not sign", { reset: (h) => [5, h], prevRoot: [] }, "INDEX_UNSIGNED"],
    ])("keeps the stored index with %s", (_case, o, refusal) => {
      const { w } = recovery(o);
      const before = trustOf(w);
      const r = run(w, shell, ["releases"]);
      expect(r.status).toBe(1);
      expect(code(r)).toBe(refusal);
      expect(trustOf(w)).toEqual(before);
    });

    it.each(["missing", "altered"])("keeps the stored index when the reset's target is %s", (fault) => {
      const { w } = recovery({ reset: (h) => [5, h] });
      if (fault === "missing") rmSync(join(w.site, "log", "5.txt"));
      else
        w.put(
          "log/5.txt",
          indexText({ serial: 5, prev: sha("4"), releases: [], minimum: 0 }, (r) => sha(r.name)),
        );
      const before = trustOf(w);
      const r = run(w, shell, ["releases"]);
      expect(code(r)).toBe("INDEX_HISTORY_FORKED");
      expect(r.stderr).toContain("archive https://wardensec.ai/releases/v1/log/5.txt");
      expect(trustOf(w)).toEqual(before);
    });

    it("accepts the same index again without changing the trust", () => {
      const { w } = fresh();
      expect(run(w, shell, ["releases"]).status).toBe(0);
      const before = stateOf(w);
      const r = run(w, shell, ["releases"]);
      expect(r.status).toBe(0);
      expect(stateOf(w)).toBe(before);
    });

    it("walks to a newer root signed by the stored root and by itself, and refuses one that is not", () => {
      for (const variant of ["ok", "no-previous", "no-own"] as const) {
        const w = world();
        worlds.push(w);
        w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
        serveRoot2(w, {
          ...(variant === "no-previous" ? { prev: [] } : {}),
          ...(variant === "no-own" ? { own: ROOT2_ROOT.slice(0, 1) } : {}),
        });
        const stored = readFileSync(join(w.data, "trust", "index.txt"));
        serveIndex(
          w,
          { serial: 6, prev: sha(stored), root: 2, releases: [V2] },
          {
            keys: [...ROOT2_REL.slice(0, 2), ...(variant === "ok" ? [] : w.relKeys)],
            counter: variant === "ok" ? 1 : 11,
          },
        );
        const r = run(w, shell, ["releases"]);
        if (variant === "ok") {
          expect(r.stderr).toBe("");
          expect(readFileSync(join(w.data, "trust", "root-2.txt"))).toEqual(ROOT2);
          expect(stateOf(w)).toMatch(/^root-serial 2\n/);
          expect(stateOf(w)).toContain(`counter ${ROOT2_REL[0]?.kid} 1`);
          // Root 1's keys keep their stored counters.
          expect(stateOf(w)).toContain(`counter ${ROOT1_REL[0]?.kid} 10`);
        } else {
          expect(code(r)).toBe(variant === "no-previous" ? "ROOT_UNSIGNED_BY_PREVIOUS" : "ROOT_UNSIGNED_BY_ITSELF");
          expect(() => statSync(join(w.data, "trust", "root-2.txt"))).toThrow();
        }
      }
    });

    it("refuses an index still signed under the old root once a newer root is stored, and old-root keys after it", () => {
      const w = world();
      worlds.push(w);
      w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
      serveRoot2(w);
      const stored = readFileSync(join(w.data, "trust", "index.txt"));
      // Even valid signatures from root 1 cannot authenticate the fields of an index that names root 2.
      serveIndex(w, { serial: 6, prev: sha(stored), root: 2, issued: ago(-DAY), releases: [V2] });
      expect(code(run(w, shell, ["releases"]))).toBe("INDEX_UNSIGNED");
    });

    it("stores a verified release as hard links into the cache, newest stable, never a candidate", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup"]);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      expect(r.stdout).toContain("Verified Warden v1.1.0");
      const rel = join(w.data, "releases", "v1.1.0");
      const f = join(rel, "warden");
      expect(readFileSync(f)).toEqual(releaseFiles(V2).warden);
      expect(statSync(f).ino).toBe(statSync(join(w.data, "cache", "sha256", sha(releaseFiles(V2).warden))).ino);
      expect(readFileSync(join(rel, "release.txt")).toString()).toContain("release v1.1.0");
      expect(statSync(join(rel, `release.txt.${ROOT1_REL[0]?.kid}.sig`)).isFile()).toBe(true);
      // A second setup takes every file from the cache.
      writeFileSync(w.curlLog, "");
      expect(run(w, shell, ["setup"]).status).toBe(0);
      expect(w.requests().filter((q) => q.includes("/sha256/"))).toEqual([]);
    });

    it("refuses, in one line and before its local pass, an image older than this launcher's protocol", () => {
      const { w } = fresh();
      for (const [args, ecs] of [
        [["setup", "--hosting", "ecs"], false],
        [["setup", "--hosting", "eks"], false],
        [["setup"], true],
      ] as const) {
        if (ecs) {
          mkdirSync(join(w.data, "estate"), { recursive: true });
          writeFileSync(join(w.data, "estate", "hosting.json"), '{"v":1,"hosting":"ecs"}\n');
        }
        const r = run(w, shell, [...args]);
        expect(r.stderr, args.join(" ")).toBe(
          "RELEASE_TOO_OLD: v1.1.0 is too old for this install.\nNext:\n  warden releases\n",
        );
        expect(ran(w)).toBe(false);
        // Refused before the image is even loaded, so before its local pass.
        expect(existsSync(join(w.dir, "engine", "loaded"))).toBe(false);
      }
    });

    it("forwards hosting before setup discovery through the ordinary launcher", () => {
      const { w } = fresh({ minLauncher: 3 });
      expect(run(w, shell, ["setup", "--hosting", "ecs"], A02_DONE).status).toBe(0);
      expect(argvOf(w).slice(-3)).toEqual(["setup", "--hosting", "ecs"]);
      expect(run(w, shell, ["setup", "plan", "--hosting", "ecs"]).status).toBe(0);
      expect(argvOf(w).slice(-4)).toEqual(["setup", "plan", "--hosting", "ecs"]);
      expect(run(w, shell, ["setup", "answers", "--hosting", "ecs", "--region", "eu-central-1"]).status).toBe(0);
      expect(argvOf(w).slice(-6)).toEqual(["setup", "answers", "--hosting", "ecs", "--region", "eu-central-1"]);
      expect(code(run(w, shell, ["setup", "--hosting", "other"]))).toBe("USAGE");
    });

    it("runs ECS A03 from a planning reference only with the sealed installer role", () => {
      const { w } = fresh({ minLauncher: 3 });
      const estate = join(w.data, "estate");
      run(w, shell, ["setup", "--hosting", "ecs"], { env: { WD_LOCAL_EXIT: "65" } });
      const show = ["setup", "show", "--step", "A03"];
      expect(code(run(w, shell, show, { env: { WD_LOCAL_EXIT: "77" } }))).toBe("INSTALLER_ROLE");
      expect(awsLog(w)).not.toContain("assume-role");
      // Only the signed process knows the saved Region. A host lookup in its default Region would miss the store.
      const sealed = run(w, shell, show, {
        env: {
          WD_LOCAL_EXIT: "77",
          WD_ROLE: "exists",
          WD_STORE_ABSENT: "1",
          AWS_REGION: "us-west-1",
          AWS_PROFILE: "selected",
          AWS_ACCESS_KEY_ID: "ambient",
          AWS_SECRET_ACCESS_KEY: "ambient",
          AWS_SESSION_TOKEN: "ambient",
          WD_CHECK_EXPORTED_PROFILE: "yes",
        },
      });
      expect(awsLog(w)).not.toContain("cloudformation describe-stacks");
      expect(awsLog(w)).toContain("configure export-credentials --profile selected");
      expect(sealed.status).toBe(0);
      expect(awsLog(w)).toContain("assume-role");
      expect(argvOf(w).slice(-show.length - 2)).toEqual([...show, "--hosting", "ecs"]);
      expect(existsSync(join(estate, "installer-release"))).toBe(false);
    });

    it("routes ECS A02 preflight from a planning reference without recording an installer release", () => {
      const { w } = fresh({ minLauncher: 3 });
      const estate = join(w.data, "estate");
      expect(run(w, shell, ["setup", "--hosting", "ecs"], { env: { WD_LOCAL_EXIT: "65" } }).status).toBe(65);
      expect(existsSync(join(estate, "planning-release"))).toBe(false);
      // The verified setup process records the selected release once answers have passed placement.
      writeFileSync(join(estate, "planning-release"), `${V2.name}\n`);
      const show = ["setup", "show", "--step", "A02"];
      expect(code(run(w, shell, show))).toBe("NO_RELEASE_RUN");
      expect(awsLog(w)).toBe("");
      const result = run(w, shell, show, { env: { WD_LOCAL_EXIT: "78", WD_RUN_EXIT: "65" } });
      expect(result.status).toBe(65);
      expect(argvOf(w).slice(-show.length - 2)).toEqual([...show, "--hosting", "ecs"]);
      expect(awsLog(w)).toContain("configure export-credentials");
      expect(run(w, shell, show, { env: { WD_LOCAL_EXIT: "78" } }).status).toBe(0);
      expect(existsSync(join(estate, "installer-release"))).toBe(false);
    });

    it("runs the ECS whole plan from a planning reference and records the release only after approval", () => {
      const { w } = fresh({ minLauncher: 3 });
      const estate = join(w.data, "estate");
      expect(run(w, shell, ["setup", "--hosting", "ecs"], { env: { WD_LOCAL_EXIT: "65" } }).status).toBe(65);
      const draw = ["setup", "go"];
      expect(run(w, shell, draw, { env: { WD_LOCAL_EXIT: "78", AWS_REGION: "eu-central-1" } }).status).toBe(0);
      expect(awsLog(w)).not.toContain("assume-role");
      expect(existsSync(join(estate, "installer-release"))).toBe(false);

      const approve = [...draw, "--plan-sha", "a".repeat(64)];
      const result = run(w, shell, approve, {
        env: {
          WD_LOCAL_EXIT: "78",
          WD_ROLE: "exists",
          WD_BOOTSTRAP: "",
          AWS_REGION: "eu-central-1",
          WD_A02_DONE: "yes",
        },
      });
      expect(result.status, result.stderr).toBe(0);
      expect(awsLog(w)).toContain("assume-role");
      expect(argvOf(w).slice(-approve.length - 2)).toEqual([...approve, "--hosting", "ecs"]);
      expect(existsSync(join(estate, "installer-release"))).toBe(true);
    });

    it("uses a candidate only when named, and refuses revoked, below-minimum, young and unknown names", () => {
      const { w } = fresh({ publish: [V1, V2, RC, YOUNG], next: { revoke: ["v1.0.0"], minimum: 2 } });
      expect(run(w, shell, ["setup", "--to", "v1.2.0-rc.1"]).stdout).toContain("Verified Warden v1.2.0-rc.1");
      expect(code(run(w, shell, ["setup", "--to", "v1.0.0"]))).toBe("RELEASE_REVOKED");
      expect(code(run(w, shell, ["setup", "--to", "v1.2.0"]))).toBe("RELEASE_TOO_YOUNG");
      expect(code(run(w, shell, ["setup", "--to", "v9.9.9"]))).toBe("RELEASE_UNKNOWN");
      const ordinary = run(w, shell, ["setup"]);
      expect(ordinary.stdout).toMatch(/^v1\.2\.0 is installable from \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\.$/m);
      expect(ordinary.stdout).toContain("Verified Warden v1.1.0");
      const now = run(w, shell, ["setup", "--to", YOUNG.name, "--now"], A02_DONE);
      expect(now.stdout).toContain(
        "You passed --now: this skips the 72-hour wait that gives a new release time to be checked by others.",
      );
      expect(now.stdout).toContain("Verified Warden v1.2.0");

      // The initial opt-out is not persisted or granted to upgrade.
      const estate = join(w.data, "estate");
      expect(readFileSync(join(estate, "installer-release"), "utf8")).toBe(`${YOUNG.name}\n`);
      expect(readdirSync(estate)).toEqual(["installer-release"]);
      const next = run(w, shell, ["setup"]);
      expect(next.status, next.stderr).toBe(0);
      expect(argvOf(w)).toContain(`${join(w.data, "releases", YOUNG.name)}:/release:ro`);
      expect(next.stdout).not.toContain("--now");
      // Another release is a move: down to it by rollback, up to it by upgrade.
      expect(run(w, shell, ["setup", "plan", "--to", V2.name]).stderr).toBe(
        `RELEASE_PINNED: v1.2.0 is installed. Resume it first. Only if you intend to start over, run warden uninstall before installing v1.1.0.\nNext:\n  warden --root-sha256=${sha(ROOT1)} setup --to v1.2.0\n`,
      );
      // Online upgrade still refuses --now in one line.
      expect(run(w, shell, ["upgrade", "--to", YOUNG.name, "--now"]).stderr).toBe(
        "USAGE: --now requires an offline --bundle <file> and --to <release> for this command. Online releases must pass the 72-hour publication wait.\nNext:\n  warden help upgrade\n",
      );
      expect(code(run(w, shell, ["upgrade", "--to", YOUNG.name]))).toBe("RELEASE_TOO_YOUNG");
      // Nor does a plain upgrade go below the installed release (v1.1.0 is the newest one past its 72 hours).
      expect(run(w, shell, ["upgrade", "--plan"]).stderr).toBe(
        "NO_RELEASE: No newer stable release is installable yet.\nNext:\n  warden releases\n",
      );

      writeFileSync(join(estate, "answers.json"), JSON.stringify({ zone: "example.test" }, null, 2));
      const status = run(w, shell, ["status"]);
      expect(status.status, status.stderr).toBe(0);
      expect(status.stdout).toBe(
        "Installed release: v1.2.0\nConsole: https://console.example.test\nOpen the console for findings, cases and install health.\nTo read one record here, run warden show <id>.\n",
      );
    });

    it("keeps the installed release through an upgrade plan or decline, then follows a verified move", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup", "--to", V1.name], A02_DONE).status).toBe(0);
      const marker = join(w.data, "estate", "installer-release");
      // No command here has seen a first signature: the refusal also names the way out for an install without one.
      expect(run(w, shell, ["setup", "plan", "--to", V2.name]).stderr).toBe(
        `RELEASE_PINNED: v1.0.0 is installed. Resume it first. Only if you intend to start over, run warden uninstall before installing v1.1.0.\nNext:\n  warden --root-sha256=${sha(ROOT1)} setup --to v1.0.0\n`,
      );
      const record = join(w.data, "estate", "abcdefgh");
      mkdirSync(record);
      writeFileSync(join(record, "adopted"), "wardensec-adopted 1\n");
      expect(run(w, shell, ["setup", "go", "--to", V2.name]).stderr).toBe(
        `RELEASE_PINNED: v1.0.0 is installed. Move it to v1.1.0 with the command below.\nNext:\n  warden --root-sha256=${sha(ROOT1)} upgrade --to v1.1.0\n`,
      );
      rmSync(record, { recursive: true });
      for (const args of [["upgrade", "--plan"], ["upgrade"]]) {
        expect(run(w, shell, args).status).toBe(0);
        expect(readFileSync(marker, "utf8")).toBe(`${V1.name}\n`);
      }
      expect(run(w, shell, ["upgrade"], { env: { WD_UPGRADE_DONE: "yes" } }).status).toBe(0);
      expect(readFileSync(marker, "utf8")).toBe(`${V2.name}\n`);
      expect(run(w, shell, ["setup"]).status).toBe(0);
      expect(argvOf(w)).toContain(`${join(w.data, "releases", V2.name)}:/release:ro`);
    });

    it("keeps defend undo --print and status offline, and gives every fetch of the withdrawal check ten seconds", () => {
      const { w, next } = fresh({ publish: [V1, V2] });
      const first = run(w, shell, ["setup"], A02_DONE);
      expect(first.status, first.stderr).toBe(0);
      // The release itself is fetched with no time limit; the bounded publication evidence reads each get ten seconds.
      expect(
        w
          .requests()
          .filter((r) => r.includes("--max-time"))
          .map((r) => r.slice(r.indexOf(BASE))),
      ).toEqual([`${BASE}${V2.name}/release.txt`, `${BASE}${V2.name}/release.txt`]);
      serveIndex(w, { serial: 7, prev: sha(next), releases: [V1, V2] }, { counter: 12 });
      rmSync(w.curlLog);
      expect(run(w, shell, ["setup", "plan"]).status).toBe(0);
      expect(w.requests().length).toBeGreaterThan(1);
      for (const r of w.requests()) expect(r).toContain("--max-time 10");
      const served = {
        malformed: Buffer.from("not a signed index\n"),
        future: serveIndex(
          w,
          {
            serial: 8,
            prev: sha(readFileSync(join(w.data, "trust", "index.txt"))),
            releases: [V1, V2],
            issued: ago(-DAY),
          },
          { counter: 13 },
        ),
      };
      for (const [name, body] of [...Object.entries(served), ["gone", null] as const]) {
        if (body === null) rmSync(join(w.site, "index.txt"));
        else w.put("index.txt", body);
        rmSync(w.curlLog, { force: true });
        const status = run(w, shell, ["status"]);
        expect(status.status, `${name} ${status.stderr}`).toBe(0);
        expect(status.stdout).toContain(`Installed release: ${V2.name}`);
        expect(status.stderr, name).toBe("");
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        const undo = run(w, shell, ["defend", "undo", "--print", ACT12]);
        expect(undo.status, `${name} ${undo.stderr}`).toBe(0);
        expect(argvOf(w).slice(-4), name).toEqual(["defend", "undo", "--print", ACT12]);
        expect(w.requests(), name).toEqual([]);
        if (name !== "gone")
          expect(code(run(w, shell, ["setup", "plan"])), name).toBe(
            name === "malformed" ? "INDEX_UNSIGNED" : "INDEX_ISSUED_FUTURE",
          );
      }
    });

    // The site may fail, or answer with the very index this machine holds, expired (a mirror, a cache): either way no
    // newer index proves the installed release was not withdrawn since.
    it.each(["is unreachable", "serves the expired index"])(
      "refuses what changes AWS when the index has expired and the site %s, and keeps the reads and escapes",
      (site) => {
        // The install was made from an index that has since expired (setup --to takes one, saying freshness is not proven).
        const { w } = fresh({ publish: [V1, V2], next: { expires: ago(DAY) } });
        expect(run(w, shell, ["setup", "--to", V2.name], A02_DONE).status).toBe(0);
        expect(readFileSync(join(w.data, "estate", "installer-release"), "utf8")).toBe(`${V2.name}\n`);
        if (site === "is unreachable") rmSync(join(w.site, "index.txt"));
        const stop =
          "INDEX_EXPIRED: The release index has expired and no newer one could be fetched.\nNext:\n  Run the same command once wardensec.ai answers.\n";
        for (const args of [
          ["setup"],
          ["setup", "go"],
          ["setup", "do", "--step", "A03", "--plan-sha", "a".repeat(64), "--yes"],
          ["refresh"],
          ["door", "reissue", "ops@example.com"],
          ["edge", "start"],
        ]) {
          rmSync(join(w.dir, "engine", "argv"), { force: true });
          const r = run(w, shell, args);
          expect(r.stderr, args.join(" ")).toBe(stop);
          expect(ran(w), args.join(" ")).toBe(false);
        }
        // A real release stores the release store's template uninstall needs; the fixture's does not, so it is placed here.
        writeFileSync(join(w.data, "releases", V2.name, "wardensec-release.yaml"), "template\n");
        // Closing the console only takes access away: it runs, and says what could not be checked.
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        const close = run(w, shell, ["edge", "stop"], { env: { WD_ROLE: "exists" } });
        expect(close.status, close.stderr).toBe(0);
        expect(close.stderr).toContain("Warning: The release index has expired and no newer one could be fetched.");
        expect(argvOf(w).slice(-3)).toEqual(["setup", "edge", "stop"]);
        // Reads and uninstall still work on the verified installed release.
        for (const args of [
          ["setup", "plan"],
          ["door"],
          ["footprint"],
          ["status"],
          ["defend", "confirm", TOKEN],
          ["uninstall"],
        ]) {
          rmSync(join(w.dir, "engine", "argv"), { force: true });
          const r = run(w, shell, args, { env: { WD_ROLE: "exists" } });
          expect(r.status, `${args.join(" ")} ${r.stderr}`).toBe(0);
          if (args[0] !== "status") expect(ran(w), args.join(" ")).toBe(true);
        }
      },
    );

    it("checks the website's index for a withdrawal before the first step, as after it", () => {
      const { w, next } = fresh({ publish: [V1, V2] });
      expect(run(w, shell, ["setup", "--to", V2.name]).status).toBe(0);
      writeFileSync(join(w.data, "estate", "planning-release"), `${V2.name}\n`);
      expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(false);
      serveIndex(w, { serial: 7, prev: sha(next), releases: [V1, V2], withdraw: [V2.seq] }, { counter: 12 });
      for (const args of [
        ["setup", "go"],
        ["setup", "do", "--step", "A02", "--plan-sha", "a".repeat(64), "--yes"],
      ]) {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        expect(code(run(w, shell, args)), args.join(" ")).toBe("RELEASE_WITHDRAWN");
        expect(ran(w)).toBe(false);
      }
    });

    /** A signed record as the signing page saves it. The launcher does not check the signature. */
    const signedFile = (body: string) => `${canon({ v: 2, body_c14n: body, sig: { credential_id: "AQ" } })}\n`;
    const setting = (change: Record<string, string>, more: Record<string, Json> = {}) =>
      canon({
        kind: "install.params",
        note: 'Close it. "kind":"release.adopt" \\ "changes":[]',
        changes: [
          {
            stack: "edge",
            name: "EdgeEnabled",
            before_sha256: sha("yes"),
            after_sha256: sha("no"),
            shown: "no",
            effect: "narrows",
            ...change,
          },
        ],
        ...more,
      });
    const approving = (body: string) =>
      canon({ kind: "approve", ref: { seq: 4, body_sha256: sha(body) }, ref_body_c14n: body });
    const CLOSING = setting({});

    // An install whose release the newest index has since refused.
    const refusedInstall = (change: Partial<IndexSpec>) => {
      const { w, next } = fresh({ publish: [V1, V2] });
      expect(run(w, shell, ["setup", "--to", V2.name], A02_DONE).status).toBe(0);
      serveIndex(w, { serial: 7, prev: sha(next), releases: [V1, V2], ...change }, { counter: 12 });
      const signed = join(w.dir, "signed.json");
      writeFileSync(signed, signedFile(CLOSING));
      const attempt = (...args: string[]) => {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        // A variable set in the caller's shell opens nothing.
        return run(w, shell, args, { env: { WD_ROLE: "exists", wd_closing: "1" } });
      };
      return { w, signed, attempt };
    };

    it("closes the console on a release revoked as broken, and nothing else runs on it", () => {
      const { w, signed, attempt } = refusedInstall({ revoke: [`${V2.name} broken`] });
      const warning =
        "Closing the console still works. Send the signed file with: warden authority submit --closing <file>";
      for (const args of [
        ["edge", "stop"],
        ["edge", "stop", "--during-upgrade"],
      ]) {
        const close = attempt(...args);
        expect(close.status, close.stderr).toBe(0);
        expect(close.stderr).toContain(`Warning: ${V2.name} was revoked.`);
        expect(close.stderr).toContain(warning);
        expect(argvOf(w).slice(-args.length - 1)).toEqual(["setup", ...args]);
      }
      // The first approver's file and the second approver's file both close the console.
      for (const body of [CLOSING, approving(CLOSING)]) {
        writeFileSync(signed, signedFile(body));
        const submit = attempt("authority", "submit", "--closing", signed);
        expect(submit.stderr).toContain(warning);
        expect(code(submit), submit.stderr).not.toBe("RELEASE_REVOKED");
        expect(ran(w)).toBe(true);
        expect(argvOf(w)).not.toContain("--closing");
      }
      for (const args of [
        ["authority", "submit", signed],
        ["authority", "show"],
        ["edge", "start"],
        ["edge", "remove"],
        ["door", "reissue", "ops@example.com"],
        ["refresh"],
      ]) {
        expect(code(attempt(...args)), args.join(" ")).toBe("RELEASE_REVOKED");
        expect(ran(w), args.join(" ")).toBe(false);
      }
      for (const args of [["--closing"], ["--closing", "--withdrawal", signed], ["--closing", signed, signed]]) {
        const wrong = attempt("authority", "submit", ...args);
        expect(wrong.stderr, args.join(" ")).toContain("The authority submit --closing command needs one signed file.");
        expect(ran(w), args.join(" ")).toBe(false);
      }
    });

    // The installed release is still the earlier one until the upgrade is finished. It may not know the command.
    it("closes the console during an upgrade with the approved release, and runs everything else with the installed one", () => {
      const { w, next } = fresh({ publish: [V1, V2] });
      expect(run(w, shell, ["setup", "--to", V1.name], A02_DONE).status).toBe(0);
      const estate = join(w.data, "estate");
      const attempt = (...args: string[]) => {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        return run(w, shell, args, { env: { WD_ROLE: "exists" } });
      };
      const runsWith = (r: Rel) => argvOf(w).includes(`${join(w.data, "releases", r.name)}:/release:ro`);
      const stop = ["edge", "stop", "--during-upgrade"];
      // No command recorded an approved release: the installed one answers.
      expect(attempt(...stop).status).toBe(0);
      expect(runsWith(V1)).toBe(true);

      const digest = sha(readFileSync(join(w.site, V2.name, "release.txt")));
      const record = (sha256: string) => {
        mkdirSync(join(estate, "abcdefgh"), { recursive: true });
        writeFileSync(
          join(estate, "abcdefgh", "adopted"),
          `wardensec-adopted 1\ninstall abcdefgh\nrelease ${V2.name}\nsha256 ${sha256}\nrecorded ${ago(0)}\nend\n`,
        );
      };
      record(digest);
      const missing = attempt(...stop);
      expect(code(missing)).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      expect(missing.stderr).toContain(`upgrade --to ${V2.name}`);
      expect(ran(w)).toBe(false);

      // The upgrade stored the release and stopped before its end.
      expect(run(w, shell, ["upgrade", "--to", V2.name]).status).toBe(0);
      expect(readFileSync(join(estate, "installer-release"), "utf8")).toBe(`${V1.name}\n`);
      const close = attempt(...stop);
      expect(close.status, close.stderr).toBe(0);
      expect(close.stdout).toContain(`The environment's adopted release is ${V2.name}`);
      expect(runsWith(V2)).toBe(true);
      expect(argvOf(w).slice(-4)).toEqual(["setup", ...stop]);
      expect(awsLog(w)).toContain("assume-role");
      for (const args of [
        ["edge", "stop"],
        ["edge", "start"],
      ]) {
        expect(attempt(...args).status, args.join(" ")).toBe(0);
        expect(runsWith(V1), args.join(" ")).toBe(true);
        expect(argvOf(w).slice(-3)).toEqual(["setup", ...args]);
      }
      expect(readFileSync(join(estate, "installer-release"), "utf8")).toBe(`${V1.name}\n`);

      // The record must name the exact stored bytes, and the index still judges the approved release.
      record("0".repeat(64));
      expect(code(attempt(...stop))).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      expect(ran(w)).toBe(false);
      record(digest);
      serveIndex(w, { serial: 7, prev: sha(next), releases: [V1, V2], withdraw: [V2.seq] }, { counter: 12 });
      expect(code(attempt(...stop))).toBe("RELEASE_WITHDRAWN");
      expect(ran(w)).toBe(false);
    });

    it("takes only a signed file that closes the console, and starts nothing for another one", () => {
      const { w, signed, attempt } = refusedInstall({ revoke: [`${V2.name} broken`] });
      const two = JSON.parse(CLOSING) as { changes: Json[] };
      const others: Record<string, string> = {
        "a release adoption": signedFile(canon({ kind: "release.adopt", version: "1.3.0" })),
        "a policy change": signedFile(canon({ kind: "policy.change", key: "scope.regions", note: CLOSING })),
        "a setting that opens the console": signedFile(setting({ shown: "yes", after_sha256: sha("yes") })),
        "another edge setting": signedFile(setting({ name: "SessionHours" })),
        "a setting of another stack": signedFile(setting({ stack: "hub" })),
        "two settings": signedFile(
          canon({ ...two, changes: [...two.changes, { stack: "hub", name: "ReconEnabled", shown: "no" }] }),
        ),
        "the approval of a release adoption": signedFile(approving(canon({ kind: "release.adopt" }))),
        "the approval of a setting that opens the console": signedFile(approving(setting({ shown: "yes" }))),
        "a repeated field": signedFile(CLOSING.replace('"kind":', '"kind":"release.adopt","kind":')),
        "a hidden quote": signedFile(CLOSING).replace('\\"kind\\"', "\\u0022kind\\u0022"),
        "an unsigned body": `${CLOSING}\n`,
        "a cut file": signedFile(CLOSING).slice(0, -3),
        "two records": signedFile(CLOSING) + signedFile(canon({ kind: "release.adopt" })),
        "an empty record": "{}\n",
        "an empty file": "",
      };
      for (const [what, text] of Object.entries(others)) {
        writeFileSync(signed, text);
        const submit = attempt("authority", "submit", "--closing", signed);
        expect(code(submit), what).toBe("USAGE");
        expect(submit.stderr, what).toContain("takes only a signed file that closes the console.");
        expect(ran(w), what).toBe(false);
      }
    });

    it.each([
      ["was withdrawn", "RELEASE_WITHDRAWN", { withdraw: [V2.seq] }],
      [
        "was revoked as broken and later withdrawn",
        "RELEASE_WITHDRAWN",
        { revoke: [`${V2.name} broken`], withdraw: [V2.seq] },
      ],
      ["was revoked because it was signed without authority", "RELEASE_REVOKED", { revoke: [`${V2.name} withdrawn`] }],
      ["was revoked for a security flaw", "RELEASE_REVOKED", { revoke: [V2.name] }],
    ] satisfies [string, string, Partial<IndexSpec>][])(
      "runs nothing of a release that %s, not even to close the console",
      (_what, refusal, change) => {
        const { w, signed, attempt } = refusedInstall(change);
        for (const args of [
          ["edge", "stop"],
          ["edge", "stop", "--during-upgrade"],
          ["authority", "submit", "--closing", signed],
          ["authority", "submit", signed],
        ]) {
          expect(code(attempt(...args)), args.join(" ")).toBe(refusal);
          expect(ran(w), args.join(" ")).toBe(false);
        }
      },
    );

    it("names the way out of a withdrawn installed release: an upgrade now, when the next is installable, or a rollback", () => {
      const NEXT: Rel = { name: "v1.3.0", seq: 5, date: ago(5 * DAY), channel: "stable" };
      const { w, next } = fresh({ publish: [V1, V2, YOUNG, NEXT], next: { releases: [V1, V2] } });
      // V2 installed; the site then withdraws it, with a newer release young, then installable, then gone.
      expect(run(w, shell, ["setup", "--to", V2.name], A02_DONE).status).toBe(0);
      const later = (releases: Rel[], counter: number, serial: number, prev: Buffer) =>
        serveIndex(w, { serial, prev: sha(prev), releases, withdraw: [V2.seq] }, { counter });
      const young = later([V1, V2, YOUNG], 12, 7, next);
      const r1 = run(w, shell, ["setup", "plan"]);
      expect(r1.stderr).toMatch(
        /^RELEASE_WITHDRAWN: Release v1\.1\.0 was withdrawn\. v1\.2\.0 is installable from \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ; run warden --root-sha256=[0-9a-f]{64} upgrade --to v1\.2\.0 then\. An install that has not had its first signature cannot move to another release: remove it with warden uninstall, then follow the signed setup instructions at https:\/\/wardensec\.ai\/install\.\nNext:\n {2}warden releases\n$/,
      );
      later([V1, V2, YOUNG, NEXT], 13, 8, young);
      // No command here has seen a first signature: the refusal also names the way out for an install without one.
      expect(run(w, shell, ["setup", "plan"]).stderr).toBe(
        `RELEASE_WITHDRAWN: Release v1.1.0 was withdrawn. Run warden --root-sha256=${sha(ROOT1)} upgrade --to ${NEXT.name}. An install that has not had its first signature cannot move to another release: remove it with warden uninstall, then follow the signed setup instructions at https://wardensec.ai/install.\nNext:\n  warden releases\n`,
      );
      const record = join(w.data, "estate", "abcdefgh");
      mkdirSync(record);
      writeFileSync(join(record, "adopted"), "wardensec-adopted 1\n");
      expect(run(w, shell, ["setup", "plan"]).stderr).toBe(
        `RELEASE_WITHDRAWN: Release v1.1.0 was withdrawn. Run warden --root-sha256=${sha(ROOT1)} upgrade --to ${NEXT.name}.\nNext:\n  warden releases\n`,
      );
    });

    it("moves the pin to a rollback target only once the install service's record names it", () => {
      const { w, stored } = fresh({ publish: [V1, V2] });
      for (const r of [V1, V2]) w.publish(r, { minLauncher: 3 });
      const first = serveIndex(w, { serial: 6, prev: sha(stored), releases: [V1, V2] });
      expect(run(w, shell, ["setup", "--to", V2.name], A02_DONE).status).toBe(0);
      const marker = join(w.data, "estate", "installer-release");
      expect(readFileSync(marker, "utf8")).toBe(`${V2.name}\n`);
      const target = sha(readFileSync(join(w.site, V1.name, "release.txt")));
      const record = (name: string, digest: string) => {
        const f = join(w.dir, `adopted-${name}-${digest.slice(0, 4)}`);
        writeFileSync(
          f,
          `wardensec-adopted 1\ninstall abcdefgh\nrelease ${name}\nsha256 ${digest}\nrecorded ${ago(0)}\nend\n`,
        );
        return f;
      };
      // A plan, a declined approval (the record still names the installed release) and a record of other bytes keep it.
      for (const [args, adopts] of [
        [["rollback", "--to", V1.name, "--plan"], record(V1.name, target)],
        [["rollback", "--to", V1.name], record(V2.name, sha(readFileSync(join(w.site, V2.name, "release.txt"))))],
        [["rollback", "--to", V1.name], record(V1.name, "0".repeat(64))],
      ] as const) {
        const r = run(w, shell, [...args], { env: { WD_ROLLBACK_ADOPTS: adopts } });
        expect(r.status, r.stderr).toBe(0);
        expect(readFileSync(marker, "utf8")).toBe(`${V2.name}\n`);
      }
      // The installed release is withdrawn: everything on it stops, and the confirmed rollback is the way out.
      serveIndex(w, { serial: 7, prev: sha(first), releases: [V1, V2], withdraw: [V2.seq] }, { counter: 12 });
      expect(code(run(w, shell, ["setup"]))).toBe("RELEASE_WITHDRAWN");
      const done = run(w, shell, ["rollback", "--to", V1.name], {
        env: { WD_ROLLBACK_ADOPTS: record(V1.name, target) },
      });
      expect(done.status, done.stderr).toBe(0);
      expect(argvOf(w).slice(-6)).toEqual(["setup", "rollback", "--to", V1.name, "--target-sha", target]);
      expect(readFileSync(marker, "utf8")).toBe(`${V1.name}\n`);
      const next = run(w, shell, ["setup"]);
      expect(next.status, next.stderr).toBe(0);
      expect(argvOf(w)).toContain(`${join(w.data, "releases", V1.name)}:/release:ro`);
    });

    it("keeps running offline, but refuses a newly withdrawn installed release and a damaged index", () => {
      const { w, next } = fresh({ publish: [V1, V2, YOUNG] });
      expect(run(w, shell, ["setup", "--to", YOUNG.name, "--now"], A02_DONE).status).toBe(0);
      rmSync(join(w.site, "index.txt"));
      const offline = run(w, shell, ["setup", "plan"]);
      expect(offline.status, offline.stderr).toBe(0);
      expect(offline.stderr).toBe("Could not check wardensec.ai for a withdrawal; running the installed v1.2.0.\n");
      expect(argvOf(w)).toContain(`${join(w.data, "releases", YOUNG.name)}:/release:ro`);

      serveIndex(w, { serial: 7, prev: sha(next), releases: [V1, V2, YOUNG], withdraw: [YOUNG.seq] }, { counter: 12 });
      rmSync(join(w.dir, "engine", "argv"), { force: true });
      const stopped = run(w, shell, ["setup"]);
      // The way out when only older releases are installable: roll back to the newest of them.
      expect(stopped.stderr).toBe(
        `RELEASE_WITHDRAWN: Release v1.2.0 was withdrawn. Run warden --root-sha256=${sha(ROOT1)} rollback --to v1.1.0. An install that has not had its first signature cannot move to another release: remove it with warden uninstall, then follow the signed setup instructions at https://wardensec.ai/install.\nNext:\n  warden releases\n`,
      );
      expect(ran(w)).toBe(false);
      rmSync(join(w.site, "index.txt"));
      expect(run(w, shell, ["setup"]).stderr).toBe(stopped.stderr);
      expect(ran(w)).toBe(false);

      w.put("index.txt", Buffer.from("not a signed index\n"));
      expect(code(run(w, shell, ["setup"]))).toBe("INDEX_UNSIGNED");
      expect(ran(w)).toBe(false);
    });

    it("refuses a release below the minimum", () => {
      const { w } = fresh({ next: { minimum: 3 } });
      expect(code(run(w, shell, ["setup", "--to", "v1.1.0"]))).toBe("RELEASE_BELOW_MINIMUM");
    });

    it("refuses a tampered release record, a missing release signature and a tampered file, installing nothing", () => {
      for (const variant of ["record", "sig", "file", "launcher"] as const) {
        const { w } = fresh();
        const [a] = ROOT1_REL;
        if (variant === "record") writeFileSync(join(w.site, "v1.1.0", "release.txt"), "wardensec-release 2\nend\n");
        if (variant === "sig") rmSync(join(w.site, "v1.1.0", `release.txt.${a?.kid}.sig`));
        if (variant === "file")
          writeFileSync(join(w.site, "sha256", sha(releaseFiles(V2).warden)), "#!/bin/sh\necho evil\n");
        if (variant === "launcher") {
          w.publish(V2, { minLauncher: 9 });
          serveIndex(w, { serial: 6, prev: sha(readFileSync(join(w.data, "trust", "index.txt"))), releases: [V1, V2] });
        }
        const r = run(w, shell, ["setup"]);
        expect(r.status, variant).toBe(variant === "launcher" ? 65 : 1);
        expect(code(r), variant).toBe(
          { record: "RELEASE_HASH", sig: "RELEASE_UNSIGNED", file: "FILE_HASH", launcher: "LAUNCHER_TOO_OLD" }[variant],
        );
        // A launcher too old for the release says the one step that replaces it, and that the stored trust is kept.
        if (variant === "launcher")
          expect(r.stderr).toContain(
            "Release v1.1.0 needs a newer launcher. The installer replaces this launcher and keeps the releases and environment records stored here.",
          );
        if (variant === "launcher") expect(r.stderr).toContain(`sh -s -- --to=${V2.name} --now`);
        expect(() => statSync(join(w.data, "releases", "v1.1.0")), variant).toThrow();
      }
    });

    it.each(["current", "legacy"] as const)(
      "uses a verified capable installer for the released alpha.2 target (%s record)",
      (record) => {
        const old = { ...V1, name: "v0.1.0-alpha.2" };
        const runner = { ...V2, name: "v0.1.0-alpha.3" };
        const { w, stored } = fresh({ publish: [old, runner] });
        w.publish(runner, { minLauncher: 3 });
        serveIndex(w, { serial: 6, prev: sha(stored), releases: [old, runner] });
        const initial = run(w, shell, ["setup", "--to", record === "current" ? runner.name : old.name]);
        expect(initial.status, initial.stderr).toBe(0);
        const target = sha(readFileSync(join(w.site, old.name, "release.txt")));
        const direct = run(w, shell, ["rollback", "--to", old.name]);
        expect(direct.status, direct.stderr).toBe(0);
        expect(argvOf(w)).toContain(`${join(w.data, "releases", runner.name)}:/release:ro`);
        expect(argvOf(w).slice(-6)).toEqual(["setup", "rollback", "--to", old.name, "--target-sha", target]);
        const rollback = run(w, shell, ["rollback", "--to", old.name, "--plan"]);
        expect(rollback.status, rollback.stderr).toBe(0);
        expect(argvOf(w)).toContain(`${join(w.data, "releases", runner.name)}:/release:ro`);
        expect(argvOf(w).slice(-7)).toEqual(["setup", "rollback", "--plan", "--to", old.name, "--target-sha", target]);
      },
    );

    it("refuses a released alpha.2 rollback below the selected index minimum before running an installer", () => {
      const old = { ...V1, name: "v0.1.0-alpha.2" };
      const runner = { ...V2, name: "v0.1.0-alpha.3" };
      const { w, stored } = fresh({ publish: [old, runner] });
      w.publish(runner, { minLauncher: 3 });
      serveIndex(w, { serial: 6, prev: sha(stored), releases: [old, runner], minimum: runner.seq });
      expect(code(run(w, shell, ["rollback", "--to", old.name, "--plan"]))).toBe("RELEASE_BELOW_MINIMUM");
    });

    it("refresh mounts the newer signed index for an unchanged installer release", () => {
      const { w, stored } = fresh({ publish: [V2] });
      w.publish(V2, { minLauncher: 3 });
      const first = serveIndex(w, { serial: 6, prev: sha(stored), releases: [V2] });
      const initial = run(w, shell, ["setup", "--to", V2.name], A02_DONE);
      expect(initial.status, initial.stderr).toBe(0);
      const dir = join(w.data, "releases", V2.name);
      const release = readFileSync(join(dir, "release.txt"));
      const second = serveIndex(w, { serial: 7, prev: sha(first), releases: [V2] }, { counter: 12 });
      const refresh = run(w, shell, ["refresh"]);
      expect(refresh.status, refresh.stderr).toBe(0);
      expect(argvOf(w)).toContain(`${dir}:/release:ro`);
      expect(readFileSync(join(dir, "index.txt"))).toEqual(second);
      expect(readFileSync(join(dir, "release.txt"))).toEqual(release);
    });

    it("downloads both signed OCI layouts for launcher 3 setup and upgrade", () => {
      for (const args of [["setup"], ["upgrade", "--plan"]]) {
        const { w, stored } = fresh();
        w.publish(V2, { minLauncher: 3 });
        serveIndex(w, { serial: 6, prev: sha(stored), releases: [V1, V2] });
        const r = run(w, shell, args);
        expect(r.status, r.stderr).toBe(0);
        const refresh = run(w, shell, ["base-update", "--to", V2.name, "--plan"]);
        expect(refresh.status, refresh.stderr).toBe(0);
        for (const arch of ["amd64", "arm64"]) {
          expect(statSync(join(w.data, "releases", V2.name, `image-linux-${arch}.oci.tar`)).isFile()).toBe(true);
        }
      }
    });

    it("stops setup on an expired index unless a release is named, which says freshness is not proven", () => {
      const { w } = fresh({ next: { expires: ago(DAY) } });
      const expired = run(w, shell, ["setup"]);
      expect(code(expired)).toBe("INDEX_EXPIRED_SELECTION_REQUIRED");
      expect(expired.status).toBe(ExitCode.CONFIG_INVALID);
      const r = run(w, shell, ["setup", "--to", "v1.1.0"]);
      expect(r.status).toBe(0);
      expect(r.stdout).toContain("freshness not proven: a newer release may exist");
      const bundle = run(w, shell, ["bundle", "fetch", "v1.1.0"]);
      expect(code(bundle)).toBe("BUNDLE_INDEX_EXPIRED");
      expect(bundle.status).toBe(ExitCode.FAILED);
    });

    it.each(["release.txt", "warden", "release.json", "image-linux-amd64.oci.tar", "image-linux-arm64.oci.tar"])(
      "rejects an incomplete stored release missing %s",
      (file) => {
        const { w } = fresh({ minLauncher: 3 });
        expect(run(w, shell, ["verify"]).stdout).toContain("No release is stored yet.");
        expect(run(w, shell, ["setup"]).status).toBe(0);
        const path = join(w.data, "releases", V2.name, file);
        renameSync(path, `${path}.saved`);
        writeFileSync(w.curlLog, "");
        const bad = run(w, shell, ["verify"]);
        expect(bad.status).not.toBe(0);
        expect(bad.stdout).not.toMatch(/Verified |No release/);
        symlinkSync(`${path}.saved`, path);
        expect(run(w, shell, ["verify"]).status).not.toBe(0);
        expect(w.requests()).toEqual([]);
      },
    );

    it("allows only the missing other image in an older stored layout", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"]).status).toBe(0);
      const release = join(w.data, "releases", V2.name);
      const other = join(release, `image-linux-${HOST_ARCH === "amd64" ? "arm64" : "amd64"}.oci.tar`);
      expect(existsSync(other)).toBe(false);
      expect(run(w, shell, ["verify"]).status).toBe(0);
      writeFileSync(other, "damaged");
      expect(code(run(w, shell, ["verify"]))).toBe("FILE_HASH");
      rmSync(other);
      rmSync(join(release, `image-linux-${HOST_ARCH}.oci.tar`));
      expect(code(run(w, shell, ["verify"]))).toBe("IMAGE_MISSING");
    });

    it.each([
      ["tar", "exit 2"],
      ["cp", "case $1 in */out.tar) exit 1 ;; esac"],
      ["mv", "case $1 in */tmp/b) exit 1 ;; esac"],
      ["mv", "case $1 in */tmp/b) exit 0 ;; esac"],
      ["mv", 'case $1 in */tmp/b) echo incomplete >"$2"; exit 0 ;; esac'],
    ])("refuses a failed bundle export at %s (%s)", (tool, fault) => {
      const { w } = fresh();
      writeFileSync(join(w.bin, tool), `#!/bin/sh\n${fault}\nexec /bin/${tool} "$@"\n`, { mode: 0o755 });
      const result = run(w, shell, ["bundle", "fetch", V2.name]);
      expect(code(result), result.stderr).toBe("BUNDLE");
      expect(result.status).not.toBe(0);
      expect(result.stdout).not.toMatch(/Wrote |On the install host/);
    });

    it.each([
      ["selfplay", "--verify", "--map", "techniques.json"],
      ["license", "check", "warden.license"],
      ["authority", "verify", "--from", "run.export"],
    ])("keeps cold offline %s local with zero, one or several stored releases", (...cmd) => {
      const { w } = fresh();
      const work = join(w.dir, "work");
      mkdirSync(work);
      writeFileSync(join(work, "warden.license"), "{}");
      const offline = () => {
        writeFileSync(w.curlLog, "");
        const result = run(w, shell, cmd, { cwd: work, env: { WD_OFFLINE: "yes" } });
        expect(w.requests()).toEqual([]);
        return result;
      };
      const curl = join(w.bin, "curl");
      writeFileSync(
        curl,
        readFileSync(curl, "utf8").replace(
          "#!/bin/sh",
          '#!/bin/sh\nif [ -n "$WD_OFFLINE" ]; then echo fetch >>"$WD_CURL_LOG"; exit 99; fi',
        ),
      );
      const empty = offline();
      expect(code(empty)).toBe("RELEASE_NOT_STORED");
      expect(empty.stderr).toContain("warden help bundle");
      expect(run(w, shell, ["bundle", "fetch", V2.name]).status).toBe(0);
      const cached = offline();
      expect(cached.status, cached.stderr).toBe(0);
      const receipt = join(w.data, "releases", V2.name, "publication.txt");
      const published = readFileSync(receipt);
      writeFileSync(receipt, `${ago(DAY)}\n`);
      expect(offline().stderr).toContain("72-hour wait");
      writeFileSync(receipt, published);
      const file = join(w.data, "releases", V2.name, "warden");
      renameSync(file, `${file}.saved`);
      expect(code(offline())).toBe("FILE_HASH");
      renameSync(`${file}.saved`, file);
      expect(run(w, shell, ["bundle", "fetch", V1.name]).status).toBe(0);
      const selected = (release: Rel) => {
        const result = offline();
        expect(result.status, result.stderr).toBe(0);
        expect(argvOf(w)).toContain(imageIds(release, HOST_ARCH)[1]);
        expect(result.stderr).not.toContain("bundle fetch");
      };
      // The older release was stored last. Only the signed index orders them.
      selected(V2);
      writeFileSync(receipt, `${ago(DAY)}\n`);
      selected(V1);
      writeFileSync(receipt, published);
      const index = readFileSync(join(w.data, "trust", "index.txt"));
      serveIndex(w, { serial: 7, prev: sha(index), releases: [V1, V2, RC], withdraw: [V2.seq] }, { counter: 12 });
      expect(run(w, shell, ["releases"]).status).toBe(0);
      selected(V1);
    });

    it("re-verifies stored releases offline and catches a changed stored file", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"]).status).toBe(0);
      writeFileSync(w.curlLog, "");
      const ok = run(w, shell, ["verify"]);
      expect(ok.stdout).toContain("Verified v1.1.0");
      expect(w.requests()).toEqual([]);
      const f = join(w.data, "releases", "v1.1.0", "release.json");
      rmSync(f);
      writeFileSync(f, "{}\n");
      expect(code(run(w, shell, ["verify"]))).toBe("FILE_HASH");
      expect(w.requests()).toEqual([]);
    });

    it("writes a bundle that another machine verifies and installs from with no network", () => {
      const { w } = fresh();
      const b = run(w, shell, ["bundle", "fetch", "v1.1.0"], { cwd: w.dir });
      expect(b.stderr).toBe("");
      expect(b.status).toBe(0);
      const wdb = join(w.dir, "warden-v1.1.0.wdb");
      expect(statSync(wdb).isFile()).toBe(true);
      // A second machine still at serial 5, offline.
      const other = world();
      worlds.push(other);
      rmSync(other.site, { recursive: true });
      const before = trustOf(other);
      const v = run(other, shell, ["verify", wdb]);
      expect(v.stderr).toBe("");
      expect(v.stdout).toContain("Verified v1.1.0 from the bundle");
      expect(trustOf(other)).toEqual(before);
      expect(code(run(other, shell, ["setup", "--bundle", wdb]))).toBe("RELEASE_PUBLICATION_UNPROVEN");
      const open = join(w.dir, "counterfeit");
      mkdirSync(open);
      untar(wdb, open);
      writeFileSync(join(open, "wdb", V2.name, "publication.txt"), `${V2.date}\n`);
      const counterfeit = join(w.dir, "counterfeit.wdb");
      tar(counterfeit, open, ["wdb"]);
      // wd_published only accepts HTTPS header captures. A bundle receipt cannot start the age clock.
      expect(code(run(other, shell, ["setup", "--to", V2.name, "--bundle", counterfeit]))).toBe(
        "RELEASE_PUBLICATION_UNPROVEN",
      );
      expect(code(run(other, shell, ["setup", "--bundle", wdb, "--now"]))).toBe("USAGE");
      const expectMismatch = () => {
        const mismatch = run(other, shell, ["setup", "--to", V1.name, "--bundle", wdb, "--now"]);
        expect(code(mismatch)).toBe("RELEASE_PINNED");
        expect(mismatch.stderr).toContain(`The bundle carries ${V2.name}, but --to names ${V1.name}.`);
      };
      expectMismatch();
      const installed = join(other.data, "estate", "installer-release");
      mkdirSync(dirname(installed), { recursive: true });
      writeFileSync(installed, `${V1.name}\n`);
      expectMismatch();
      rmSync(installed);
      const s = run(other, shell, ["setup", "--to", V2.name, "--bundle", wdb, "--now"]);
      expect(s.stderr).toBe("");
      expect(s.stdout).toContain("Verified Warden v1.1.0");
      expect(other.requests()).toEqual([]);
      expect(stateOf(other)).toContain("index-serial 6");
    });

    it("validates archive signatures and files before any clean, installed or receipt continuation can run", () => {
      const { w } = fresh();
      expect(run(w, shell, ["bundle", "fetch", "--to", V2.name], { cwd: w.dir }).status).toBe(0);
      const bundle = join(w.dir, `warden-${V2.name}.wdb`);
      const archive = (name: string, edit: (root: string) => void) => {
        const open = join(w.dir, name);
        mkdirSync(open);
        untar(bundle, open);
        edit(join(open, "wdb"));
        const path = join(w.dir, `${name}.wdb`);
        tar(path, open, ["wdb"]);
        return path;
      };
      const unsigned = archive("unsigned", (root) => {
        const dir = join(root, V2.name);
        for (const file of readdirSync(dir)) {
          if (file.endsWith(".sig")) rmSync(join(dir, file));
        }
      });
      const tampered = archive("tampered", (root) => {
        const files = join(root, "sha256");
        const [file] = readdirSync(files);
        expect(file).toBeDefined();
        writeFileSync(join(files, file as string), "changed");
      });
      const estate = join(w.data, "estate");
      mkdirSync(estate, { recursive: true });
      const marker = join(estate, "installer-release");
      const planning = join(estate, "planning-release");
      const setup = ["setup", "--to", V2.name, "--now"];
      expect(run(w, shell, ["setup", "--to", V1.name, "--now"]).status).toBe(0);
      const expectRejected = (args: string[]) => {
        const before = tree(w.data);
        const trust = trustOf(w);
        const requests = w.requests();
        for (const [path, refusal] of [
          [unsigned, "RELEASE_UNSIGNED"],
          [tampered, "FILE_HASH"],
        ] as const) {
          const result = run(w, shell, [...args, "--bundle", path]);
          expect(code(result), result.stderr).toBe(refusal);
          expect(tree(w.data)).toEqual(before);
          expect(trustOf(w)).toEqual(trust);
          expect(w.requests()).toEqual(requests);
        }
      };
      rmSync(marker, { force: true });
      rmSync(planning, { force: true });
      const clean = fresh().w;
      for (const [path, refusal] of [
        [unsigned, "RELEASE_UNSIGNED"],
        [tampered, "FILE_HASH"],
      ] as const) {
        const state = trustOf(clean);
        expect(code(run(clean, shell, [...setup, "--bundle", path]))).toBe(refusal);
        expect(trustOf(clean)).toEqual(state);
        expect(ran(clean)).toBe(false);
      }
      expectRejected(setup);
      writeFileSync(marker, `${V1.name}\n`);
      expectRejected(setup);
      expectRejected(["upgrade", "--to", V2.name, "--plan", "--now"]);
      writeFileSync(marker, `${V2.name}\n`);
      expectRejected(setup);
      expectRejected(["setup", "receipt", "--to", V2.name]);
      expectRejected(["base-update", "--to", V2.name, "--plan", "--now"]);
      rmSync(marker);
      writeFileSync(planning, `${V2.name}\n`);
      expectRejected(["setup", "receipt", "--to", V2.name]);
      writeFileSync(marker, `${V2.name}\n`);
      const duplicate = run(w, shell, [...setup, "--bundle", unsigned, "--bundle", bundle]);
      expect(code(duplicate)).toBe("USAGE");
      const intact = run(w, shell, [...setup, "--bundle", bundle]);
      expect(intact.status, intact.stderr).toBe(0);
    }, 300_000);

    // an offline install plans the move from the release it verified out of a bundle, not from the website.
    it("plans an upgrade from a bundle with no network, and says which source the index was missing from", () => {
      const { w } = fresh();
      const b = run(w, shell, ["bundle", "fetch", "v1.1.0"], { cwd: w.dir });
      expect(b.status, b.stderr).toBe(0);
      const wdb = join(w.dir, "warden-v1.1.0.wdb");
      const other = world();
      worlds.push(other);
      rmSync(other.site, { recursive: true });
      const offline = run(other, shell, ["upgrade", "--plan"]);
      expect(code(offline)).toBe("INDEX_FETCH");
      expect(offline.stderr).toContain("work offline by adding --bundle <file>");
      const asked = other.requests().length;
      expect(code(run(other, shell, ["upgrade", "--to", V2.name, "--plan", "--bundle", wdb]))).toBe(
        "RELEASE_PUBLICATION_UNPROVEN",
      );
      const u = run(other, shell, ["upgrade", "--to", V2.name, "--plan", "--bundle", wdb, "--now"]);
      expect(u.stderr).toBe("");
      expect(argvOf(other).slice(-5)).toEqual(["setup", "upgrade", "--plan", "--to", "v1.1.0"]);
      expect(other.requests().slice(asked)).toEqual([]);
      // Under load this took 104.3 s. It creates a signed bundle and exercises both network-free planning paths.
    }, 315_000);

    it("refuses an upgrade from a bundle whose release record was altered, before setup runs", () => {
      const { w } = fresh();
      expect(run(w, shell, ["bundle", "fetch", "v1.1.0"], { cwd: w.dir }).status).toBe(0);
      const open = join(w.dir, "open");
      mkdirSync(open);
      untar(join(w.dir, "warden-v1.1.0.wdb"), open);
      const record = join(open, "wdb", "v1.1.0", "release.txt");
      expect(statSync(record).isFile()).toBe(true);
      writeFileSync(record, "wardensec-release 2\nend\n");
      tar(join(w.dir, "bad.wdb"), open, ["wdb"]);
      const other = world();
      worlds.push(other);
      rmSync(other.site, { recursive: true });
      const u = run(other, shell, ["upgrade", "--to", V2.name, "--plan", "--bundle", join(w.dir, "bad.wdb"), "--now"]);
      expect(u.status).toBe(1);
      expect(code(u)).toBe("RELEASE_HASH");
      expect(() => statSync(join(other.dir, "engine", "argv"))).toThrow();
      // Under load this took 101.7 s. It fetches, unpacks, alters and re-verifies a signed bundle.
    }, 310_000);

    const history = () => {
      const fixture = deepHistory();
      const w = world(HISTORY_GENESIS);
      worlds.push(w);
      cpSync(fixture.site, w.site, { recursive: true });
      return w;
    };
    const staged = (w: World) =>
      readdirSync(join(w.data, "releases", "v1.1.0", "index"))
        .filter((n) => n.endsWith(".txt"))
        .map((n) => Number(n.slice(0, -4)))
        .sort((a, b) => a - b);

    it("stages the signed index history to the published depth, and a bundle carries all of it", () => {
      const w = history();
      expect(run(w, shell, ["setup", "--to", "v1.1.0", "--now"]).status).toBe(0);
      expect(staged(w)).toEqual(Array.from({ length: 63 }, (_, i) => i + 7));
      const at = join(w.data, "releases", "v1.1.0", "index");
      for (const k of w.relKeys) expect(statSync(join(at, `7.txt.${k.kid}.sig`)).isFile()).toBe(true);
      const b = run(w, shell, ["bundle", "fetch", "--to", "v1.1.0", "--now"], { cwd: w.dir });
      expect(b.stderr).toBe("");
      const other = world(HISTORY_GENESIS);
      worlds.push(other);
      rmSync(other.site, { recursive: true });
      const replay = run(other, shell, [
        "setup",
        "--to",
        V2.name,
        "--bundle",
        join(w.dir, "warden-v1.1.0.wdb"),
        "--now",
      ]);
      expect(replay.status, replay.stderr).toBe(0);
      expect(staged(other)).toEqual(Array.from({ length: 69 }, (_, i) => i + 1));
      // Under load this took 298.3 s. Staging, packing and replay each verify the full history.
    }, 900_000);

    it("stops the staged history at a log entry short of its signatures, and a bundle refuses it", () => {
      const w = history();
      for (const k of w.relKeys) rmSync(join(w.site, `log/30.txt.${k.kid}.sig`));
      expect(run(w, shell, ["setup", "--to", "v1.1.0", "--now"]).status).toBe(0);
      expect(staged(w)).toEqual(Array.from({ length: 39 }, (_, i) => i + 31));
      const b = run(w, shell, ["bundle", "fetch", "--to", "v1.1.0", "--now"], { cwd: w.dir });
      expect(code(b)).toBe("INDEX_FETCH");
      expect(b.stderr).toContain("Release index 30 could not be fetched with its signatures.");
      // Under load this took 104.3 s because the launcher stages and checks two histories.
    }, 315_000);

    // Root 2 distrusts a key that signed log 6. Index 7, signed under root 2, names log 6 by hash.
    const skipped = (o: { distrust: boolean; unsigned?: boolean }) => {
      const w = world();
      worlds.push(w);
      w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
      const [kept, lost] = w.relKeys as [TestSigner, TestSigner];
      const next = rootText({
        serial: 2,
        root: ROOT2_ROOT,
        release: ROOT2_REL,
        witnesses: [],
        thresholds: [2, 2, 0],
        ...(o.distrust ? { distrust: [lost.kid] } : {}),
      });
      w.put("root/2.txt", next);
      w.sign("root/2.txt", next, [...ROOT1_ROOT, ...ROOT2_ROOT], ROOT_NAMESPACE);
      const l6 = indexText({ serial: 6, prev: storedSha(w), releases: [] }, (r) => sha(r.name));
      w.put("log/6.txt", l6);
      w.sign("log/6.txt", l6, o.unsigned ? [kept] : [kept, lost], INDEX_NS, 11);
      serveIndex(w, { serial: 7, root: 2, prev: sha(l6), releases: [V2] }, { keys: ROOT2_REL.slice(0, 2), counter: 1 });
      return { w, kept };
    };

    it("stages the history a now distrusted key signed, by the hash the next index names", () => {
      const { w, kept } = skipped({ distrust: true });
      const r = run(w, shell, ["setup", "--to", V2.name, "--now"]);
      expect(r.status, r.stderr).toBe(0);
      expect(staged(w)).toEqual([5, 6]);
      const at = join(w.data, "releases", "v1.1.0", "index");
      expect(readFileSync(join(at, "6.txt"))).toEqual(readFileSync(join(w.site, "log", "6.txt")));
      // Only a signature that still counts goes with it.
      expect(readdirSync(at).filter((n) => n.startsWith("6.txt."))).toEqual([`6.txt.${kept.kid}.sig`]);
    });

    it("stages no history whose signature is merely missing after a root change", () => {
      const { w } = skipped({ distrust: false, unsigned: true });
      expect(run(w, shell, ["setup", "--to", V2.name, "--now"]).status).toBe(0);
      expect(existsSync(join(w.data, "releases", "v1.1.0", "index"))).toBe(false);
    });

    it("stages a reset's target in place of the history the root set aside", () => {
      const { w } = skipped({ distrust: true });
      // As a launcher installed at index 7 holds it: root 2 resets to index 5, so index 7 extends 5 and not 6.
      const trust = join(w.data, "trust");
      const five = readFileSync(join(w.site, "log", "5.txt"));
      const resets = rootText({
        serial: 2,
        root: ROOT2_ROOT,
        release: ROOT2_REL,
        witnesses: [],
        thresholds: [2, 2, 0],
        distrust: [w.relKeys[1]?.kid as string],
        reset: [5, sha(five)],
      });
      w.put("root/2.txt", resets);
      w.sign("root/2.txt", resets, [...ROOT1_ROOT, ...ROOT2_ROOT], ROOT_NAMESPACE);
      const top = serveIndex(
        w,
        { serial: 7, root: 2, prev: sha(five), releases: [V2] },
        { keys: ROOT2_REL.slice(0, 2), counter: 1 },
      );
      writeFileSync(join(trust, "root-2.txt"), resets);
      writeFileSync(join(trust, "index.txt"), top);
      writeFileSync(
        join(trust, "state"),
        `root-serial 2\nindex-serial 7\nindex-sha256 ${sha(top)}\nseen-seq 0\nfirst-seen 7 ${ago(20 * DAY)}\n`,
      );
      const r = run(w, shell, ["setup", "--to", V2.name, "--now"]);
      expect(r.status, r.stderr).toBe(0);
      expect(staged(w)).toEqual([5]);
    });

    // Index 2 is bad, and this launcher stored it. Root 2 resets to index 1, and index RESETAT goes back there.
    const farReset = (resetAt: number, top: number) => {
      const w = world(HISTORY_GENESIS);
      worlds.push(w);
      w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
      const target = storedSha(w);
      serveIndex(w, { serial: 2, prev: target, releases: [], minimum: 9 });
      expect(run(w, shell, ["releases"]).status).toBe(0);
      expect(stateOf(w)).toContain("index-serial 2\n");
      const root = rootText({
        serial: 2,
        root: ROOT2_ROOT,
        release: ROOT2_REL,
        witnesses: [],
        thresholds: [2, 2, 0],
        reset: [1, target],
      });
      w.put("root/2.txt", root);
      w.sign("root/2.txt", root, [...ROOT1_ROOT, ...ROOT2_ROOT], ROOT_NAMESPACE);
      const keys = ROOT2_REL.slice(0, 2);
      let prev = target;
      for (let n = resetAt; n < top; n++) {
        const log = indexText({ serial: n, root: 2, prev, releases: [] }, (r) => sha(r.name));
        w.put(`log/${n}.txt`, log);
        w.sign(`log/${n}.txt`, log, keys, INDEX_NS, n);
        prev = sha(log);
      }
      serveIndex(w, { serial: top, root: 2, prev, releases: [V2] }, { keys, counter: top });
      return w;
    };
    const setupV2 = ["setup", "--to", V2.name, "--now"];

    it.each([
      ["index 64 is the reset", 64, 64, [1]],
      ["index 65 is the reset", 65, 65, [1]],
      ["index 100 is the reset", 100, 100, [1]],
      ["the reset is one below index 66", 65, 66, [1, 65]],
      ["the reset is index 3 of 65", 3, 65, [1, ...Array.from({ length: 62 }, (_, i) => i + 3)]],
    ])(
      "recovers from index 2 and stages the reset's target when %s",
      (_case, resetAt, top, want) => {
        const w = farReset(resetAt, top);
        const r = run(w, shell, setupV2);
        expect(r.status, r.stderr).toBe(0);
        expect(stateOf(w)).toContain(`index-serial ${top}\n`);
        expect(staged(w)).toEqual(want);
        const at = join(w.data, "releases", "v1.1.0", "index");
        expect(readFileSync(join(at, "1.txt"))).toEqual(readFileSync(join(w.site, "log", "1.txt")));
        for (const k of w.relKeys) expect(statSync(join(at, `1.txt.${k.kid}.sig`)).isFile()).toBe(true);
      },
      900_000,
    );

    const spoil = (w: World, fault: string) => {
      if (fault === "missing") return rmSync(join(w.site, "log", "1.txt"));
      const other = indexText({ ...HISTORY_GENESIS, minimum: 1 }, (r) => sha(r.name));
      w.put("log/1.txt", other);
      w.sign("log/1.txt", other, w.relKeys, INDEX_NS, 90);
    };

    it.each(["missing", "altered"])("never stages a far reset's target that is %s", (fault) => {
      const w = farReset(65, 65);
      spoil(w, fault);
      const before = trustOf(w);
      expect(code(run(w, shell, setupV2))).toBe("INDEX_HISTORY_FORKED");
      expect(trustOf(w)).toEqual(before);
      // One that already moved to index 65 leaves the target out, and A03 then refuses the directory by name.
      const moved = farReset(65, 65);
      expect(run(moved, shell, ["releases"]).status).toBe(0);
      spoil(moved, fault);
      const r = run(moved, shell, setupV2);
      expect(r.status, r.stderr).toBe(0);
      expect(existsSync(join(moved.data, "releases", "v1.1.0", "index"))).toBe(false);
    });

    it.each([
      ["missing", 2],
      ["altered", 2],
      ["missing", 65],
      ["altered", 65],
    ])("makes no bundle when the reset's target is %s and index %i is stored", (fault, stored) => {
      const w = farReset(65, 65);
      if (stored === 65) expect(run(w, shell, ["releases"]).status).toBe(0);
      expect(stateOf(w)).toContain(`index-serial ${stored}\n`);
      spoil(w, fault);
      const before = trustOf(w);
      const r = run(w, shell, ["bundle", "fetch", "--to", V2.name, "--now"], { cwd: w.dir });
      expect(code(r), r.stderr).toBe("INDEX_FETCH");
      expect(r.status).toBe(75);
      expect(r.stderr).toContain(
        "Release index 1 could not be fetched with its signatures and the hash a signed root's reset names.",
      );
      expect(readdirSync(w.dir).filter((n) => n.endsWith(".wdb"))).toEqual([]);
      expect(trustOf(w)).toEqual(before);
    });

    it("makes and reads a bundle of a reset only with the exact index the root names", () => {
      const w = farReset(65, 65);
      expect(run(w, shell, ["releases"]).status).toBe(0);
      expect(stateOf(w)).toContain("index-serial 65\n");
      const fetch = ["bundle", "fetch", "--to", V2.name, "--now"];
      const wdb = join(w.dir, `warden-${V2.name}.wdb`);
      const made = run(w, shell, fetch, { cwd: w.dir });
      expect(made.status, made.stderr).toBe(0);
      const target = readFileSync(join(w.site, "log", "1.txt"));
      const other = indexText({ ...HISTORY_GENESIS, minimum: 1 }, (r) => sha(r.name));
      expect(sha(other)).not.toBe(sha(target));

      // A machine stopped at the bad index 2 recovers from that bundle with no network, and only from that one.
      const open = join(w.dir, "swapped");
      mkdirSync(open);
      untar(wdb, open);
      expect(readFileSync(join(open, "wdb", "log", "1.txt"))).toEqual(target);
      writeFileSync(join(open, "wdb", "log", "1.txt"), other);
      for (const k of w.relKeys)
        writeFileSync(join(open, "wdb", "log", `1.txt.${k.kid}.sig`), k.sign(other, INDEX_NS, { counter: 90 }));
      const swapped = join(w.dir, "swapped.wdb");
      tar(swapped, open, ["wdb"]);
      const names =
        "Release index 1 could not be fetched with its signatures and the hash a signed root's reset names.";
      const read = run(w, shell, ["verify", swapped]);
      expect(code(read), read.stderr).toBe("INDEX_FETCH");
      expect(read.stderr).toContain(names);
      const stuck = farReset(65, 65);
      rmSync(stuck.site, { recursive: true });
      const before = trustOf(stuck);
      expect(run(stuck, shell, ["setup", "--to", V2.name, "--bundle", swapped, "--now"]).status).toBe(1);
      expect(trustOf(stuck)).toEqual(before);
      const good = run(stuck, shell, ["setup", "--to", V2.name, "--bundle", wdb, "--now"]);
      expect(good.status, good.stderr).toBe(0);
      expect(staged(stuck)).toEqual([1]);

      // The release keys signed the replacement too, and it is still not the index the root keys named.
      rmSync(wdb);
      w.put("log/1.txt", other);
      w.sign("log/1.txt", other, w.relKeys, INDEX_NS, 90);
      const refused = run(w, shell, fetch, { cwd: w.dir });
      expect(code(refused), refused.stderr).toBe("INDEX_FETCH");
      expect(refused.stderr).toContain(names);
      expect(existsSync(wdb)).toBe(false);
    });

    // This launcher stored index 65. Index 64, under root 2, follows index 63, whose hash root 2 pairs with SERIAL.
    const oddReset = (serial: string) => {
      const w = world({ serial: 62, prev: sha("61"), releases: [] });
      worlds.push(w);
      w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
      const keys = ROOT2_REL.slice(0, 2);
      const log63 = indexText({ serial: 63, prev: storedSha(w), releases: [] }, (r) => sha(r.name));
      w.put("log/63.txt", log63);
      w.sign("log/63.txt", log63, w.relKeys, INDEX_NS, 63);
      const log64 = indexText({ serial: 64, root: 2, prev: sha(log63), releases: [] }, (r) => sha(r.name));
      w.put("log/64.txt", log64);
      w.sign("log/64.txt", log64, keys, INDEX_NS, 64);
      const top = serveIndex(w, { serial: 65, root: 2, prev: sha(log64), releases: [V2] }, { keys, counter: 65 });
      const plain = rootText({
        serial: 2,
        root: ROOT2_ROOT,
        release: ROOT2_REL,
        witnesses: [],
        thresholds: [2, 2, 0],
        reset: [7, sha(log63)],
      }).toString("latin1");
      const root = Buffer.from(plain.replace("\nreset 7 ", `\nreset ${serial} `), "latin1");
      expect(root.toString("latin1")).toContain(`\nreset ${serial} ${sha(log63)}\nend\n`);
      w.put("root/2.txt", root);
      w.sign("root/2.txt", root, [...ROOT1_ROOT, ...ROOT2_ROOT], ROOT_NAMESPACE);
      const move = () => {
        const trust = join(w.data, "trust");
        writeFileSync(join(trust, "root-2.txt"), root);
        writeFileSync(join(trust, "index.txt"), top);
        writeFileSync(
          join(trust, "state"),
          `root-serial 2\nindex-serial 65\nindex-sha256 ${sha(top)}\nseen-seq 0\nfirst-seen 65 ${ago(20 * DAY)}\n`,
        );
      };
      const logs = () => w.requests().flatMap((q) => /\/log\/(\d+)\.txt$/.exec(q)?.[1] ?? []);
      return { w, move, logs };
    };

    it.each([
      ["the index that names it", "64"],
      ["a later index", "66"],
      ["the highest serial a root may name", "999999999"],
    ])("never follows a reset to %s, and keeps the history already staged", (_case, serial) => {
      const { w, move, logs } = oddReset(serial);
      move();
      const r = run(w, shell, setupV2);
      expect(r.status, r.stderr).toBe(0);
      expect(logs()).toEqual(["64"]);
      expect(staged(w)).toEqual([64]);
      const at = join(w.data, "releases", V2.name, "index");
      expect(readFileSync(join(at, "64.txt"))).toEqual(readFileSync(join(w.site, "log", "64.txt")));
      expect(readdirSync(at).filter((n) => n.startsWith("64.txt.")).length).toBe(2);
      // A bundle has to carry the target, so it stops there, with no second read of that serial.
      const b = run(w, shell, ["bundle", "fetch", "--to", V2.name, "--now"], { cwd: w.dir });
      expect(code(b), b.stderr).toBe("INDEX_FETCH");
      expect(b.stderr).toContain(`Release index ${serial} could not be fetched`);
      expect(logs()).toEqual(["64", "64"]);
      // A launcher that has not stored index 65 refuses the history itself.
      const behind = oddReset(serial).w;
      const before = trustOf(behind);
      expect(code(run(behind, shell, ["releases"]))).toBe("INDEX_HISTORY_FORKED");
      expect(trustOf(behind)).toEqual(before);
    });

    it.each(["x", "-1", "063", "6.3", "1000000000"])("refuses a signed root whose reset names serial %s", (serial) => {
      const { w, move, logs } = oddReset(serial);
      const before = trustOf(w);
      const fetched = run(w, shell, ["releases"]);
      expect(fetched.status).toBe(1);
      expect(trustOf(w)).toEqual(before);
      move();
      const stored = run(w, shell, setupV2);
      expect(code(stored), stored.stderr).toBe("ROOT_GRAMMAR");
      expect(logs()).toEqual([]);
      expect(existsSync(join(w.data, "releases", V2.name))).toBe(false);
    });

    it("fetches the newest adoptable release when no release is named, and prints the file it wrote", () => {
      const { w } = fresh();
      const b = run(w, shell, ["bundle", "fetch"], { cwd: w.dir });
      expect(b.stderr).toBe("");
      expect(b.status).toBe(0);
      const wdb = join(w.dir, "warden-v1.1.0.wdb");
      expect(b.stdout).toContain(`Wrote '${wdb}'`);
      expect(statSync(wdb).isFile()).toBe(true);
      expect(code(run(w, shell, ["bundle", "fetch", "v1.1.0", "v1.0.0"]))).toBe("USAGE");
      expect(code(run(w, shell, ["bundle", "fetch", "--later"]))).toBe("USAGE");
      const missing = run(w, shell, ["bundle", "fetch", "--to"]);
      expect(code(missing)).toBe("USAGE");
      expect(missing.stderr).toBe("USAGE: --to needs the name of a release.\nNext:\n  warden help bundle\n");
    });

    it("keeps the exact release and root pinned when an older release is eligible", () => {
      const { w } = fresh({ publish: [V1, YOUNG] });
      const pin = `--root-sha256=${sha(ROOT1)}`;
      const bundle = `./warden-${YOUNG.name}.wdb`;
      const fetch = [pin, "bundle", "fetch", "--to", YOUNG.name];
      const verify = [pin, "verify", "--to", YOUNG.name, bundle];
      const setup = [pin, "setup", "--to", YOUNG.name];
      expect(code(run(w, shell, [`--root-sha256=${"0".repeat(64)}`, ...fetch.slice(1)]))).toBe("ROOT_PIN");
      expect(w.requests()).toEqual([]);
      expect(code(run(w, shell, fetch))).toBe("RELEASE_TOO_YOUNG");
      expect(code(run(w, shell, setup))).toBe("RELEASE_TOO_YOUNG");
      expect(code(run(w, shell, [pin, "base-update", "--to", YOUNG.name, "--plan"]))).toBe("RELEASE_TOO_YOUNG");
      expect(code(run(w, shell, [pin, "org", "--to", YOUNG.name, "111122223333"]))).toBe("RELEASE_TOO_YOUNG");
      expect(w.requests().some((path) => path.includes(V1.name))).toBe(false);
      const fetched = run(w, shell, [...fetch, "--now"]);
      expect(fetched.status, fetched.stderr).toBe(0);
      expect(fetched.stdout).toContain(`warden ${verify.slice(0, -1).join(" ")} '${bundle}'`);
      expect(fetched.stdout).toContain(`warden ${setup.join(" ")} --bundle '${bundle}' --now`);
      expect(run(w, shell, verify).stdout).toContain(`Verified ${YOUNG.name} from the bundle`);
      expect(run(w, shell, [...verify.slice(0, 3), V1.name, bundle]).status).not.toBe(0);
      stubEngine(w, "podman");
      const offline = run(w, shell, [...setup, "--bundle", bundle, "--now"]);
      expect(offline.status, offline.stderr).toBe(0);
      expect(offline.stdout).toContain(`Verified Warden ${YOUNG.name}`);
    });

    it("refuses a bundle holding a path outside wdb/ or a link, before unpacking anything", () => {
      const { w } = fresh();
      mkdirSync(join(w.dir, "b", "wdb"), { recursive: true });
      writeFileSync(join(w.dir, "b", "wdb", "format"), "wardensec-bundle 1\n");
      writeFileSync(join(w.dir, "b", "x"), "x");
      tar(join(w.dir, "outside.wdb"), join(w.dir, "b"), ["wdb", "x"]);
      symlinkSync("/etc/hosts", join(w.dir, "b", "wdb", "index.txt"));
      tar(join(w.dir, "link.wdb"), join(w.dir, "b"), ["wdb"]);
      for (const f of ["outside.wdb", "link.wdb"]) {
        const refused = run(w, shell, ["verify", join(w.dir, f)]);
        expect(code(refused), f).toBe("BUNDLE");
        // Without a named release or local verified index, never print a non-runnable <release> placeholder.
        expect(refused.stderr, f).toContain("\nNext:\n  See warden help bundle to download a release bundle.\n");
        expect(refused.stderr, f).not.toContain("<release>");
      }
      const named = run(w, shell, ["verify", "--to", V2.name, join(w.dir, "link.wdb")]);
      expect(named.stderr).toMatch(/\nNext:\n {2}warden (--root-sha256=\S+ )?bundle fetch --to \S+\n/);
      expect(named.stderr).toContain(`bundle fetch --to ${V2.name}\n`);
    });

    // The site serves each release's THIRD-PARTY-NOTICES.txt beside its record, so a bundle made from the served
    // directory carries it. That one name, directly in a release's directory, is admitted; every other upper-case
    // name, and that name anywhere else or as a link, is still refused before anything is unpacked.
    it("admits a release directory's THIRD-PARTY-NOTICES.txt in a bundle and refuses every other upper-case name", () => {
      const { w } = fresh();
      expect(run(w, shell, ["bundle", "fetch", V2.name], { cwd: w.dir }).status).toBe(0);
      const open = join(w.dir, "open");
      mkdirSync(open);
      untar(join(w.dir, `warden-${V2.name}.wdb`), open);
      const plain = (rel: string) => {
        mkdirSync(join(open, "wdb", rel, ".."), { recursive: true });
        writeFileSync(join(open, "wdb", rel), "Third-party notices\n");
        return () => rmSync(join(open, "wdb", rel));
      };
      const verify = (name: string) => {
        tar(join(w.dir, name), open, ["wdb"]);
        return run(w, shell, ["verify", "--to", V2.name, join(w.dir, name)]);
      };
      const served = plain(`${V2.name}/THIRD-PARTY-NOTICES.txt`);
      const admitted = verify("notices.wdb");
      expect(admitted.status, admitted.stderr).toBe(0);
      expect(admitted.stdout).toContain(`Verified ${V2.name} from the bundle`);
      served();
      for (const rel of [
        "EVIL.txt",
        "THIRD-PARTY-NOTICES.txt",
        `${V2.name}/OTHER.txt`,
        `${V2.name}/THIRD-PARTY-NOTICES.TXT`,
        `${V2.name}/sub/THIRD-PARTY-NOTICES.txt`,
        `releases/${V2.name}/THIRD-PARTY-NOTICES.txt`,
        "sha256/THIRD-PARTY-NOTICES.txt",
      ]) {
        const undo = plain(rel);
        expect(code(verify(`refused-${rel.replaceAll("/", "-")}.wdb`)), rel).toBe("BUNDLE");
        undo();
      }
      symlinkSync("/etc/hosts", join(open, "wdb", V2.name, "THIRD-PARTY-NOTICES.txt"));
      expect(code(verify("link.wdb"))).toBe("BUNDLE");
    });

    it("writes nothing outside its data directory", () => {
      const { w } = fresh();
      const outside = () => {
        const t = tree(w.home);
        for (const k of [...t.keys()]) if (k.startsWith("/.local/share/warden")) t.delete(k);
        return t;
      };
      const before = outside();
      expect(run(w, shell, ["setup"]).status).toBe(0);
      expect(run(w, shell, ["releases"]).status).toBe(0);
      expect(outside()).toEqual(before);
      expect(tree(w.tmp).size).toBe(0);
      expect(() => statSync(join(w.data, "tmp"))).toThrow();
      expect(() => statSync(join(w.data, "lock"))).toThrow();
    });

    it("refuses without stored trust, as root's data directory symlink, and on a damaged state", () => {
      const { w } = fresh();
      writeFileSync(join(w.data, "trust", "index.txt"), "changed\n");
      expect(code(run(w, shell, ["releases"]))).toBe("TRUST_DAMAGED");
      rmSync(join(w.data, "trust"), { recursive: true });
      const missing = run(w, shell, ["releases"]);
      expect(code(missing)).toBe("TRUST_MISSING");
      expect(missing.stderr).toBe(
        "TRUST_MISSING: Warden is not installed on this machine.\nNext:\n  Follow https://wardensec.ai/install to download, check and run install.sh, then repeat this command.\n",
      );
    });

    it("reports a mistyped option before missing trust, and runs nothing without trust", () => {
      const { w } = fresh();
      rmSync(join(w.data, "trust"), { recursive: true });
      for (const [args, cause] of [
        [["try", "--regoin", "us-east-1"], "--regoin is not supported."],
        [["bundle", "fetch", "--regoin"], "Bundle fetch takes one release name with --to and optionally --now."],
        [["setup", "show"], "setup show needs --step."],
        [["releases", "--all"], "The releases command takes no arguments."],
      ] as const) {
        const r = run(w, shell, [...args]);
        expect(code(r), args.join(" ")).toBe("USAGE");
        expect(r.status, args.join(" ")).toBe(64);
        expect(r.stderr, args.join(" ")).toContain(cause);
      }
      // Every accepted command line still stops at the trust check, a bundle and local cleanup included.
      for (const args of [
        ["setup"],
        ["setup", "--bundle", "absent.wdb"],
        ["setup", "go"],
        ["setup", "whoami"],
        ["upgrade", "--to", V2.name],
        ["bundle", "fetch"],
        ["verify", "absent.wdb"],
        ["verify", "--ledger"],
        ["version"],
        ["status"],
        ["authority", "verify"],
        ["footprint"],
        ["defend", "on"],
        ["uninstall"],
        ["uninstall", "--preview"],
        ["uninstall", "--cleanup"],
      ])
        expect(code(run(w, shell, args)), args.join(" ")).toBe("TRUST_MISSING");
      expect(ran(w)).toBe(false);
      expect(awsLog(w)).toBe("");
      expect(w.requests()).toEqual([]);
      expect(tree(w.tmp).size).toBe(0);
    });

    it("suggests the closest command and echoes only plain names", () => {
      const { w } = fresh();
      for (const [typed, near] of [
        ["setpu", "setup"],
        ["upgrad", "upgrade"],
        ["footprnt", "footprint"],
        ["install", "setup"],
      ] as const) {
        const r = run(w, shell, [typed]);
        expect(r.status, typed).toBe(64);
        expect(r.stderr, typed).toBe(
          `USAGE: Unknown command "${typed}". Did you mean "${near}"?\nNext:\n  warden help ${near}\n`,
        );
      }
      expect(run(w, shell, ["frobnicate"]).stderr).toBe('USAGE: Unknown command "frobnicate".\nNext:\n  warden help\n');
      expect(run(w, shell, ["help", "setpu"]).stderr).toContain('Did you mean "setup"?');
      for (const odd of ["x;id", "\u001b[31mx", "a\nb", "x".repeat(41)])
        expect(run(w, shell, [odd]).stderr).toBe("USAGE: Unknown command.\nNext:\n  warden help --all\n");
      expect(w.requests()).toEqual([]);
    });

    it("prints launcher version before setup and the installed release after, without fetching", () => {
      const { w } = fresh();
      const cold = run(w, shell, ["version"]);
      expect(cold.status, cold.stderr).toBe(0);
      expect(cold.stdout).toContain("warden launcher 3");
      expect(cold.stdout).toContain("No release selected yet.");
      expect(w.requests()).toEqual([]);
      expect(run(w, shell, ["setup", "--to", V1.name], A02_DONE).status).toBe(0);
      const requests = w.requests();
      const r = run(w, shell, ["version"]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toMatch(
        /^Installed release: v1\.0\.0\nRead from this machine's setup record at \d{4}-\d\d-\d\dT[\d:]+Z\.\n/,
      );
      expect(r.stdout).toContain("warden launcher 3");
      expect(w.requests()).toEqual(requests);
      const trust = run(w, shell, ["version", "--trust"]);
      expect(trust.status, trust.stderr).toBe(0);
      expect(trust.stdout).toContain("root serial 1");
      expect(trust.stdout).toContain("index serial 6");
      expect(trust.stdout).toContain(`sha256 ${sha(ROOT1)} trust/root-1.txt`);
      expect(trust.stdout).toContain(`root key ${ROOT1_ROOT[0]?.kid}`);
      expect(trust.stdout).toContain(`release key ${ROOT1_REL[0]?.kid}`);
      expect(w.requests()).toEqual(requests);
      const invalidVersion = run(w, shell, ["version", "--invalid"]);
      expect(invalidVersion.status).toBe(64);
      expect(invalidVersion.stderr).toContain("Version accepts only --trust.\nNext:\n  warden help version");
      expect(run(w, shell, ["version", "--help"]).status).toBe(0);
      const answersHelp = run(w, shell, ["help", "setup", "answers"]);
      expect(answersHelp.status, answersHelp.stderr).toBe(0);
      expect(answersHelp.stdout).toMatch(/^ {2}--to <release> +Use this release\. --to=<release> also works\.$/m);
      expect(run(w, shell, ["setup", "answers", "--expert", "--help"]).stdout).toBe(answersHelp.stdout);
      const setupHelp = run(w, shell, ["setup", "--help"]).stdout;
      expect(run(w, shell, ["help", "setup"]).stdout).toBe(setupHelp);
      for (const example of ["setup", "setup plan", "setup go"])
        expect(setupHelp).toMatch(new RegExp(`^  warden ${example} {2,}[A-Z]`, "m"));
      for (const verb of Object.keys(SETUP_SUBCOMMANDS))
        expect(setupHelp).toMatch(new RegExp(`^  ${verb} {2,}[A-Z]`, "m"));
      expect(setupHelp.match(/--root-sha256/g)).toHaveLength(1);
      expect(setupHelp).toContain("warden help setup --all");
      for (const line of setupHelp.split("\n")) expect(line.length, line).toBeLessThanOrEqual(80);
      const setupForms = run(w, shell, ["help", "setup", "--all"]).stdout;
      expect(setupForms).toContain("setup go");
      expect(setupForms).toContain("Exit codes\n  0  done");
      expect(setupForms).toContain("  75  rerun is enough");
      expect(setupForms).toContain(
        "warden --root-sha256=<root-sha256> setup eks-access --to <release> [--plan-sha <hash>]",
      );
      expect(setupForms).toContain("warden setup eks-access-remove --plan-sha <hash>");
      expect(setupForms).toContain("--now");
      const uninstallHelp = run(w, shell, ["uninstall", "--help"]);
      expect(uninstallHelp.status).toBe(0);
      expect(uninstallHelp.stdout).toContain("uninstall [--wait]");
      const overview = run(w, shell, ["help"]).stdout;
      expect(run(w, shell, ["help", ""]).stdout).toBe(overview);
      expect(overview).toContain("--root-sha256=<root-sha256>");
      expect(overview).toContain("warden help operators");
      expect(overview).toContain("warden help --all");
      expect(overview).not.toMatch(/\b(?:embers|selfplay|door|handoff)\b/);
      for (const step of ["try", "setup", "setup plan"])
        expect(overview).toMatch(new RegExp(`^  ${step} {2,}[A-Z]`, "m"));
      const columns = new Set<number>();
      for (const view of ["", "--all", "operators"]) {
        const rows = view
          ? run(w, shell, ["help", view]).stdout.trimEnd().split("\n")
          : overview.trimEnd().split("\n").slice(5);
        const expected = LAUNCHER_HELP.filter(
          ([usage, , , group]) =>
            view === "--all" ||
            (view === "operators"
              ? group !== undefined
              : group === undefined && !usage.startsWith("try ") && !usage.startsWith("setup [")),
        );
        expect(rows, view).toHaveLength(expected.length);
        const descriptions = new Set<string>();
        for (const [i, row] of rows.entries()) {
          const parts = /^ {2}(\S+(?: \S+)*) {2,}([A-Z].*)$/.exec(row);
          expect(parts, row).not.toBeNull();
          expect(parts?.[1]?.split(" ")[0]).toBe(expected[i]?.[0].split(" ")[0]);
          expect(row.length, row).toBeLessThanOrEqual(80);
          const description = parts?.[2] ?? "";
          columns.add(row.indexOf(description));
          descriptions.add(description);
        }
        expect(descriptions.size).toBe(rows.length);
      }
      expect(columns.size).toBe(1);
      for (const topic of ["embers create", "handoff org", "embers", "handoff"]) {
        const help = run(w, shell, ["help", ...topic.split(" ")]).stdout;
        const availability = topic.startsWith("embers") ? /Create decoys for keeper approval/g : /EKS only/g;
        expect(help.match(availability), topic).toHaveLength(1);
      }
      expect(run(w, shell, ["help", "license", "check"]).stdout).toContain("Check an offline license file.");
      const showHelp = run(w, shell, ["show", "--help"]).stdout;
      expect(showHelp.replace(/\s+/g, " ")).toBe(`${READ_COMMAND_SOURCES.show}. warden show <id> [--json] `);
      for (const line of showHelp.split("\n")) expect(line.length, line).toBeLessThanOrEqual(80);
      const verifyHelp = run(w, shell, ["verify", "--help"]).stdout;
      expect(verifyHelp.startsWith("warden verify\n    Check stored releases offline.")).toBe(true);
      expect(verifyHelp).toContain('warden verify --ledger [--expect-seal <count>:"<six words>"]');
      expect(verifyHelp).toContain("wardensec-analyst");
      expect(verifyHelp).toContain("wardensec-auditor");
      for (const line of verifyHelp.split("\n")) expect(line.length, line).toBeLessThanOrEqual(80);
      expect(verifyHelp).toContain("warden verify --chain\n");
      expect(verifyHelp).toContain("warden verify --defend\n");
      expect(verifyHelp.match(/warden --root-sha256=<root-sha256> verify --to <release> <bundle>/g) ?? []).toHaveLength(
        1,
      );
      const orgHelp = run(w, shell, ["org", "--help"]).stdout;
      expect(orgHelp.match(/warden --root-sha256=<root-sha256> org --to <release> <account>/g) ?? []).toHaveLength(1);
      expect(new Set(orgHelp.trimEnd().split("\n")).size).toBe(orgHelp.trimEnd().split("\n").length);
      const footprintHelp = run(w, shell, ["footprint", "--help"]).stdout.replace(/\s+/g, " ");
      expect(footprintHelp).toContain(`${READ_COMMAND_SOURCES.footprint}. `);
      expect(footprintHelp).toContain("--after-uninstall searches AWS now");
      const usage = run(w, shell, ["license", "file"]);
      expect(usage.status).toBe(64);
      expect(usage.stderr).toContain(
        "The license command takes one of these forms:\n  warden license\n  warden license check <file> [--hub <12 digits>]\n",
      );
      rmSync(join(w.data, "trust"), { recursive: true });
      expect(run(w, shell, ["--version"]).stdout).toBe("Warden v1.0.0 (launcher 3)\n");
      rmSync(join(w.data, "estate"), { recursive: true });
      expect(run(w, shell, ["--version"]).stdout).toBe("Warden (no release installed, launcher 3)\n");
      // The commands other messages tell a person to run are listed.
      for (const c of ["refresh", "releases"])
        expect(run(w, shell, ["help"]).stdout).toMatch(new RegExp(`^  ${c} `, "m"));
      for (const c of ["base-update", "upgrade", "rollback"]) {
        expect(overview).toMatch(new RegExp(`^  ${c}  `, "m"));
        expect(run(w, shell, ["help", c]).stdout).toContain(`--root-sha256=<root-sha256> ${c} --to <release>`);
      }
      expect(
        run(w, shell, ["help"])
          .stdout.trimEnd()
          .split("\n")
          .every((line) => line.length <= 80),
      ).toBe(true);
    });
  });
}

// biome-ignore lint/style/noRestrictedImports: the lock fixtures run real launcher processes.
import { spawn, spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { afterAll, describe, expect, it, vi } from "vitest";
import {
  DEPLOYED_OPTION_NAMES,
  LAUNCHER_COMMAND_OPTIONS,
  LAUNCHER_HELP,
  LAUNCHER_SETUP_VERBS,
  launcherHelpTopics,
  SETUP_SUBCOMMANDS,
  setupCommandHelp,
} from "../src/cli/catalogue.js";
import { SETUP_ENTRY } from "../src/cli/mode.js";
import { CONSOLE_PAGE_OF, DEFEND_OFF_GUIDANCE, READ_COMMAND_SOURCES } from "../src/cli/words.js";
import { ExitCode, launcherStopExit } from "../src/model/exit.js";
import { curator, feedKey, type RootSpec, rootText } from "../src/release/__fixtures__/roots.js";
import { signer, type TestSigner } from "../src/release/__fixtures__/sshsig/sign.js";
import { ROOT_NAMESPACE } from "../src/release/root.js";
import { ED25519 } from "../src/release/sshsig.js";
import { JOURNAL_CONTEXT } from "../src/setup/__fixtures__/acts.js";
import { adoptedRecord } from "../src/setup/adopted.js";
import { parseArgs } from "../src/setup/dispatch-surface.js";
import { openJournal } from "../src/setup/journal.js";
import { buildLauncher, launcherTemplate } from "../tools/launcher.js";
import { shellCode } from "../tools/release/bash32.js";
import { LAUNCHER_ON_CONSOLE, LAUNCHER_SETUP_TABLE, launcherRunArgv, launcherRunShell } from "../tools/setup-cmd.js";
import {
  ASSUMED,
  ago,
  BASE,
  credsIni,
  DAY,
  EXPORTED,
  env,
  HOST_ARCH,
  INDEX_NS,
  type IndexSpec,
  imageIds,
  indexText,
  MFA_SESSION,
  pathWithout,
  type Rel,
  ROOT1,
  ROOT1_REL,
  ROOT1_ROOT,
  ROOT2,
  ROOT2_REL,
  ROOT2_ROOT,
  releaseFiles,
  run,
  runAtTerminal,
  runUntil,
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

// The launcher exercises trust and fetch under dash and bash --posix, with the real
// ssh-keygen, against a fixture site served by a stub curl that records every request. Every refusal leaves the
// stored trust exactly as it was.

// Every case spawns real shells and ssh-keygen, and afterAll removes every world they built (some 240 trees); a loaded
// runner must turn neither into a timeout.
vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

const worlds: World[] = [];
afterAll(() => {
  for (const w of worlds) rmSync(w.dir, { recursive: true, force: true });
});

const V1: Rel = { name: "v1.0.0", seq: 1, date: ago(10 * DAY), channel: "stable" };
const V2: Rel = { name: "v1.1.0", seq: 2, date: ago(5 * DAY), channel: "stable" };
const RC: Rel = { name: "v1.2.0-rc.1", seq: 3, date: ago(4 * DAY), channel: "candidate" };
const YOUNG: Rel = { name: "v1.2.0", seq: 4, date: ago(3_600_000), channel: "stable" };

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

/**
 * Stored serial 5 (STORED or the fixture's); the site serves serial 6 (prev = stored) with V1, V2 and RC published, each
 * with `min-launcher` MINLAUNCHER (1 unless given; ECS releases carry 3).
 */
function fresh(o: { next?: Partial<IndexSpec>; publish?: Rel[]; stored?: IndexSpec; minLauncher?: number } = {}): {
  w: World;
  stored: Buffer;
  next: Buffer;
} {
  const w = world(o.stored);
  worlds.push(w);
  for (const r of o.publish ?? [V1, V2, RC])
    w.publish(r, o.minLauncher === undefined ? {} : { minLauncher: o.minLauncher });
  const stored = readFileSync(join(w.data, "trust", "index.txt"));
  const next = serveIndex(w, { serial: 6, prev: sha(stored), releases: o.publish ?? [V1, V2, RC], ...o.next });
  return { w, stored, next };
}

const trustOf = (w: World) => tree(join(w.data, "trust"));
const stateOf = (w: World) => readFileSync(join(w.data, "trust", "state"), "utf8");
const code = (r: { stderr: string }) =>
  /^([A-Z_]+):/m.exec(r.stderr)?.[1] ?? /stopped \(([A-Z_]+)\)/.exec(r.stderr)?.[1];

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

// The stand-in image's first install step (A02) succeeding: the only plain setup that writes the pin.
const A02_DONE = { env: { WD_A02_DONE: "yes" } };

// a Defend act id and an SNS confirmation token, in the shapes the launcher admits.
const ACT12 = "0123456789ab";
const TOKEN = "2336412f37fb687f5d51e6e2425f004aed0a9e8b5a8c35c8f2d58bd1a8c1f4e5a6b7c8d9e0f1a2b3c4d5e6f708192a3b";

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
    it("read the installed release from this machine", () => {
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
        expect(result.stderr).toBe(`INDEX_UNSIGNED: ${detail}\nNext:\n  warden help\n`);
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
        "Installed release: v1.2.0\nConsole: https://console.example.test\nSee the console for status.\n",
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
        `RELEASE_PINNED: v1.0.0 is installed. Run warden --root-sha256=${sha(ROOT1)} upgrade --to v1.1.0.\nNext:\n  warden help\n`,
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
          "INDEX_EXPIRED: The release index has expired and no newer one could be fetched. Run the same command once wardensec.ai answers.\nNext:\n  warden help\n";
        for (const args of [
          ["setup"],
          ["setup", "go"],
          ["setup", "do", "--step", "A03", "--plan-sha", "a".repeat(64), "--yes"],
          ["refresh"],
          ["door", "reissue", "ops@example.com"],
          ["edge", "start"],
          ["edge", "stop"],
        ]) {
          rmSync(join(w.dir, "engine", "argv"), { force: true });
          const r = run(w, shell, args);
          expect(r.stderr, args.join(" ")).toBe(stop);
          expect(ran(w), args.join(" ")).toBe(false);
        }
        // A real release stores the release store's template uninstall needs; the fixture's does not, so it is placed here.
        writeFileSync(join(w.data, "releases", V2.name, "wardensec-release.yaml"), "template\n");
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
        /^RELEASE_WITHDRAWN: v1\.1\.0 was withdrawn\. v1\.2\.0 is installable from \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ; run warden --root-sha256=[0-9a-f]{64} upgrade --to v1\.2\.0 then\. An install that has not had its first signature cannot move to another release: remove it with warden uninstall, then use the signed setup instructions for the release you intend to install\.\nNext:\n {2}warden help\n$/,
      );
      later([V1, V2, YOUNG, NEXT], 13, 8, young);
      // No command here has seen a first signature: the refusal also names the way out for an install without one.
      expect(run(w, shell, ["setup", "plan"]).stderr).toBe(
        `RELEASE_WITHDRAWN: v1.1.0 was withdrawn. Run warden --root-sha256=${sha(ROOT1)} upgrade --to ${NEXT.name}. An install that has not had its first signature cannot move to another release: remove it with warden uninstall, then use the signed setup instructions for the release you intend to install.\nNext:\n  warden help\n`,
      );
      const record = join(w.data, "estate", "abcdefgh");
      mkdirSync(record);
      writeFileSync(join(record, "adopted"), "wardensec-adopted 1\n");
      expect(run(w, shell, ["setup", "plan"]).stderr).toBe(
        `RELEASE_WITHDRAWN: v1.1.0 was withdrawn. Run warden --root-sha256=${sha(ROOT1)} upgrade --to ${NEXT.name}.\nNext:\n  warden help\n`,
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
        `RELEASE_WITHDRAWN: v1.2.0 was withdrawn. Run warden --root-sha256=${sha(ROOT1)} rollback --to v1.1.0. An install that has not had its first signature cannot move to another release: remove it with warden uninstall, then use the signed setup instructions for the release you intend to install.\nNext:\n  warden help\n`,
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
            "release v1.1.0 needs a newer launcher: run the one line from https://wardensec.ai/install again; it replaces this launcher and keeps the releases and environment records stored here.",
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
        expect(mismatch.stderr).toContain(`the bundle carries ${V2.name}, but --to names ${V1.name}.`);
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
      expect(offline.stderr).toContain("offline, name a bundle with --bundle <file>");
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
      expect(b.stderr).toContain("(serial 30)");
      // Under load this took 104.3 s because the launcher stages and checks two histories.
    }, 315_000);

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
        // The way on is a bundle this launcher writes itself, on a machine that reaches the site.
        expect(refused.stderr, f).toMatch(/\nNext:\n {2}warden (--root-sha256=\S+ )?bundle fetch --to \S+\n/);
      }
      const named = run(w, shell, ["verify", "--to", V2.name, join(w.dir, "link.wdb")]);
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
      expect(code(run(w, shell, ["releases"]))).toBe("TRUST_MISSING");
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
      expect(answersHelp.stdout).toContain("--to <release> or --to=<release>");
      expect(run(w, shell, ["setup", "answers", "--expert", "--help"]).stdout).toBe(answersHelp.stdout);
      const setupHelp = run(w, shell, ["setup", "--help"]).stdout;
      expect(run(w, shell, ["help", "setup"]).stdout).toBe(setupHelp);
      expect(setupHelp).toContain("setup go");
      expect(setupHelp).toContain("Exit codes\n  0  done");
      expect(setupHelp).toContain("  75  rerun is enough");
      expect(setupHelp).toContain(
        "warden --root-sha256=<root-sha256> setup eks-access --to <release> [--plan-sha <hash>]",
      );
      expect(setupHelp).toContain("warden setup eks-access-remove --plan-sha <hash>");
      expect(setupHelp).toContain("--now");
      const uninstallHelp = run(w, shell, ["uninstall", "--help"]);
      expect(uninstallHelp.status, "case 1").toBe(0);
      expect(uninstallHelp.stdout).toContain("uninstall [--wait]");
      const overview = run(w, shell, ["help"]).stdout;
      expect(run(w, shell, ["help", ""]).stdout).toBe(overview);
      expect(overview).toContain("--root-sha256=<root-sha256>");
      expect(overview).toContain("warden help operators");
      expect(overview).toContain("warden help --all");
      expect(overview).not.toMatch(/\b(?:embers|selfplay|door|handoff)\b/);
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
      expect(run(w, shell, ["show", "--help"]).stdout).toBe(`${READ_COMMAND_SOURCES.show}.\n  warden show <id>\n`);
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
      const footprintHelp = run(w, shell, ["footprint", "--help"]).stdout;
      expect(footprintHelp).toContain(`${READ_COMMAND_SOURCES.footprint}.\n`);
      expect(footprintHelp).toContain("--after-uninstall searches AWS now");
      const usage = run(w, shell, ["license", "file"]);
      expect(usage.status).toBe(64);
      expect(usage.stderr).toContain("warden license takes: warden license; warden license check <file>");
      rmSync(join(w.data, "trust"), { recursive: true });
      expect(run(w, shell, ["--version"]).stdout).toBe("warden launcher 3\n");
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

const argvOf = (w: World) =>
  readFileSync(join(w.dir, "engine", "argv"), "utf8")
    .split("\n")
    .slice(0, -1);
const awsLog = (w: World) => {
  try {
    return readFileSync(join(w.dir, "aws.log"), "utf8");
  } catch {
    return "";
  }
};
const CALLER = `${process.getuid?.()}:${process.getgid?.()}`;
const entryArgs = (w: World) => {
  const argv = argvOf(w);
  return argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1);
};
const ran = (w: World) => {
  try {
    statSync(join(w.dir, "engine", "argv"));
    return true;
  } catch {
    return false;
  }
};

for (const shell of SHELLS) {
  describe(`launcher run line and credentials under ${shell.name}`, () => {
    it("runs the setup image by its config digest under the classic store, with exactly the generated line", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup"], A02_DONE);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      const argv = argvOf(w);
      const creds = argv.find((a) => a.endsWith(":/session/credentials:ro"))?.split(":")[0] ?? "";
      expect(creds).toMatch(new RegExp(`^${w.data}/run/\\d+/credentials$`));
      // The first setup runs in the go loop: it carries the run's id, so an approval at its prompt continues by hash.
      const goRun = argv.find((a) => a.startsWith("WARDEN_SETUP_RUN="))?.slice("WARDEN_SETUP_RUN=".length);
      expect(goRun).toMatch(/^tmp\.[A-Za-z0-9]{6,32}$/);
      expect(["docker", ...argv]).toEqual(
        launcherRunArgv({
          engine: "docker",
          tty: "-i",
          user: CALLER,
          goRun,
          expires: "2030-01-01T00:00:00+00:00",
          bundle: join(w.data, "releases", "v1.1.0"),
          creds,
          estate: join(w.data, "estate"),
          trust: join(w.data, "trust"),
          trustRoot: `1:${sha(readFileSync(join(w.data, "trust", "root-1.txt")))}`,
          image: imageIds(V2, HOST_ARCH)[1],
          args: ["setup"],
        }),
      );
      // The session file is gone once the command is over, and the container saw only the one profile.
      expect(() => statSync(dirname(creds))).toThrow();
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(EXPORTED));
      expect(readFileSync(join(w.data, "estate", "installer-release"), "utf8")).toBe("v1.1.0\n");
    });

    it("shows the root's posture on a first install, and on an upgrade only when the release's root is newer", () => {
      const w = world();
      worlds.push(w);
      w.publish(V1);
      const stored = readFileSync(join(w.data, "trust", "index.txt"));
      const six = serveIndex(w, { serial: 6, prev: sha(stored), releases: [V1] });
      const posture = (out: string) => out.split("\n").filter((l) => l.startsWith("Root "));
      const first = run(w, shell, ["setup"], A02_DONE);
      expect(first.status, first.stderr).toBe(0);
      expect(posture(first.stdout)).toEqual(["Root 1: 2 of 3 root keys and 2 of 3 release keys must sign."]);
      // The same root: nothing, on setup and on upgrade alike.
      for (const args of [["setup"], ["upgrade", "--plan"]]) expect(posture(run(w, shell, args).stdout)).toEqual([]);
      // A release under root 2: its posture once, on the upgrade that first trusts it.
      w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
      serveRoot2(w);
      serveIndex(
        w,
        { serial: 7, prev: sha(six), root: 2, releases: [V1, V2] },
        { keys: ROOT2_REL.slice(0, 2), counter: 1 },
      );
      const up = run(w, shell, ["upgrade", "--plan"]);
      expect(up.status, up.stderr).toBe(0);
      expect(posture(up.stdout)).toEqual(["Root 2: 2 of 3 root keys and 2 of 3 release keys must sign."]);
      expect(posture(run(w, shell, ["upgrade", "--plan"]).stdout)).toEqual([]);
    });

    it("mounts its trust read-only and pins the newest root it verified in this run, after a root rotation", () => {
      const w = world();
      worlds.push(w);
      w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
      serveRoot2(w);
      const stored = readFileSync(join(w.data, "trust", "index.txt"));
      serveIndex(
        w,
        { serial: 6, prev: sha(stored), root: 2, releases: [V2] },
        { keys: ROOT2_REL.slice(0, 2), counter: 1 },
      );
      const r = run(w, shell, ["setup"]);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      const argv = argvOf(w);
      expect(argv).toContain(`${join(w.data, "trust")}:/trust:ro`);
      expect(argv).toContain(`WARDEN_TRUST_ROOT=2:${sha(ROOT2)}`);
      expect(argv).toContain("--allow-fs-read=/trust");
      expect(argv.filter((a) => a.endsWith(":/trust") || a.includes(":/trust:rw"))).toEqual([]);
    });

    // The release directory setup mounts carries the root chain after root 1 as root/<n>.txt with the signatures that
    // chain it (the layout the website serves under releases/root/), so setup verifies it again from the root built
    // into its own image before any key a newer root adds counts for the release or the index.
    describe("the root chain beside a stored release", () => {
      const toRoot2 = (variant: "ok" | "bundle" = "ok") => {
        const w = world();
        worlds.push(w);
        w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
        serveRoot2(w);
        const stored = readFileSync(join(w.data, "trust", "index.txt"));
        serveIndex(
          w,
          { serial: 6, prev: sha(stored), root: 2, releases: [V2] },
          { keys: ROOT2_REL.slice(0, 2), counter: 1 },
        );
        return variant === "ok" ? w : w;
      };
      const sigNames = (w: World) =>
        readdirSync(join(w.data, "releases", "v1.1.0", "root"))
          .filter((n) => n.endsWith(".sig"))
          .sort();
      const wantSigs = [...ROOT1_ROOT.slice(0, 2), ...ROOT2_ROOT.slice(0, 2)].map((k) => `2.txt.${k.kid}.sig`).sort();

      it("stores root 2 and the four signatures that chain it, byte for byte what the site served", () => {
        const w = toRoot2();
        const r = run(w, shell, ["setup"]);
        expect(r.stderr).toBe("");
        const dir = join(w.data, "releases", "v1.1.0");
        expect(readFileSync(join(dir, "root", "2.txt"))).toEqual(ROOT2);
        expect(sigNames(w)).toEqual(wantSigs);
        for (const n of wantSigs) {
          expect(readFileSync(join(dir, "root", n))).toEqual(readFileSync(join(w.site, "root", n)));
        }
        // The release's own signatures and the index are where they were, and nothing else is a root file.
        expect(readdirSync(join(dir, "root")).filter((n) => !n.startsWith("2.txt"))).toEqual([]);
        expect(statSync(join(dir, `release.txt.${ROOT2_REL[0]?.kid}.sig`)).isFile()).toBe(true);
      });

      it("stores the chain again when the trust already holds root 2 (the signatures are fetched, not remembered)", () => {
        const w = toRoot2();
        // No first step ran, so no release is installed: each setup fetches again.
        expect(run(w, shell, ["setup"]).status).toBe(0);
        rmSync(join(w.data, "releases", "v1.1.0"), { recursive: true });
        writeFileSync(w.curlLog, "");
        const again = run(w, shell, ["setup"]);
        expect(again.stderr).toBe("");
        expect(sigNames(w)).toEqual(wantSigs);
        expect(w.requests().some((q) => q.includes("/root/2.txt."))).toBe(true);
      });

      it("refuses a release when a stored root's signatures can no longer be shown, and keeps what it had", () => {
        const w = toRoot2();
        // No first step ran, so no release is installed: each setup fetches again.
        expect(run(w, shell, ["setup"]).status).toBe(0);
        const before = tree(join(w.data, "releases", "v1.1.0"));
        for (const k of ROOT1_ROOT.slice(0, 2)) rmSync(join(w.site, "root", `2.txt.${k.kid}.sig`));
        const r = run(w, shell, ["setup"]);
        expect(code(r)).toBe("ROOT_UNSIGNED_BY_PREVIOUS");
        expect(tree(join(w.data, "releases", "v1.1.0"))).toEqual(before);
      });

      it("carries the chain in a bundle, and the machine that installs from it stores it too", () => {
        const w = toRoot2();
        const b = run(w, shell, ["bundle", "fetch", "v1.1.0"], { cwd: w.dir });
        expect(b.stderr).toBe("");
        const other = world();
        worlds.push(other);
        rmSync(other.site, { recursive: true });
        const s = run(other, shell, ["setup", "--to", V2.name, "--bundle", join(w.dir, "warden-v1.1.0.wdb"), "--now"]);
        expect(s.stderr).toBe("");
        expect(readFileSync(join(other.data, "releases", "v1.1.0", "root", "2.txt"))).toEqual(ROOT2);
        expect(sigNames(other)).toEqual(wantSigs);
        expect(other.requests()).toEqual([]);
      });

      it.each([false, true])(
        "validates the rotated bundle with the release installed=%s",
        (installed) => {
          const source = toRoot2();
          expect(run(source, shell, ["bundle", "fetch", "--to", V2.name], { cwd: source.dir }).status).toBe(0);
          const bundle = join(source.dir, `warden-${V2.name}.wdb`);
          const target = world();
          worlds.push(target);
          rmSync(target.site, { recursive: true });
          const setup = (file: string) => run(target, shell, ["setup", "--to", V2.name, "--bundle", file, "--now"]);
          if (installed) {
            const first = setup(bundle);
            expect(first.status, first.stderr).toBe(0);
            const estate = join(target.data, "estate");
            mkdirSync(estate, { recursive: true });
            writeFileSync(join(estate, "installer-release"), `${V2.name}\n`);
          }

          // Well formed, so only its signatures and the comparison with the verified root can stop it.
          const changedRoot = ROOT2.toString("utf8").replace("issued 2027-01-01T", "issued 2027-01-02T");
          expect(changedRoot).not.toBe(ROOT2.toString("utf8"));
          const variants = [
            [
              "changed-root",
              installed ? "ROOT_UNSIGNED_BY_PREVIOUS" : "INDEX_UNSIGNED",
              (root: string) => writeFileSync(join(root, "root/2.txt"), changedRoot),
            ],
            // A machine still on root 1 cannot advance without the file, so the root-2 index has no trusted signature.
            [
              "missing-root",
              installed ? "ROOT_FETCH" : "INDEX_UNSIGNED",
              (root: string) => rmSync(join(root, "root/2.txt")),
            ],
            [
              "unsigned-index",
              "INDEX_UNSIGNED",
              (root: string) => {
                for (const name of readdirSync(root)) {
                  if (name.startsWith("index.txt.") && name.endsWith(".sig")) rmSync(join(root, name));
                }
              },
            ],
          ] as const;
          for (const [name, refusal, edit] of variants) {
            const dir = join(source.dir, name);
            mkdirSync(dir);
            untar(bundle, dir);
            edit(join(dir, "wdb"));
            const archive = join(source.dir, `${name}.wdb`);
            tar(archive, dir, ["wdb"]);

            const before = tree(target.data);
            const trust = trustOf(target);
            const state = stateOf(target);
            const index = readFileSync(join(target.data, "trust", "index.txt"));
            const requests = target.requests();
            const result = setup(archive);
            expect(code(result), result.stderr).toBe(refusal);
            expect(tree(target.data)).toEqual(before);
            expect(trustOf(target)).toEqual(trust);
            expect(stateOf(target)).toBe(state);
            expect(readFileSync(join(target.data, "trust", "index.txt"))).toEqual(index);
            expect(target.requests()).toEqual(requests);
          }
          const intact = setup(bundle);
          expect(intact.status, intact.stderr).toBe(0);
          expect(target.requests()).toEqual([]);
        },
        300_000,
      );

      it("keeps newer stored trust when offered an older signed bundle", () => {
        const w = toRoot2();
        const fetched = run(w, shell, ["bundle", "fetch", "--to", V2.name], { cwd: w.dir });
        expect(fetched.status, fetched.stderr).toBe(0);
        const older = readFileSync(join(w.data, "trust", "index.txt"));
        const newest = serveIndex(
          w,
          { serial: 7, prev: sha(older), root: 2, releases: [V2] },
          {
            keys: ROOT2_REL.slice(0, 2),
            counter: 2,
          },
        );
        const loaded = run(w, shell, ["releases"]);
        expect(loaded.status, loaded.stderr).toBe(0);
        expect(readFileSync(join(w.data, "trust", "index.txt"))).toEqual(newest);
        const before = trustOf(w);
        const state = stateOf(w);
        const result = run(w, shell, [
          "setup",
          "--to",
          V2.name,
          "--bundle",
          join(w.dir, `warden-${V2.name}.wdb`),
          "--now",
        ]);
        expect(code(result), result.stderr).toBe("INDEX_ROLLED_BACK");
        expect(trustOf(w)).toEqual(before);
        expect(stateOf(w)).toBe(state);
        expect(readFileSync(join(w.data, "trust", "index.txt"))).toEqual(newest);
      });

      it("stores no root directory for a release under root 1 whose index names root 1, as before", () => {
        const { w } = fresh();
        expect(run(w, shell, ["setup"]).status).toBe(0);
        expect(() => statSync(join(w.data, "releases", "v1.1.0", "root"))).toThrow();
      });

      it("refuses a release that lists a file called root, which the root directory would shadow", () => {
        const { w } = fresh({ publish: [] });
        w.publish(V2, { files: { ...releaseFiles(V2), root: Buffer.from("x") } });
        const stored = readFileSync(join(w.data, "trust", "index.txt"));
        serveIndex(w, { serial: 6, prev: sha(stored), releases: [V2] });
        expect(code(run(w, shell, ["setup"]))).toBe("RELEASE_GRAMMAR");
      });
    });

    it("runs the manifest digest under the containerd store, and refuses an image whose id is not the signed one", () => {
      const { w } = fresh();
      const c = run(w, shell, ["setup"], {
        env: { WD_DRIVER_STATUS: "[[driver-type io.containerd.snapshotter.v1]]" },
      });
      expect(c.status).toBe(0);
      expect(argvOf(w)).toContain(imageIds(V2, HOST_ARCH)[0]);
      const { w: w2 } = fresh();
      const r = run(w2, shell, ["setup"], { env: { WD_ENGINE_LIES: "1" } });
      expect(code(r)).toBe("IMAGE_DIGEST");
      expect(ran(w2)).toBe(false);
    });

    it("carries exactly the full plan hash through the same setup go invocation", () => {
      const { w } = fresh();
      const initial = run(w, shell, ["setup"]);
      expect(initial.status, initial.stderr).toBe(0);
      // Setup records the installed release itself once step 1 is done; the stub does not, so the test does.
      writeFileSync(join(w.data, "estate", "installer-release"), "v1.1.0\n");
      const engine = join(w.bin, "docker");
      const stub = readFileSync(engine, "utf8");
      const exit = `    exit "\${WD_RUN_EXIT:-0}" ;;`;
      const full = sha("f");
      expect(stub).toContain(exit);
      writeFileSync(
        engine,
        stub.replace(
          exit,
          [
            '    case " $* " in',
            '      *" setup go "*)',
            `        for arg; do case $arg in WARDEN_SETUP_RUN=*) id=\${arg#*=} ;; esac; done`,
            '        [ -n "$id" ] || exit 92',
            `        case " $* " in *" --plan-sha ${full} "*) exit 0 ;; esac`,
            `        printf '%s 0 1888888888000 v=1 mfa=none\\n' '${full}' >"$j/go-\${id%:*}.sha" && exit 74 ;;`,
            "    esac",
            exit,
          ].join("\n"),
        ),
      );
      const launched = run(w, shell, ["setup", "go"], {
        env: { WD_LOCAL_EXIT: "73", WD_ARN: "arn:aws:sts::123456789012:assumed-role/Admin/operator" },
      });
      expect(launched.status, launched.stderr).toBe(0);
      expect(readFileSync(join(w.dir, "engine", "argv"), "utf8")).toContain(`--plan-sha\n${full}\n`);
      expect(readdirSync(join(w.data, "estate")).filter((name) => /^go-.*\.sha$/.test(name))).toEqual([]);
    });

    it.each([
      ["refresh", ""],
      ["session", ""],
      ["role", "caller that approved this plan"],
      ["account", "caller that approved this plan"],
      ["partition", "caller that approved this plan"],
      ["SSO user", "caller that approved this plan"],
      ["export", "could not load credentials"],
      ["expired", "aws sso login --profile=renewable"],
      ["malformed", "malformed credentials"],
      ["missing token", "missing a session token"],
      ["missing expiry", "did not return the renewed session expiry"],
      ["bad role ARN", "could not verify the renewed caller"],
      ["identity", "could not verify the renewed caller"],
      ["empty identity", "could not verify the renewed caller"],
      ["invalid account", "could not verify the renewed caller"],
      ["multiple lines", "could not verify the renewed caller"],
      ["denied identity", "AWS reported AccessDenied."],
      ["timed out identity", "The request timed out."],
      ["timeout", "The request timed out."],
      ["role checkpoint", ""],
      ["SSO checkpoint", ""],
      ["cached checkpoint", "The AWS CLI returned the same session for profile renewable"],
    ] as const)("reloads the approved profile at installer handoff or a real checkpoint: %s", (outcome, refusal) => {
      const { w } = fresh({ minLauncher: 3 });
      const plan = sha("role plan");
      const checkpoint = outcome.endsWith("checkpoint");
      const role =
        outcome.startsWith("SSO") || outcome === "expired"
          ? "AWSReservedSSO_Admin_0123/jane"
          : "Admin/botocore-session-1";
      const arn = `arn:aws:sts::123456789012:assumed-role/${role}`;
      const then = Math.floor(Date.now() / 1000) + 60;
      const expiry = (hours: number) => new Date((then + hours * 3600) * 1000).toISOString();
      const engine = join(w.bin, "docker");
      const aws = join(w.bin, "aws");
      const freshKey = "REFRESHEDSESSION0001";
      writeFileSync(
        join(w.bin, "date"),
        `#!/bin/sh
if [ "$*" != "-u +%s" ]; then exec /bin/date "$@"; fi
if [ -f "$WD_ENGINE/done" ] || [ -f "$WD_ENGINE/renew" ]; then echo ${then + 3601}
elif [ -f "$WD_ENGINE/later" ]; then echo ${then + 3000}
else echo ${then}; fi
`,
        { mode: 0o755 },
      );
      writeFileSync(join(w.bin, "sleep"), '#!/bin/sh\necho "unexpected sleep $*" >&2\nexit 99\n', { mode: 0o755 });
      // The bootstrap handoff is 75. In the installer, only the image's checkpoint chooses the next exit.
      writeFileSync(
        engine,
        readFileSync(engine, "utf8").replace(
          '    exit "${WD_RUN_EXIT:-0}" ;;',
          [
            "    for arg; do case $arg in WARDEN_SETUP_RUN=*) id=${arg#*=} ;; esac; done",
            `    case "$id" in *:plan) printf '%s 0 ${(then + 3600) * 1000} v=1 mfa=none\\n' '${plan}' >"$j/go-\${id%:*}.sha"; exit 74 ;; esac`,
            "    for arg; do case $arg in *:/session/approved-setup:ro) source=${arg%%:*} ;; esac; done",
            '    if [ ! -f "$st/bootstrap" ]; then',
            '      touch -r "$source" "$st/original-time" || exit 92',
            '      touch "$st/bootstrap"; [ "$WD_CHECKPOINT" = yes ] || touch "$st/later"; exit 75',
            "    fi",
            '    if [ "$WD_CHECKPOINT" = yes ] && [ ! -f "$st/later" ]; then',
            '      [ -z "$(find "$source" -newer "$st/original-time" -print)" ] || exit 93',
            '      touch "$st/later"; WD_TEST_EPOCH=$(date -u +%s) node --import "$WD_TS_LOADER" "$WD_CHECKPOINT_RUNNER" "$@"',
            '      rc=$?; touch "$st/renew"; exit "$rc"',
            "    fi",
            '    touch "$st/done"; date -u +%s > "$st/finished-at"; exit 0 ;;',
          ].join("\n"),
        ),
      );
      const exported = readFileSync(join(w.dir, "aws.env"), "utf8").replace("2030-01-01T00:00:00+00:00", expiry(1));
      writeFileSync(join(w.dir, "aws.env"), exported);
      writeFileSync(join(w.dir, "next.env"), exported.replace(EXPORTED.key, freshKey).replace(expiry(1), expiry(2)));
      writeFileSync(
        aws,
        readFileSync(aws, "utf8").replace(
          'case "$1 $2" in',
          `
if [ -f "$WD_ENGINE/later" ]; then
  case "$1 $2" in
    "configure export-credentials")
      case "$WD_OUTCOME" in
        export) exit 1 ;;
        expired) echo 'The SSO session has expired' >&2; exit 1 ;;
        malformed) echo invalid; exit 0 ;;
        "missing token") grep -v AWS_SESSION_TOKEN "$WD_ENGINE/../next.env"; exit 0 ;;
        "missing expiry") grep -v AWS_CREDENTIAL_EXPIRATION "$WD_ENGINE/../next.env"; exit 0 ;;
        "cached checkpoint") cat "$WD_AWS_ENV"; exit 0 ;;
      esac
      cat "$WD_ENGINE/../next.env"; exit 0 ;;
    "sts get-caller-identity" | "sts assume-role")
      if [ "$WD_OUTCOME" != "cached checkpoint" ]; then
        grep -qx 'aws_access_key_id = ${freshKey}' "$AWS_SHARED_CREDENTIALS_FILE" || { echo ExpiredToken >&2; exit 1; }
      fi
      if [ "$2" = assume-role ]; then date -u +%s > "$WD_ENGINE/assumed-at"; fi
      case "$WD_OUTCOME" in
        account) WD_ACCOUNT=222222222222 ;;
        partition) WD_ARN=${arn.replace("arn:aws:", "arn:aws-cn:")} ;;
        role) WD_ARN=${arn.replace("/Admin/", "/Other/")} ;;
        session|"role checkpoint") WD_ARN=${arn.replace("session-1", "session-2")} ;;
        "SSO user") WD_ARN=${arn.replace("/jane", "/other")} ;;
        identity) printf '123456789012\\t%s\\n' "$WD_ARN"; echo Throttling >&2; exit 1 ;;
        "empty identity") exit 0 ;;
        "invalid account") WD_ACCOUNT=None ;;
        "multiple lines") printf '123456789012\\t%s\\ngarbage\\n' "$WD_ARN"; exit 0 ;;
        "denied identity") echo AccessDenied >&2; exit 1 ;;
        timeout) echo "connection timeout" >&2; exit 1 ;;
        "timed out identity") echo 'Connection timed out' >&2; exit 1 ;;
        "bad role ARN") WD_ARN=${arn}/extra ;;
      esac ;;
  esac
fi
case "$1 $2" in`,
        ),
      );
      const r = run(w, shell, ["--profile=renewable", "setup", "go", "--to", V2.name], {
        env: {
          WD_LOCAL_EXIT: "73",
          WD_ARN: arn,
          WD_OUTCOME: outcome,
          WD_CHECK_EXPORTED_PROFILE: "yes",
          WD_CHECKPOINT: checkpoint ? "yes" : "no",
          WD_CHECKPOINT_RUNNER: join(import.meta.dirname, "session-checkpoint-fixture.ts"),
        },
      });
      const output = r.stdout + r.stderr;
      expect(output).not.toContain(freshKey);
      expect(output).not.toMatch(/Enter the next code|Enter the six-digit|MFA window/);
      expect(awsLog(w)).not.toContain("sts get-session-token");
      if (checkpoint) expect(output).toContain("Checkpoint result 71");
      expect(awsLog(w).match(/configure export-credentials --profile renewable/g), r.stderr).toHaveLength(
        checkpoint ? 3 : 2,
      );
      expect(awsLog(w).match(/sts assume-role /g) ?? []).toHaveLength(Number(checkpoint) + Number(!refusal));
      if (refusal) {
        expect(code(r), r.stderr).toBe("GO_SESSION_RENEW_REFUSED");
        expect(r.status).toBe(65);
        expect(r.stderr).toContain(refusal);
        if (outcome === "identity") expect(r.stderr).toContain("Throttling");
        if (!refusal.includes("caller that approved")) expect(r.stderr).not.toContain("caller that approved");
        expect(r.stderr).toContain(`--plan-sha ${plan}`);
        expect(existsSync(join(w.dir, "engine", "done"))).toBe(false);
        return;
      }
      expect(r.status, r.stderr).toBe(0);
      expect(output).not.toContain("SESSION_EXPIRED");
      expect(awsLog(w).match(/sts get-caller-identity/g)).toHaveLength(checkpoint ? 3 : 2);
      expect(awsLog(w)).toContain("sts assume-role --role-arn arn:aws:iam::123456789012:role/Wardensec-Installer");
      expect(argvOf(w)).toContain(`WARDEN_APPROVED_SETUP_EXPIRY=${expiry(2)}`);
      expect(argvOf(w)).toContain(plan);
      if (checkpoint)
        expect(Number(readFileSync(join(w.dir, "engine", "assumed-at"), "utf8"))).toBeGreaterThan(then + 3600);
      expect(Number(readFileSync(join(w.dir, "engine", "finished-at"), "utf8"))).toBeGreaterThan(then + 3600);
      expect(readFileSync(join(w.dir, "engine", "approved"), "utf8")).toBe(credsIni({ ...EXPORTED, key: freshKey }));
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
    });

    it("bounds the cache delay using the exported timestamp and its UTC offset", () => {
      const { w } = fresh();
      const now = Date.parse("2032-02-29T23:50:00Z") / 1000;
      const at = (left: number) => new Date((now + left) * 1000).toISOString();
      const cases = [
        [at(900), "refused"],
        [at(901), "11"],
        [at(3690), "2800"],
        [at(3691), "refused"],
        ["2032-03-01T05:45:00+05:30", "610"],
        ["2032-02-29T17:15:00.123-07:00", "610"],
        ["2032-02-30T00:15:00Z", "refused"],
        ["2032-03-01T00:15:00+00:60", "refused"],
        ["unknown", "refused"],
        [`profile-file:${at(1500)}`, "refused"],
        ["", "refused"],
      ] as const;
      writeFileSync(join(w.bin, "date"), `#!/bin/sh\necho ${now}\n`, { mode: 0o755 });
      const script = readFileSync(w.launcher, "utf8");
      const main = script.lastIndexOf('\nmain "$@"');
      expect(main).toBeGreaterThan(0);
      writeFileSync(
        w.launcher,
        script.slice(0, main) +
          `
wd_data=$HOME wd_run=$TMPDIR wd_psha=${sha("clock")}
for value do
  printf '%s' "$value" > "$wd_run/expires"
  wd_cache_delay || echo refused
done
`,
      );
      const result = run(
        w,
        shell,
        cases.map(([value]) => value),
      );
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout.trim().split("\n")).toEqual(cases.map(([, delay]) => delay));
    });

    it.each([
      ["role", 610, ""],
      ["default profile", 610, ""],
      ["unchanged clock", 610, "The AWS CLI returned the same session for profile renewable"],
      ["SSO", 610, ""],
      [
        "still cached",
        610,
        "Get a fresh session for profile renewable the same way you got this one, then run the command below.",
      ],
      ["SSO still cached", 610, "Run aws sso login --profile=renewable, then run the command below."],
      // A credential_process profile is never cached by the AWS CLI: no wait can change its answer, so none is made.
      [
        "credential process",
        0,
        "it is too short for the next step (it ends at HH:MM UTC). Get a fresh session for profile renewable the same way you got this one, then run the command below. Nothing was renewed, and finished steps stay in place.",
      ],
      ["changed caller", 610, "caller that approved this plan"],
      ["SSO changed caller", 610, "caller that approved this plan"],
      ["second export failed", 610, "could not load credentials"],
      ["interrupted wait", 610, "The wait for a new AWS session was interrupted. Run the command below to continue."],
      ["approval ending", 0, "approval"],
      ["environment credentials", 0, "environment variables"],
      ["short-lived broker", 0, "16 automatic renewals"],
      ["ECS 7 renewals", 0, ""],
    ] as const)("handles a cached source at a deploy-window checkpoint: %s", (scenario, wait, refusal) => {
      const { w } = fresh({ minLauncher: 3 });
      const plan = sha("profile cache");
      const initial = Math.floor(Date.now() / 1000) + 60;
      const checkpoint = initial + 35 * 60;
      const expiry = initial + 3600;
      const identityCenter = scenario.startsWith("SSO");
      const fromEnv = scenario === "environment credentials";
      const broker = scenario === "short-lived broker";
      const ecsSeven = scenario === "ECS 7 renewals";
      const useDefault = scenario === "default profile";
      const role = identityCenter ? "AWSReservedSSO_Admin_0123/jane" : "Admin/botocore-session-1";
      const arn = `arn:aws:sts::123456789012:assumed-role/${role}`;
      const state = join(w.dir, "engine");
      const estate = join(w.data, "estate");
      mkdirSync(estate, { recursive: true });
      const journal = openJournal(estate, { ...JOURNAL_CONTEXT, actor: arn, release: V2.name });
      if (!journal.ok) throw new Error(journal.reason);
      const approved = scenario === "approval ending" ? checkpoint - 86400 + 600 : initial;
      journal.journal.append(
        { act_id: "-", event: "approved", status: "go", plan_sha256: plan },
        new Date(approved * 1000),
      );
      const iso = (seconds: number) => new Date(seconds * 1000).toISOString();
      const original = readFileSync(join(w.dir, "aws.env"), "utf8").replace("2030-01-01T00:00:00+00:00", iso(expiry));
      const refreshed = { ...EXPORTED, key: "REFRESHEDSESSION0001", token: "SecondSessionToken00000000" };
      writeFileSync(join(w.dir, "aws.env"), original);
      writeFileSync(
        join(w.dir, "next.env"),
        original
          .replace(EXPORTED.key, refreshed.key)
          .replace(EXPORTED.token, refreshed.token)
          .replace(iso(expiry), iso(checkpoint + 610 + 3600)),
      );
      writeFileSync(join(state, "clock"), String(initial));
      writeFileSync(
        join(w.bin, "date"),
        `#!/bin/sh
if [ "$*" = "-u +%s" ]; then cat "$WD_ENGINE/clock"; else exec /bin/date "$@"; fi
`,
        { mode: 0o755 },
      );
      writeFileSync(
        join(w.bin, "sleep"),
        `#!/bin/sh
echo "$*" >> "$WD_ENGINE/sleeps"
[ "$WD_CASE" != "interrupted wait" ] || exit 1
[ "$WD_CASE" != "unchanged clock" ] || exit 0
[ "$(wc -l < "$WD_ENGINE/sleeps")" -le 1 ] || exit 2
echo $(( $(cat "$WD_ENGINE/clock") + $1 )) > "$WD_ENGINE/clock"
`,
        { mode: 0o755 },
      );
      const engine = join(w.bin, "docker");
      writeFileSync(
        engine,
        readFileSync(engine, "utf8").replace(
          '    exit "${WD_RUN_EXIT:-0}" ;;',
          [
            "    for arg; do case $arg in WARDEN_SETUP_RUN=*) id=${arg#*=} ;; esac; done",
            `    case "$id" in *:plan) printf '%s 0 ${expiry * 1000} v=1 mfa=none\\n' '${plan}' >"$j/go-\${id%:*}.sha"; exit 74 ;; esac`,
            '    if [ ! -f "$st/bootstrap" ]; then touch "$st/bootstrap"; exit 75; fi',
            '    if [ "$WD_CASE" = "ECS 7 renewals" ]; then',
            '      n=$( [ -f "$st/checkpoint" ] && wc -l < "$st/checkpoint" | tr -d " " || echo 0 )',
            '      if [ "$n" -lt 7 ]; then',
            `        echo ${checkpoint} > "$st/clock"`,
            '        echo "$id" >> "$st/checkpoint"',
            '        WD_TEST_EPOCH=$(date -u +%s) exec node --import "$WD_TS_LOADER" "$WD_CHECKPOINT_RUNNER" "$@"',
            "      fi",
            '    elif [ ! -f "$st/checkpoint" ] || [ "$WD_CASE" = "short-lived broker" ]; then',
            `      echo ${checkpoint} > "$st/clock"`,
            '      echo "$id" >> "$st/checkpoint"; [ "$(wc -l < "$st/checkpoint")" -le 18 ] || exit 94',
            '      WD_TEST_EPOCH=$(date -u +%s) exec node --import "$WD_TS_LOADER" "$WD_CHECKPOINT_RUNNER" "$@"',
            "    fi",
            '    echo "$id" > "$st/complete"; exit 0 ;;',
          ].join("\n"),
        ),
      );
      const aws = join(w.bin, "aws");
      writeFileSync(
        aws,
        readFileSync(aws, "utf8").replace(
          'case "$1 $2" in',
          `
if [ -f "$WD_ENGINE/checkpoint" ]; then
  left=$(( ${expiry} - $(date -u +%s) ))
  case "$1 $2" in
    "configure export-credentials")
      echo "$left" >> "$WD_ENGINE/exports"
      if [ "$WD_CASE" = "short-lived broker" ]; then
        n=$(wc -l < "$WD_ENGINE/exports" | tr -d ' ')
        sed "s/${EXPORTED.key}/BROKERSESSION000000$n/;s/${EXPORTED.token}/BrokerSessionToken000000$n/;s/${iso(expiry)}/${iso(checkpoint + 600)}/" "$WD_AWS_ENV"; exit 0
      fi
      if [ "$WD_CASE" = "ECS 7 renewals" ]; then
        n=$(wc -l < "$WD_ENGINE/exports" | tr -d ' ')
        sed "s/${EXPORTED.key}/ECSSESSION00000000$n/;s/${EXPORTED.token}/EcsSessionToken00000000$n/;s/${iso(expiry)}/${iso(checkpoint + 1500)}/" "$WD_AWS_ENV"; exit 0
      fi
      if [ "$left" -ge 900 ] || [ "$WD_CASE" = "environment credentials" ]; then cat "$WD_AWS_ENV"; exit 0; fi
      case "$WD_CASE" in *"still cached") cat "$WD_AWS_ENV"; exit 0 ;; "second export failed") exit 1 ;; esac
      cat "$WD_ENGINE/../next.env"; exit 0 ;;
    "sts get-caller-identity" | "sts assume-role")
      if [ "$WD_CASE" = "ECS 7 renewals" ]; then
        n=$(wc -l < "$WD_ENGINE/exports" | tr -d ' ')
        WD_ARN=${arn.replace("session-1", "session-")}""$n
        echo "$2" >> "$WD_ENGINE/fresh-calls"
      elif grep -qx 'aws_access_key_id = ${refreshed.key}' "$AWS_SHARED_CREDENTIALS_FILE"; then
        WD_ARN=${arn.replace("session-1", "session-2")}
        case "$WD_CASE" in
          "changed caller") WD_ARN=${arn.replace("/Admin/", "/Other/")} ;;
          "SSO changed caller") WD_ARN=${arn.replace("/jane", "/other")} ;;
        esac
        echo "$2" >> "$WD_ENGINE/fresh-calls"
      fi ;;
  esac
fi
case "$1 $2" in`,
        ),
      );
      const r = run(
        w,
        shell,
        [...(fromEnv || useDefault ? [] : ["--profile=renewable"]), "setup", "go", "--to", V2.name],
        {
          env: {
            WD_LOCAL_EXIT: "73",
            WD_ARN: arn,
            WD_CASE: scenario,
            WD_CHECK_EXPORTED_PROFILE: "yes",
            WD_CHECKPOINT_RUNNER: join(import.meta.dirname, "session-checkpoint-fixture.ts"),
            // The profile kinds whose sessions the AWS CLI caches and renews: an assumed role, or Identity Center.
            ...(scenario === "credential process"
              ? {}
              : { WD_CFG_KEY: identityCenter ? "sso_session" : "role_arn", WD_CFG_VALUE: "configured" }),
            ...(useDefault
              ? {}
              : {
                  AWS_ACCESS_KEY_ID: EXPORTED.key,
                  AWS_SECRET_ACCESS_KEY: EXPORTED.secret,
                  AWS_SESSION_TOKEN: EXPORTED.token,
                }),
          },
        },
      );
      const read = (name: string) =>
        existsSync(join(state, name)) ? readFileSync(join(state, name), "utf8").trim() : "";
      const output = r.stdout + r.stderr;
      expect(output).toContain("Checkpoint result 71, 1500s left, 1584s needed");
      expect(output).not.toMatch(/Renew (?:the default )?profile|Enter the next code/);
      expect(output).not.toContain(refreshed.key);
      expect(read("sleeps"), output).toBe(wait ? String(wait) : "");
      const ends = new Date(expiry * 1000).toISOString().slice(11, 16);
      expect(output.match(/waiting \d+ min \d+ s\./g) ?? []).toHaveLength(wait ? 1 : 0);
      if (wait)
        expect(output).toContain(
          `Your AWS session on ${useDefault ? "the default profile" : "profile renewable"} is too short for the next step (it ends at ${ends} UTC).\nThe AWS CLI issues a new session 15 minutes before the old one ends: waiting 10 min 10 s. Leave this running: setup continues on its own.\n`,
        );
      if (fromEnv) {
        expect(output).not.toMatch(/cached session|default profile/);
        expect(output).toContain("Refresh your environment credentials");
        expect(read("exports")).toBe("");
      } else if (scenario === "unchanged clock") {
        expect(read("exports")).toBe("1500\n1500");
      } else if (broker) {
        expect(read("exports").split("\n")).toHaveLength(16);
        expect(read("checkpoint").split("\n")).toHaveLength(17);
      } else if (ecsSeven) {
        expect(read("exports").split("\n")).toHaveLength(7);
        expect(read("checkpoint").split("\n")).toHaveLength(7);
      } else {
        expect(read("exports")).toBe(!wait || scenario === "interrupted wait" ? "1500" : "1500\n890");
      }
      if (refusal) {
        expect(code(r), output).toBe("GO_SESSION_RENEW_REFUSED");
        expect(r.status).toBe(65);
        expect(r.stderr).toContain(refusal.replace("HH:MM", ends));
        expect(r.stderr).toContain("Nothing was renewed, and finished steps stay in place.");
        if (broker) expect(r.stderr).toContain("Resume this plan to continue");
        expect(r.stderr).toContain(`--plan-sha ${plan}`);
        expect(read("complete")).toBe("");
        expect(awsLog(w).match(/sts assume-role /g)).toHaveLength(broker ? 17 : 1);
        return;
      }
      expect(r.status, output).toBe(0);
      if (ecsSeven) {
        expect(awsLog(w).match(/sts assume-role /g)).toHaveLength(8);
        expect(read("checkpoint").split("\n").at(-1)).toBe(read("complete"));
        expect(argvOf(w)).toContain(plan);
        return;
      }
      expect(read("fresh-calls")).toBe("get-caller-identity\nassume-role");
      expect(read("checkpoint")).toBe(read("complete"));
      expect(argvOf(w)).toContain(plan);
      expect(argvOf(w)).toContain(`WARDEN_APPROVED_SETUP_EXPIRY=${iso(checkpoint + 610 + 3600)}`);
      expect(read("approved")).toBe(credsIni(refreshed).trim());
      expect(read("creds")).toBe(credsIni(ASSUMED).trim());
    });

    it("rejects malformed handoffs before sending a code to STS", () => {
      const { w } = fresh({ minLauncher: 3 });
      const engine = join(w.bin, "docker"),
        stub = readFileSync(engine, "utf8");
      const exit = '    exit "${WD_RUN_EXIT:-0}" ;;';
      const hash = sha("receipt");
      writeFileSync(
        engine,
        stub.replace(
          exit,
          [
            "    for arg; do case $arg in WARDEN_SETUP_RUN=*) id=${arg#*=} ;; esac; done",
            '    case "$id" in *:plan) cp "$st/bad-receipt" "$j/go-${id%:*}.sha"; exit 74 ;; esac',
            exit,
          ].join("\n"),
        ),
      );
      const cases = [
        "2700 0",
        "2700 0 v=0 mfa=123456",
        "2700 0 v=9 mfa=123456",
        "2700 v=1 mfa=123456",
        "2700 0 v=1",
        "2700 0 v=1 123456",
        "0 123456 v=1 mfa=none",
        "2700 0 v=1 mfa=1795800000000",
        "2700 0 v=1 mfa=none\nextra",
      ];
      for (const record of cases) {
        mkdirSync(join(w.dir, "engine"), { recursive: true });
        writeFileSync(join(w.dir, "engine", "bad-receipt"), `${hash} ${record}\n`);
        const result = run(w, shell, ["setup", "--hosting", "ecs"], { env: { WD_LOCAL_EXIT: "73" } });
        expect(result.stderr).toContain("The approved plan's session receipt is invalid.");
        expect(result.stderr).not.toContain("123456");
        expect(awsLog(w)).not.toContain("sts get-session-token");
      }
    }, 120_000);

    it("reads the setup checklist for an IAM user before any MFA or installer assumption", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"]).status).toBe(0);
      writeFileSync(join(w.data, "estate", "installer-release"), "v1.1.0\n");
      writeFileSync(
        join(w.dir, "aws.env"),
        `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      );
      writeFileSync(join(w.dir, "aws.log"), "");
      const result = run(w, shell, ["setup", "plan"], { env: { WD_ROLE: "exists" } });
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout).not.toContain("Enter the six-digit code");
      expect(awsLog(w)).not.toMatch(/sts (get-session-token|assume-role)/);
    });

    it.each([
      ["eks", false, false],
      ["eks", true, false],
      ["ecs", false, false],
      ["ecs", true, false],
      ["ecs", false, true],
      ["eks", true, false, "invalid\n123456\n"],
      ["ecs", true, false, "123456\n123456\n", undefined, true],
      ["ecs", true, false, "", "INSTALLER_MFA_CODE_MISSING"],
      ["ecs", true, false, "invalid\n", "INSTALLER_MFA_CODE_FORMAT"],
      ["ecs", true, false, "654321\n", "INSTALLER_MFA_CODE_REFUSED"],
      ["ecs", false, false, "", "INSTALLER_MFA_CODE_MISSING"],
      ["ecs", false, false, "invalid\n", "INSTALLER_MFA_CODE_FORMAT"],
      ["ecs", false, false, "654321\n", "INSTALLER_MFA_CODE_REFUSED"],
      ["ecs", false, false, "", "INSTALLER_MFA"],
      ["ecs", false, false, "", "INSTALLER_MFA_PATTERN"],
      ["ecs", false, false, "123456\n", "INSTALLER_MFA_PATTERN", true, true],
      ["ecs", false, false, "123456\n", "INSTALLER_MFA", true, true],
      ["ecs", false, false, "123456\n", "INSTALLER_MFA_SOURCE_KEY", true, true],
      ["ecs", false, false, "123456\n", "INSTALLER_MFA_SOURCE_KEY", true, true, true],
      ["ecs", false, false, "123456\n", "SESSION_EXPIRED"],
      ["ecs", false, false, "123456\n", "INSTALLER_MFA_TRUST"],
    ] as const)(
      "authenticates %s once per window (denied: %s, expired: %s, input: %s, refusal: %s)",
      (hosting, early, expired, input: string = "123456\n", failure?: string, shortSource: boolean = false, restored: boolean = false, loseKeyAfterApproval: boolean = false) => {
        const { w } = fresh({ minLauncher: 3 });
        mkdirSync(join(w.data, "estate"), { recursive: true });
        writeFileSync(join(w.data, "estate", "hosting.json"), JSON.stringify({ v: 1, hosting }));
        const engine = join(w.bin, "docker");
        let stub = readFileSync(engine, "utf8");
        if (restored) {
          // Simulate a held source lease, leaving the code input for the actual receipt handoff.
          stub = stub.replace(
            '    case " $* " in *" setup session-handoff "*)',
            [
              '    case " $* " in *" setup session-handoff restore "*)',
              "      for arg; do case $arg in *:/tmp/warden-handoff) bridge=${arg%:*} ;; esac; done",
              `      printf '%s 2700 %s\\n' "$(date -u +%s)" '${sha(Buffer.from(MFA_SESSION.key))}' >"$bridge/restored"`,
              `      printf '%s %s %s 2029-05-06T07:08:09Z\\n' '${MFA_SESSION.key}' '${MFA_SESSION.secret}' '${MFA_SESSION.token}' >>"$bridge/restored"`,
              ...(failure === "INSTALLER_MFA_SOURCE_KEY" && !loseKeyAfterApproval
                ? ['      rm "$bridge/../source-key"']
                : []),
              "      exit 0 ;; esac",
              '    case " $* " in *" setup session-handoff "*)',
            ].join("\n"),
          );
        }
        const exit = `    exit "\${WD_RUN_EXIT:-0}" ;;`;
        const full = sha("e");
        writeFileSync(
          engine,
          stub.replace(
            exit,
            [
              `    for arg; do case $arg in WARDEN_SETUP_RUN=*) id=\${arg#*=} ;; esac; done`,
              '    [ -n "$id" ] || exit 92',
              '    case "$id" in *:plan)',
              '      case " $* " in *WARDEN_BOOTSTRAP_MFA=?*) mfa=none ;; *) mfa=renew ;; esac',
              '      if [ "$WD_FIRST_READ_DENIED" = 1 ] && ! [ "$mfa" = none ] && ! [ -e "$st/a02" ]; then echo "SOURCE_READ_DENIED: cloudformation:DescribeStacks for wardensec-applier was denied."; exit 72; fi',
              '      if [ "$WD_RENEW_SOURCE_LEASE" = 1 ] && ! [ -e "$st/a02" ]; then mfa=renew; fi',
              `      printf '%s 2700 0 v=1 mfa=%s\\n' '${full}' "$mfa" >"$j/go-\${id%:*}.sha"`,
              '      case " $* " in *WARDEN_MFA_DEVICE_PROBLEM=missing*) echo "warden: stopped (INSTALLER_MFA): The selected IAM user has no MFA device that takes a code." >&2; exit 65 ;; esac',
              '      case " $* " in *WARDEN_MFA_DEVICE_PROBLEM=pattern*) echo "warden: stopped (INSTALLER_MFA_PATTERN): grep rejected the MFA device expression." >&2; exit 65 ;; esac',
              "      echo PLAN_APPROVED",
              ...(loseKeyAfterApproval
                ? [
                    '      for arg; do case $arg in *:/session/credentials:ro) key=${arg%:/session/credentials:ro}; rm "${key%/*}/source-key" ;; esac; done',
                  ]
                : []),
              "      exit 74 ;; esac",
              '    if [ -e "$st/waiting" ]; then exit 0; fi',
              '    if [ -e "$st/a02" ]; then touch "$st/waiting"; exit 1; fi',
              '    cp "$st/argv" "$st/bootstrap-argv" && touch "$st/a02" && exit 75 ;;',
            ].join("\n"),
          ),
        );
        writeFileSync(
          join(w.dir, "aws.env"),
          `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
        );
        const serial = "arn:aws:iam::123456789012:mfa/jane";
        if (failure === "INSTALLER_MFA_PATTERN") {
          writeFileSync(
            join(w.bin, "grep"),
            '#!/bin/sh\ncase "$*" in *":mfa/"*) exit 2 ;; esac\nexec /usr/bin/grep "$@"\n',
            { mode: 0o755 },
          );
        }
        const discovery = failure === "INSTALLER_MFA" || failure === "INSTALLER_MFA_PATTERN";
        const trustRefused = failure === "INSTALLER_MFA_TRUST";
        const sessionExpired = failure === "SESSION_EXPIRED";
        const keyMissingBeforeApproval = failure === "INSTALLER_MFA_SOURCE_KEY" && !loseKeyAfterApproval;
        const options = {
          env: {
            WD_LOCAL_EXIT: "73",
            WD_RENEW_SOURCE_LEASE: shortSource ? "1" : "",
            WD_MFA: early || failure === "INSTALLER_MFA" ? "None" : serial,
            ...(early
              ? {
                  WD_FIRST_READ_DENIED: "1",
                  AWS_ENDPOINT_URL_STS: "https://unused.invalid",
                  WD_CFG_KEY: "mfa_serial",
                  WD_CFG_VALUE: serial,
                }
              : {}),
            ...(trustRefused || sessionExpired
              ? {
                  WD_TRUST: "iam-user-mfa",
                  WD_ASSUME_FAILS: sessionExpired ? "(ExpiredToken)" : "(AccessDenied)",
                }
              : {}),
            WARDEN_BOOTSTRAP_MFA: "host-value-is-ignored",
          },
          input,
        };
        const retryOverrides = failure === "INSTALLER_MFA_SOURCE_KEY" || sessionExpired;
        const started = run(
          w,
          shell,
          [
            "setup",
            "go",
            ...(restored ? ["--plan-sha", full] : []),
            ...(retryOverrides ? ["--parameter", "CreateUnusedAccessAnalyzer=false"] : []),
          ],
          options,
        );
        const needsCode = failure === "INSTALLER_MFA_CODE_FORMAT" || failure === "INSTALLER_MFA_CODE_MISSING";
        const personMustAct =
          needsCode ||
          discovery ||
          failure === "INSTALLER_MFA_CODE_REFUSED" ||
          failure === "INSTALLER_MFA_SOURCE_KEY" ||
          failure === "INSTALLER_MFA_TRUST";
        expect(started.status, started.stderr).toBe(sessionExpired || personMustAct ? 65 : 1);
        if (discovery && restored)
          expect(started.stderr).toMatch(new RegExp(`Next:\n  warden .*setup go .*--plan-sha ${full}\n`));
        if (needsCode) {
          if (early) expect(started.stderr).toMatch(/\nNext:\n {2}warden .*setup go --to v1\.1\.0\n$/);
          else expect(started.stderr).toContain(`\nNext:\n  warden setup go --plan-sha ${full}\n`);
        }
        const output = started.stdout;
        if (failure !== undefined) {
          const refusal = sessionExpired ? "GO_SESSION_ENDED" : failure;
          expect(code(started)).toBe(refusal);
          expect(output.includes("PLAN_APPROVED")).toBe(
            !keyMissingBeforeApproval && (restored || (!early && !discovery)),
          );
          const row = readFileSync("data/setup-refusals.tsv", "utf8")
            .split("\n")
            .find((line) => line.startsWith(refusal + "\t"));
          expect(row).toBeDefined();
          const [, stage, , alternate] = row?.split("\t") ?? [];
          if (output.includes("PLAN_APPROVED")) {
            // A stage-1 or stage-2-only refusal is invalid after the approval boundary.
            expect(stage === "after approval" || alternate?.startsWith("after approval:")).toBe(true);
          } else {
            expect(stage).toBe("stage 2");
          }
          expect(awsLog(w).match(/sts assume-role/g) ?? []).toHaveLength(trustRefused || sessionExpired ? 1 : 0);
          expect(awsLog(w).match(/sts get-session-token/g) ?? []).toHaveLength(
            failure === "INSTALLER_MFA_CODE_REFUSED" || trustRefused || sessionExpired ? 1 : 0,
          );
          if (!discovery && !trustRefused) expect(started.stderr).toContain("setup go");
          if (retryOverrides)
            expect(started.stderr).toContain(`--plan-sha ${full} --parameter 'CreateUnusedAccessAnalyzer=false'`);
          return;
        }
        const prompts = shortSource || input.startsWith("invalid") ? 2 : 1;
        expect(output.match(/Enter the six-digit/g) ?? [], started.stderr).toHaveLength(prompts);
        if (early) {
          expect(output.indexOf("SOURCE_READ_DENIED")).toBeLessThan(output.indexOf("Enter the six-digit"));
          expect(output.indexOf("Enter the six-digit")).toBeLessThan(output.indexOf("PLAN_APPROVED"));
          if (shortSource)
            expect(output.lastIndexOf("Enter the six-digit")).toBeGreaterThan(output.indexOf("PLAN_APPROVED"));
        } else {
          expect(output.indexOf("PLAN_APPROVED")).toBeLessThan(output.indexOf("Enter the six-digit"));
        }
        expect(awsLog(w).match(/sts get-session-token/g)).toHaveLength(shortSource ? 2 : 1);
        expect(awsLog(w)).toContain(`--duration-seconds ${early ? 3600 : 2700} `);
        expect(awsLog(w).match(/sts assume-role/g)).toHaveLength(1);
        const bootstrap = readFileSync(join(w.dir, "engine", "bootstrap-argv"), "utf8");
        expect(bootstrap).toContain(`--plan-sha\n${full}\n`);
        expect(bootstrap).toContain(`WARDEN_BOOTSTRAP_MFA=${sha(Buffer.from(MFA_SESSION.key))}\n`);
        expect(bootstrap).not.toContain("host-value-is-ignored");
        expect(bootstrap).not.toContain(MFA_SESSION.key);
        expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
        if (expired) {
          writeFileSync(
            join(w.bin, "date"),
            '#!/bin/sh\nif [ "$*" = "-u +%s" ]; then echo $(( $(/bin/date -u +%s) + 2701 )); else exec /bin/date "$@"; fi\n',
            { mode: 0o755 },
          );
        }
        const resumed = run(w, shell, ["setup", "go", "--plan-sha", full], options);
        expect(resumed.status, resumed.stderr).toBe(0);
        expect(resumed.stdout.match(/Enter the six-digit/g) ?? []).toHaveLength(expired ? 1 : 0);
        expect(awsLog(w).match(/sts get-session-token/g)).toHaveLength(1 + Number(shortSource) + Number(expired));
        expect(readdirSync(join(w.data, "estate")).filter((name) => /^go-.*\.sha$/.test(name))).toEqual([]);
      },
    );

    // An IAM user's approved run on a preflight code (exit 72), whose approved stage exits as `approved` lists, once each.
    function approvedRun(
      approved: readonly string[],
      o: { otherCallerAtRenewal?: boolean; dateJump?: number; finishFails?: boolean } = {},
    ) {
      const { w } = fresh({ minLauncher: 3 });
      mkdirSync(join(w.data, "estate"), { recursive: true });
      writeFileSync(join(w.data, "estate", "hosting.json"), JSON.stringify({ v: 1, hosting: "ecs" }));
      const engine = join(w.bin, "docker");
      const full = sha("e");
      const stub = readFileSync(engine, "utf8")
        // The handoff never needs a code here, so it leaves the terminal's lines to the launcher.
        .replace(
          'exec node --import "$WD_TS_LOADER" "$WD_HANDOFF_RUNNER" "$@" ;; esac',
          'exec node --import "$WD_TS_LOADER" "$WD_HANDOFF_RUNNER" "$@" </dev/null ;; esac',
        )
        .replace(
          `    exit "\${WD_RUN_EXIT:-0}" ;;`,
          [
            `    for arg; do case $arg in WARDEN_SETUP_RUN=*) id=\${arg#*=} ;; esac; done`,
            '    case "$id" in *:plan)',
            '      case " $* " in *WARDEN_BOOTSTRAP_MFA=?*) ;; *) echo "SOURCE_READ_DENIED: a setup read was denied."; exit 72 ;; esac',
            `      printf '%s 2700 0 v=1 mfa=none\\n' '${full}' >"$j/go-\${id%:*}.sha"`,
            "      echo PLAN_APPROVED; exit 74 ;; esac",
            '    printf "%s\\n" "$id" >>"$st/stages"',
            '    n=$(wc -l <"$st/stages" | tr -d " ")',
            `    set -- ${approved.join(" ")}`,
            '    shift $((n - 1)); exit "$1" ;;',
          ].join("\n"),
        );
      writeFileSync(engine, stub);
      if (o.finishFails)
        writeFileSync(
          engine,
          stub.replace(
            'exec node --import "$WD_TS_LOADER" "$WD_HANDOFF_RUNNER" "$@" </dev/null',
            'node --import "$WD_TS_LOADER" "$WD_HANDOFF_RUNNER" "$@" </dev/null; rc=$?; case " $* " in *" session-handoff finish "*) exit 1 ;; esac; exit "$rc"',
          ),
        );
      if (o.otherCallerAtRenewal)
        writeFileSync(
          join(w.bin, "aws"),
          readFileSync(join(w.bin, "aws"), "utf8").replace(
            `printf '123456789012\\t%s\\n' "$WD_ARN"`,
            `if [ -s "$WD_ENGINE/stages" ]; then printf '123456789012\\t%s\\n' arn:aws:iam::123456789012:user/mallory; else printf '123456789012\\t%s\\n' "$WD_ARN"; fi`,
          ),
        );
      if (o.dateJump !== undefined)
        writeFileSync(
          join(w.bin, "date"),
          `#!/bin/sh\nif [ "$*" = "-u +%s" ] && [ -s "$WD_ENGINE/stages" ]; then echo $(( $(/bin/date -u +%s) + ${o.dateJump} )); else exec /bin/date "$@"; fi\n`,
          { mode: 0o755 },
        );
      writeFileSync(
        join(w.dir, "aws.env"),
        `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      );
      const r = run(w, shell, ["setup", "go"], {
        env: {
          WD_LOCAL_EXIT: "73",
          WD_FIRST_READ_DENIED: "1",
          AWS_ENDPOINT_URL_STS: "https://unused.invalid",
          WD_CFG_KEY: "mfa_serial",
          WD_CFG_VALUE: "arn:aws:iam::123456789012:mfa/jane",
        },
        input: "123456\n".repeat(approved.filter((x) => x === "71").length + 2),
      });
      return {
        w,
        r,
        full,
        stages: () =>
          readFileSync(join(w.dir, "engine", "stages"), "utf8")
            .trim()
            .split("\n"),
      };
    }

    it("asks for the next MFA code at a checkpoint in the same terminal and finishes on one approval", () => {
      const { w, r, stages } = approvedRun(["71", "0"]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout.match(/PLAN_APPROVED/g)).toHaveLength(1);
      expect(r.stdout.match(/Enter the six-digit/g)).toHaveLength(2);
      expect(r.stdout).toContain(
        "The MFA window cannot cover the next step. Enter the next code to continue the approved plan.",
      );
      expect(r.stdout + r.stderr).not.toContain("GO_SESSION_ENDED");
      expect(awsLog(w).match(/sts get-session-token/g)).toHaveLength(2);
      expect(awsLog(w).match(/sts get-session-token .*--duration-seconds 2700/g)).toHaveLength(1);
      expect(awsLog(w)).toMatch(
        /configure export-credentials[\s\S]*sts get-caller-identity[\s\S]*sts get-session-token .*--duration-seconds 2700/,
      );
      // The same run, continued: no second plan, no second approval.
      expect(stages()).toHaveLength(2);
      expect(new Set(stages().map((id) => id.split(":")[0])).size).toBe(1);
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
    });

    it("reports a failed MFA window finish before renewing the approved plan", () => {
      const { w, r, full } = approvedRun(["71", "0"], { finishFails: true });
      expect(code(r), r.stderr).toBe("GO_SESSION_RENEW_REFUSED");
      expect(r.stderr).toContain("close the prior MFA window");
      expect(r.stderr).toContain(`--plan-sha ${full}`);
      expect(awsLog(w).match(/configure export-credentials/g)).toHaveLength(1);
    });

    it("allows an IAM user with MFA to complete an ECS-sized sequence of seven renewals", () => {
      const { w, r, stages } = approvedRun(["71", "71", "71", "71", "71", "71", "71", "0"]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout.match(/PLAN_APPROVED/g)).toHaveLength(1);
      expect(r.stdout.match(/Enter the six-digit/g)).toHaveLength(8);
      expect(awsLog(w).match(/sts get-session-token/g)).toHaveLength(8);
      expect(stages()).toHaveLength(8);
    });

    it("refuses a renewal signed in as another caller, with the exact same-plan command", () => {
      const { r, full, stages } = approvedRun(["71", "0"], { otherCallerAtRenewal: true });
      expect(r.status).toBe(65);
      expect(code(r)).toBe("GO_SESSION_RENEW_REFUSED");
      expect(r.stderr).toContain("is not arn:aws:iam::123456789012:user/ops/jane in account 123456789012");
      expect(r.stderr).toContain(`--plan-sha ${full}`);
      expect(r.stdout.match(/Enter the six-digit/g)).toHaveLength(1);
      expect(stages()).toHaveLength(1);
    });

    it("continues while the MFA window covers the next step, though fewer than 900 seconds are left", () => {
      const { w, r, stages } = approvedRun(["75", "0"], { dateJump: 2000 });
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout + r.stderr).not.toContain("GO_SESSION_ENDED");
      expect(stages()).toHaveLength(2);
      expect(awsLog(w)).toMatch(/sts assume-role .*--duration-seconds 900 /);
    });

    it.each([
      ["footprint", ["footprint"]],
      ["alerts confirm", ["alerts", "confirm"]],
      ["defend on", ["defend", "on"]],
      ["defend on --full", ["defend", "on", "--full"]],
    ])("%s asks an IAM user's long-term key for one MFA code and signs nothing with the key", (_verb, command) => {
      const args = [...command];
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      writeFileSync(
        join(w.dir, "aws.env"),
        `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      );
      writeFileSync(join(w.dir, "aws.log"), "");
      const env = { WD_ROLE: "exists", WD_MFA: "arn:aws:iam::123456789012:mfa/jane" };
      if (args[0] === "alerts") {
        const links = "https://sns.example.invalid/confirmation\n";
        const file = join(w.dir, "links.txt");
        writeFileSync(file, links, { mode: 0o600 });
        const launcher = readFileSync(w.launcher, "utf8");
        writeFileSync(w.launcher, launcher.replaceAll("(: </dev/tty)", "false"));
        const piped = run(w, shell, args, { env, input: links });
        expect(code(piped)).toBe("INSTALLER_MFA_CODE_MISSING");
        expect(piped.stderr).toContain("alerts confirm --url-file");
        expect(piped.stdout + piped.stderr).not.toContain(links.trim());
        args.push("--url-file", file);
      }
      const r = run(w, shell, args, { env, input: "123456\n" });
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout.match(/Enter the six-digit/g)).toHaveLength(1);
      expect(awsLog(w)).toContain(
        `sts get-session-token --serial-number arn:aws:iam::123456789012:mfa/jane --token-code 123456 --duration-seconds ${args[0] === "defend" ? 900 : 3000}`,
      );
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(
        credsIni(args[0] === "defend" ? ASSUMED : MFA_SESSION),
      );
      if (args[0] === "defend") {
        expect(argvOf(w).filter((a) => a.endsWith(":/session/approved-setup:ro"))).toHaveLength(1);
        expect(readFileSync(join(w.dir, "engine", "approved"), "utf8")).toBe(credsIni(MFA_SESSION));
        expect(argvOf(w)).toContain("WARDEN_APPROVED_SETUP_EXPIRY=2030-01-01T00:00:00+00:00");
      }
    });

    // A-ALERTS: the links reach the container on its input, read here from a private file.
    it("alerts confirm --url-file feeds a private file's links to the container's input, never its arguments", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const links = `https://sns.us-east-1.amazonaws.com/confirmation.html?TopicArn=x&Token=${"ab".repeat(64)}\n`;
      const file = join(w.dir, "links.txt");
      writeFileSync(file, links, { mode: 0o600 });
      chmodSync(file, 0o600);
      const r = run(w, shell, ["alerts", "confirm", "--url-file", file]);
      expect(r.status, r.stderr).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "alerts", "confirm"]);
      expect(readFileSync(join(w.dir, "engine", "stdin"), "utf8")).toBe(links);
      expect(readFileSync(join(w.dir, "engine", "runs"), "utf8")).not.toContain("Token=");
    });

    it("alerts confirm takes links piped to it on the final pass alone; the earlier pass cannot swallow them", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const links = `https://sns.us-east-1.amazonaws.com/confirmation.html?TopicArn=x&Token=${"ef".repeat(64)}\n`;
      const r = run(w, shell, ["alerts", "confirm"], { input: links });
      expect(r.status, r.stderr).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "alerts", "confirm"]);
      expect(readFileSync(join(w.dir, "engine", "stdin"), "utf8")).toBe(links);
    });

    it("alerts confirm refuses a links file others can read, a link file that is a symbolic link, and a link as an argument", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const token = "cd".repeat(64);
      const open = join(w.dir, "open.txt");
      writeFileSync(open, `Token=${token}\n`, { mode: 0o644 });
      chmodSync(open, 0o644);
      const target = join(w.dir, "private.txt");
      writeFileSync(target, `Token=${token}\n`, { mode: 0o600 });
      chmodSync(target, 0o600);
      symlinkSync(target, join(w.dir, "alias.txt"));
      const runsBefore = readFileSync(join(w.dir, "engine", "runs"), "utf8");
      for (const args of [
        ["alerts", "confirm", "--url-file", open],
        ["alerts", "confirm", "--url-file", join(w.dir, "alias.txt")],
        ["alerts", "confirm", "--url-file", join(w.dir, "absent.txt")],
      ]) {
        const r = run(w, shell, args);
        expect(r.status, args.join(" ")).toBe(64);
        expect(r.stderr).toContain("alerts confirm --url-file needs an existing file only you can read (chmod 600).");
      }
      for (const args of [
        ["alerts", "confirm", "--url", `https://sns.us-east-1.amazonaws.com/?Token=${token}`],
        ["alerts", "confirm", `https://sns.us-east-1.amazonaws.com/?Token=${token}`],
      ]) {
        const r = run(w, shell, args);
        expect(r.status).toBe(64);
        expect(r.stderr).toContain(
          "alerts confirm takes no link as an argument. Use --url-file <file>, or pipe the links in.",
        );
        expect(r.stdout + r.stderr).not.toContain(token);
      }
      expect(readFileSync(join(w.dir, "engine", "runs"), "utf8")).toBe(runsBefore);
    });

    it("reads Defend plans with the installer when the authority bucket denies the administrator", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const engine = join(w.bin, "docker");
      const script = readFileSync(engine, "utf8");
      writeFileSync(
        engine,
        script.replace(
          'cat "$st/argv" >>',
          `grep -q '${ASSUMED.key}' "$st/creds" || { echo DEFEND_READBACK >&2; exit 65; }
    cat "$st/argv" >>`,
        ),
      );
      for (const flags of [[], ["--full"]]) {
        writeFileSync(join(w.dir, "aws.log"), "");
        const reply = run(w, shell, ["defend", "on", ...flags], {
          env: { WD_ROLE: "exists", WD_ARN: "arn:aws:sts::123456789012:assumed-role/Administrator/jane" },
        });
        expect(reply.status, reply.stderr).toBe(0);
        expect(awsLog(w)).toContain("role/Wardensec-Installer");
        expect(entryArgs(w)).toEqual(["setup", "defend", "on", ...flags]);
        expect(argvOf(w).filter((a) => a.endsWith(":/session/approved-setup:ro"))).toHaveLength(1);
        expect(argvOf(w)).toContain("WARDEN_APPROVED_SETUP_EXPIRY=2030-01-01T00:00:00+00:00");
        expect(readFileSync(join(w.dir, "engine", "approved"), "utf8")).toBe(credsIni(EXPORTED));
        expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
      }
    });

    it("reads the current Defend inventory through the sealed installer session", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      writeFileSync(join(w.dir, "aws.log"), "");
      const reply = run(w, shell, ["defend", "readback"], { env: { WD_ROLE: "exists" } });
      expect(reply.status, reply.stderr).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "defend", "readback"]);
      expect(argvOf(w).join(" ")).not.toMatch(/approved-setup|WARDEN_APPROVED_SETUP_EXPIRY/);
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
      expect(awsLog(w)).toContain("sts assume-role");
    });

    it("assumes the installer role with the caller's sanitised name as source identity once the role exists", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup"], {
        env: {
          WD_ROLE: "exists",
          WD_ARN: `arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admin_0f/jane doe$(id)<x>!${"y".repeat(80)}`,
          WD_SOURCE_RULE: "required",
        },
      });
      expect(r.stderr).toBe("");
      const log = awsLog(w);
      const assume =
        log
          .split("\n")
          .filter((l) => l.includes("sts assume-role"))
          .at(-1) ?? "";
      expect(assume).toMatch(
        /^warden-session \| sts assume-role --role-arn arn:aws:iam::123456789012:role\/Wardensec-Installer /,
      );
      expect(assume).toMatch(/--role-session-name wardensec-install-\d+ /);
      expect(assume).toContain(` --source-identity janedoeidx${"y".repeat(54)} `);
      expect(log.split("\n").filter((l) => l.includes("sts assume-role"))).toHaveLength(2);
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
      expect(r.stdout).toContain(
        `This session is Wardensec-Installer, with your name (janedoeidx${"y".repeat(54)}) as its source identity.`,
      );
    });

    it("lets STS carry an assumed role's inherited source identity through to the installer", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup"], {
        env: {
          WD_ROLE: "exists",
          WD_ARN: "arn:aws:sts::123456789012:assumed-role/Admin/this-session",
          WD_SOURCE_RULE: "inherited",
        },
      });
      expect(r.status, r.stderr).toBe(0);
      const assumes = awsLog(w)
        .split("\n")
        .filter((l) => l.includes("sts assume-role"));
      expect(assumes).toHaveLength(1);
      expect(assumes[0]).not.toContain("--source-identity");
      expect(r.stdout).toContain("inherited source identity");
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
    });

    it("reports the original access denial when the source identity retry also fails", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup"], {
        env: {
          WD_ROLE: "exists",
          WD_ARN: "arn:aws:sts::123456789012:assumed-role/Admin/this-session",
          WD_SOURCE_RULE: "denied-inherited",
        },
      });
      expect(code(r)).toBe("INSTALLER_ASSUME");
      expect(awsLog(w).match(/sts assume-role/g)).toHaveLength(2);
      expect(r.stderr).toContain("AWS said: (AccessDenied) The role does not trust this caller");
      expect(r.stderr).not.toContain("Source identity cannot be changed");
    });

    it("mounts the administrator's session beside the installer's for upgrade and its plan, online and from a bundle", () => {
      const sealed = { WD_ROLE: "exists", WD_BOOTSTRAP: "" };
      const approvedOf = (w: World) => argvOf(w).filter((a) => a.endsWith(":/session/approved-setup:ro"));
      const both = (w: World) => {
        expect(approvedOf(w)).toHaveLength(1);
        expect(argvOf(w)).toContain("WARDEN_APPROVED_SETUP_EXPIRY=2030-01-01T00:00:00+00:00");
        expect(approvedOf(w)[0]).toMatch(new RegExp(`^${w.data}/run/\\d+/source:/session/approved-setup:ro$`));
        expect(readFileSync(join(w.dir, "engine", "approved"), "utf8")).toBe(credsIni(EXPORTED));
        expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
        rmSync(join(w.dir, "engine", "approved"));
      };
      const { w } = fresh();
      expect(run(w, shell, ["setup", "--to", V1.name], A02_DONE).status).toBe(0);
      const online = run(w, shell, ["upgrade"], { env: sealed });
      expect(online.status, online.stderr).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "upgrade", "--to", V2.name]);
      both(w);
      expect(run(w, shell, ["upgrade", "--plan"], { env: sealed }).status).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "upgrade", "--plan", "--to", V2.name]);
      both(w);

      expect(run(w, shell, ["bundle", "fetch", V2.name], { cwd: w.dir }).status).toBe(0);
      const other = world();
      worlds.push(other);
      rmSync(other.site, { recursive: true });
      const wdb = join(w.dir, `warden-${V2.name}.wdb`);
      const offline = run(other, shell, ["upgrade", "--to", V2.name, "--bundle", wdb, "--now"], { env: sealed });
      expect(offline.status, offline.stderr).toBe(0);
      expect(entryArgs(other)).toEqual(["setup", "upgrade", "--to", V2.name]);
      both(other);
      const bundlePlan = run(other, shell, ["upgrade", "--to", V2.name, "--plan", "--bundle", wdb, "--now"], {
        env: sealed,
      });
      expect(bundlePlan.status, bundlePlan.stderr).toBe(0);
      expect(entryArgs(other)).toEqual(["setup", "upgrade", "--plan", "--to", V2.name]);
      both(other);
    });

    it("stays the caller's own session while the release store is unsealed, absent or in review, so an interrupted A02 can be finished", () => {
      const envs: Record<string, string>[] = [
        { WD_BOOTSTRAP: "arn:aws:iam::123456789012:role/Admin" },
        { WD_STORE_ABSENT: "1" },
        { WD_STORE_STATUS: "REVIEW_IN_PROGRESS", WD_BOOTSTRAP: "None" },
      ];
      for (const env of envs) {
        const { w } = fresh();
        const r = run(w, shell, ["setup"], { env: { WD_ROLE: "exists", ...env } });
        expect(r.stderr).toBe("");
        expect(r.stdout).toContain(
          "The release store is not sealed yet (A02 is unfinished), so this session acts as you (jane).",
        );
        expect(awsLog(w)).toContain("cloudformation describe-stacks --stack-name wardensec-release");
        expect(awsLog(w)).not.toContain("assume-role");
        expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(EXPORTED));
      }
      // Sealed (the parameter empty) or a read that failed otherwise: the installer role, as before.
      for (const sealed of [{ WD_BOOTSTRAP: "" }, {}] as Record<string, string>[]) {
        const { w: w2 } = fresh();
        expect(run(w2, shell, ["setup"], { env: { WD_ROLE: "exists", ...sealed } }).stderr).toBe("");
        expect(awsLog(w2)).toContain("sts assume-role");
      }
    });

    it("offers one-code administrator guidance when whoami has no MFA session", () => {
      const { w } = fresh();
      writeFileSync(
        join(w.dir, "aws.env"),
        `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      );
      const result = run(w, shell, ["setup", "whoami"], {
        env: {
          WD_ROLE: "exists",
          WD_ARN: "arn:aws:iam::123456789012:user/ops/jane",
          WD_MFA: "arn:aws:iam::123456789012:mfa/jane",
        },
      });
      expect(code(result)).toBe("INSTALLER_MFA");
      expect(result.stderr).toContain("This IAM user has no MFA session.");
      expect(result.stderr).toMatch(/administrator role with one MFA code.*at least 2 hours/);
      expect(result.stderr).toContain("Run setup with the profile for that role.");
      expect(awsLog(w)).not.toMatch(/sts (?:get-session-token|assume-role)/);
    });

    it("takes a fresh MFA session for an IAM user's long-term keys before it assumes the installer role", () => {
      const keysOnly = (w: World) => {
        expect(run(w, shell, ["setup", "--to", V2.name], A02_DONE).status).toBe(0);
        writeFileSync(join(w.dir, "aws.log"), "");
        writeFileSync(
          join(w.dir, "aws.env"),
          `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
        );
      };
      const MFA = `arn:aws:iam::123456789012:mfa/${"a".repeat(512)}`;
      const { w } = fresh();
      keysOnly(w);
      const grep = join(w.bin, "grep");
      const bsdgrep = spawnSync("bsdgrep", ["-E", "a"], { input: "a\n", encoding: "utf8" }).status === 0;
      writeFileSync(
        grep,
        `#!/bin/sh
case "$*" in *'{1,512}'*) exit 2 ;; esac
if [ "$WD_REFUSE_MFA_PATTERN" = 1 ]; then
  case "$*" in *':mfa/'*) exit 2 ;; esac
fi
exec ${bsdgrep ? "bsdgrep" : "/usr/bin/grep"} "$@"
`,
        { mode: 0o755 },
      );
      const r = run(w, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_MFA: MFA },
        input: "123456\n",
      });
      expect(r.stderr).toBe("");
      expect(r.stdout).toContain(`Enter the six-digit code from ${MFA}`);
      const log = awsLog(w).split("\n");
      const token = log.findIndex((l) =>
        l.includes(`sts get-session-token --serial-number ${MFA} --token-code 123456`),
      );
      const assume = log.findIndex((l) => l.includes("sts assume-role"));
      expect(token).toBeGreaterThanOrEqual(0);
      expect(assume).toBeGreaterThan(token);
      expect(log[assume]).toMatch(/^warden-session \| /);
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(ASSUMED));
      const docker = join(w.bin, "docker");
      writeFileSync(
        docker,
        readFileSync(docker, "utf8").replace(
          "  run)\n",
          '  run)\n    case " $* " in *" setup receipt "*) [ -L "$HOME/.local/share/warden/lock" ] || exit 94 ;; esac\n',
        ),
      );
      const receipt = run(w, shell, ["setup", "receipt", "--to", V2.name], {
        env: { WD_ROLE: "exists", WD_MFA: MFA },
        input: "123456\n",
      });
      expect(receipt.status, receipt.stderr).toBe(0);
      expect(entryArgs(w)).toEqual(["setup", "receipt"]);
      // A wrong code, a code that is not six digits, and a user with no code device each stop before any assume.
      for (const [input, mfa, refusal] of [
        ["654321\n", MFA, "INSTALLER_MFA_CODE_REFUSED"],
        ["12345x\n", MFA, "INSTALLER_MFA_CODE_FORMAT"],
        ["123456\n", "None", "INSTALLER_MFA"],
      ] as const) {
        const { w: w2 } = fresh();
        keysOnly(w2);
        const bad = run(w2, shell, ["setup", "show", "--step", "A02"], {
          env: { WD_ROLE: "exists", WD_MFA: mfa },
          input,
        });
        expect(code(bad)).toBe(refusal);
        expect(awsLog(w2)).not.toContain("assume-role");
      }
      // A security key or passkey listed first (it cannot answer STS) is passed over for the first code device.
      const KEY = "arn:aws:iam::123456789012:u2f/user/jane/fidosecuritykey-ABCDEFGHIJKLMNOPQRSTUVWXYZ";
      const { w: w4 } = fresh();
      keysOnly(w4);
      const keyFirst = run(w4, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_MFA: `${KEY}\t${MFA}\tarn:aws:iam::123456789012:mfa/jane-spare` },
        input: "123456\n",
      });
      expect(keyFirst.stderr).toBe("");
      expect(keyFirst.stdout).toContain(`Enter the six-digit code from ${MFA} (input is hidden):`);
      expect(awsLog(w4)).toContain(`sts get-session-token --serial-number ${MFA} --token-code 123456`);
      // Only security keys: no device takes a code.
      const { w: w5 } = fresh();
      keysOnly(w5);
      const keysAlone = run(w5, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_MFA: KEY },
        input: "123456\n",
      });
      expect(code(keysAlone)).toBe("INSTALLER_MFA");
      expect(keysAlone.stderr).toContain("no MFA device that takes a code");
      // No terminal and nothing on standard input: the words say so, not that the code was malformed.
      const { w: w6 } = fresh();
      keysOnly(w6);
      const silent = run(w6, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_MFA: MFA },
        input: "",
      });
      expect(code(silent)).toBe("INSTALLER_MFA_CODE_MISSING");
      expect(silent.stderr).toContain("No MFA code was given.");
      expect(awsLog(w6)).not.toContain("get-session-token");
      const { w: refusedWorld } = fresh();
      keysOnly(refusedWorld);
      cpSync(grep, join(refusedWorld.bin, "grep"));
      const refused = run(refusedWorld, shell, ["setup", "show", "--step", "A02"], {
        env: { WD_ROLE: "exists", WD_MFA: MFA, WD_REFUSE_MFA_PATTERN: "1" },
        input: "123456\n",
      });
      expect(code(refused)).toBe("INSTALLER_MFA_PATTERN");
      expect(refused.stderr).toContain("grep rejected the MFA device expression");
      expect(awsLog(refusedWorld)).not.toContain("sts get-session-token");

      // A session that already carries a token is used as it is.
      const { w: w3 } = fresh();
      run(w3, shell, ["setup", "show", "--step", "A02"], { env: { WD_ROLE: "exists" } });
      expect(awsLog(w3)).not.toContain("get-session-token");
    });

    it("give AWS's reason when the installer role cannot be assumed, and names MFA only to an IAM-user trust", () => {
      const refusal = [
        "",
        "An error occurred (AccessDenied) when calling the AssumeRole operation: User: arn:aws:sts::123456789012:" +
          "assumed-role/AWSReservedSSO_Admins_0f1e/jane is not authorized to perform: sts:SetSourceIdentity on " +
          "resource: arn:aws:iam::123456789012:role/Wardensec-Installer",
      ].join("\n");
      const reason =
        " AWS said: An error occurred (AccessDenied) when calling the AssumeRole operation: User: arn:aws:sts::" +
        "123456789012:assumed-role/AWSReservedSSO_Admins_0f1e/jane is not authorized to perform: " +
        "sts:SetSourceIdentity on resource: arn:aws:iam::123456789012:role/Wardensec-Installer";
      const assume = (env: Record<string, string>) => {
        const { w } = fresh();
        const r = run(w, shell, ["setup"], {
          env: {
            WD_ROLE: "exists",
            WD_ARN: "arn:aws:sts::123456789012:assumed-role/AWSReservedSSO_Admins_0f1e/jane",
            WD_ASSUME_FAILS: refusal,
            ...env,
          },
        });
        expect(code(r)).toBe("INSTALLER_ASSUME");
        expect(r.stderr.trimEnd().split("\n").slice(-2)).toEqual(["Next:", "  warden help"]);
        expect(ran(w)).toBe(false);
        return r.stderr;
      };
      const sso = assume({ WD_TRUST: "identity-center" });
      expect(sso).toContain(`confirm this principal is allowed by the installer role.${reason}\n`);
      expect(sso).not.toContain("MFA");
      expect(assume({})).not.toContain("MFA");
      expect(assume({ WD_TRUST: "iam-user-mfa" })).not.toContain("MFA");
      const { w } = fresh();
      const caller = "arn:aws:iam::123456789012:user/Jane";
      const mfa = run(w, shell, ["setup", "whoami"], {
        env: {
          WD_ROLE: "exists",
          WD_TRUST: "iam-user-mfa",
          WD_TRUST_WINDOW: "2880",
          WD_ARN: caller,
          WD_ASSUME_FAILS: refusal,
        },
      });
      expect(code(mfa), "case 2").toBe("INSTALLER_MFA_TRUST");
      expect(mfa.stdout.split("\n")[0], "case 3").toContain(`Caller: ${caller}. Account: 123456789012.`);
      expect(mfa.stderr).toContain("installed trust requires an MFA sign-in less than 2880 seconds old");
      for (const window of ["None", "bogus"]) {
        const unread = run(w, shell, ["setup", "whoami"], {
          env: {
            WD_ROLE: "exists",
            WD_TRUST: "iam-user-mfa",
            WD_TRUST_WINDOW: window,
            WD_ARN: caller,
            WD_ASSUME_FAILS: refusal,
          },
        });
        expect(code(unread)).toBe("INSTALLER_MFA_TRUST");
        expect(unread.stderr).toContain("fresh MFA sign-in within the installed trust window");
        expect(unread.stderr).not.toMatch(/\d+ (?:seconds|minutes)/);
      }
      // whoami never asks for a code: the remedy names the command that does.
      expect(mfa.stderr).toContain(
        `key profile and run warden --root-sha256=${sha(ROOT1)} setup go --to ${V2.name} with a fresh code`,
      );
      expect(mfa.stderr).not.toMatch(/SetSourceIdentity|base-update/);
      const outsideTrust = run(w, shell, ["setup", "whoami"], {
        env: {
          WD_ROLE: "exists",
          WD_TRUST: "iam-user-mfa",
          WD_TRUST_PRINCIPALS: "arn:aws:iam::123456789012:user/Other",
          WD_ARN: caller,
          WD_ASSUME_FAILS: refusal,
        },
      });
      expect(code(outsideTrust)).toBe("INSTALLER_ASSUME");
      expect(outsideTrust.stderr).toContain("Ask the account administrator");
      // One line of letters, digits and ARN punctuation, an access key id masked, at most 600 characters of it.
      const odd = assume({ WD_ASSUME_FAILS: `bad "quoted" \u001b[31m ASIAABCDEFGHIJKLMNOP ${"x".repeat(900)}` });
      expect(odd).toContain(" AWS said: bad quoted 31m <key id> x");
      for (const gone of ['"', "\u001b", "ASIA"]) expect(odd).not.toContain(gone);
      expect(odd.split("\n")[0]?.split(" AWS said: ")[1]).toHaveLength(600);
      // Nothing from AWS when it said nothing.
      expect(assume({ WD_ASSUME_FAILS: " " })).toMatch(/allowed by the installer role\.\nNext:\n {2}warden help\n$/);
    });

    it("names an expired session and the sign-in that renews it, with the usage exit code", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup", "whoami"], {
        env: {
          AWS_PROFILE: "ops",
          WD_EXPORT_FAILS: "Error when retrieving token from sso: Token has expired and refresh failed",
        },
      });
      expect(code(r)).toBe("SESSION_EXPIRED");
      expect(r.status).toBe(64);
      expect(r.stderr).toContain(
        "The AWS session for profile ops expired. For Identity Center, run aws sso login --profile=ops",
      );
      const other = run(w, shell, ["setup", "whoami"], {
        env: { WD_EXPORT_FAILS: "The config profile (x) could not be found" },
      });
      expect(code(other)).toBe("CREDENTIALS");
      expect(other.status).toBe(65);
      expect(other.stderr).toContain("Check the selected AWS profile with aws sts get-caller-identity");
    });

    it("acts as the caller before the installer role exists, and names a caller whose name cannot be an identity", () => {
      const { w } = fresh();
      const r = run(w, shell, ["setup"]);
      expect(r.stdout).toContain("There is no installer role yet, so this session acts as you (jane)");
      expect(awsLog(w)).not.toContain("assume-role");
      const { w: w2 } = fresh();
      expect(code(run(w2, shell, ["setup"], { env: { WD_ARN: "arn:aws:iam::123456789012:user/!" } }))).toBe(
        "SOURCE_IDENTITY",
      );
      expect(ran(w2)).toBe(false);
    });

    it("reads credentials only from well-formed export lines and never prints them", () => {
      for (const bad of [
        "export AWS_ACCESS_KEY_ID=$(touch /tmp/x)\nexport AWS_SECRET_ACCESS_KEY=exportedSecret/0000000000000000000000+\n",
        `export AWS_ACCESS_KEY_ID=${EXPORTED.key}\n`,
        `export AWS_ACCESS_KEY_ID=${EXPORTED.key}\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\naws_secret_access_key=x\n`,
        `AWS_ACCESS_KEY_ID=${EXPORTED.key}\nAWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      ]) {
        const { w } = fresh();
        writeFileSync(join(w.dir, "aws.env"), bad);
        const r = run(w, shell, ["setup"], { env: { AWS_PROFILE: "prod-admin" } });
        expect(code(r)).toBe("CREDENTIALS_FORMAT");
        expect(r.stderr).toContain("profile prod-admin");
        expect(r.stderr + r.stdout).not.toContain(EXPORTED.secret);
        expect(ran(w)).toBe(false);
        expect(tree(join(w.data, "run")).size).toBe(0);
      }
    });

    it("exports the named profile and stops naming it when the export fails", () => {
      const { w } = fresh();
      run(w, shell, ["setup"], { env: { AWS_PROFILE: "prod-admin" } });
      expect(awsLog(w)).toContain("prod-admin | configure export-credentials --profile prod-admin --format env");
      rmSync(join(w.dir, "aws.env"));
      const r = run(w, shell, ["setup"], { env: { AWS_PROFILE: "prod-admin" } });
      expect(code(r)).toBe("CREDENTIALS");
      expect(r.stderr).toContain("profile prod-admin");
    });

    it("uses the profile in a copied launcher command and passes its name beside the mounted session", () => {
      const { w } = fresh();
      const result = run(w, shell, ["--profile=example team", "setup", "whoami"]);
      expect(result.status).toBe(0);
      expect(awsLog(w)).toContain("export-credentials --profile example team");
      expect(argvOf(w)).toContain("WARDEN_SOURCE_PROFILE=example team");
      expect(argvOf(w)).toContain("AWS_PROFILE=warden-session");
    });

    it("selects AWS_DEFAULT_PROFILE and pins the exported session to the selected Region", () => {
      const { w } = fresh();
      const env = {
        AWS_PROFILE: "",
        AWS_DEFAULT_PROFILE: "renewed-admin",
        AWS_REGION: "",
        AWS_DEFAULT_REGION: "eu-central-1",
        WD_ROLE: "exists",
        WD_STORE_ABSENT: "1",
      };
      expect(run(w, shell, ["setup"], { env }).status).toBe(0);
      const first = awsLog(w);
      expect(first).toContain("renewed-admin | configure export-credentials --profile renewed-admin --format env");
      for (const line of first.split("\n").filter((entry) => entry.startsWith("warden-session | "))) {
        expect(line).toContain("--profile warden-session --region eu-central-1");
      }

      expect(run(w, shell, ["setup", "--region", "eu-west-2"], { env }).status).toBe(0);
      const second = awsLog(w).slice(first.length);
      expect(second).toContain("sts get-caller-identity");
      for (const line of second.split("\n").filter((entry) => entry.startsWith("warden-session | "))) {
        expect(line).toContain("--profile warden-session --region eu-west-2");
      }
      expect(argvOf(w).slice(-3)).toEqual(["setup", "--region", "eu-west-2"]);

      const noRegion = { ...env, AWS_DEFAULT_REGION: "" };
      const before = awsLog(w).length;
      const missingRegion = run(w, shell, ["setup"], { env: noRegion });
      expect(code(missingRegion)).toBe("CREDENTIALS_REGION");
      expect(missingRegion.stderr).toContain("--region us-east-1");
      expect(awsLog(w).slice(before)).not.toContain("export-credentials");
      const configured = { ...noRegion, WD_CFG_KEY: "region", WD_CFG_VALUE: "eu-west-1" };
      expect(run(w, shell, ["setup"], { env: configured }).status).toBe(0);
      expect(awsLog(w).slice(before)).toContain("--profile warden-session --region eu-west-1");
    });

    it("removes the session file when interrupted mid-run", async () => {
      for (const sig of ["SIGINT", "SIGTERM"] as const) {
        const { w } = fresh();
        const marker = join(w.dir, "running");
        const r = await runUntil(w, shell, ["setup"], marker, sig, { env: { WD_RUN_WAIT: marker } });
        expect(r.status, sig).not.toBe(0);
        expect(tree(join(w.data, "run")).size, sig).toBe(0);
        expect(() => statSync(join(w.data, "lock"))).toThrow();
      }
    });

    it("passes --license to the administrator update on the selected release", () => {
      const { w } = fresh();
      const license = join(w.dir, "warden.license");
      writeFileSync(license, "test license\n");
      const result = run(w, shell, ["base-update", "--to", V2.name, "--license", license]);
      expect(result.status, result.stderr).toBe(0);
      expect(argvOf(w)).toContain(`${license}:/license/warden.license:ro`);
      expect(argvOf(w).slice(-4)).toEqual(["setup", "base-update", "--license", "/license/warden.license"]);
    });

    it("passes the read-only licence mount to setup, and refuses a path a mount would misread", () => {
      const { w } = fresh();
      const lic = join(w.dir, "warden.license");
      writeFileSync(lic, "licence\n");
      expect(run(w, shell, ["setup", "--license", lic]).status).toBe(0);
      expect(argvOf(w)).toContain(`${lic}:/license/warden.license:ro`);
      expect(argvOf(w).slice(-3)).toEqual(["setup", "--license", "/license/warden.license"]);
      const odd = join(w.dir, "a:b.license");
      writeFileSync(odd, "licence\n");
      rmSync(join(w.dir, "engine", "argv"));
      const refused = run(w, shell, ["setup", "--license", odd]);
      expect(code(refused)).toBe("LICENSE_PATH");
      expect(refused.stderr).toContain("the license must be an existing file");
      expect(ran(w)).toBe(false);
    });

    // Status, doctor, values and params live in the console rather than the terminal,
    // and every installer command now reaches the setup entry as `setup <command>`.
    it("runs the environment commands with the release setup ran and the caller's own session", () => {
      const { w } = fresh();
      expect(code(run(w, shell, ["footprint"]))).toBe("NO_RELEASE_RUN");
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      for (const [cmd, args] of [
        // the Footprint, read-only, with the caller's own session.
        // test's subject: the setup entry takes it as `setup footprint`, as LAUNCHER_SETUP_TABLE says.
        [["footprint"], LAUNCHER_SETUP_TABLE.footprint.argv],
        [["footprint", "--json"], LAUNCHER_SETUP_TABLE["footprint --json"].argv],
        [["footprint", "--uninstall-plan"], LAUNCHER_SETUP_TABLE["footprint --uninstall-plan"].argv],
        [["footprint", "--after-uninstall"], LAUNCHER_SETUP_TABLE["footprint --after-uninstall"].argv],
        [["footprint", "--plain"], LAUNCHER_SETUP_TABLE["footprint --plain"].argv],
        // Defend undo output and a keeper's confirmation.
        [
          ["defend", "undo", "--print", ACT12],
          LAUNCHER_SETUP_TABLE["defend undo --print"].argv.map((a) => (a === "<act12>" ? ACT12 : a)),
        ],
        [
          ["defend", "confirm", TOKEN],
          LAUNCHER_SETUP_TABLE["defend confirm"].argv.map((a) => (a === "<token>" ? TOKEN : a)),
        ],
        // The organisation hand-off bundle, run with the caller's own session.
        [["handoff", "org"], LAUNCHER_SETUP_TABLE["handoff org"].argv],
        // The base's repair: the AWS administrator's own session, never the installer role it may be repairing.
        [["base-update", "--plan"], LAUNCHER_SETUP_TABLE["base-update --plan"].argv],
        [["base-update"], LAUNCHER_SETUP_TABLE["base-update"].argv],
        [
          ["base-update", "--plan-sha", "a".repeat(64)],
          [...LAUNCHER_SETUP_TABLE["base-update"].argv, "--plan-sha", "a".repeat(64)],
        ],
      ] as const) {
        writeFileSync(join(w.dir, "aws.log"), "");
        const r = run(w, shell, [...cmd], { env: { WD_ROLE: "exists" } });
        expect(r.stderr, cmd.join(" ")).toBe("");
        const argv = argvOf(w);
        expect(argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1)).toEqual(args);
        expect(argv).toContain(`${join(w.data, "releases", "v1.1.0")}:/release:ro`);
        expect(awsLog(w)).not.toContain("assume-role");
      }
      for (const bad of [
        ["base-update", "--plan-sha", "abc"],
        ["base-update", "--plan", "--plan-sha", "a".repeat(64)],
        ["base-update", "--yes"],
      ])
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
      run(w, shell, ["refresh"], { env: { WD_ROLE: "exists" } });
      expect(argvOf(w).slice(-2)).toEqual(["setup", "refresh"]);
      expect(awsLog(w)).toContain("assume-role");
      run(w, shell, ["upgrade", "--plan", "--to", "v1.1.0"]);
      expect(argvOf(w).slice(-5)).toEqual(["setup", "upgrade", "--plan", "--to", "v1.1.0"]);
      run(w, shell, ["rollback", "--to", "v1.1.0"]);
      expect(argvOf(w).slice(-4)).toEqual(["setup", "rollback", "--to", "v1.1.0"]);
      run(w, shell, ["rollback", "--to", "v1.1.0", "--plan"]);
      expect(argvOf(w).slice(-5)).toEqual(["setup", "rollback", "--plan", "--to", "v1.1.0"]);
    });

    // the organisation guards' count, read only, under the organisation admin's own session. Their
    // launcher was installed on its own, so it runs the newest verified release rather than one setup ran.
    it("runs org with the typed hub and OU ids, and refuses any other form before anything runs", () => {
      const { w } = fresh();
      const HUB = "222222222222";
      const OU = "ou-ab12-cdefgh34";
      const r = run(w, shell, ["org", HUB, OU, "ou-cd34-efgh5678"]);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      const argv = argvOf(w);
      expect(argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1)).toEqual([
        ...LAUNCHER_SETUP_TABLE.org.argv.slice(0, 2),
        HUB,
        OU,
        "ou-cd34-efgh5678",
      ]);
      expect(awsLog(w)).not.toContain("assume-role");
      rmSync(join(w.dir, "engine", "argv"));
      for (const bad of [
        ["org"],
        ["org", "12345678901"],
        ["org", `${HUB};id`],
        ["org", HUB, "r-abcd"],
        ["org", HUB, "ou-AB12-cdefgh34"],
        ["org", HUB, "ou-ab12-cdefgh34;id"],
        ["org", HUB, "--to"],
        ["org", HUB, ...Array.from({ length: 21 }, (_, i) => `ou-ab12-cdefgh${String(i).padStart(2, "0")}`)],
      ])
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
      expect(ran(w)).toBe(false);
    });

    it("refuses rollback below a raised minimum and any revoked release, while warning on refresh below minimum", () => {
      for (const later of [{ revoke: ["v1.1.0"] }, { minimum: 3 }] as Partial<IndexSpec>[]) {
        const { w, next } = fresh();
        expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
        serveIndex(w, { serial: 7, prev: sha(next), releases: [V1, V2, RC], ...later }, { counter: 12 });
        expect(run(w, shell, ["releases"]).status).toBe(0);
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        const want = later.revoke ? "RELEASE_REVOKED" : "RELEASE_BELOW_MINIMUM";
        expect(code(run(w, shell, ["rollback", "--to", "v1.1.0"], { env: { WD_ROLE: "exists" } }))).toBe(want);
        const refreshed = run(w, shell, ["refresh"], { env: { WD_ROLE: "exists" } });
        if (later.revoke) {
          expect(code(refreshed)).toBe("RELEASE_REVOKED");
          expect(ran(w)).toBe(false);
        } else {
          expect(refreshed.status, refreshed.stderr).toBe(0);
          expect(refreshed.stderr).toContain("below the new-install minimum");
          expect(ran(w)).toBe(true);
        }
      }
    });

    it("refuses an option a command does not take, a stray argument, and the trees that need the adoption rule", () => {
      const { w } = fresh();
      expect(code(run(w, shell, ["setup", "--propose"]))).toBe("USAGE");
      expect(code(run(w, shell, ["setup", "--privileged"]))).toBe("USAGE");
      expect(code(run(w, shell, ["refresh", "--rm"]))).toBe("USAGE");
      expect(code(run(w, shell, ["footprint", "--json", "--after-uninstall"]))).toBe("USAGE");
      expect(code(run(w, shell, ["footprint", "--plain", "--json"]))).toBe("USAGE");
      expect(code(run(w, shell, ["footprint", "--propose"]))).toBe("USAGE");
      expect(code(run(w, shell, ["footprint", "--uninstall"]))).toBe("USAGE");
      expect(code(run(w, shell, ["footprint", "--propose"]))).toBe("USAGE");
      // defend takes its two forms and nothing else, each value from a closed character set.
      for (const bad of [
        ["defend"],
        ["defend", "undo", ACT12],
        ["defend", "undo", "--print", "ABCDEF012345"],
        ["defend", "undo", "--print", "abc"],
        ["defend", "undo", "--print", `${ACT12};id`],
        ["defend", "confirm"],
        ["defend", "confirm", "abc"],
        ["defend", "confirm", `${TOKEN} x`],
        ["defend", "confirm", TOKEN, "--extra"],
        ["defend", "revert", ACT12],
      ])
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
      expect(code(run(w, shell, ["rollback"]))).toBe("USAGE");
      // A word the launcher has no tree for is an unknown command, refused before anything runs.
      for (const c of ["self-update", "launch", "launch-link"]) expect(code(run(w, shell, [c])), c).toBe("USAGE");
      expect(ran(w)).toBe(false);
      expect(w.requests()).toEqual([]);
    });

    it("points defend off to the console without fetching or starting a release", () => {
      const { w } = fresh();
      const result = run(w, shell, ["defend", "off"]);
      expect(code(result)).toBe("USAGE");
      expect(result.stderr).toContain(DEFEND_OFF_GUIDANCE);
      expect(ran(w)).toBe(false);
      expect(w.requests()).toEqual([]);
    });

    // The three retired read commands still point to their console pages.
    it("refuses doctor, values and params with the console page that replaced each", () => {
      const { w } = fresh();
      for (const c of LAUNCHER_ON_CONSOLE) {
        const r = run(w, shell, [c]);
        expect(code(r), c).toBe("COMMAND_ON_CONSOLE");
        expect(r.stderr, c).toContain(CONSOLE_PAGE_OF[c]);
      }
      expect(ran(w)).toBe(false);
      expect(w.requests()).toEqual([]);
    });

    it("routes door reissue and the installer trees exactly as the command table says", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      const after = () => {
        const argv = argvOf(w);
        return argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1);
      };
      const cases: [string[], readonly string[]][] = [
        [["refresh"], LAUNCHER_SETUP_TABLE.refresh.argv],
        [
          ["door", "reissue", "Keeper.One+x@example.com"],
          ["setup", "door", "reissue", "Keeper.One+x@example.com"],
        ],
        // the door's state and the setup words, the forms cards and outputs name.
        [["door"], LAUNCHER_SETUP_TABLE.door.argv],
        [["setup", "code"], LAUNCHER_SETUP_TABLE["setup code"].argv],
      ];
      for (const [cmd, want] of cases) {
        writeFileSync(join(w.dir, "aws.log"), "");
        const r = run(w, shell, cmd, { env: { WD_ROLE: "exists" } });
        expect(r.stderr, cmd.join(" ")).toBe("");
        expect(after(), cmd.join(" ")).toEqual(want);
        // The door's resend is the administrator's own session; refresh is an installer tree.
        expect(awsLog(w).includes("assume-role"), cmd.join(" ")).toBe(LAUNCHER_SETUP_TABLE.refresh.argv === want);
      }
      // A bare `door` subcommand reads the door's state.
      for (const bad of [
        ["door", "reissue"],
        ["setup", "code", "now"],
        ["setup", "code", "--to", "v1.1.0"],
        ["door", "list"],
        ["door", "reissue", "no-at-sign"],
        ["door", "reissue", "a@b"],
        ["door", "reissue", "a@b@example.com"],
        ["door", "reissue", "-x@example.com"],
        ["door", "reissue", "a$(id)@example.com"],
        ["door", "reissue", "a@example.com", "b@example.com"],
        ["embers"],
        ["embers", "delete"],
      ]) {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
        expect(ran(w), bad.join(" ")).toBe(false);
      }
    });

    // the deploy window's read-back and both window recoveries reach the setup entry as typed, under the
    // caller's own session; anything else after them is refused before the image starts.
    it("hands setup window-status and recover --window or --clear-stale-window to setup, under the caller's own session", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      for (const cmd of [
        ["setup", "window-status"],
        ["setup", "recover", "--clear-stale-window"],
        ["setup", "recover", "--window"],
      ]) {
        writeFileSync(join(w.dir, "aws.log"), "");
        const r = run(w, shell, cmd, { env: { WD_ROLE: "exists" } });
        expect(r.stderr, cmd.join(" ")).toBe("");
        expect(entryArgs(w), cmd.join(" ")).toEqual(cmd);
        expect(awsLog(w).includes("assume-role"), cmd.join(" ")).toBe(false);
      }
      expect(LAUNCHER_SETUP_TABLE["setup window-status"]).toEqual({ tree: "own", argv: ["setup", "window-status"] });
      for (const bad of [
        ["setup", "window-status", "--to", "v1.0.0"],
        ["setup", "window-status", "now"],
        ["setup", "recover", "--window", "--clear-stale-window"],
        ["setup", "recover", "--clear-stale-window", "--window"],
        ["setup", "recover", "--clear-stale"],
      ]) {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
        expect(ran(w), bad.join(" ")).toBe(false);
      }
    });

    it("refuses lost-key recovery without opening the setup image", () => {
      const { w } = fresh();
      const result = run(w, shell, ["recover"]);
      expect(code(result)).toBe("SETUP_APPLIER_APPROVAL_REQUIRED");
      expect(result.stderr).toContain("ask the account administrator to remove Warden and reinstall it");
      expect(code(run(w, shell, ["recover", "--new-generation"]))).toBe("USAGE");
      expect(ran(w)).toBe(false);
    });

    it.each([["embers", "embers create", "recover", "case 4"]])(
      "%s displays only its supported form (%s, without %s; %s)",
      (command, form, other, acceptance) => {
        const r = run(fresh().w, shell, [command]);
        expect(code(r), acceptance).toBe("USAGE");
        expect(r.stderr).toContain(form);
        expect(r.stderr).not.toContain(other);
        expect(r.stderr).not.toContain("the one form");
      },
    );

    it("keeps the removal guard in force for decoy activation", () => {
      const { w } = fresh();
      const requests = w.requests();
      const estate = join(w.data, "estate");
      mkdirSync(estate, { recursive: true });
      writeFileSync(join(estate, "removal-started"), "2026-11-27T18:20:00.000Z");

      expect(code(run(w, shell, ["embers", "create"]))).toBe("REMOVAL_IN_PROGRESS");
      expect(ran(w)).toBe(false);
      expect(awsLog(w)).toBe("");
      expect(w.requests()).toEqual(requests);
    });

    // The read-only commands (authority, show, license, assurance, cluster, selfplay, and verify's ledger
    // walks): setup reader first, with the caller's own session, then the deployed entry with the reader config
    // read-only and, for a command that names files, the current directory as its one writable place.
    it("refuses cold refresh and routes each read-only command to the deployed entry after setup reader, on the release setup ran", () => {
      const { w } = fresh();
      expect(code(run(w, shell, ["license"]))).toBe("NO_RELEASE_RUN");
      const refresh = run(w, shell, ["refresh"]);
      expect(code(refresh), "case 5").toBe("NO_CONSOLE");
      expect(refresh.stderr).toContain("There is no console to refresh");
      expect(refresh.stderr).not.toMatch(/--now|RELEASE_TOO_YOUNG/);
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const work = join(w.dir, "work");
      mkdirSync(work);
      const runs = () =>
        readFileSync(join(w.dir, "engine", "runs"), "utf8")
          .split("\n--\n")
          .filter((r) => r !== "")
          .map((r) => r.split("\n").filter((l) => l !== ""));
      const tail = (argv: readonly string[], entry: string) => argv.slice(argv.indexOf(entry) + 1);
      const cases: [string[], boolean][] = [
        [["authority", "verify"], false],
        [["authority", "show", "--at", "2026-10-01T00:00:00Z"], false],
        [["authority", "export", "--out", "ledger.export"], true],
        [["authority", "export", "--share", "receipt"], true],
        [["license"], false],
        [["show", "f/abc123"], false],
        [["assurance"], false],
        [["cluster", "preflight", "prod-eks", "--region", "eu-west-1"], false],
        [["verify", "--chain"], false],
        [["verify", "--ledger"], false],
        [["verify", "--ledger", "--expect-seal", '412:"kindle quiet basalt lantern spark morrow"'], false],
        [["verify", "--defend"], false],
      ];
      for (const [cmd, files] of cases) {
        rmSync(join(w.dir, "engine", "runs"), { force: true });
        writeFileSync(join(w.dir, "aws.log"), "");
        const r = run(w, shell, cmd, {
          cwd: files ? work : w.home,
          env: { WD_ROLE: "exists", AWS_REGION: "us-east-1" },
        });
        expect(r.stderr, cmd.join(" ")).toBe("");
        expect(r.status, cmd.join(" ")).toBe(0);
        expect(readFileSync(join(w.dir, "engine", "region"), "utf8")).toBe("us-east-1");
        const [reader, deployed, ...more] = runs();
        expect(more, cmd.join(" ")).toEqual([]);
        // setup reader: the release setup ran, the caller's own session, the estate as its journal.
        expect(tail(reader ?? [], "/opt/wardensec/setup/main.js"), cmd.join(" ")).toEqual(["setup", "reader"]);
        expect(reader).toContain(`${join(w.data, "releases", "v1.1.0")}:/release:ro`);
        // the deployed entry: the command as typed, the reader config read-only, never the setup tree or ~/.aws.
        const d = deployed ?? [];
        expect(tail(d, "/app/dist/main.js"), cmd.join(" ")).toEqual(cmd);
        expect(d).toContain(`${join(w.data, "estate", "reader-config.json")}:/etc/wardensec/config.yaml:ro`);
        expect(d.join(" ")).not.toMatch(/\/opt\/wardensec|\.aws|:\/release|:\/journal/);
        expect(d).toContain("--allow-fs-read=/app");
        expect(
          d.some((arg) => arg.endsWith(":/work")),
          cmd.join(" "),
        ).toBe(files);
        expect(awsLog(w), cmd.join(" ")).not.toContain("assume-role");
      }
      for (const cmd of [
        ["selfplay", "--verify", "--map", "techniques.json"],
        ["selfplay", "--verify"],
        ["authority", "verify", "--from", "run.export"],
        ["authority", "export", "--from", "run.export", "--share", "receipt"],
        ["authority", "verify", "--from", "receipt", "--share", "a".repeat(64)],
        ["authority", "show", "--from=run.export"],
        ["authority", "show", "--from", "run.export"],
        ["authority", "sign-offline", "draft", "--from", "run.export"],
      ]) {
        rmSync(join(w.dir, "engine", "runs"), { force: true });
        writeFileSync(join(w.dir, "aws.log"), "");
        expect(run(w, shell, cmd, { cwd: cmd.length === 2 ? w.home : work }).status, cmd.join(" ")).toBe(0);
        const [only, ...rest] = runs();
        expect(rest).toEqual([]);
        const canonical = cmd[1] === "show" ? ["authority", "show", "--from", "run.export"] : cmd;
        expect(tail(only ?? [], "/app/dist/main.js")).toEqual(canonical);
        expect((only ?? []).join(" ")).not.toContain(":/etc/wardensec/config.yaml");
        expect(awsLog(w)).not.toContain("export-credentials");
      }
      // An explicitly named licence by absolute path (even under home) is staged as that one file only:
      // the deployed entry sees the staged name under a staging mount, never the home directory itself.
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      const atHome = join(w.home, "defend (1).license");
      writeFileSync(atHome, "licence fixture\n");
      expect(run(w, shell, ["license", "check", atHome], { cwd: w.home }).status, "absolute licence").toBe(0);
      const [staged, ...stagedRest] = runs();
      expect(stagedRest).toEqual([]);
      expect(tail(staged ?? [], "/app/dist/main.js")).toEqual(["license", "check", "wd-license"]);
      expect((staged ?? []).join(" ")).toContain("license-stage:/work");
      expect((staged ?? []).join(" ")).not.toContain(`${w.home}:/work`);
      expect((staged ?? []).join(" ")).not.toContain(atHome);
      expect(readFileSync(join(w.dir, "engine", "input"), "utf8")).toBe("licence fixture\n");
      const downloads = join(w.home, "Downloads");
      mkdirSync(downloads);
      const signed = join(downloads, "signed (1).json");
      writeFileSync(signed, "{}");
      for (const file of [signed, "~/Downloads/signed (1).json", "Downloads/signed (1).json"]) {
        rmSync(join(w.dir, "engine", "runs"), { force: true });
        const submitted = run(w, shell, ["authority", "submit", file], { cwd: w.home });
        expect(submitted.status, submitted.stderr).toBe(0);
        const deployed = runs().at(-1) ?? [];
        expect(tail(deployed, "/app/dist/main.js")).toEqual(["authority", "submit", "wd-authority"]);
        const stage = deployed.find((arg) => arg.endsWith("/authority-stage:/work"));
        expect(stage).toMatch(/^.+\/run\/\d+\/authority-stage:\/work$/);
        expect(stage?.startsWith(w.data)).toBe(true);
        expect(existsSync(stage?.split(":")[0] ?? "")).toBe(false);
        expect(deployed.join(" ")).not.toContain("Downloads");
        expect(readFileSync(join(w.dir, "engine", "input"), "utf8")).toBe("{}");
      }
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      expect(run(w, shell, ["post-quantum"], { cwd: w.home }).status).toBe(0);
      expect(runs().flat().join(" ")).not.toContain(":/work");
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      const pq = ["post-quantum", "--regions", "us-east-1,us-west-2", "--out", "watch.html"];
      expect(run(w, shell, pq, { cwd: work, env: { AWS_REGION: "us-east-1" } }).status).toBe(0);
      const [report, ...extra] = runs();
      expect(tail(report ?? [], "/app/dist/main.js")).toEqual(pq);
      expect(report).toContain(`${work}:/work`);
      expect((report ?? []).join(" ")).not.toContain(":/etc/wardensec/config.yaml");
      expect(extra).toEqual([]);

      // A bare verify still checks the stored releases on this machine, and starts no container.
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      expect(run(w, shell, ["verify"], { cwd: work }).status).toBe(0);
      expect(() => readFileSync(join(w.dir, "engine", "runs"))).toThrow();
      // Under pinned Bash this took 62 s. The case enrolls the reader and runs all of the read-only commands.
    }, 190_000);

    it("routes a post-quantum report through the newest verified release before setup", () => {
      const { w } = fresh({ minLauncher: 3 });
      const work = join(w.dir, "work");
      mkdirSync(work);
      const report = ["post-quantum", "--regions", "us-east-1", "--out", "watch.html"];
      const r = run(w, shell, report, { cwd: work, env: { AWS_REGION: "us-east-1" } });
      expect(r.status, r.stderr).toBe(0);
      const argv = argvOf(w);
      expect(argv.slice(argv.indexOf("/app/dist/main.js") + 1)).toEqual(report);
      expect(argv).toContain(`${work}:/work`);
      expect(argv.join(" ")).not.toContain(":/etc/wardensec/config.yaml");
      const runs = readFileSync(join(w.dir, "engine", "runs"), "utf8")
        .split("\n--\n")
        .filter((run) => run.trim());
      expect(runs).toHaveLength(1);
      expect(existsSync(join(w.data, "releases", V2.name, "release.txt"))).toBe(true);
      expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(false);
      expect(existsSync(join(w.data, "estate", "planning-release"))).toBe(false);
    });

    // The two refusals a read-only command meets before it reads anything, measured by what each starts: with no
    // install recorded on this machine, none of the images and no AWS call; with a release selected but no install
    // setup reader can read, setup reader alone, and never the deployed entry.
    it("refuses a read-only command with no install here before any image, and an unread install before the deployed entry", () => {
      const { w } = fresh();
      const work = join(w.dir, "work");
      mkdirSync(work);
      const runs = () => {
        try {
          return readFileSync(join(w.dir, "engine", "runs"), "utf8")
            .split("\n--\n")
            .filter((r) => r.trim() !== "");
        } catch {
          return [];
        }
      };
      const reads = [["license"], ["show", "f/abc123"], ["assurance"], ["verify", "--chain"], ["verify", "--ledger"]];
      for (const cmd of reads) {
        const r = run(w, shell, cmd, { cwd: work });
        expect(code(r), cmd.join(" ")).toBe("NO_RELEASE_RUN");
        expect(r.stderr, cmd.join(" ")).toContain("No Warden install is recorded on this machine.");
        expect(ran(w), cmd.join(" ")).toBe(false);
        expect(awsLog(w), cmd.join(" ")).toBe("");
      }
      // A release selected for setup, and no install started from this machine: the stacks are what say whether an
      // install exists, so setup reader reads them, and its refusal ends the command there.
      expect(run(w, shell, ["setup", "--to", V2.name]).status).toBe(0);
      writeFileSync(join(w.data, "estate", "planning-release"), `${V2.name}\n`);
      expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(false);
      for (const cmd of reads) {
        rmSync(join(w.dir, "engine", "runs"), { force: true });
        rmSync(join(w.data, "estate", "reader-config.json"), { force: true });
        const r = run(w, shell, cmd, { cwd: work, env: { WD_READER_FAILS: "1" } });
        expect(r.status, cmd.join(" ")).not.toBe(0);
        const started = runs();
        expect(started, cmd.join(" ")).toHaveLength(1);
        expect(started[0], cmd.join(" ")).toMatch(/\nsetup\nreader$/);
        expect(started.join("\n"), cmd.join(" ")).not.toContain("/app/dist/main.js");
      }
    });

    it("refuses a read-only command's argument outside its set, a path outside the current directory and a home mount", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const work = join(w.dir, "work");
      mkdirSync(work);
      symlinkSync(join(w.home, "signed.json"), join(work, "linked.json"));
      for (const bad of [
        ["authority", "verify", "/etc/passwd"],
        ["authority", "verify", "../run.export"],
        ["authority", "verify", "a/../../run.export"],
        ["authority", "export", "--out", "~/ledger"],
        ["post-quantum", "--regions", "us-east-1", "--out", "/tmp/watch.html"],
        ["post-quantum", "--regions", "us-east-1", "--out=linked-parent/watch.html"],
        ["show", "f/abc 123"],
        ["show", "$(id)"],
        ["license", "check", "x".repeat(513)],
        ["authority", "submit", "a/../signed.json"],
        ["authority", "submit", "~/Downloads/$(id).json"],
        ["authority", "submit", "signed.json\nsecond"],
        ["authority", "submit", "linked.json"],
        ["verify", "--ledger", "--expect-seal", "412:not six words"],
      ]) {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        expect(code(run(w, shell, bad, { cwd: work })), bad.join(" ")).toBe("USAGE");
        expect(ran(w), bad.join(" ")).toBe(false);
      }
      // A command that names files never mounts the home directory, an ancestor of it, or a directory holding .aws.
      for (const cwd of [w.home, w.dir]) {
        expect(code(run(w, shell, ["authority", "export", "--out", "file"], { cwd })), cwd).toBe("WORK_DIR");
      }
      mkdirSync(join(work, ".aws"));
      expect(code(run(w, shell, ["authority", "verify", "--from", "run.export"], { cwd: work }))).toBe("WORK_DIR");
      // A reader config setup could not write stops the command before the deployed entry runs.
      rmSync(join(work, ".aws"), { recursive: true });
      rmSync(join(w.data, "estate", "reader-config.json"), { force: true });
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      const failed = run(w, shell, ["assurance"], { cwd: work, env: { WD_READER_FAILS: "1" } });
      expect(failed.status).not.toBe(0);
      expect(readFileSync(join(w.dir, "engine", "runs"), "utf8")).not.toContain("/app/dist/main.js");
    });

    it("removes an interrupted ECS walk with the newest verified release", () => {
      const { w } = fresh({ minLauncher: 3 });
      const estate = join(w.data, "estate");
      const plan = ["setup", "--hosting", "ecs", "--to", V1.name];
      expect(run(w, shell, plan, { env: { WD_LOCAL_EXIT: "78" } }).status).toBe(0);
      writeFileSync(join(estate, "hosting.json"), '{"v":1,"hosting":"ecs"}\n');
      writeFileSync(join(estate, "planning-release"), `${V1.name}\n`);
      expect(existsSync(join(estate, "installer-release"))).toBe(false);
      const opened = openJournal(estate, { ...JOURNAL_CONTEXT, release: V1.name });
      if (!opened.ok) throw new Error(opened.reason);
      opened.journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: "a".repeat(64) }, new Date());
      expect(run(w, shell, ["uninstall"]).status).toBe(0);
      expect(existsSync(join(estate, "planning-release"))).toBe(false);
      const steps = ["A01", "A02", "A03", "A04", "A05e", "A06", "A07", "A08", "A09", "A10"];
      for (const act_id of steps) opened.journal.append({ act_id, event: "verified" }, new Date());
      opened.journal.append({ act_id: "A11e", event: "failed" }, new Date());
      for (const planning of [V1.name, V2.name]) {
        writeFileSync(join(estate, "planning-release"), `${planning}\n`);
        const result = run(w, shell, ["uninstall"]);
        expect(result.status, result.stderr).toBe(0);
        expect(result.stdout).toContain(`Verified Warden ${V2.name} will check`);
        expect(argvOf(w)).toContain(`${join(w.data, "releases", V2.name)}:/release:ro`);
        expect(argvOf(w).slice(-3)).toEqual(["setup", "uninstall", "--stopped"]);
      }
      // The selected release must still pass verification on a retry.
      rmSync(join(w.site, "index.txt"));
      const manifest = join(w.data, "releases", V2.name, "release.json");
      rmSync(manifest);
      writeFileSync(manifest, "changed");
      expect(code(run(w, shell, ["uninstall"]))).toBe("FILE_HASH");
    });

    it("removes a candidate ECS walk with a newer verified candidate above the stable releases", () => {
      const successor: Rel = { ...RC, name: "v1.2.0-rc.2", seq: 4 };
      const { w } = fresh({ publish: [V1, V2, RC, successor], minLauncher: 3 });
      const estate = join(w.data, "estate");
      expect(
        run(w, shell, ["setup", "--hosting", "ecs", "--to", RC.name], { env: { WD_LOCAL_EXIT: "78" } }).status,
      ).toBe(0);
      writeFileSync(join(estate, "hosting.json"), '{"v":1,"hosting":"ecs"}\n');
      const opened = openJournal(estate, { ...JOURNAL_CONTEXT, release: RC.name });
      if (!opened.ok) throw new Error(opened.reason);
      opened.journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: "a".repeat(64) }, new Date());
      for (const offline of [false, true]) {
        if (offline) rmSync(join(w.site, "index.txt"));
        const result = run(w, shell, ["uninstall"]);
        expect(result.status, result.stderr).toBe(0);
        expect(argvOf(w)).toContain(`${join(w.data, "releases", successor.name)}:/release:ro`);
        expect(argvOf(w).slice(-3)).toEqual(["setup", "uninstall", "--stopped"]);
      }
    });

    it("refuses a release older than the approved ECS walk before opening a session", () => {
      const { w } = fresh({ publish: [V1, V2], next: { withdraw: [V2.seq] }, minLauncher: 3 });
      const estate = join(w.data, "estate");
      mkdirSync(estate, { recursive: true });
      writeFileSync(join(estate, "hosting.json"), '{"v":1,"hosting":"ecs"}\n');
      writeFileSync(join(estate, "planning-release"), `${V2.name}\n`);
      const opened = openJournal(estate, { ...JOURNAL_CONTEXT, release: V2.name });
      if (!opened.ok) throw new Error(opened.reason);
      opened.journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: "a".repeat(64) }, new Date());
      const result = run(w, shell, ["uninstall"]);
      expect(code(result)).toBe("RELEASE_PINNED");
      expect(result.stderr).toContain("No verified release at or above the stopped install");
      expect(ran(w)).toBe(false);
      expect(awsLog(w)).toBe("");
    });

    // Removal and the publication floor: the install's own release, by the hash setup recorded, needs no 72-hour wait;
    // any other release follows the floor, and --now is the person's own choice, said back and handed to the removal.
    const OWN: Rel = { name: "v1.3.0", seq: 5, date: ago(3_600_000), channel: "stable" };
    const NEWER: Rel = { name: "v1.4.0", seq: 6, date: ago(1_800_000), channel: "stable" };
    const stoppedOn = (recorded?: string) => {
      const { w, next } = fresh({ publish: [V1, V2, OWN, NEWER], minLauncher: 3 });
      const estate = join(w.data, "estate");
      const plan = ["setup", "--hosting", "ecs", "--to", OWN.name, "--now"];
      expect(run(w, shell, plan, { env: { WD_LOCAL_EXIT: "78" } }).status).toBe(0);
      writeFileSync(join(estate, "hosting.json"), '{"v":1,"hosting":"ecs"}\n');
      writeFileSync(join(estate, "planning-release"), `${OWN.name}\n`);
      rmSync(join(w.dir, "engine", "argv"), { force: true });
      const own = sha(readFileSync(join(w.data, "releases", OWN.name, "release.txt")));
      const opened = openJournal(estate, { ...JOURNAL_CONTEXT, release: OWN.name });
      if (!opened.ok) throw new Error(opened.reason);
      opened.journal.append(
        { act_id: "A02", event: "verified", release: { release_sha256: recorded ?? own } },
        new Date(),
      );
      opened.journal.append({ act_id: "-", event: "approved", status: "go", plan_sha256: "a".repeat(64) }, new Date());
      return Object.assign(w, { next });
    };

    it("removes a stopped install with its own young release, by the hash setup recorded, and says why", () => {
      const w = stoppedOn();
      const result = run(w, shell, ["uninstall"]);
      expect(result.status, result.stderr).toBe(0);
      expect(result.stdout).toContain(
        `Removing with ${OWN.name}, the release this machine's own setup record names as the install's (record `,
      );
      expect(result.stdout).toContain(
        "The install's own release needs no 72-hour wait; this relies on this machine's record.",
      );
      expect(result.stdout).not.toContain("--now:");
      expect(argvOf(w)).toContain(`${join(w.data, "releases", OWN.name)}:/release:ro`);
      // The choice travels as one variable; the release's arguments are exactly what they always were.
      expect(argvOf(w)).toContain("WARDEN_REMOVAL_CHOICE=own-release");
      expect(argvOf(w).slice(-3)).toEqual(["setup", "uninstall", "--stopped"]);
    });

    it("suggests the signed release that could remove a stopped install without fetching", () => {
      const w = stoppedOn();
      const requests = w.requests();
      const result = run(w, shell, ["uninstall", "--now"]);
      expect(code(result)).toBe("USAGE");
      expect(result.stderr).toContain(
        `Next:\n  warden --root-sha256=${sha(ROOT1)} uninstall --to ${NEWER.name} --now\n`,
      );
      expect(w.requests()).toEqual(requests);
    });

    it("never takes a release whose record differs from the recorded hash as the install's own", () => {
      const w = stoppedOn("b".repeat(64));
      const refused = run(w, shell, ["uninstall"]);
      expect(code(refused)).toBe("RELEASE_TOO_YOUNG");
      expect(refused.stderr).toContain("is not stored here as setup recorded it.");
      expect(refused.stderr).toContain(
        `Next:\n  warden --root-sha256=${sha(ROOT1)} uninstall --to ${NEWER.name} --now`,
      );
      const inspect = run(w, shell, ["footprint", "--after-uninstall"]);
      expect(code(inspect)).toBe("RELEASE_TOO_YOUNG");
      expect(inspect.stderr).toContain("warden footprint --after-uninstall");
      expect(inspect.stderr).not.toMatch(/warden .* uninstall |--now/);
      expect(ran(w)).toBe(false);
      // A publication record that cannot be read says so, and nothing about 72 hours.
      writeFileSync(join(w.site, `${NEWER.name}/release.txt.headers`), "");
      const unread = run(w, shell, ["uninstall"]);
      expect(code(unread)).toBe("RELEASE_PUBLICATION_UNPROVEN");
      expect(unread.stderr).not.toContain("72 hours");
      expect(unread.stderr).toContain(`uninstall --to ${OWN.name} --now`);
      expect(unread.stderr).not.toMatch(/<release>|warden releases/);
      // --now is the person's choice: setup's words, the newest release, and the choice handed to the removal.
      const now = run(w, shell, ["uninstall", "--to", NEWER.name, "--now"]);
      expect(now.status, now.stderr).toBe(0);
      expect(now.stdout).toContain(
        "You passed --now: this skips the 72-hour wait that gives a new release time to be checked by others.",
      );
      expect(argvOf(w)).toContain(`${join(w.data, "releases", NEWER.name)}:/release:ro`);
      expect(argvOf(w)).toContain("WARDEN_REMOVAL_CHOICE=now");
      expect(argvOf(w).slice(-3)).toEqual(["setup", "uninstall", "--stopped"]);
      // Without a fresh index, --now changes nothing, and says so.
      rmSync(join(w.site, "index.txt"));
      const stored = run(w, shell, ["uninstall", "--to", NEWER.name, "--now"]);
      expect(stored.status, stored.stderr).toBe(0);
      expect(stored.stdout).toContain("--now changes nothing here: without a fresh index");
      expect(argvOf(w)).not.toContain("WARDEN_REMOVAL_CHOICE=now");
    });

    // The release's argument reader at tag v0.1.0-alpha.3 (`git show v0.1.0-alpha.3:src/setup/dispatch.ts`, lines
    // 794-821): every `--` argument that none of its branches names is "unknown argument". These are all it named.
    const ALPHA3_FLAGS = new Set(
      "address expert help hosting launcher-local-only launcher-placement-only long new-generation parameter plan print region set stopped wait yes journal acts steps step capabilities expect-acts-sha act plan-sha reason license launcher-deployment to target-sha"
        .split(" ")
        .map((flag) => `--${flag}`),
    );
    const releaseArgs = (w: World) => {
      const argv = argvOf(w);
      return argv.slice(argv.indexOf(SETUP_ENTRY) + 1);
    };

    it("hands every release, old or new, removal arguments its own reader accepts", () => {
      const own = stoppedOn();
      expect(run(own, shell, ["uninstall"]).status).toBe(0);
      const other = stoppedOn("b".repeat(64));
      expect(run(other, shell, ["uninstall", "--to", NEWER.name, "--now"]).status).toBe(0);
      for (const w of [own, other]) {
        const args = releaseArgs(w);
        expect(args.slice(0, 3)).toEqual(["setup", "uninstall", "--stopped"]);
        expect(parseArgs(args)).not.toHaveProperty("error");
        expect(args.filter((arg) => arg.startsWith("--") && !ALPHA3_FLAGS.has(arg))).toEqual([]);
      }
    });

    it("refuses under --now a missing release signature, an unsigned index and a broken root chain", () => {
      const unsigned = stoppedOn();
      rmSync(join(unsigned.site, NEWER.name, `release.txt.${ROOT1_REL[0]?.kid}.sig`));
      expect(code(run(unsigned, shell, ["uninstall", "--to", NEWER.name, "--now"]))).toBe("RELEASE_UNSIGNED");
      expect(ran(unsigned)).toBe(false);
      const index = stoppedOn();
      const releases = [V1, V2, OWN, NEWER];
      serveIndex(index, { serial: 7, prev: sha(index.next), releases }, { keys: index.relKeys.slice(0, 1) });
      expect(code(run(index, shell, ["uninstall", "--to", NEWER.name, "--now"]))).toBe("INDEX_UNSIGNED");
      expect(ran(index)).toBe(false);
      const chain = stoppedOn();
      serveRoot2(chain, { prev: [] });
      serveIndex(
        chain,
        { serial: 7, prev: sha(chain.next), root: 2, releases },
        { keys: [...ROOT2_REL.slice(0, 2), ...chain.relKeys], counter: 11 },
      );
      expect(code(run(chain, shell, ["uninstall", "--to", NEWER.name, "--now"]))).toBe("ROOT_UNSIGNED_BY_PREVIOUS");
      expect(ran(chain)).toBe(false);
    });

    it("still verifies the install's own release: a changed stored file and a withdrawn release refuse", () => {
      const changed = stoppedOn();
      const manifest = join(changed.data, "releases", OWN.name, "release.json");
      rmSync(manifest);
      writeFileSync(manifest, "changed");
      expect(code(run(changed, shell, ["uninstall"]))).toBe("FILE_HASH");
      expect(ran(changed)).toBe(false);
      const withdrawn = stoppedOn();
      const releases = [V1, V2, OWN, NEWER];
      serveIndex(withdrawn, { serial: 7, prev: sha(withdrawn.next), releases, withdraw: [OWN.seq] }, { counter: 12 });
      expect(code(run(withdrawn, shell, ["uninstall"]))).toBe("RELEASE_WITHDRAWN");
      expect(ran(withdrawn)).toBe(false);
    });

    it("directs uninstall from an empty state to the original setup machine and data directory", () => {
      const { w } = fresh();
      const result = run(w, shell, ["uninstall"]);
      expect(code(result)).toBe("NO_RELEASE_RUN");
      expect(result.stderr).toContain(
        "No approved setup run is recorded here. Use the machine and data directory used for setup.\nNext:\n  Run the same command on the setup machine with the original XDG_DATA_HOME.",
      );
      expect(ran(w)).toBe(false);
      expect(awsLog(w)).toBe("");
    });

    // H14: embers create and uninstall run only the stored release whose release.txt hashes to the estate's recorded
    // adoption, with the caller's own session, and say how old that record is.
    it("runs an admin tree only on the environment's adopted release, and refuses one that is not adopted", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      const record = (install: string, release: string, digest: string, hoursAgo: number) => {
        const at = new Date(Date.now() - hoursAgo * 3_600_000).toISOString().replace(/\.\d{3}Z$/, "Z");
        mkdirSync(join(w.data, "estate", install), { recursive: true });
        writeFileSync(
          join(w.data, "estate", install, "adopted"),
          `wardensec-adopted 1\ninstall ${install}\nrelease ${release}\nsha256 ${digest}\nrecorded ${at}\nend\n`,
        );
      };
      const stored = sha(readFileSync(join(w.data, "releases", "v1.1.0", "release.txt")));
      const tryRun = (cmd: string[]) => {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        writeFileSync(join(w.dir, "aws.log"), "");
        return run(w, shell, cmd, { env: { WD_ROLE: "exists" } });
      };

      // No record yet: embers is refused and nothing runs; uninstall removes an install that stopped before genesis,
      // with the release setup last ran and the caller's own session.
      let r = tryRun(["embers", "create"]);
      expect(code(r)).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      expect(r.stderr).toContain("warden refresh");
      expect(ran(w)).toBe(false);
      r = tryRun(["uninstall"]);
      expect(r.stderr).toBe("");
      const stoppedArgv = argvOf(w);
      expect(stoppedArgv.slice(stoppedArgv.indexOf("/opt/wardensec/setup/main.js") + 1)).toEqual([
        ...LAUNCHER_SETUP_TABLE.uninstall.argv,
        "--stopped",
      ]);
      expect(stoppedArgv).toContain(`${join(w.data, "releases", "v1.1.0")}:/release:ro`);
      expect(awsLog(w)).not.toContain("assume-role");
      expect(r.stdout).toContain("Verified Warden v1.1.0 will check whether the install reached its first signature.");
      // That removal finished, so this machine forgot the installed release; the cases below are an install of it again.
      expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(false);
      writeFileSync(join(w.data, "estate", "installer-release"), "v1.1.0\n");

      // The adopted release is not the one stored here: refused, naming both.
      record("abcdefgh", "v1.0.0", "b".repeat(64), 30);
      for (const cmd of [["embers", "create"], ["uninstall"]]) {
        r = tryRun(cmd);
        expect(code(r), cmd.join(" ")).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
        expect(r.stderr).toContain("v1.0.0");
        expect(r.stderr).toContain("v1.1.0");
        expect(r.stderr).toContain("recorded 30 hours ago");
        expect(ran(w)).toBe(false);
      }

      // A record whose name matches the stored release but whose hash does not is the same refusal.
      record("abcdefgh", "v1.1.0", "c".repeat(64), 1);
      expect(code(tryRun(["embers", "create"]))).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      expect(ran(w)).toBe(false);

      // The adopted release is stored: it runs, with the caller's own session, and the card says the record's age.
      record("abcdefgh", "v1.1.0", stored, 5);
      for (const [cmd, row] of [
        [["embers", "create"], LAUNCHER_SETUP_TABLE["embers create"]],
        [["uninstall"], LAUNCHER_SETUP_TABLE.uninstall],
      ] as const) {
        r = tryRun([...cmd]);
        expect(r.stderr, cmd.join(" ")).toBe("");
        const argv = argvOf(w);
        expect(argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1)).toEqual(row.argv);
        expect(argv).toContain(`${join(w.data, "releases", "v1.1.0")}:/release:ro`);
        expect(awsLog(w)).not.toContain("assume-role");
        expect(r.stdout).toContain("The environment's adopted release is v1.1.0");
        expect(r.stdout).toContain("5 hours ago");
      }

      // The adopted release fetched again for uninstall: --now is said to change nothing only when the person typed it.
      for (const now of [false, true]) {
        rmSync(join(w.data, "releases", "v1.1.0"), { recursive: true, force: true });
        r = tryRun(["uninstall", ...(now ? ["--to", V2.name, "--now"] : [])]);
        expect(r.stderr, `--now ${now}`).toBe("");
        expect(r.stdout).toContain("this relies on this machine's record of it.");
        expect(r.stdout.includes("--now changes nothing here"), `--now ${now}`).toBe(now);
      }

      // the record setup writes after a command reached the gate (src/setup/adopted.ts, from the gate's status
      // answer: the install's id and the adopted release by name and release.txt hash) is one this check takes.
      const written = adoptedRecord(
        {
          mode: "post_genesis",
          running: [],
          adopted: { release_sha256: stored, version: "v1.1.0", seq: 11, rollback_floor: 9 },
          adoptions: [],
          stacks: [],
          rollout: "unread",
          install_id: "abcdefgh",
        },
        Date.now() - 2 * 3_600_000,
      );
      if (written === null) throw new Error("setup wrote no record");
      writeFileSync(join(w.data, "estate", "abcdefgh", "adopted"), written.text);
      r = tryRun(["embers", "create"]);
      expect(r.stderr).toBe("");
      expect(r.stdout).toContain("The environment's adopted release is v1.1.0");
      expect(r.stdout).toContain("2 hours ago");

      // Two bound estates, or a record that is not well formed: refused.
      record("ijklmnop", "v1.1.0", stored, 5);
      expect(code(tryRun(["embers", "create"]))).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      rmSync(join(w.data, "estate", "ijklmnop"), { recursive: true });
      writeFileSync(join(w.data, "estate", "abcdefgh", "adopted"), "wardensec-adopted 1\nrelease v1.1.0\n");
      expect(code(tryRun(["uninstall"]))).toBe("ADOPTED_RECORD");
      expect(ran(w)).toBe(false);
    });

    // One command: the stopped path finds the install has its first signature, records the adoption and exits 76; the
    // launcher then runs the signed uninstall on that release in the same call.
    it("runs the adopted release's uninstall in the same call when the stopped run records an adoption (exit 76)", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists" } }).status).toBe(0);
      const stored = sha(readFileSync(join(w.data, "releases", "v1.1.0", "release.txt")));
      const written = adoptedRecord(
        {
          mode: "post_genesis",
          running: [],
          adopted: { release_sha256: stored, version: "v1.1.0", seq: 2, rollback_floor: 0 },
          adoptions: [],
          stacks: [],
          rollout: "unread",
          install_id: "abcdefgh",
        },
        Date.now(),
      );
      if (written === null) throw new Error("no record");
      const adopts = join(w.dir, "adopts");
      writeFileSync(adopts, written.text);
      const runsOf = () =>
        readFileSync(join(w.dir, "engine", "runs"), "utf8")
          .split("\n--\n")
          .filter((x) => x !== "")
          .map((x) => x.split("\n").filter((l) => l !== "--"));
      const tail = (argv: string[]) => argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1);
      for (const wait of [[], ["--wait"]]) {
        rmSync(join(w.dir, "engine", "runs"), { force: true });
        rmSync(join(w.data, "estate", "abcdefgh"), { recursive: true, force: true });
        // Each pass is a fresh install of v1.1.0: the uninstall before it finished and forgot the installed release.
        writeFileSync(join(w.data, "estate", "installer-release"), "v1.1.0\n");
        const r = run(w, shell, ["uninstall", ...wait], { env: { WD_ROLE: "exists", WD_STOPPED_ADOPTS: adopts } });
        expect(r.stderr, wait.join(" ")).toBe("");
        expect(r.status).toBe(0);
        const runs = runsOf().filter((a) => a.includes("/opt/wardensec/setup/main.js"));
        expect(runs).toHaveLength(2);
        expect(tail(runs[0] ?? [])).toEqual([...LAUNCHER_SETUP_TABLE.uninstall.argv, "--stopped", ...wait]);
        expect(tail(runs[1] ?? [])).toEqual([...LAUNCHER_SETUP_TABLE.uninstall.argv, ...wait]);
        expect(r.stdout).toContain("The environment's adopted release is v1.1.0");
      }
    });

    it("holds the launcher lock again for the adopted run: another command that took it meanwhile makes the same call refuse", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      const stored = sha(readFileSync(join(w.data, "releases", "v1.1.0", "release.txt")));
      const written = adoptedRecord(
        {
          mode: "post_genesis",
          running: [],
          adopted: { release_sha256: stored, version: "v1.1.0", seq: 2, rollback_floor: 0 },
          adoptions: [],
          stacks: [],
          rollout: "unread",
          install_id: "abcdefgh",
        },
        Date.now(),
      );
      if (written === null) throw new Error("no record");
      const adopts = join(w.dir, "adopts");
      writeFileSync(adopts, written.text);
      rmSync(join(w.data, "estate", "abcdefgh"), { recursive: true, force: true });
      rmSync(join(w.dir, "engine", "runs"), { force: true });
      const r = run(w, shell, ["uninstall"], {
        env: { WD_ROLE: "exists", WD_STOPPED_ADOPTS: adopts, WD_STOPPED_LOCK: "1" },
      });
      expect(code(r)).toBe("LAUNCHER_BUSY");
      // The signed run did not start without the lock.
      const runs = readFileSync(join(w.dir, "engine", "runs"), "utf8")
        .split("\n--\n")
        .filter((x) => x.includes("/opt/wardensec/setup/main.js"));
      expect(runs).toHaveLength(1);
    });

    it("allows only the printed recovery and inspection commands during removal", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const marker = join(w.data, "estate", "removal-started");
      writeFileSync(marker, "2026-11-27T18:20:00.000Z");
      for (const args of [
        ["setup", "recover", "--window"],
        ["defend", "undo", "--print", ACT12],
        ["verify", "--defend"],
        // The administrator's cleanup: setup itself refuses it while any stack that still needs it stands.
        ["setup", "eks-access-remove", "--plan-sha", "a".repeat(64)],
      ]) {
        const r = run(w, shell, args, { env: { WD_ROLE: "exists", AWS_REGION: "us-east-1" } });
        expect(r.status, args.join(" ") + r.stderr).toBe(0);
        if (args[0] === "verify") expect(argvOf(w).slice(-2)).toEqual(args);
        else expect(entryArgs(w)).toEqual(args[0] === "setup" ? args : ["setup", ...args]);
        expect(existsSync(marker)).toBe(true);
      }
      for (const args of [
        ["setup", "recover", "--clear-stale-window"],
        ["setup", "recover", "--window", "--yes"],
        ["setup", "go"],
        ["setup", "eks-access"],
        ["setup", "eks-access-removed"],
        ["upgrade", "--plan"],
        ["defend", "on"],
        ["defend", "undo", ACT12],
        ["defend", "undo", "--print", ACT12, "--yes"],
        ["verify", "--defend", "--chain"],
        ["verify", "--ledger"],
      ])
        expect(code(run(w, shell, args)), args.join(" ")).toBe("REMOVAL_IN_PROGRESS");
      expect(run(w, shell, ["defend", "undo", "--print", "bad"]).status).not.toBe(0);
    });

    it("forgets the installed release once an uninstall finishes, so a reinstall from the same data directory starts afresh", () => {
      for (const adopted of [false, true]) {
        const { w, next } = fresh({ publish: [V1, V2] });
        expect(run(w, shell, ["setup", "--to", V1.name], A02_DONE).status).toBe(0);
        const marker = join(w.data, "estate", "installer-release");
        expect(readFileSync(marker, "utf8")).toBe(`${V1.name}\n`);
        if (adopted) {
          mkdirSync(join(w.data, "estate", "abcdefgh"), { recursive: true });
          const digest = sha(readFileSync(join(w.data, "releases", V1.name, "release.txt")));
          writeFileSync(
            join(w.data, "estate", "abcdefgh", "adopted"),
            `wardensec-adopted 1\ninstall abcdefgh\nrelease ${V1.name}\nsha256 ${digest}\nrecorded ${ago(0)}\nend\n`,
          );
        }
        const freeze = join(w.data, "estate", "removal-started");
        writeFileSync(freeze, "2026-11-27T18:20:00.000Z");
        const planning = join(w.data, "estate", "planning-release");
        writeFileSync(planning, `${V1.name}\n`);
        for (const command of [
          "setup",
          "upgrade",
          "rollback",
          "refresh",
          "base-update",
          "status",
          "version",
          "door",
          "defend",
          "alerts",
          "edge",
          "org",
          "recover",
          "handoff",
          "embers",
          "authority",
          "show",
          "license",
          "assurance",
          "cluster",
          "selfplay",
        ]) {
          const result = run(w, shell, [command]);
          expect(code(result), command).toBe("REMOVAL_IN_PROGRESS");
          expect(result.stderr).toContain(
            "Removal in progress since 2026-11-27T18:20:00.000Z, so finish the recorded removal first.\nNext:\n  warden uninstall",
          );
        }
        // An uninstall that did not finish keeps it.
        const stopped = run(w, shell, ["uninstall"], { env: { WD_ROLE: "exists", WD_RUN_EXIT: "1" } });
        expect(stopped.status, String(adopted)).toBe(1);
        expect(existsSync(freeze)).toBe(true);
        expect(existsSync(planning)).toBe(true);
        expect(readFileSync(marker, "utf8")).toBe(`${V1.name}\n`);
        const local = `\nThis machine still holds the local record of this install, in '${w.data}'.\nTo remove it, with the setup images it downloaded:\n  warden uninstall --cleanup\n`;
        expect(stopped.stdout).not.toContain("warden uninstall --cleanup");
        const done = run(w, shell, ["uninstall"], { env: { WD_ROLE: "exists", WD_REMOVAL_COMPLETE: "yes" } });
        expect(done.status, `${adopted} ${done.stderr}`).toBe(0);
        // A finished removal ends by saying where this machine's record is and the one command that removes it.
        expect(done.stdout.endsWith(local), done.stdout).toBe(true);
        expect(existsSync(marker), String(adopted)).toBe(false);
        expect(existsSync(planning), String(adopted)).toBe(false);
        expect(existsSync(freeze)).toBe(false);
        if (adopted) {
          // The signed removal leaves the release that ran it, so its printed cleanup and the check after it still run
          // on that one, though a newer release is published.
          const record = join(w.data, "estate", "stopped-release");
          expect(readFileSync(record, "utf8")).toBe(`${V1.name}\n`);
          const digest = "a".repeat(64);
          for (const args of [
            ["footprint", "--after-uninstall"],
            ["setup", "eks-access-remove", "--plan-sha", digest],
          ]) {
            const later = run(w, shell, args, { env: { WD_ROLE: "exists" } });
            expect(later.status, args.join(" ") + later.stderr).toBe(0);
            expect(later.stdout + later.stderr).not.toMatch(/NO_RELEASE_RUN|RELEASE_PUBLICATION_UNPROVEN|72 hours/);
            expect(existsSync(join(w.data, "releases", V2.name))).toBe(false);
            expect(entryArgs(w)).toEqual(args[0] === "setup" ? args : ["setup", ...args]);
          }
          // Only that check reads the record: every other command still finds no install here.
          expect(code(run(w, shell, ["footprint"]))).toBe("NO_RELEASE_RUN");
          // A record that is not a plain file naming a release stops, whatever it points at.
          writeFileSync(record, "not-a-release\n");
          expect(code(run(w, shell, ["footprint", "--after-uninstall"]))).toBe("SETUP_RECORD");
          rmSync(record);
          symlinkSync(join(w.dir, "elsewhere"), record);
          writeFileSync(join(w.dir, "elsewhere"), `${V1.name}\n`);
          expect(code(run(w, shell, ["footprint", "--after-uninstall"]))).toBe("SETUP_RECORD");
          rmSync(record);
        } else {
          expect(done.stdout).toContain(`Verified Warden ${V2.name} will check`);
          const footprint = run(w, shell, ["footprint", "--after-uninstall"], { env: { WD_ROLE: "exists" } });
          expect(footprint.status, footprint.stderr).toBe(0);
          expect(readFileSync(join(w.data, "estate", "stopped-release"), "utf8")).toBe(`${V2.name}\n`);
          // A run that leaves no receipt of a finished removal says nothing about cleanup.
          const nothing = run(w, shell, ["uninstall"], { env: { WD_ROLE: "exists" } });
          expect(nothing.status, nothing.stderr).toBe(0);
          expect(nothing.stdout).not.toContain("warden uninstall --cleanup");
        }
        // The release the removed install ran is withdrawn since; the reinstall takes the newest.
        serveIndex(w, { serial: 7, prev: sha(next), releases: [V1, V2], withdraw: [V1.seq] }, { counter: 12 });
        rmSync(join(w.data, "estate", "abcdefgh"), { recursive: true, force: true });
        const again = run(w, shell, ["setup"], A02_DONE);
        expect(again.status, again.stderr).toBe(0);
        expect(again.stdout).toContain(`Verified Warden ${V2.name}`);
        expect(readFileSync(marker, "utf8")).toBe(`${V2.name}\n`);
      }
      // Under pinned Bash this took 61.6 s. It completes uninstall and begins a reinstall in the same estate.
    }, 190_000);

    it("fetches the adopted release for uninstall when it is not stored here, and runs it only if its hash is the recorded one", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup", "--to", V1.name]).status).toBe(0);
      const old = sha(readFileSync(join(w.data, "releases", "v1.0.0", "release.txt")));
      rmSync(join(w.data, "releases", "v1.0.0"), { recursive: true, force: true });
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists" } }).status).toBe(0);
      expect(existsSync(join(w.data, "releases", "v1.0.0"))).toBe(false);
      const record = (digest: string) => {
        mkdirSync(join(w.data, "estate", "abcdefgh"), { recursive: true });
        writeFileSync(
          join(w.data, "estate", "abcdefgh", "adopted"),
          `wardensec-adopted 1\ninstall abcdefgh\nrelease v1.0.0\nsha256 ${digest}\nrecorded ${new Date().toISOString().replace(/\.\d{3}Z$/, "Z")}\nend\n`,
        );
      };
      const tryRun = (cmd: string[]) => {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        return run(w, shell, cmd, { env: { WD_ROLE: "exists" } });
      };
      // A hash that is not the fetched release's: refused, as before, and nothing runs.
      record("d".repeat(64));
      let r = tryRun(["uninstall"]);
      expect(code(r)).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      expect(ran(w)).toBe(false);
      // The recorded hash: the release is fetched, verified and run.
      record(old);
      r = tryRun(["uninstall"]);
      expect(r.stderr).toBe("");
      expect(argvOf(w)).toContain(`${join(w.data, "releases", "v1.0.0")}:/release:ro`);
      expect(r.stdout).toContain("The environment's adopted release is v1.0.0");
      // Only uninstall fetches the adopted release. Decoy activation needs the release stored locally.
      rmSync(join(w.data, "releases", "v1.0.0"), { recursive: true, force: true });
      expect(code(tryRun(["embers", "create"]))).toBe("LAUNCHER_RELEASE_NOT_ADOPTED");
      expect(existsSync(join(w.data, "releases", "v1.0.0"))).toBe(false);
    });

    it("accepts --wait on uninstall alone", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      for (const cmd of [
        ["upgrade", "--wait"],
        ["rollback", "--to", "v1.1.0", "--wait"],
        ["setup", "--wait"],
        ["footprint", "--wait"],
        ["refresh", "--wait"],
        ["embers", "create", "--wait"],
        ["uninstall", "--wait", "--wait2"],
        ["uninstall", "--stopped"],
        ["uninstall", "--abandon"],
        ["uninstall", "--confirm-install"],
        ["uninstall", "--confirm-install", "yes"],
        ["uninstall", "--preview", "--wait"],
        ["uninstall", "--preview", "--confirm-install", "abcdefgh"],
      ]) {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        const r = run(w, shell, cmd, { env: { WD_ROLE: "exists" } });
        expect(code(r), cmd.join(" ")).toBe("USAGE");
        expect(ran(w), cmd.join(" ")).toBe(false);
      }
      rmSync(join(w.dir, "engine", "argv"), { force: true });
      const preview = run(w, shell, ["uninstall", "--preview"], { env: { WD_ROLE: "exists" } });
      expect(preview.status, preview.stderr).toBe(0);
      expect(argvOf(w)).toContain("--preview");
      expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(true);
      rmSync(join(w.dir, "engine", "argv"), { force: true });
      const ok = run(w, shell, ["uninstall", "--wait", "--confirm-install", "abcdefgh"], {
        env: { WD_ROLE: "exists" },
      });
      expect(ok.stderr).toBe("");
      const argv = argvOf(w);
      expect(argv.slice(argv.indexOf("/opt/wardensec/setup/main.js") + 1)).toEqual([
        ...LAUNCHER_SETUP_TABLE.uninstall.argv,
        "--stopped",
        "--wait",
        "--confirm-install",
        "abcdefgh",
      ]);
    });

    it("writes nothing outside its data directory while running a release", () => {
      const { w } = fresh();
      const outside = () => {
        const t = tree(w.home);
        for (const k of [...t.keys()]) if (k.startsWith("/.local/share/warden")) t.delete(k);
        return t;
      };
      const before = outside();
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists", WD_A02_DONE: "yes" } }).status).toBe(0);
      expect(run(w, shell, ["footprint"]).status).toBe(0);
      expect(outside()).toEqual(before);
      expect(tree(w.tmp).size).toBe(0);
      expect(tree(join(w.data, "run")).size).toBe(0);
    });
  });
}

// The non-terminal path a coding agent drives, and what any engine needs to run the image as the person who typed the
// command: their own uid, a terminal only when there is one, their proxy and CA, and their session's expiry.
const PLAN_SHA = "c".repeat(64);
const YOUNG_ONLY_AT = (r: Rel) => `${new Date(Date.parse(r.date) + 72 * 3_600_000).toISOString().slice(0, 19)}Z`;

for (const shell of SHELLS) {
  describe(`launcher setup verbs, engines and the caller under ${shell.name}`, () => {
    it("opens every setup help topic before reading installed trust", () => {
      const { w } = fresh();
      renameSync(join(w.data, "trust"), join(w.dir, "trust-held"));
      for (const verb of Object.keys(SETUP_SUBCOMMANDS)) {
        const expected = `${setupCommandHelp(verb).join("\n")}\n`;
        const byTopic = run(w, shell, ["help", "setup", verb]);
        expect(byTopic.status, byTopic.stderr).toBe(0);
        expect(byTopic.stdout).toBe(expected);
        expect(run(w, shell, ["setup", verb, "--help"]).stdout).toBe(expected);
      }
      const rootHelp = run(w, shell, ["help", "setup"]);
      const [summary, firstCommand] = rootHelp.stdout.split("\n");
      expect(summary).toBe("Install Warden on Fargate in its own VPC, or continue setup.");
      expect(firstCommand).toMatch(/^ {2}warden --root-sha256=/);
      expect(run(w, shell, ["setup", "--help"]).stdout).toBe(rootHelp.stdout);
      expect(run(w, shell, ["help", "doctor"]).stdout).toContain("Health");
      expect(awsLog(w)).toBe("");
      expect(w.requests()).toEqual([]);
    });

    it("opens every other published subcommand topic before reading installed trust", () => {
      const { w } = fresh();
      renameSync(join(w.data, "trust"), join(w.dir, "trust-held"));
      for (const [topic, lines] of launcherHelpTopics()) {
        if (topic.startsWith("setup ")) continue;
        const args = topic.split(" ");
        const expected = `${lines.join("\n")}\n`;
        const byTopic = run(w, shell, ["help", ...args]);
        expect(byTopic.status, byTopic.stderr).toBe(0);
        expect(byTopic.stdout).toBe(expected);
        expect(run(w, shell, [...args, "--help"]).stdout).toBe(expected);
      }
      expect(w.requests()).toEqual([]);
    });

    it("names the sole setup topic accepting an option", () => {
      const { w } = fresh();
      const result = run(w, shell, ["setup", "plan", "--operator-roles", "existing"]);
      expect(result.status).toBe(64);
      expect(result.stderr).toContain("--operator-roles is not supported. It is accepted by warden setup answers.");
      expect(result.stderr).toContain("Next:\n  warden help setup answers\n");
      expect(w.requests()).toEqual([]);
    });

    it("passes setup plan, show, do, answers, skip and unskip through with their options, on the release setup ran", () => {
      const { w } = fresh({ minLauncher: 3 });
      const coldPlan = run(w, shell, ["setup", "plan", "--hosting", "ecs", `--to=${V2.name}`]);
      expect(coldPlan.status, coldPlan.stderr).toBe(0);
      expect(ran(w)).toBe(true);
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      for (const args of [
        ["setup", "plan"],
        ["setup", "receipt"],
        ["setup", "show", "--step", "A02"],
        // The hidden alias of `--step`, kept for one release.
        ["setup", "show", "--act", "A02"],
        ["setup", "do", "--act", "A11", "--plan-sha", PLAN_SHA, "--yes"],
        ["setup", "show", "--step", "A06c", "--long", "--parameter", "GenesisCommitment=ab12+/=="],
        ["setup", "do", "--step", "A11", "--plan-sha", PLAN_SHA, "--yes"],
        ["setup", "do", "--step", "A18", "--plan-sha", PLAN_SHA, "--yes", "--parameter", "GenesisCommitment=ab12"],
        ["setup", "answers"],
        ["setup", "answers", "--zone", "wardensec.example.com", "--first-operator-email", "ops%test@example.com"],
        [
          "setup",
          "answers",
          "--operator-permission-sets",
          "*",
          "--signer-ingress-cidrs",
          "",
          "--audit-region-opt-out",
          "",
        ],
        [
          "setup",
          "answers",
          "--set",
          "operatorPermissionSets=*",
          "--set",
          "noticeEmail=ops%tag@example.com",
          "--alert-email",
          "ops%team@example.com",
        ],
        [
          "setup",
          "answers",
          "--expert",
          "--trail-log-group-name",
          "aws-cloudtrail-logs-1/x#y",
          "--set",
          "region=eu-west-1",
        ],
        ["setup", "skip", "--step", "A17b", "--reason", "No Defend here (yet), per the review."],
        ["setup", "unskip", "--step", "A17b"],
      ]) {
        rmSync(join(w.dir, "engine", "argv"), { force: true });
        writeFileSync(join(w.dir, "aws.log"), "");
        const r = run(w, shell, args, { env: { WD_ROLE: "exists" } });
        expect(r.stderr, args.join(" ")).toBe("");
        expect(r.status, args.join(" ")).toBe(0);
        expect(entryArgs(w), args.join(" ")).toEqual(args);
        expect(argvOf(w), args.join(" ")).toContain(`${join(w.data, "releases", "v1.1.0")}:/release:ro`);
        if (args[1] === "plan") {
          expect(awsLog(w), args.join(" ")).not.toContain("sts assume-role");
          expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).toBe(credsIni(EXPORTED));
        } else {
          expect(awsLog(w), args.join(" ")).toContain("sts assume-role");
        }
      }
      // No release file was fetched again: the verbs run the stored release, re-verified offline, after reading only
      // the website's index and its signatures for a withdrawal, each within ten seconds.
      const fetched = w.requests().length;
      run(w, shell, ["setup", "plan"]);
      const again = w.requests().slice(fetched);
      expect(again.length).toBeGreaterThan(0);
      for (const q of again) expect(q).toMatch(/--max-time 10 .*\/releases\/v1\/index\.txt(\.wdr-[0-9a-f]+\.sig)?$/);
      // Under pinned Bash this took 79.7 s. All setup verbs run as separate commands against the stored release.
    }, 240_000);

    it("refuses an option a verb does not take, a missing value and a value outside its set, before anything runs", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"]).status).toBe(0);
      rmSync(join(w.dir, "engine", "argv"));
      for (const bad of [
        ["setup", "plan", "--step", "A02"],
        ["setup", "plan", "x"],
        ["setup", "show", "--step"],
        ["setup", "show", "--step", "B02"],
        ["setup", "show", "--step", "A2"],
        ["setup", "show", "--step", "--yes"],
        ["setup", "show", "--journal", "/etc"],
        ["setup", "do", "--step", "A11", "--plan-sha", "abc", "--yes"],
        ["setup", "do", "--step", "A11", "--plan-sha", "C".repeat(64), "--yes"],
        ["setup", "do", "--step", "A11", "--plan-sha", PLAN_SHA, "--yes", "--parameter", "-x=1"],
        ["setup", "do", "--step", "A11", "--plan-sha", PLAN_SHA, "--yes", "--parameter", "N=$(id)"],
        ["setup", "do", "--step", "A11", "--plan-sha", PLAN_SHA, "--now"],
        ["setup", "answers", "--zone", "a b"],
        ["setup", "answers", "--zone", "*"],
        ["setup", "answers", "--set", "operatorPermissionSets=*;exit"],
        ["setup", "answers", "--first-operator-email", "x%$(id)@example.com"],
        ["setup", "answers", "--steps", "/tmp/acts.json"],
        ["setup", "answers", "--zone", "x".repeat(513)],
        ["setup", "skip", "--step", "A17b", "--reason", "--yes"],
        ["setup", "skip", "--step", "A17b", "--reason", "a\nb"],
        ["setup", "unskip", "--step", "A17b", "--reason", "x"],
        ["setup", "plan", "--bundle"],
      ])
        expect(code(run(w, shell, bad)), bad.join(" ")).toBe("USAGE");
      expect(ran(w)).toBe(false);
    });

    it.each([true, false])("runs the pending receipt on the pinned setup release (old plan left=%s)", (left) => {
      const preview: Rel = { ...V1, name: "v1.0.0-alpha.3" };
      const pinned: Rel = { ...YOUNG, name: "v1.0.0-alpha.4" };
      const { w } = fresh({ publish: [preview, pinned], minLauncher: 3 });
      const estate = join(w.data, "estate");
      expect(run(w, shell, ["setup", "--to", preview.name], A02_DONE).status).toBe(0);
      expect(readFileSync(join(estate, "installer-release"), "utf8").trim()).toBe(preview.name);
      expect(run(w, shell, ["uninstall"]).status).toBe(0);
      expect(existsSync(join(estate, "installer-release"))).toBe(false);
      expect(existsSync(join(estate, "planning-release"))).toBe(false);
      if (left) writeFileSync(join(estate, "planning-release"), `${preview.name}\n`);
      writeFileSync(join(estate, "founding-receipt.pending"), "pending\n");
      const runs = join(w.dir, "engine", "runs");
      writeFileSync(runs, "");

      const docker = join(w.bin, "docker");
      writeFileSync(
        docker,
        readFileSync(docker, "utf8").replace(
          "  run)\n",
          '  run)\n    case " $* " in *" setup receipt "*) [ -L "$HOME/.local/share/warden/lock" ] || exit 94 ;; esac\n',
        ),
      );

      const result = runAtTerminal(w, shell, [`--root-sha256=${sha(ROOT1)}`, "setup", "--to", pinned.name, "--now"]);
      expect(result.status, result.stdout).toBe(0);
      const commands = readFileSync(runs, "utf8")
        .trimEnd()
        .split(/\n--(?:\n|$)/)
        .filter(Boolean);
      expect(commands.some((args) => args.includes("\nsetup\nreceipt"))).toBe(true);
      expect(commands.some((args) => args.includes(`\nsetup\n--to\n${pinned.name}`))).toBe(true);
      for (const args of commands) {
        expect(args.split("\n").filter((arg) => arg.endsWith(":/release:ro"))).toEqual([
          `${join(w.data, "releases", pinned.name)}:/release:ro`,
        ]);
      }
    });

    it("checks the age of a cached pinned release before running its pending receipt", () => {
      const pinned: Rel = { ...YOUNG, name: "v1.0.0-alpha.4" };
      const { w } = fresh({ publish: [V1, pinned], minLauncher: 3 });
      const pin = `--root-sha256=${sha(ROOT1)}`;
      expect(run(w, shell, [pin, "setup", "--to", pinned.name, "--now"]).status).toBe(0);
      expect(existsSync(join(w.data, "releases", pinned.name, "release.txt"))).toBe(true);
      expect(existsSync(join(w.data, "estate", "installer-release"))).toBe(false);
      writeFileSync(join(w.data, "estate", "founding-receipt.pending"), "pending\n");
      const docker = join(w.bin, "docker");
      writeFileSync(
        docker,
        readFileSync(docker, "utf8").replace("  run)\n", '  run)\n    echo run >>"$WD_ENGINE/attempts"\n'),
      );
      for (const args of [[], ["receipt"]]) {
        const result = runAtTerminal(w, shell, [pin, "setup", ...args, "--to", pinned.name]);
        expect(result.status, result.stdout).not.toBe(0);
        expect(result.stdout).toContain("RELEASE_TOO_YOUNG");
        expect(existsSync(join(w.dir, "engine", "attempts")), args.join(" ")).toBe(false);
      }
    });

    it.each([
      { step: "before data directory setup", command: "mkdir", when: "before", hasLock: false },
      { step: "after data directory setup", command: "mkdir", when: "after", hasLock: false },
      { step: "before lock publication", command: "ln", when: "before", hasLock: false },
      { step: "after lock publication", command: "ln", when: "after", hasLock: true },
      { step: "after recording ownership", command: "", when: "", hasLock: true },
    ])("a crash $step leaves either no lock or a dead owner link", ({ command, when, hasLock }) => {
      const { w } = fresh();
      const lock = join(w.data, "lock");
      const ownerFile = join(w.dir, "owner");
      if (command) {
        writeFileSync(
          join(w.bin, command),
          [
            "#!/bin/sh",
            `PATH=\${PATH#*:}; export PATH`,
            "for last; do :; done",
            'crash() { printf "%s\\n" "$PPID" >"$WD_OWNER_FILE"; kill -KILL "$PPID"; exit 1; }',
            'if [ "$last" = "$WD_CRASH_TARGET" ] && [ "$WD_CRASH_WHEN" = before ]; then crash; fi',
            `${command} "$@" || exit "$?"`,
            'if [ "$last" = "$WD_CRASH_TARGET" ] && [ "$WD_CRASH_WHEN" = after ]; then crash; fi',
            "",
          ].join("\n"),
          { mode: 0o755 },
        );
      } else {
        writeFileSync(
          w.launcher,
          readFileSync(w.launcher, "utf8").replace(
            "\n  wd_lock\n  wd_load_trust;",
            () =>
              `\n  wd_lock\n  if [ -n "\${WD_OWNER_FILE-}" ]; then printf "%s\\n" "$$" >"$WD_OWNER_FILE"; kill -KILL "$$"; fi\n  wd_load_trust;`,
          ),
        );
      }
      const crashed = run(w, shell, ["version", "--trust"], {
        env: { WD_CRASH_TARGET: command === "mkdir" ? w.data : lock, WD_CRASH_WHEN: when, WD_OWNER_FILE: ownerFile },
      });
      expect(crashed.status).toBeNull();
      const pid = readFileSync(ownerFile, "utf8").trim();
      expect(pid).toMatch(/^[1-9][0-9]*$/);
      expect(() => process.kill(Number(pid), 0)).toThrow(/ESRCH/);
      const retry = run(w, shell, ["version", "--trust"]);
      if (hasLock) {
        expect(readlinkSync(lock)).toBe(pid);
        expect(code(retry), retry.stderr).toBe("LAUNCHER_LOCK_STALE");
      } else {
        expect(() => readlinkSync(lock)).toThrow(/ENOENT/);
        expect(retry.status, retry.stderr).toBe(0);
      }
    });

    it("reports the dead owner and leaves the lock in place", () => {
      const { w } = fresh();
      const lock = join(w.data, "lock");
      const owner = spawnSync("sh", ["-c", 'printf "%s" "$$"'], { encoding: "utf8" });
      expect(owner.status).toBe(0);
      const pid = owner.stdout;
      expect(pid).toMatch(/^[1-9][0-9]*$/);
      expect(() => process.kill(Number(pid), 0)).toThrow(/ESRCH/);
      symlinkSync(pid, lock);
      const result = run(w, shell, ["version", "--trust"]);
      expect(code(result), result.stderr).toBe("LAUNCHER_LOCK_STALE");
      expect(result.stderr).toContain(`A previous Warden command (process ${pid}) ended without releasing its lock.`);
      expect(result.stderr).toContain(`If no Warden command is running, remove '${lock}' and run this again.`);
      expect(readlinkSync(lock)).toBe(pid);
      expect(w.requests()).toEqual([]);
    });

    it.each([true, false])("rechecks the lock after the observed owner exits (successor=%s)", async (replace) => {
      const { w } = fresh();
      const lock = join(w.data, "lock");
      const ownerReady = join(w.dir, "owner-ready");
      const ownerRelease = join(w.dir, "owner-release");
      const contenderRead = join(w.dir, "contender-read");
      const contenderResume = join(w.dir, "contender-resume");
      const successorReady = join(w.dir, "successor-ready");
      const successorRelease = join(w.dir, "successor-release");
      writeFileSync(
        join(w.bin, "ln"),
        [
          "#!/bin/sh",
          `PATH=\${PATH#*:}; export PATH`,
          'ln "$@" || exit "$?"',
          "for last; do :; done",
          'if [ "$last" = "$WD_TEST_LOCK" ] && [ -n "$WD_TEST_READY" ]; then',
          '  readlink "$last" >"$WD_TEST_READY"',
          '  while [ ! -f "$WD_TEST_RESUME" ]; do sleep 0.01; done',
          "fi",
          "",
        ].join("\n"),
        { mode: 0o755 },
      );
      writeFileSync(
        join(w.bin, "readlink"),
        [
          "#!/bin/sh",
          `PATH=\${PATH#*:}; export PATH`,
          'value=$(readlink "$@") || exit "$?"',
          'if [ "$1" = "$WD_TEST_LOCK" ] && [ -n "$WD_TEST_OBSERVED" ] && [ ! -f "$WD_TEST_OBSERVED" ]; then',
          '  printf "%s" "$value" >"$WD_TEST_OBSERVED"',
          '  while [ ! -f "$WD_TEST_RESUME" ]; do sleep 0.01; done',
          "fi",
          'printf "%s\\n" "$value"',
          "",
        ].join("\n"),
        { mode: 0o755 },
      );

      const runs: Promise<{ status: number | null; stderr: string }>[] = [];
      const start = (extra: Record<string, string>) => {
        const [executable, ...flags] = shell.argv;
        const child = spawn(executable as string, [...flags, w.launcher, "version", "--trust"], {
          cwd: w.dir,
          env: env(w, { WD_TEST_LOCK: lock, ...extra }),
          stdio: ["ignore", "ignore", "pipe"],
        });
        let stderr = "";
        child.stderr.setEncoding("utf8").on("data", (chunk: string) => {
          stderr += chunk;
        });
        const done = new Promise<{ status: number | null; stderr: string }>((resolve, reject) => {
          child.once("error", reject);
          child.once("close", (status) => resolve({ status, stderr }));
        });
        runs.push(done);
        return { pid: String(child.pid), done };
      };
      const waitForPid = (path: string, pid: string) =>
        vi.waitFor(() => expect(readFileSync(path, "utf8").trim()).toBe(pid), { timeout: 15_000 });

      try {
        const owner = start({ WD_TEST_READY: ownerReady, WD_TEST_RESUME: ownerRelease });
        await waitForPid(ownerReady, owner.pid);
        const contender = start({ WD_TEST_OBSERVED: contenderRead, WD_TEST_RESUME: contenderResume });
        await waitForPid(contenderRead, owner.pid);
        writeFileSync(ownerRelease, "");
        const exited = await owner.done;
        expect(exited.status, exited.stderr).toBe(0);
        expect(() => process.kill(Number(owner.pid), 0)).toThrow(/ESRCH/);

        const successor = replace ? start({ WD_TEST_READY: successorReady, WD_TEST_RESUME: successorRelease }) : null;
        if (successor) await waitForPid(successorReady, successor.pid);
        writeFileSync(contenderResume, "");
        const result = await contender.done;
        if (successor) {
          expect(code(result), result.stderr).toBe("LAUNCHER_BUSY");
          expect(readlinkSync(lock)).toBe(successor.pid);
        } else {
          expect(result.status, result.stderr).toBe(0);
          expect(() => readlinkSync(lock)).toThrow(/ENOENT/);
        }
        expect(result.stderr).not.toContain("LAUNCHER_LOCK_STALE");
      } finally {
        for (const release of [ownerRelease, contenderResume, successorRelease]) writeFileSync(release, "");
        await Promise.allSettled(runs);
      }
    });

    it("returns LAUNCHER_BUSY for a live lock owner", () => {
      const { w } = fresh();
      const lock = join(w.data, "lock");
      symlinkSync(String(process.pid), lock);
      const result = run(w, shell, ["version", "--trust"]);
      expect(code(result)).toBe("LAUNCHER_BUSY");
      expect(readlinkSync(lock)).toBe(String(process.pid));
    });

    it("acquires the launcher lock and validates the root pin before opening a setup bundle", () => {
      const { w } = fresh();
      const bundle = join(w.dir, "release.wdb");
      mkdirSync(join(w.dir, "wdb"));
      writeFileSync(join(w.dir, "wdb", "format"), "wardensec-bundle 1\n");
      tar(bundle, w.dir, ["wdb"]);
      const tarLog = join(w.dir, "tar.log");
      writeFileSync(
        join(w.bin, "tar"),
        ["#!/bin/sh", 'printf "%s\\n" "$1" >>"$TAR_LOG"', `PATH=\${PATH#*:}`, "export PATH", 'exec tar "$@"', ""].join(
          "\n",
        ),
        { mode: 0o755 },
      );
      const opts = { env: { TAR_LOG: tarLog } };
      const lock = join(w.data, "lock");
      const rootPin = `--root-sha256=${sha(ROOT1)}`;
      const wrongPin = `--root-sha256=${"0".repeat(64)}`;

      for (const args of [[], ["receipt"]]) {
        symlinkSync(String(process.pid), lock);
        const busy = run(w, shell, [rootPin, "setup", ...args, "--bundle", bundle], opts);
        expect(code(busy)).toBe("LAUNCHER_BUSY");
        expect(existsSync(tarLog)).toBe(false);
        expect(readlinkSync(lock)).toBe(String(process.pid));
        rmSync(lock, { recursive: true });
        const wrongRoot = run(w, shell, [wrongPin, "setup", ...args, "--bundle", bundle], opts);
        expect(code(wrongRoot)).toBe("ROOT_PIN");
        expect(existsSync(tarLog)).toBe(false);
        expect(w.requests()).toEqual([]);
        expect(ran(w)).toBe(false);
      }
    });

    it("gives the image a terminal only when its own standard input and output are terminals", () => {
      const { w } = fresh();
      expect(run(w, shell, ["setup"]).status).toBe(0);
      expect(argvOf(w)).toContain("-i");
      expect(argvOf(w)).not.toContain("-it");
      const pty = runAtTerminal(w, shell, ["setup"]);
      expect(pty.status, pty.stdout).toBe(0);
      expect(argvOf(w)).toContain("-it");
      expect(argvOf(w)).not.toContain("-i");
    });

    it("gives the image no terminal when its standard input is one but its standard output is captured", () => {
      const { w } = fresh();
      const captured = runAtTerminal(w, shell, ["setup"], { stdoutTo: join(w.dir, "captured-stdout") });
      expect(captured.status, captured.stdout).toBe(0);
      expect(argvOf(w)).toContain("-i");
      expect(argvOf(w)).not.toContain("-it");
    });

    it("runs the image as the caller: its uid and gid, 0:0 under rootless Docker, the host's ids under a remapping daemon", () => {
      const { w } = fresh();
      const userOf = () => {
        const argv = argvOf(w);
        return {
          user: argv[argv.indexOf("--user") + 1],
          userns: argv.includes("--userns") ? argv[argv.indexOf("--userns") + 1] : undefined,
        };
      };
      expect(run(w, shell, ["setup"]).status).toBe(0);
      expect(userOf()).toEqual({ user: CALLER, userns: undefined });
      // Docker Desktop's VM shares files without ownership, so the caller's own ids are the ones it runs.
      const desktop = "[name=seccomp,profile=unconfined name=cgroupns]";
      expect(run(w, shell, ["setup"], { env: { WD_SECURITY_OPTIONS: desktop } }).status).toBe(0);
      expect(userOf()).toEqual({ user: CALLER, userns: undefined });
      // Rootless Docker maps container uid 0, and only it, to the caller.
      const rootless = "[name=seccomp,profile=builtin name=rootless name=cgroupns]";
      expect(run(w, shell, ["setup"], { env: { WD_SECURITY_OPTIONS: rootless } }).status).toBe(0);
      expect(userOf()).toEqual({ user: "0:0", userns: undefined });
      // userns-remap maps every container uid into the subordinate range; this one container keeps the host's.
      const remap = "[name=apparmor name=seccomp,profile=builtin name=userns]";
      expect(run(w, shell, ["setup"], { env: { WD_SECURITY_OPTIONS: remap } }).status).toBe(0);
      expect(userOf()).toEqual({ user: CALLER, userns: "host" });
      expect(run(w, shell, ["setup"], { env: { WD_SECURITY_OPTIONS: "[]" } }).status).toBe(0);
      expect(userOf()).toEqual({ user: CALLER, userns: undefined });
      expect(code(run(w, shell, ["setup"], { env: { WD_SECURITY_OPTIONS: "" } }))).toBe("ENGINE_DOWN");
    });

    it("runs Podman with the caller's ids kept in its user namespace, and rootful Podman with the caller's ids", () => {
      const { w } = fresh();
      rmSync(join(w.bin, "docker"));
      stubEngine(w, "podman");
      const path = `${w.bin}:${pathWithout(w.dir, ["docker", "podman"])}`;
      const r = run(w, shell, ["setup"], { env: { PATH: path } });
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      const argv = argvOf(w);
      expect(argv.slice(argv.indexOf("--user"), argv.indexOf("--user") + 4)).toEqual([
        "--user",
        CALLER,
        "--userns",
        "keep-id",
      ]);
      // Podman names an image by its bare config digest.
      expect(argv).toContain(imageIds(V2, HOST_ARCH)[1].slice("sha256:".length));
      expect(run(w, shell, ["setup"], { env: { PATH: path, WD_PODMAN_ROOTLESS: "false" } }).status).toBe(0);
      expect(argvOf(w)).not.toContain("--userns");
      expect(argvOf(w)[argvOf(w).indexOf("--user") + 1]).toBe(CALLER);
      expect(code(run(w, shell, ["setup"], { env: { PATH: path, WD_PODMAN_ROOTLESS: "" } }))).toBe("ENGINE_DOWN");
    });

    it("passes the proxy by name and mounts the CA bundle the caller names, read-only, as Node's extra CAs", () => {
      const { w } = fresh();
      const ca = join(w.dir, "corp-ca.pem");
      writeFileSync(ca, "-----BEGIN CERTIFICATE-----\n");
      const proxy = { HTTPS_PROXY: "http://user:secret@proxy.example.com:3128", NO_PROXY: "169.254.169.254" };
      for (const name of ["NODE_EXTRA_CA_CERTS", "AWS_CA_BUNDLE"]) {
        const r = run(w, shell, ["setup"], { env: { ...proxy, [name]: ca } });
        expect(r.status, name).toBe(0);
        const argv = argvOf(w);
        expect(argv, name).toContain(`${ca}:/ca/extra-ca.pem:ro`);
        expect(argv, name).toContain("NODE_EXTRA_CA_CERTS=/ca/extra-ca.pem");
        expect(argv, name).toContain("--allow-fs-read=/ca");
        for (const p of ["HTTPS_PROXY", "NO_PROXY", "https_proxy"]) expect(argv[argv.indexOf(p) - 1], p).toBe("-e");
        expect(argv.join(" "), name).not.toContain("secret");
      }
      // NODE_EXTRA_CA_CERTS is Node's own name, so it wins when both are set.
      const other = join(w.dir, "other.pem");
      writeFileSync(other, "x\n");
      run(w, shell, ["setup"], { env: { NODE_EXTRA_CA_CERTS: ca, AWS_CA_BUNDLE: other } });
      expect(argvOf(w)).toContain(`${ca}:/ca/extra-ca.pem:ro`);
      run(w, shell, ["setup"]);
      expect(argvOf(w).filter((a) => a.includes("/ca/"))).toEqual([]);
      rmSync(join(w.dir, "engine", "argv"));
      for (const bad of [join(w.dir, "absent.pem"), join(w.dir, "a:b.pem"), w.dir]) {
        if (bad.endsWith("a:b.pem")) writeFileSync(bad, "x\n");
        expect(code(run(w, shell, ["setup"], { env: { NODE_EXTRA_CA_CERTS: bad } })), bad).toBe("CA_BUNDLE");
      }
      expect(ran(w)).toBe(false);
    });

    // the kube client tunnels only through the proxy the container is handed; one on this machine's own address
    // is reachable from the container only on this machine's network. Its notice goes to stderr: stdout stays the
    // container's own, so `footprint --json` still parses.
    it("hands the container every proxy variable by name, and shares this machine's network for a loopback proxy", () => {
      const { w } = fresh();
      const names = ["HTTPS_PROXY", "https_proxy", "NO_PROXY", "no_proxy", "HTTP_PROXY", "http_proxy"];
      expect(run(w, shell, ["setup"], A02_DONE).status).toBe(0);
      const own = run(w, shell, ["footprint", "--json"]);
      expect(own.status).toBe(0);
      const far = { HTTPS_PROXY: "http://user:secret@proxy.example.com:3128", no_proxy: "169.254.169.254" };
      let r = run(w, shell, ["setup"], { env: far });
      expect(r.status).toBe(0);
      let argv = argvOf(w);
      for (const p of names) expect(argv[argv.indexOf(p) - 1], p).toBe("-e");
      expect(argv).not.toContain("--network");
      expect(`${r.stdout}${r.stderr}`).not.toContain("HTTPS proxy");
      expect(`${r.stdout}${r.stderr}${argv.join(" ")}`).not.toContain("secret");
      for (const notLocal of ["http://127.proxy.corp.example:3128", "http://localhost.corp.example:3128"]) {
        r = run(w, shell, ["setup"], { env: { HTTPS_PROXY: notLocal } });
        expect(argvOf(w), notLocal).not.toContain("--network");
      }
      const locals = ["http://127.0.0.1:38719", "http://u:secret@LocalHost:3128/", "http://[::1]:8080", "127.0.0.2"];
      for (const local of locals) {
        r = run(w, shell, ["setup"], { env: { https_proxy: local } });
        expect(r.status, local).toBe(0);
        argv = argvOf(w);
        expect(argv[argv.indexOf("--network") + 1], local).toBe("host");
        expect(argv.indexOf("--network"), local).toBeLessThan(argv.indexOf("--tmpfs"));
        expect(r.stderr, local).toContain("shares this machine's network");
        expect(r.stdout, local).not.toContain("HTTPS proxy");
        expect(`${r.stdout}${r.stderr}`, local).not.toContain("secret");
      }
      for (const env of [far, { HTTPS_PROXY: "http://127.0.0.1:38719" }]) {
        const json = run(w, shell, ["footprint", "--json"], { env });
        expect(json.status).toBe(0);
        expect(json.stdout).toBe(own.stdout);
      }
      const rootless = "[name=seccomp,profile=builtin name=rootless name=cgroupns]";
      r = run(w, shell, ["setup"], { env: { HTTPS_PROXY: "http://127.0.0.1:38719", WD_SECURITY_OPTIONS: rootless } });
      expect(argvOf(w)).not.toContain("--network");
      expect(r.stderr).toContain("rootless Docker's containers cannot reach");
      r = run(w, shell, ["setup"]);
      expect(argvOf(w)).not.toContain("--network");
      expect(`${r.stdout}${r.stderr}`).not.toContain("HTTPS proxy");
    });

    it("hands the image the expiry of the session it exported or assumed, and none for a key that has none", () => {
      const { w } = fresh();
      writeFileSync(
        join(w.dir, "aws.env"),
        readFileSync(join(w.dir, "aws.env"), "utf8").replace("2030-01-01T00:00:00+00:00", "2029-05-06T07:08:09+00:00"),
      );
      expect(run(w, shell, ["setup"]).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=2029-05-06T07:08:09+00:00");
      expect(run(w, shell, ["setup"], { env: { WD_ROLE: "exists" } }).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=2030-01-01T00:00:00+00:00");
      writeFileSync(
        join(w.dir, "aws.env"),
        `export AWS_ACCESS_KEY_ID=${EXPORTED.key}\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
      );
      expect(run(w, shell, ["setup"]).status).toBe(0);
      expect(argvOf(w).filter((a) => a.startsWith("WARDEN_SESSION_EXPIRES"))).toEqual([]);
      expect(readFileSync(join(w.dir, "engine", "creds"), "utf8")).not.toContain("expir");
    });

    it("takes a static session token's expiry from the profile, marked as the profile's, when the AWS CLI exports none", () => {
      const { w } = fresh();
      const reads = () => awsLog(w).split("configure get x_security_token_expires --profile dev").length - 1;
      const cfg = { AWS_PROFILE: "dev", WD_CFG_KEY: "aws_session_expiration", WD_CFG_VALUE: "2029-05-06T07:08:09Z" };
      expect(run(w, shell, ["setup"], { env: cfg }).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=2030-01-01T00:00:00+00:00");
      expect(reads()).toBe(0);
      const exported = readFileSync(join(w.dir, "aws.env"), "utf8");
      writeFileSync(join(w.dir, "aws.env"), exported.replace(/^export AWS_CREDENTIAL_EXPIRATION=.*\n/m, ""));
      expect(run(w, shell, ["setup"], { env: cfg }).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=profile-file:2029-05-06T07:08:09Z");
      expect(awsLog(w)).toContain("dev | configure get aws_session_expiration --profile dev");
      expect(reads()).toBe(1);
      const pwned = join(w.dir, "pwned");
      const hostile = [
        "soon",
        "----------",
        "-2029-05-06T07:08:09Z",
        "2029-05-06T07:08:09Z x",
        '"2029-05-06T07:08:09Z"',
        `$(touch ${pwned})`,
        "2029-05-06T07:08:09Z\n2029-05-06T07:08:09Z",
        `2029-05-06T07:08:09.${"1".repeat(30)}Z`,
      ];
      for (const v of hostile) {
        expect(run(w, shell, ["setup"], { env: { ...cfg, WD_CFG_VALUE: v } }).status, v).toBe(0);
        expect(argvOf(w), v).toContain("WARDEN_SESSION_EXPIRES=unknown");
      }
      expect(reads()).toBe(1 + hostile.length);
      expect(run(w, shell, ["setup"], { env: { ...cfg, AWS_PROFILE: `d$(touch ${pwned})` } }).status).toBe(0);
      expect(awsLog(w)).toContain(`configure get aws_session_expiration --profile d$(touch ${pwned})`);
      expect(existsSync(pwned)).toBe(false);
      // No AWS_PROFILE: keys in the environment are what the AWS CLI exported, so no profile's note is theirs.
      const bare = { WD_CFG_KEY: cfg.WD_CFG_KEY, WD_CFG_VALUE: cfg.WD_CFG_VALUE };
      const noProfile = () => awsLog(w).split(" | configure get aws_session_expiration\n").length - 1;
      expect(run(w, shell, ["setup"], { env: { ...bare, AWS_ACCESS_KEY_ID: "AKIAENVIRONMENT0001" } }).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=unknown");
      expect(noProfile()).toBe(0);
      expect(run(w, shell, ["setup"], { env: bare }).status).toBe(0);
      expect(argvOf(w)).toContain("WARDEN_SESSION_EXPIRES=profile-file:2029-05-06T07:08:09Z");
      expect(noProfile()).toBe(1);
      writeFileSync(
        join(w.dir, "aws.env"),
        exported.replace(/^export AWS_(SESSION_TOKEN|CREDENTIAL_EXPIRATION)=.*\n/gm, ""),
      );
      expect(run(w, shell, ["setup"], { env: cfg }).status).toBe(0);
      expect(reads()).toBe(1 + hostile.length);
    });

    const readers = [
      ["whoami"],
      ["plan"],
      ["show", "--step", "A02", "--long"],
      ["answers", "--expert"],
      ["receipt"],
    ] as const;
    const agePrefix = `RELEASE_TOO_YOUNG: ${YOUNG.name} is installable from ${YOUNG_ONLY_AT(YOUNG)}.`;
    const earlyCommand = (command: string) => `warden --root-sha256=${sha(ROOT1)} ${command} --to ${YOUNG.name} --now`;
    const pins = (w: World) =>
      ["planning-release", "installer-release"].map((name) => {
        const path = join(w.data, "estate", name);
        return existsSync(path) ? readFileSync(path) : undefined;
      });

    const recordSetupMounts = (w: World) => {
      const docker = join(w.bin, "docker");
      const mounts = join(w.dir, "engine", "mounts");
      writeFileSync(
        docker,
        readFileSync(docker, "utf8").replace(
          "  run)\n",
          '  run)\n    for a; do case $a in *:/release:ro) printf "%s\\n" "$a" >>"$WD_ENGINE/mounts" ;; esac; done\n',
        ),
      );
      return mounts;
    };

    it("names the wait and early setup command when the prior release was withdrawn", () => {
      const { w } = fresh({
        publish: [V2, YOUNG],
        next: { withdraw: [V2.seq], minimum: YOUNG.seq },
      });
      const waiting = run(w, shell, ["setup"]);
      expect(code(waiting)).toBe("RELEASE_TOO_YOUNG");
      expect(waiting.stderr).toBe(
        `RELEASE_TOO_YOUNG: An earlier release was withdrawn. ${YOUNG.name} is installable from ${YOUNG_ONLY_AT(YOUNG)}. Continue early only with approval.\nNext:\n  ${earlyCommand("setup")}\n`,
      );
      expect(ran(w)).toBe(false);

      const afterFloor = Date.parse(YOUNG_ONLY_AT(YOUNG)) / 1000 + 1;
      writeFileSync(
        join(w.bin, "date"),
        `#!/bin/sh\nif [ "$*" = "-u +%s" ]; then echo ${afterFloor}; else exec /bin/date "$@"; fi\n`,
        { mode: 0o755 },
      );
      const ready = run(w, shell, ["setup"]);
      expect(ready.status, ready.stderr).toBe(0);
      expect(ready.stdout).toContain(`Verified Warden ${YOUNG.name}`);
    });

    it("gives no release date or early command when the index is empty", () => {
      const { w } = fresh({ publish: [] });
      const result = run(w, shell, ["setup"]);
      expect(code(result)).toBe("NO_RELEASE");
      expect(result.stderr).toBe("NO_RELEASE: No stable release is installable yet.\nNext:\n  warden releases\n");
      expect(ran(w)).toBe(false);
    });

    it.each([
      ["setup", ["setup"]],
      ["base-update", ["base-update"]],
      ["bundle fetch", ["bundle", "fetch"]],
      ["upgrade", ["upgrade", "--bundle", "missing.wdb"]],
      ["uninstall", ["uninstall"]],
    ])("refuses unnamed early approval for %s before fetching or opening a bundle", (_command, args) => {
      const { w } = fresh();
      const result = run(w, shell, [...args, "--now"]);
      expect(code(result)).toBe("USAGE");
      expect(result.stderr).toContain("--now needs the release named.");
      expect(result.stderr).toContain("Next:\n  warden ");
      expect(result.stderr).not.toMatch(/<(?:release|file|code)>/);
      expect(w.requests()).toEqual([]);
      expect(ran(w)).toBe(false);
    });

    it("leads an unnamed offline plan to help without inventing a bundle target", () => {
      const { w } = fresh();
      const bundle = join(w.dir, "Bob's bundle.wdb");
      const result = run(w, shell, ["upgrade", "--plan", "--bundle", bundle, "--now"]);
      expect(code(result)).toBe("USAGE");
      expect(result.stderr).toContain("Next:\n  warden help upgrade\n");
      expect(result.stderr).not.toContain("<release>");
      expect(w.requests()).toEqual([]);
    });

    it("names a release from the already verified index without making a request", () => {
      const { w } = fresh({ stored: { serial: 5, prev: sha("previous index"), releases: [V2] } });
      const result = run(w, shell, ["setup", "--now"]);
      expect(code(result)).toBe("USAGE");
      expect(result.stderr).toContain(`Next:\n  warden --root-sha256=${sha(ROOT1)} setup --to ${V2.name} --now\n`);
      expect(w.requests()).toEqual([]);
    });

    it("allows read-only caller inspection inside the 72-hour window without pinning a release", () => {
      const { w } = fresh({ publish: [YOUNG] });
      const r = run(w, shell, ["setup", "whoami", "--now"]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toContain("Caller:");
      expect(pins(w)).toEqual([undefined, undefined]);
    });

    it("requires the age floor for every other unpinned setup verb after early whoami cached a young release", () => {
      const { w } = fresh({ publish: [YOUNG] });
      const engineRuns = recordSetupMounts(w);
      const early = run(w, shell, ["setup", "whoami", "--to", YOUNG.name, "--now"]);
      expect(early.status, early.stderr).toBe(0);
      expect(early.stdout).toContain("Caller:");
      expect(argvOf(w)).not.toContain("--now");
      expect(argvOf(w)).not.toContain("--to");
      expect(pins(w)).toEqual([undefined, undefined]);
      const before = readFileSync(engineRuns);
      for (const args of [[], ...readers.filter(([r]) => r !== "whoami"), ["do", "--step", "A02"], ["go"]] as const) {
        const verb = args[0];
        const reader = readers.some(([r]) => r === verb) && verb !== "whoami";
        const command = earlyCommand("setup");
        const hint = `Continue early only with approval.${reader ? " Then repeat this command." : ""}\nNext:\n  ${command}`;
        const readerHint = `With approval to use it early, run setup first, then repeat this command.\nNext:\n  ${command}`;
        for (const named of [false, true]) {
          const r = run(w, shell, ["setup", ...args, ...(named ? ["--to", YOUNG.name] : [])]);
          expect(r.status).toBe(75);
          expect(r.stdout).toBe("");
          const guidance = named
            ? reader
              ? readerHint
              : "Run the same command then.\nNext:\n  warden releases"
            : hint;
          expect(r.stderr).toBe(`${agePrefix} ${guidance}\n`);
        }
        expect(code(run(w, shell, ["setup", ...args, "--now"]))).toBe("USAGE");
        if (verb === "receipt")
          expect(code(run(w, shell, ["setup", ...args, "--to", YOUNG.name, "--now"]))).toBe("USAGE");
      }
      expect(readFileSync(engineRuns)).toEqual(before);
      expect(pins(w)).toEqual([undefined, undefined]);
    });

    it("selects the mature release for flagless readers and preserves both kinds of approved pin", () => {
      const { w } = fresh({ publish: [V2, YOUNG] });
      const mounts = recordSetupMounts(w);
      expect(run(w, shell, ["setup", "whoami", "--to", YOUNG.name, "--now"]).status).toBe(0);
      function expectReadersOn(name: string) {
        for (const args of readers) {
          writeFileSync(mounts, "");
          const r = run(w, shell, ["setup", ...args], { env: { WD_LOCAL_EXIT: "0" } });
          expect(r.status, r.stderr).toBe(0);
          expect(readFileSync(mounts, "utf8")).toBe(`${join(w.data, "releases", name)}:/release:ro\n`);
        }
      }
      expectReadersOn(V2.name);
      for (const [index, name] of ["planning-release", "installer-release"].entries()) {
        const marker = join(w.data, "estate", name);
        writeFileSync(marker, `${YOUNG.name}\n`);
        const before = pins(w);
        expectReadersOn(YOUNG.name);
        const r = run(w, shell, ["setup", "whoami", "--to", YOUNG.name]);
        expect(r.status, r.stderr).toBe(0);
        expect(argvOf(w)).toContain(`${join(w.data, "releases", YOUNG.name)}:/release:ro`);
        expect(pins(w)).toEqual(before);
        const refused = run(w, shell, ["setup", "whoami", "--to", "v9.0.0"]);
        expect(code(refused)).toBe(index === 0 ? "RELEASE_UNKNOWN" : "RELEASE_PINNED");
        expect(pins(w)).toEqual(before);
        rmSync(marker);
      }
      // Under pinned Bash this took 64.1 s. Each reader and both install pins require a fresh command.
    }, 195_000);

    it("lists early-release options for setup, bundled receipts and caller inspection", () => {
      const { w } = fresh({ publish: [YOUNG] });
      const r = run(w, shell, ["setup", "--help"]);
      expect(r.status, r.stderr).toBe(0);
      for (const [verb] of readers) {
        const line = r.stdout.split("\n").find((line) => line.includes(`setup ${verb} --to <release>`));
        expect(line).toBeDefined();
        expect(line).toContain("[--now]");
        expect(line).toContain("--bundle <file>");
      }
    });

    it("lists the young release without opting in to run it", () => {
      const { w } = fresh({ publish: [YOUNG] });
      const r = run(w, shell, ["releases"]);
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toContain(YOUNG.name);
      expect(existsSync(join(w.data, "releases", YOUNG.name))).toBe(false);
    });

    it.each([
      [10, 80, 10],
      [80, 10, 10],
      [80, 80, 80],
      [72, 80, 72],
    ])("checks the later clock with signed age %i and published age %i", (signed, published, later) => {
      const hour = 3_600_000;
      const release = { ...YOUNG, date: ago(signed * hour) };
      const { w } = fresh({ publish: [release] });
      w.put(`${release.name}/release.txt.headers`, `Warden-Published-At: ${ago(published * hour)}\r\n`);
      writeFileSync(
        join(w.bin, "date"),
        `#!/bin/sh\ncase "$*" in "-u +%s") echo ${Date.parse(ago(0)) / 1000} ;; "-u +%Y-%m-%dT%H:%M:%SZ") echo ${ago(0)} ;; *) exec /bin/date "$@" ;; esac\n`,
        { mode: 0o755 },
      );
      const result = run(w, shell, ["setup"]);
      if (later < 72) {
        expect(code(result)).toBe("RELEASE_TOO_YOUNG");
        expect(result.stderr).toContain(`is installable from ${ago((later - 72) * hour)}.`);
      } else {
        expect(result.status, result.stderr).toBe(0);
        expect(result.stdout).toContain(`Verified Warden ${release.name}`);
      }
    });

    it.each(["", "2001-02-29T00:00:00Z"])("refuses a defective signed date (%j)", (date) => {
      const release = { ...YOUNG, date };
      const { w, next } = fresh({ publish: [release] });
      if (date === "") {
        const withoutDate = Buffer.from(next.toString().replace("  stable", " stable"));
        w.put("index.txt", withoutDate);
        w.sign("index.txt", withoutDate, w.relKeys, INDEX_NS, 11);
      }
      w.put(`${release.name}/release.txt.headers`, `Warden-Published-At: ${V2.date}\r\n`);
      const result = run(w, shell, ["setup"]);
      expect(code(result)).toBe("RELEASE_DATE_INVALID");
      expect(result.status).toBe(ExitCode.FAILED);
      expect(result.stderr).toContain("signed release date");
    });

    it.each([
      ["timezone offset", "2026-01-01T00:00:00+00:00", "RELEASE_DATE_INVALID"],
      ["lower-case t/z", "2026-01-01t00:00:00z", "RELEASE_DATE_INVALID"],
      ["fraction", "2026-01-01T00:00:00.000Z", "RELEASE_DATE_INVALID"],
      ["leap second", "2026-01-01T00:00:60Z", "RELEASE_DATE_INVALID"],
      ["month 13", "2026-13-01T00:00:00Z", "RELEASE_DATE_INVALID"],
      ["April 31", "2026-04-31T00:00:00Z", "RELEASE_DATE_INVALID"],
      ["pre-epoch", "1969-12-31T23:59:59Z", "RELEASE_DATE_INVALID"],
      ["five-digit year", "10000-01-01T00:00:00Z", "RELEASE_DATE_INVALID"],
      ["whitespace", " 2026-01-01T00:00:00Z", "INDEX_GRAMMAR"],
      ["digits only", "20260101000000", "RELEASE_DATE_INVALID"],
      ["overlong field", "1".repeat(128), "RELEASE_DATE_INVALID"],
      ["shell metacharacters", "$(false);&|", "RELEASE_DATE_INVALID"],
    ])("rejects a signed date with %s", (_label, date, refusal) => {
      const release = { ...YOUNG, date };
      const { w } = fresh({ publish: [release] });
      expect(code(run(w, shell, ["setup"]))).toBe(refusal);
    });

    it("uses a pinned older release's own age and retains its exact publication receipt", () => {
      const { w } = fresh({ publish: [V2, { ...YOUNG, date: "invalid" }] });
      const publication = ago(4 * DAY);
      w.put(`${V2.name}/release.txt.headers`, `Warden-Published-At: ${publication}\r\n`);
      expect(code(run(w, shell, ["setup"]))).toBe("RELEASE_DATE_INVALID");
      const result = run(w, shell, ["setup", "--to", V2.name]);
      expect(result.status, result.stderr).toBe(0);
      expect(readFileSync(join(w.data, "releases", V2.name, "publication.txt"), "utf8")).toBe(`${publication}\n`);
    });

    it("counts the age from the origin even when both signed dates are backdated", () => {
      const { w } = fresh({ publish: [V1, V2] });
      w.put(`${V2.name}/release.txt.headers`, `Warden-Published-At: ${YOUNG.date}\r\n`);
      expect(code(run(w, shell, ["setup", "--to", V2.name]))).toBe("RELEASE_TOO_YOUNG");
      expect(run(w, shell, ["setup"]).stdout).toContain(`Verified Warden ${V1.name}`);
    });

    it.each([
      "",
      "Warden-Published-At:\r\n",
      "Warden-Published-At: invalid\r\n",
      "Warden-Published-At: 2001-02-29T00:00:00Z\r\n",
      "Warden-Published-At: 9999-01-01T00:00:00Z\r\n",
      `Warden-Published-At: ${V2.date}\r\nWarden-Published-At: ${V2.date}\r\n`,
      // A header of an earlier response on the same connection (a proxy's) is not the release record's.
      `Warden-Published-At: ${V2.date}\r\n\r\nHTTP/2 200\r\n`,
    ])("refuses an unproven publication time (%j), and never falls back to an older release", (header) => {
      const { w } = fresh();
      w.put(`${V2.name}/release.txt.headers`, header);
      expect(code(run(w, shell, ["setup", "--to", V2.name]))).toBe("RELEASE_PUBLICATION_UNPROVEN");
      expect(code(run(w, shell, ["setup"]))).toBe("RELEASE_PUBLICATION_UNPROVEN");
      expect(awsLog(w)).toBe("");
      const early = run(w, shell, ["setup", "--to", V2.name, "--now"]);
      expect(early.status, early.stderr).toBe(0);
    });

    it("dates only the bytes the index names: another record behind the header stops with one hash refusal", () => {
      const { w } = fresh();
      w.put(`${V2.name}/release.txt`, "wardensec-release 2\nend\n");
      const want = "RELEASE_HASH: the release record does not match the index.\nNext:\n  warden help\n";
      expect(run(w, shell, ["setup", "--to", V2.name]).stderr).toBe(want);
      expect(run(w, shell, ["setup"]).stderr).toBe(want);
      expect(awsLog(w)).toBe("");
    });
  });
}

// Software release keys where the root allows them, each signer's class and custody printed,
// distinct custodies, `seen` lines in trust/state (a software key's counter line migrated to one), the root's
// publication delay and `withdraw` lines, and `issued` held to the stored index and the clock.
const SR = [0, 1].map((i) => signer(`launcher soft root ${i}`, ED25519));
const SL = [0, 1, 2].map((i) => signer(`launcher soft rel ${i}`, ED25519));
const [SL0, SL1, SL2] = SL as [TestSigner, TestSigner, TestSigner];
const CUSTODY: Record<string, string> = {
  [SR[0]?.kid ?? ""]: "vault-a",
  [SR[1]?.kid ?? ""]: "kms-1",
  [SL0.kid]: "vault-a",
  [SL1.kid]: "kms-1",
  [SL2.kid]: "vault-a",
};
const softRoot = (o: Partial<RootSpec> = {}) =>
  rootText({
    serial: 1,
    root: SR,
    release: SL,
    witnesses: [],
    thresholds: [2, 2, 0],
    test: false,
    distinctCustody: true,
    custody: CUSTODY,
    ...o,
  });
const softWorld = (root: Buffer = softRoot(), keyLines?: string[]): World => {
  const w = world(undefined, { root, relKeys: [SL0, SL1], ...(keyLines ? { keyLines } : {}) });
  worlds.push(w);
  return w;
};
const storedSha = (w: World) => sha(readFileSync(join(w.data, "trust", "index.txt")));

for (const shell of SHELLS) {
  describe(`launcher release keys without hardware under ${shell.name}`, () => {
    it("admits software keys, prints each signer's class and custody and the root's posture, and migrates counter lines to seen lines", () => {
      const w = softWorld();
      for (const r of [V1, V2]) w.publish(r);
      const next = serveIndex(w, { serial: 6, prev: storedSha(w), releases: [V1, V2] });
      const r = run(w, shell, ["setup"]);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      expect(r.stdout).toContain(
        `release signed by ${SL0.kid}, software key, self-reported custody label: vault-a, 2 of 2 needed`,
      );
      expect(r.stdout).toContain(
        `release signed by ${SL1.kid}, software key, self-reported custody label: kms-1, 2 of 2 needed`,
      );
      // The root's posture says a custody is what each signer reported, never a custody Warden proved.
      expect(r.stdout).toMatch(/^Root \d+: .*; signers with distinct self-reported custody labels/m);
      const details = run(w, shell, ["version", "--trust"]).stdout;
      expect(details).toContain("threshold root 2");
      expect(details).toContain("threshold release 2");
      expect(details).toContain("distinct-custody");
      const st = stateOf(w);
      // A software key has no counter: its stored counter line is accepted and migrated to a seen line.
      expect(st).not.toMatch(/^counter /m);
      expect(st).toContain(`seen ${SL0.kid} 6 ${sha(next)}\n`);
      expect(st).toContain(`seen ${SL1.kid} 6 ${sha(next)}\n`);
      expect(details).not.toMatch(/^require /m);
    });

    // Wiring audit 2, E3: production root 1 carries the advisory feed's curator and feed keys, which the
    // launcher accepts and never counts: the posture and the signer lines are the release keys' alone, and a curator's
    // signature on the index, under its own kid, is not fetched or counted.
    it("accepts a root with curator and feed keys, and never counts a curator's signature", () => {
      const cur = [curator("launcher a", ED25519), curator("launcher b")];
      const fd = [feedKey("launcher builder", "p256"), feedKey("launcher co-signer")];
      const root = softRoot({
        curators: cur,
        feed: fd,
        custody: {
          ...CUSTODY,
          [cur[0]?.ckid ?? ""]: "curator-a",
          [fd[0]?.kid ?? ""]: "kms-builder",
          [fd[1]?.kid ?? ""]: "kms-cosigner",
        },
        distrust: [`wdf-${"1".repeat(16)}`],
        retireFeed: [[`wdf-${"2".repeat(16)}`, 4]],
      });
      const w = softWorld(root);
      for (const r of [V1, V2]) w.publish(r);
      serveIndex(w, { serial: 6, prev: storedSha(w), releases: [V1, V2] });
      const r = run(w, shell, ["setup"]);
      expect(r.stderr).toBe("");
      expect(r.status).toBe(0);
      const details = run(w, shell, ["version", "--trust"]).stdout;
      expect(details).toContain("threshold root 2");
      expect(details).toContain("threshold release 2");
      expect(details).toContain("distinct-custody");
      expect(details + r.stdout).not.toMatch(/wd[cf]-/);

      const w2 = softWorld(root);
      const before = trustOf(w2);
      const asCurator = { ...(cur[0] as TestSigner), kid: cur[0]?.ckid ?? "" };
      serveIndex(w2, { serial: 6, prev: storedSha(w2), releases: [] }, { keys: [SL0, asCurator] });
      expect(code(run(w2, shell, ["releases"]))).toBe("INDEX_UNSIGNED");
      expect(trustOf(w2)).toEqual(before);
    });

    it("refuses a test root, a software key under require security-key, and an attestation it cannot verify", () => {
      const cases: [Buffer, string | undefined][] = [
        [softRoot({ test: true }), "ROOT_TEST"],
        [softRoot({ require: "security-key" }), "ROOT_KEY_CLASS_BELOW_REQUIRED"],
        [
          rootText({
            serial: 1,
            root: ROOT1_ROOT,
            release: ROOT1_REL,
            witnesses: [],
            thresholds: [2, 2, 0],
            require: "attested-security-key",
          }),
          "ROOT_KEY_CLASS_BELOW_REQUIRED",
        ],
        [
          rootText({
            serial: 1,
            root: ROOT1_ROOT,
            release: ROOT1_REL,
            witnesses: [],
            thresholds: [2, 2, 0],
            require: "attested-security-key",
            attest: [],
          }),
          "ROOT_KEY_UNATTESTED",
        ],
        [
          rootText({
            serial: 1,
            root: ROOT1_ROOT,
            release: ROOT1_REL,
            witnesses: [],
            thresholds: [2, 2, 0],
            require: "security-key",
          }),
          undefined,
        ],
      ];
      for (const [root, want] of cases) {
        const w = softWorld(root);
        const r = run(w, shell, ["version", "--trust"]);
        expect(code(r)).toBe(want);
        if (want === undefined) expect(r.stdout).toContain("require security-key");
      }
    });

    it("refuses two counted signatures of one custody under distinct-custody, leaving the trust as it was", () => {
      const w = softWorld();
      const before = trustOf(w);
      serveIndex(w, { serial: 6, prev: storedSha(w), releases: [] }, { keys: [SL0, SL2] });
      expect(code(run(w, shell, ["releases"]))).toBe("ROOT_CUSTODY_DUPLICATE");
      expect(trustOf(w)).toEqual(before);
    });

    it("refuses a key's signature on an index at or below its seen serial with other bytes", () => {
      const w = softWorld(softRoot(), [`seen ${SL0.kid} 6 ${sha("another index")}`]);
      serveIndex(w, { serial: 6, prev: storedSha(w), releases: [] });
      expect(code(run(w, shell, ["releases"]))).toBe("SIGNATURE_SERIAL_REGRESSED");
    });

    it("reports a signed rollback inside the retired software keys' serial bound", () => {
      const w = softWorld();
      const oldIndex = readFileSync(join(w.data, "trust", "index.txt"));
      const newRootKeys = [0, 1].map((i) => signer(`launcher rollback root ${i}`, ED25519));
      const newReleaseKeys = [0, 1].map((i) => signer(`launcher rollback release ${i}`, ED25519));
      const nextRoot = rootText({
        serial: 2,
        root: newRootKeys,
        release: newReleaseKeys,
        witnesses: [],
        thresholds: [2, 2, 0],
        test: false,
        retireSoftware: w.relKeys.map((key) => [key.kid, 5, 1]),
      });
      w.put("root/2.txt", nextRoot);
      w.sign("root/2.txt", nextRoot, [...SR, ...newRootKeys], ROOT_NAMESPACE);
      serveIndex(w, { serial: 6, root: 2, prev: storedSha(w), releases: [] }, { keys: newReleaseKeys });
      const moved = run(w, shell, ["releases"]);
      expect(moved.status, moved.stderr).toBe(0);
      const before = trustOf(w);

      w.put("index.txt", oldIndex);
      w.sign("index.txt", oldIndex, w.relKeys, INDEX_NS);
      expect(code(run(w, shell, ["releases"]))).toBe("INDEX_ROLLED_BACK");
      serveIndex(w, { serial: 6, root: 1, prev: sha(oldIndex), releases: [] });
      const retired = run(w, shell, ["releases"]);
      expect(code(retired)).toBe("INDEX_UNSIGNED");
      expect(retired.stderr).toContain(
        `Signature for ${w.relKeys[0]?.kid} verifies. The key is retired past its bound, so it does not count.`,
      );
      expect(retired.status).toBe(1);
      expect(retired.stdout).toBe("");
      expect(trustOf(w)).toEqual(before);
    });

    it("counts a retired software key only on release seqs at or below its uninstall line", () => {
      const w = softWorld();
      const SR2 = [0, 1].map((i) => signer(`launcher soft root2 ${i}`, ED25519));
      const SL2x = [0, 1].map((i) => signer(`launcher soft rel2 ${i}`, ED25519));
      const root2 = rootText({
        serial: 2,
        root: SR2,
        release: SL2x,
        witnesses: [],
        thresholds: [2, 2, 0],
        test: false,
        retireSoftware: [[SL0.kid, 9, 1]],
      });
      w.put("root/2.txt", root2);
      w.sign("root/2.txt", root2, [...SR, ...SR2], ROOT_NAMESPACE);
      for (const r of [V1, V2]) w.publish(r);
      serveIndex(w, { serial: 6, prev: storedSha(w), root: 2, releases: [V1, V2] }, { keys: SL2x });
      expect(run(w, shell, ["releases"]).stderr).toBe("");
      expect(run(w, shell, ["setup", "--to", V1.name]).status).toBe(0);
      expect(code(run(w, shell, ["setup", "--to", V2.name]))).toBe("RELEASE_UNSIGNED");
    });

    it("holds a new release line for the root's delay whatever --now says, records when it was first seen, and honors withdraw", () => {
      const w = softWorld(softRoot({ delay: 24 }));
      for (const r of [V1, V2]) w.publish(r);
      const six = serveIndex(w, { serial: 6, prev: storedSha(w), releases: [V1, V2] });
      const r = run(w, shell, ["releases"]);
      expect(r.stderr).toBe("");
      expect(r.stdout).toMatch(/v1\.1\.0 seq 2 pending: adoptable from \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ/);
      const today = new Date().toISOString().slice(0, 10);
      expect(stateOf(w)).toMatch(new RegExp(`\\nfirst-issued 1 ${today}T`));
      expect(stateOf(w)).toMatch(new RegExp(`\\nfirst-issued 2 ${today}T`));
      expect(code(run(w, shell, ["setup"]))).toBe("NO_RELEASE");
      expect(code(run(w, shell, ["setup", "--to", "v1.0.0"]))).toBe("INDEX_NOT_YET_ADOPTABLE");
      expect(code(run(w, shell, ["setup", "--to", "v1.0.0", "--now"]))).toBe("INDEX_NOT_YET_ADOPTABLE");
      // A day and more later (the stored first-seen time moved back), the line is adoptable.
      const statePath = join(w.data, "trust", "state");
      const aged = `first-issued 1 ${ago(2 * DAY)}`;
      writeFileSync(statePath, stateOf(w).replace(/first-issued 1 \S+/, aged));
      const ok = run(w, shell, ["setup"]);
      expect(ok.stderr).toBe("");
      expect(ok.stdout).toContain("Verified Warden v1.0.0");
      // The pending line is warden releases' alone; the root's posture says how long a new release waits.
      expect(ok.stdout).not.toContain("pending");
      expect(ok.stdout).toContain("; new releases wait 24 hours.");
      // A later index withdraws the pending release; the first-seen time of a carried line is kept.
      serveIndex(w, { serial: 7, prev: sha(six), releases: [V1, V2], withdraw: [2] });
      const l = run(w, shell, ["releases"]);
      expect(l.stdout).toContain("v1.1.0 withdrawn");
      expect(stateOf(w)).toContain(`\n${aged}\n`);
      expect(code(run(w, shell, ["setup", "--to", "v1.1.0"]))).toBe("RELEASE_WITHDRAWN");
    });

    it.each([
      ["an admissible issue time", ago(DAY), "INDEX_UNSIGNED"],
      ["a future issue time", ago(-DAY), null],
      ["a regressed issue time", ago(20 * DAY), null],
    ] as const)("refuses a newer index without a trusted signature with %s", (_label, issued, refusal) => {
      const w = softWorld();
      const before = trustOf(w);
      serveIndex(w, { serial: 6, prev: storedSha(w), releases: [], issued }, { keys: ROOT2_REL.slice(0, 1) });
      const result = run(w, shell, ["setup", "answers"]);
      expect(result.status).not.toBe(0);
      if (refusal !== null) expect(code(result)).toBe(refusal);
      expect(trustOf(w)).toEqual(before);
    });

    it("refuses an index issued in the future or before the stored one", () => {
      for (const [issued, want] of [
        [ago(-DAY), "INDEX_ISSUED_FUTURE"],
        [ago(20 * DAY), "INDEX_ISSUED_REGRESSED"],
      ] as const) {
        const w = softWorld();
        const before = trustOf(w);
        serveIndex(w, { serial: 6, prev: storedSha(w), releases: [], issued });
        expect(code(run(w, shell, ["releases"]))).toBe(want);
        expect(trustOf(w)).toEqual(before);
      }
    });

    type CurlFault = { path: string; attempt: number | "*"; exit: number; http: string; partial?: boolean };

    function installFaultHarness(w: World, faults: readonly CurlFault[], o: { realSleep?: boolean } = {}) {
      const faultFile = join(w.dir, "curl-faults.tsv");
      const seenFile = join(w.dir, "curl-seen.log");
      const staleFile = join(w.dir, "curl-stale.log");
      const sleepFile = join(w.dir, "sleep.log");
      writeFileSync(
        faultFile,
        `${faults.map((f) => `${f.path} ${f.attempt} ${f.exit} ${f.http} ${f.partial ? "partial" : "none"}`).join("\n")}\n`,
      );
      writeFileSync(
        join(w.bin, "curl"),
        [
          "#!/bin/sh",
          'printf \'%s\\n\' "$*" >>"$WD_CURL_LOG"',
          "out= header= fmt= url=",
          'while [ "$#" -gt 0 ]; do case $1 in -o) out=$2; shift ;; -D) header=$2; shift ;; -w) fmt=$2; shift ;; *) url=$1 ;; esac; shift; done',
          "case $url in https://wardensec.ai/releases/v1/*) p=$(printf '%s' \"$url\" | sed 's|^https://wardensec\\.ai/releases/v1/||') ;; *) [ -z \"$fmt\" ] || printf '000'; exit 6 ;; esac",
          'printf \'%s\\n\' "$p" >>"$WD_CURL_SEEN"',
          'n=$(awk -v p="$p" \'$0 == p { c++ } END { print c + 0 }\' "$WD_CURL_SEEN")',
          'if [ "$n" -gt 1 ] && [ -n "$out" ] && [ -e "$out" ]; then printf \'STALE:%s:%s\\n\' "$p" "$n" >>"$WD_CURL_STALE"; fi',
          'rule=$(awk -v p="$p" -v n="$n" \'$1 == p && ($2 == n || $2 == "*") { print $3, $4, $5; exit }\' "$WD_CURL_FAULTS")',
          'if [ -n "$rule" ]; then',
          "  set -f; set -- $rule; set +f",
          '  if [ "$3" = partial ]; then',
          '    [ -z "$out" ] || printf \'partial-corrupt-bytes\' >"$out"',
          '    [ -z "$header" ] || printf \'HTTP/2 %s\\r\\n\\r\\n\' "$2" >"$header"',
          "  fi",
          '  [ -z "$fmt" ] || printf \'%s\' "$2"',
          '  exit "$1"',
          "fi",
          '[ -f "$WD_SITE/$p" ] || { [ -z "$fmt" ] || printf \'404\'; exit 22; }',
          'cp "$WD_SITE/$p" "$out"',
          'if [ -n "$header" ]; then { printf "HTTP/2 200\\r\\n"; if [ -f "$WD_SITE/$p.headers" ]; then cat "$WD_SITE/$p.headers"; fi; printf "\\r\\n"; } >"$header"; fi',
          "[ -z \"$fmt\" ] || printf '200'",
          "",
        ].join("\n"),
      );
      chmodSync(join(w.bin, "curl"), 0o755);
      if (!o.realSleep) {
        writeFileSync(join(w.bin, "sleep"), '#!/bin/sh\nprintf \'%s\\n\' "$*" >>"$WD_SLEEP_LOG"\n');
        chmodSync(join(w.bin, "sleep"), 0o755);
      }
      const readLines = (p: string) => (existsSync(p) ? readFileSync(p, "utf8").split("\n").filter(Boolean) : []);
      return {
        env: {
          WD_CURL_FAULTS: faultFile,
          WD_CURL_SEEN: seenFile,
          WD_CURL_STALE: staleFile,
          WD_SLEEP_LOG: sleepFile,
        },
        countOf: (path: string) => readLines(seenFile).filter((line) => line === path).length,
        sleeps: () => readLines(sleepFile),
        stale: () => readLines(staleFile),
      };
    }

    it("recovers from a single transient 503 inside the original command bound with a real wait", () => {
      const { w } = fresh();
      const h = installFaultHarness(w, [{ path: "index.txt", attempt: 1, exit: 22, http: "503" }], { realSleep: true });
      const started = Date.now();
      const r = run(w, shell, ["setup"], { env: h.env });
      const elapsedMs = Date.now() - started;
      expect(r.status, r.stderr).toBe(0);
      expect(r.stdout).toContain(`Verified Warden ${V2.name}`);
      expect(h.countOf("index.txt")).toBe(2);
      expect(h.stale()).toEqual([]);
      expect(elapsedMs).toBeGreaterThanOrEqual(900);
      expect(elapsedMs).toBeLessThan(10_000);
    });

    it.each([
      ["HTTP 429 on attempt 1", [{ path: "index.txt", attempt: 1, exit: 22, http: "429" }], 2, ["1"]],
      ["HTTP 500 on attempt 1", [{ path: "index.txt", attempt: 1, exit: 22, http: "500" }], 2, ["1"]],
      ["HTTP 502 on attempt 1", [{ path: "index.txt", attempt: 1, exit: 22, http: "502" }], 2, ["1"]],
      [
        "HTTP 503 on attempts 1 and 2",
        [
          { path: "index.txt", attempt: 1, exit: 22, http: "503", partial: true },
          { path: "index.txt", attempt: 2, exit: 22, http: "503", partial: true },
        ],
        3,
        ["1", "3"],
      ],
      ["HTTP 504 on attempt 1", [{ path: "index.txt", attempt: 1, exit: 22, http: "504" }], 2, ["1"]],
      ["DNS temporary failure (curl 6)", [{ path: "index.txt", attempt: 1, exit: 6, http: "000" }], 2, ["1"]],
      ["connect failure (curl 7)", [{ path: "index.txt", attempt: 1, exit: 7, http: "000" }], 2, ["1"]],
      [
        "mid-stream connection reset (curl 18 with partial body)",
        [{ path: "index.txt", attempt: 1, exit: 18, http: "200", partial: true }],
        2,
        ["1"],
      ],
      ["operation timeout (curl 28)", [{ path: "index.txt", attempt: 1, exit: 28, http: "000" }], 2, ["1"]],
      ["empty reply reset (curl 52)", [{ path: "index.txt", attempt: 1, exit: 52, http: "000" }], 2, ["1"]],
      ["send error (curl 55)", [{ path: "index.txt", attempt: 1, exit: 55, http: "000" }], 2, ["1"]],
      [
        "recv connection reset (curl 56 with partial body)",
        [{ path: "index.txt", attempt: 1, exit: 56, http: "000", partial: true }],
        2,
        ["1"],
      ],
      [
        "HTTP/2 stream reset (curl 92 with partial body)",
        [{ path: "index.txt", attempt: 1, exit: 92, http: "200", partial: true }],
        2,
        ["1"],
      ],
    ] as const)(
      "retries eligible transient failure %s with bounded growing wait",
      (_label, faults, wantCount, wantSleeps) => {
        const { w } = fresh();
        const h = installFaultHarness(w, faults);
        const r = run(w, shell, ["releases"], { env: h.env });
        expect(r.status, r.stderr).toBe(0);
        expect(h.countOf("index.txt")).toBe(wantCount);
        expect(h.sleeps()).toEqual(wantSleeps);
        expect(h.stale()).toEqual([]);
      },
    );

    it("recovers from a single transient failure at every remote download stage", () => {
      const imageKey = `sha256/${sha(releaseFiles(V2)[`image-linux-${HOST_ARCH}.oci.tar`] as Buffer)}`;
      const stages: readonly { label: string; path: string; setup?: (w: World) => void; wantCount: number }[] = [
        { label: "index", path: "index.txt", wantCount: 2 },
        { label: "index signature", path: `index.txt.${ROOT1_REL[0]?.kid}.sig`, wantCount: 3 },
        { label: "release record and receipt", path: `${V2.name}/release.txt`, wantCount: 4 },
        { label: "release signature", path: `${V2.name}/release.txt.${ROOT1_REL[0]?.kid}.sig`, wantCount: 2 },
        { label: "release archive file", path: imageKey, wantCount: 2 },
        {
          label: "root chain update",
          path: "root/2.txt",
          setup: (w) => {
            serveRoot2(w);
            w.publish(V2, { root: 2, keys: ROOT2_REL.slice(0, 2) });
            serveIndex(
              w,
              { serial: 6, root: 2, prev: storedSha(w), releases: [V1, V2] },
              { keys: ROOT2_REL.slice(0, 2) },
            );
          },
          wantCount: 2,
        },
      ];
      for (const stage of stages) {
        const { w } = fresh();
        stage.setup?.(w);
        const h = installFaultHarness(w, [{ path: stage.path, attempt: 1, exit: 22, http: "503", partial: true }]);
        const r = run(w, shell, ["setup"], { env: h.env });
        expect(r.status, `${stage.label}: ${r.stderr}`).toBe(0);
        expect(r.stdout, stage.label).toContain(`Verified Warden ${V2.name}`);
        expect(h.countOf(stage.path), stage.label).toBe(stage.wantCount);
        expect(h.sleeps(), stage.label).toEqual(["1"]);
        expect(h.stale(), stage.label).toEqual([]);
      }
    });

    it("never retries permanent HTTP, redirect, oversize, or trust failures and leaves disk unchanged", () => {
      const imageKey = `sha256/${sha(releaseFiles(V2)[`image-linux-${HOST_ARCH}.oci.tar`] as Buffer)}`;
      const cases: readonly {
        label: string;
        targetPath: string;
        wantRequests: number;
        wantCode: string;
        args?: string[];
        prepare: (w: World) => CurlFault[];
      }[] = [
        {
          label: "HTTP 400 on index",
          targetPath: "index.txt",
          wantRequests: 1,
          wantCode: "INDEX_FETCH",
          prepare: () => [{ path: "index.txt", attempt: "*", exit: 22, http: "400" }],
        },
        {
          label: "HTTP 401 on index",
          targetPath: "index.txt",
          wantRequests: 1,
          wantCode: "INDEX_FETCH",
          prepare: () => [{ path: "index.txt", attempt: "*", exit: 22, http: "401" }],
        },
        {
          label: "HTTP 403 on index",
          targetPath: "index.txt",
          wantRequests: 1,
          wantCode: "INDEX_FETCH",
          prepare: () => [{ path: "index.txt", attempt: "*", exit: 22, http: "403" }],
        },
        {
          label: "HTTP 404 on index",
          targetPath: "index.txt",
          wantRequests: 1,
          wantCode: "INDEX_FETCH",
          prepare: () => [{ path: "index.txt", attempt: "*", exit: 22, http: "404" }],
        },
        {
          label: "HTTP 404 on release file",
          targetPath: imageKey,
          wantRequests: 1,
          wantCode: "FILE_FETCH",
          prepare: () => [{ path: imageKey, attempt: "*", exit: 22, http: "404" }],
        },
        {
          label: "HTTP 403 on release file",
          targetPath: imageKey,
          wantRequests: 1,
          wantCode: "FILE_FETCH",
          prepare: () => [{ path: imageKey, attempt: "*", exit: 22, http: "403" }],
        },
        {
          label: "disallowed HTTP 302 redirect (curl exit 0)",
          targetPath: "index.txt",
          wantRequests: 1,
          wantCode: "INDEX_FETCH",
          prepare: () => [{ path: "index.txt", attempt: "*", exit: 0, http: "302", partial: true }],
        },
        {
          label: "disallowed HTTP 301 redirect (curl exit 0)",
          targetPath: imageKey,
          wantRequests: 1,
          wantCode: "FILE_FETCH",
          prepare: () => [{ path: imageKey, attempt: "*", exit: 0, http: "301", partial: true }],
        },
        {
          label: "disallowed redirect (curl exit 47)",
          targetPath: "index.txt",
          wantRequests: 1,
          wantCode: "INDEX_FETCH",
          prepare: () => [{ path: "index.txt", attempt: "*", exit: 47, http: "302" }],
        },
        {
          label: "oversize payload (curl exit 63)",
          targetPath: imageKey,
          wantRequests: 1,
          wantCode: "FILE_FETCH",
          prepare: () => [{ path: imageKey, attempt: "*", exit: 63, http: "200", partial: true }],
        },
        {
          label: "TLS verification failure (curl exit 60)",
          targetPath: "index.txt",
          wantRequests: 1,
          wantCode: "INDEX_FETCH",
          prepare: () => [{ path: "index.txt", attempt: "*", exit: 60, http: "000" }],
        },
        {
          label: "checksum mismatch on release file",
          targetPath: imageKey,
          wantRequests: 1,
          wantCode: "FILE_HASH",
          prepare: (w) => {
            w.put(imageKey, Buffer.from("tampered-archive-bytes\n"));
            return [];
          },
        },
        {
          label: "removed release signature",
          targetPath: `${V2.name}/release.txt.${ROOT1_REL[0]?.kid}.sig`,
          wantRequests: 1,
          wantCode: "RELEASE_UNSIGNED",
          prepare: (w) => {
            rmSync(join(w.site, `${V2.name}/release.txt.${ROOT1_REL[0]?.kid}.sig`));
            return [];
          },
        },
        {
          label: "corrupted release signature",
          targetPath: `${V2.name}/release.txt.${ROOT1_REL[0]?.kid}.sig`,
          wantRequests: 1,
          wantCode: "RELEASE_UNSIGNED",
          prepare: (w) => {
            w.put(`${V2.name}/release.txt.${ROOT1_REL[0]?.kid}.sig`, Buffer.from("not-a-valid-signature\n"));
            return [];
          },
        },
        {
          label: "invalid release-age publication header",
          targetPath: `${V2.name}/release.txt`,
          wantRequests: 1,
          wantCode: "RELEASE_PUBLICATION_UNPROVEN",
          prepare: (w) => {
            w.put(`${V2.name}/release.txt.headers`, `Warden-Published-At: ${ago(-DAY)}\r\n`);
            return [];
          },
        },
      ];

      for (const tc of cases) {
        const { w } = fresh();
        const beforeTrust = trustOf(w);
        const faults = tc.prepare(w);
        const h = installFaultHarness(w, faults);
        const r = run(w, shell, tc.args ?? ["setup", "--to", V2.name], { env: h.env });
        expect(code(r), tc.label).toBe(tc.wantCode);
        expect(r.status, tc.label).not.toBe(0);
        expect(h.countOf(tc.targetPath), tc.label).toBe(tc.wantRequests);
        expect(h.sleeps(), tc.label).toEqual([]);
        expect(existsSync(join(w.data, "releases", V2.name)), tc.label).toBe(false);
        expect(existsSync(join(w.data, "cache", "sha256", imageKey.slice("sha256/".length))), tc.label).toBe(false);
        if (tc.targetPath === "index.txt") expect(trustOf(w), tc.label).toEqual(beforeTrust);
      }

      // Tampered bundle archive bytes: zero network requests, fails closed with FILE_HASH and leaves disk unchanged.
      const { w: srcWorld } = fresh();
      expect(run(srcWorld, shell, ["bundle", "fetch", V2.name], { cwd: srcWorld.dir }).status).toBe(0);
      const unpackDir = join(srcWorld.dir, "tamper-bundle");
      mkdirSync(unpackDir);
      untar(join(srcWorld.dir, `warden-${V2.name}.wdb`), unpackDir);
      writeFileSync(join(unpackDir, "wdb", imageKey), "tampered-bundle-bytes\n");
      const tampered = join(srcWorld.dir, "tampered.wdb");
      tar(tampered, unpackDir, ["wdb"]);

      const { w: offline } = fresh();
      const beforeOffline = tree(offline.data);
      const hOffline = installFaultHarness(offline, []);
      const res = run(offline, shell, ["setup", "--to", V2.name, "--bundle", tampered, "--now"], { env: hOffline.env });
      expect(code(res)).toBe("FILE_HASH");
      expect(offline.requests()).toEqual([]);
      expect(hOffline.sleeps()).toEqual([]);
      expect(tree(offline.data)).toEqual(beforeOffline);
    });

    it("stops after three transient attempts with the exact refusal code and leaves no partial file in cache or workdir", () => {
      const imageKey = `sha256/${sha(releaseFiles(V2)[`image-linux-${HOST_ARCH}.oci.tar`] as Buffer)}`;
      for (const tc of [
        {
          label: "exhausted 503 on index",
          path: "index.txt",
          fault: { path: "index.txt", attempt: "*" as const, exit: 22, http: "503", partial: true },
          wantCode: "INDEX_FETCH",
        },
        {
          label: "exhausted 503 on release archive",
          path: imageKey,
          fault: { path: imageKey, attempt: "*" as const, exit: 22, http: "503", partial: true },
          wantCode: "FILE_FETCH",
        },
        {
          label: "exhausted mid-stream reset on release archive",
          path: imageKey,
          fault: { path: imageKey, attempt: "*" as const, exit: 18, http: "200", partial: true },
          wantCode: "FILE_FETCH",
        },
      ]) {
        const { w } = fresh();
        const beforeTrust = trustOf(w);
        const h = installFaultHarness(w, [tc.fault]);
        const r = run(w, shell, ["setup", "--to", V2.name], { env: h.env });
        expect(code(r), tc.label).toBe(tc.wantCode);
        expect(r.status, tc.label).not.toBe(0);
        expect(h.countOf(tc.path), tc.label).toBe(3);
        expect(h.sleeps(), tc.label).toEqual(["1", "3"]);
        expect(h.stale(), tc.label).toEqual([]);
        expect(existsSync(join(w.data, "releases", V2.name)), tc.label).toBe(false);
        expect(existsSync(join(w.data, "cache", "sha256", imageKey.slice("sha256/".length))), tc.label).toBe(false);
        expect(existsSync(join(w.data, "tmp")), tc.label).toBe(false);
        if (tc.path === "index.txt") expect(trustOf(w), tc.label).toEqual(beforeTrust);
      }

      // Directly exercise wd_get without exit cleanup to prove no partial output or header file remains after failure.
      const launcher = launcherTemplate();
      const start = launcher.indexOf("\nwd_get() {\n");
      expect(start).toBeGreaterThanOrEqual(0);
      const wdGetSrc = launcher.slice(start, launcher.indexOf("\n}", start) + 2);
      for (const tc of [
        {
          label: "exhausted 503",
          fault: { path: "v1.1.0/release.txt", attempt: "*" as const, exit: 22, http: "503", partial: true },
          wantCount: 3,
        },
        {
          label: "oversize 63",
          fault: { path: "v1.1.0/release.txt", attempt: "*" as const, exit: 63, http: "200", partial: true },
          wantCount: 1,
        },
        {
          label: "disallowed 302",
          fault: { path: "v1.1.0/release.txt", attempt: "*" as const, exit: 0, http: "302", partial: true },
          wantCount: 1,
        },
      ]) {
        const { w } = fresh();
        const h = installFaultHarness(w, [tc.fault]);
        const work = join(w.dir, "wd-get-work");
        mkdirSync(work);
        const [cmd, ...pre] = shell.argv;
        const script = [
          "set -eu",
          "WD_BASE=https://wardensec.ai/releases/v1",
          `wd_w='${work}' wd_src='' wd_keep='' wd_soft=1`,
          wdGetSrc,
          "if wd_get v1.1.0/release.txt pub.txt 65536; then exit 99; fi",
        ].join("\n");
        const direct = spawnSync(cmd as string, [...pre, "-c", script], { env: env(w, h.env), encoding: "utf8" });
        expect(direct.status, `${tc.label}: ${direct.stderr}`).toBe(0);
        expect(h.countOf("v1.1.0/release.txt"), tc.label).toBe(tc.wantCount);
        expect(h.stale(), tc.label).toEqual([]);
        expect(existsSync(join(work, "pub.txt")), `${tc.label} left partial pub.txt`).toBe(false);
        expect(existsSync(join(work, "pub.h")), `${tc.label} left partial pub.h`).toBe(false);
      }
    });
  });
}

describe("single fetch wrapper invariant", () => {
  function findNetworkCommands(source: string): { tool: string; line: number; inWdGet: boolean }[] {
    const { text, lineAt } = shellCode(source);
    const fnStart = source.indexOf("\nwd_get() {\n");
    const fnEnd = fnStart >= 0 ? source.indexOf("\n}", fnStart) + 2 : -1;
    const wdGetStartLine = fnStart >= 0 ? source.slice(0, fnStart + 1).split("\n").length : -1;
    const wdGetEndLine = fnEnd >= 0 ? source.slice(0, fnEnd).split("\n").length : -1;
    const cmd =
      /(?:^|[\n;|&({)]|\b(?:if|then|else|elif|while|until|do)\b)[ \t]*(?:(?:\w+=\S+|exec|command|!)\s+)*(?:[^\s;|&()]+\/)?(curl|wget)(?=[ \t])/g;
    const found: { tool: string; line: number; inWdGet: boolean }[] = [];
    for (const match of text.matchAll(cmd)) {
      const tool = match[1];
      if (!tool) continue;
      const line = lineAt(match.index + match[0].length - tool.length);
      found.push({ tool, line, inWdGet: line >= wdGetStartLine && line <= wdGetEndLine });
    }
    return found;
  }

  it("routes every remote curl download in launcher/warden and the built launcher through wd_get alone", () => {
    for (const [label, source] of [
      ["template", launcherTemplate()],
      ["built", buildLauncher()],
    ] as const) {
      const calls = findNetworkCommands(source);
      expect(calls, label).toHaveLength(1);
      expect(calls[0]?.tool, label).toBe("curl");
      expect(calls[0]?.inWdGet, label).toBe(true);
    }
    const mutated = `${launcherTemplate()}\ncurl -fsS https://wardensec.ai/releases/v1/index.txt\n`;
    expect(findNetworkCommands(mutated).filter((c) => !c.inWdGet)).toHaveLength(1);
  });
});

describe("permanent launcher stops, entry command grammar, and unattended MFA detail", () => {
  const shell = SHELLS[0];
  if (shell === undefined) throw new Error("no shell");
  const head = (stderr: string) => /^([A-Z_]+):/m.exec(stderr)?.[1];

  it("answers non-retry exits for permanent defective signed dates and expired served indexes", () => {
    const bad = fresh({ publish: [{ ...YOUNG, date: "2001-02-29T00:00:00Z" }] }).w;
    bad.put(`${YOUNG.name}/release.txt.headers`, `Warden-Published-At: ${V2.date}\r\n`);
    const firstBad = run(bad, shell, ["setup"]);
    const againBad = run(bad, shell, ["setup"]);
    expect(head(firstBad.stderr)).toBe("RELEASE_DATE_INVALID");
    expect(head(againBad.stderr)).toBe("RELEASE_DATE_INVALID");
    expect(launcherStopExit("RELEASE_DATE_INVALID")).toBe(firstBad.status);
    expect(firstBad.status, firstBad.stderr).toBe(ExitCode.FAILED);
    expect(firstBad.status, firstBad.stderr).not.toBe(ExitCode.RETRY);

    const expired = fresh({ publish: [V1, V2], next: { expires: ago(DAY) } }).w;
    const firstExp = run(expired, shell, ["setup"]);
    const againExp = run(expired, shell, ["setup"]);
    expect(head(firstExp.stderr)).toBe("INDEX_EXPIRED_SELECTION_REQUIRED");
    expect(firstExp.stderr).toContain("name a release with --to");
    expect(head(againExp.stderr)).toBe("INDEX_EXPIRED_SELECTION_REQUIRED");
    expect(launcherStopExit("INDEX_EXPIRED_SELECTION_REQUIRED")).toBe(firstExp.status);
    expect(firstExp.status, firstExp.stderr).toBe(ExitCode.CONFIG_INVALID);
    expect(firstExp.status, firstExp.stderr).not.toBe(ExitCode.RETRY);
  });

  const HASH = "ab".repeat(32);
  const GRAMMAR_ROWS: [string, (licence: string) => string[]][] = [
    ["root setup --license", (l) => ["setup", "--license", l]],
    ["setup go --plan-sha", () => ["setup", "go", "--plan-sha", HASH]],
    ["setup go", () => ["setup", "go"]],
    ["setup code", () => ["setup", "code"]],
    ["setup answers", () => ["setup", "answers"]],
    ["setup plan", () => ["setup", "plan"]],
    ["license check absolute file", (l) => ["license", "check", l]],
  ];

  it.each(GRAMMAR_ROWS)("admits printed setup next step %s without USAGE refusal", (_label, argv) => {
    const { w } = fresh({ publish: [V1, V2] });
    const licence = join(w.dir, "customer.license");
    writeFileSync(licence, "licence fixture\n", { mode: 0o600 });
    const r = run(w, shell, argv(licence));
    const usage = /^USAGE: .*$/m.exec(r.stderr)?.[0] ?? "";
    expect(usage, usage).toBe("");
  });

  it("includes unattended MFA guidance when no terminal and no MFA code are provided", () => {
    const { w } = fresh({ publish: [V1, V2] });
    expect(run(w, shell, ["setup"], { env: { WD_A02_DONE: "yes" } }).status).toBe(0);
    writeFileSync(
      join(w.dir, "aws.env"),
      `export AWS_ACCESS_KEY_ID=AKIALONGTERMKEY00001\nexport AWS_SECRET_ACCESS_KEY=${EXPORTED.secret}\n`,
    );
    writeFileSync(join(w.dir, "aws.log"), "");
    const r = run(w, shell, ["footprint"], { env: { WD_MFA: "arn:aws:iam::123456789012:mfa/jane" }, input: "" });
    expect(r.status).toBe(ExitCode.CONFIG_INVALID);
    expect(r.stderr).toContain("INSTALLER_MFA_CODE_MISSING");
    expect(r.stderr).toContain("Without a terminal");
  });
});

describe("launcher setup guidance", () => {
  const shell = SHELLS[0] as (typeof SHELLS)[number];
  it("does not repeat a shorter form before its expanded form", () => {
    const { w } = fresh();
    for (const [usage] of LAUNCHER_HELP) {
      const name = usage.split(" ")[0] ?? "";
      const result = run(w, shell, ["help", name]);
      expect(result.status, name).toBe(0);
      const forms = result.stdout.split("\n").filter((l) => l.startsWith("  warden "));
      expect(forms.length, name).toBeGreaterThan(0);
      for (const form of forms)
        expect(
          forms.some((other) => other.startsWith(`${form} `)),
          form,
        ).toBe(false);
    }
  });
  it("normalizes every catalogue value option before command dispatch", () => {
    const { w } = fresh();
    const switches = new Set([
      "--keep",
      "--clear",
      "--cleanup",
      "--now",
      "--wait",
      "--preview",
      "--skip-restoration",
      "--plan",
      "--yes",
      "--long",
      "--expert",
      "--full",
      "--verbose",
      "--verify",
      "--chain",
      "--ledger",
      "--defend",
      "--json",
      "--plain",
      "--after-uninstall",
      "--uninstall-plan",
    ]);
    const rows = [
      ...Object.entries(LAUNCHER_COMMAND_OPTIONS).map(([name, flags]) => ({ name, flags })),
      ...Object.entries(LAUNCHER_SETUP_VERBS).map(([name, flags]) => ({ name, flags })),
      ...Object.entries(DEPLOYED_OPTION_NAMES).map(([name, flags]) => ({ name, flags: flags.map((f) => `--${f}`) })),
      { name: "alerts", flags: ["--url-file"] },
      { name: "global", flags: ["--profile", "--root-sha256"] },
    ];
    const checks = rows.flatMap(({ name, flags }) =>
      flags.map((flag) => {
        const tail = switches.has(flag) ? `${flag}=x` : `${flag}=a=b`;
        const expected = switches.has(flag)
          ? `${name} ${tail}`
          : name === "global"
            ? `${tail} ${name}`
            : `${name} ${flag} a=b`;
        const separate = switches.has(flag)
          ? ""
          : `wd_arguments ${name} ${flag} a=b
[ "$actual" = "${expected}" ] || exit 2`;
        return `wd_arguments ${name} ${tail}
[ "$actual" = "${expected}" ] || exit 1
${separate}`;
      }),
    );
    const script = [launcherRunShell(), 'wd_dispatch() { actual="$*"; }', ...checks].join("\n");
    const path = join(w.dir, "options-script");
    writeFileSync(path, script);
    for (const { argv } of SHELLS) {
      const result = spawnSync(argv[0] ?? "sh", [...argv.slice(1), path], { encoding: "utf8" });
      expect(result.status, result.stderr).toBe(0);
    }
  });
  it("lists decoys and the EKS-only handoff in the expanded catalogue", () => {
    const { w } = fresh();
    const all = run(w, shell, ["--help", "--all"]);
    expect(all.status, all.stderr).toBe(0);
    for (const name of ["door", "embers", "handoff", "selfplay"])
      expect(all.stdout).toMatch(new RegExp("^  " + name + " +[A-Z]", "m"));
    expect(run(w, shell, ["help", "handoff"]).stdout).toContain("EKS only");
    expect(run(w, shell, ["help", "embers"]).stdout).toContain("Create decoys for keeper approval");
    expect(all.stdout).toMatch(/^ {2}embers +Create decoys for keeper approval$/m);
    expect(
      all.stdout
        .trimEnd()
        .split("\n")
        .every((l) => l.length <= 80),
    ).toBe(true);
  });
  it("explains each removal option and both release choices", () => {
    const { w } = fresh();
    const text = run(w, shell, ["help", "uninstall"]).stdout;
    expect(text).toMatch(/Signed removal runs only the adopted release[\s\S]*stopped install.*fall back/);
    expect(text).toContain("A stopped install has not received its first signature.");
    expect(text).toContain(
      "--skip-restoration Skip shared settings checks and restoration if their evidence is unavailable.",
    );
    for (const option of LAUNCHER_COMMAND_OPTIONS["root:uninstall"])
      expect(text).toMatch(new RegExp("^  " + option + " +[A-Z].+\\.$", "m"));
  });
  it("tries Podman after an unavailable Docker daemon and names both when down", () => {
    const { w } = fresh();
    stubEngine(w, "podman");
    const down = "#!/bin/sh\nexit 1\n";
    writeFileSync(join(w.bin, "docker"), down);
    const r = run(w, shell, ["setup", "whoami"]);
    expect(r.status, r.stderr).toBe(0);
    expect(argvOf(w)).toContain("keep-id");
    writeFileSync(join(w.bin, "podman"), down);
    expect(run(w, shell, ["setup", "whoami"]).stderr).toMatch(/ENGINE_DOWN:.*docker.*podman/i);
  });
  it("refuses a loopback proxy across the macOS VM before running setup", () => {
    const { w } = fresh();
    writeFileSync(
      join(w.bin, "uname"),
      '#!/bin/sh\nif [ "$1" = -s ]; then echo Darwin; else /usr/bin/uname "$@"; fi\n',
      { mode: 0o755 },
    );
    const r = run(w, shell, ["setup", "whoami"], { env: { HTTPS_PROXY: "http://localhost:9000" } });
    expect(r.stderr).toContain("PROXY_UNREACHABLE");
    expect(r.status).not.toBe(0);
    expect(existsSync(join(w.dir, "engine", "argv"))).toBe(false);
  });
  it("names CA inputs when the release index cannot be fetched", () => {
    const w = world();
    worlds.push(w);
    expect(run(w, shell, ["releases"]).stderr).toMatch(/INDEX_FETCH:.*NODE_EXTRA_CA_CERTS/);
  });
  it.each(["SSL_CERT_FILE", "CURL_CA_BUNDLE", "AWS_CA_BUNDLE"])("uses %s for HTTPS release reads", (key) => {
    const { w } = fresh();
    const ca = join(w.dir, "test roots.pem");
    writeFileSync(ca, "fixture");
    const r = run(w, shell, ["releases"], { env: { [key]: ca } });
    expect(r.status, r.stderr).toBe(0);
    expect(
      readFileSync(w.curlLog, "utf8")
        .trim()
        .split("\n")
        .every((line) => line.includes("--cacert " + ca)),
    ).toBe(true);
  });
  it("appends NODE_EXTRA_CA_CERTS to the system or configured CA bundle for HTTPS release reads", () => {
    const { w } = fresh();
    const extra = join(w.dir, "extra ca.pem");
    writeFileSync(extra, "EXTRA-CORP-CA-MARKER\n");
    const base = join(w.dir, "base roots.pem");
    writeFileSync(base, "BASE-ROOTS-MARKER\n");
    const capture = join(w.dir, "captured-ca.pem");
    const wrapDir = join(w.dir, "curl-wrap");
    mkdirSync(wrapDir, { recursive: true });
    writeFileSync(
      join(wrapDir, "curl"),
      `#!/bin/sh\nprev=''\nfor a in "$@"; do if [ "$prev" = "--cacert" ] && [ -r "$a" ]; then cp "$a" "${capture}"; fi; prev=$a; done\nexec "${join(w.bin, "curl")}" "$@"\n`,
      { mode: 0o755 },
    );
    const wrappedPath = `${wrapDir}:${w.bin}:${process.env.PATH ?? ""}`;
    // With NODE_EXTRA_CA_CERTS + base bundle: combined bundle contains both.
    const rBoth = run(w, shell, ["releases"], {
      env: { PATH: wrappedPath, NODE_EXTRA_CA_CERTS: extra, SSL_CERT_FILE: base },
    });
    expect(rBoth.status, rBoth.stderr).toBe(0);
    const combinedBoth = readFileSync(capture, "utf8");
    expect(combinedBoth).toContain("BASE-ROOTS-MARKER");
    expect(combinedBoth).toContain("EXTRA-CORP-CA-MARKER");
    expect(
      readFileSync(w.curlLog, "utf8")
        .trim()
        .split("\n")
        .every((line) => line.includes("/ca.pem")),
    ).toBe(true);
    // With NODE_EXTRA_CA_CERTS alone: keeps host system roots alongside the extra CA.
    rmSync(capture);
    const rAlone = run(w, shell, ["releases"], {
      env: { PATH: wrappedPath, NODE_EXTRA_CA_CERTS: extra },
    });
    expect(rAlone.status, rAlone.stderr).toBe(0);
    const combinedAlone = readFileSync(capture, "utf8");
    expect(combinedAlone).toContain("EXTRA-CORP-CA-MARKER");
    const sysBundle = [
      "/etc/ssl/certs/ca-certificates.crt",
      "/etc/pki/tls/certs/ca-bundle.crt",
      "/etc/ssl/cert.pem",
      "/etc/ssl/ca-bundle.pem",
    ].find((p) => existsSync(p));
    if (sysBundle) {
      expect(combinedAlone).toContain("-----BEGIN CERTIFICATE-----");
      expect(combinedAlone.length).toBeGreaterThan(readFileSync(extra, "utf8").length + 100);
    }
    // Missing NODE_EXTRA_CA_CERTS fails closed with CA_BUNDLE.
    const rBad = run(w, shell, ["releases"], {
      env: { NODE_EXTRA_CA_CERTS: join(w.dir, "missing.pem") },
    });
    expect(rBad.status).not.toBe(0);
    expect(rBad.stderr).toContain("CA_BUNDLE");
  });
  it("preserves explicit early approval and hosting in nonterminal setup recovery", () => {
    const { w } = fresh({ minLauncher: 3 });
    const r = run(w, shell, ["setup", "--hosting", "ecs", "--to", V2.name, "--now"]);
    expect(r.status, r.stderr).toBe(0);
    expect(r.stdout).toMatch(/terminal.*\n.*setup --to v1.1.0 --hosting ecs --now/);
  });
  it.each(SHELLS)("forwards identical setup arguments from either option spelling under $name", (runner) => {
    const { w } = fresh({ minLauncher: 3 });
    const pin = sha(ROOT1);
    for (const verb of ["answers", "go"]) {
      const options = verb === "answers" ? ["--region", "us-east-1", "--set", "zone=example.com"] : [];
      const args = ["--to", V2.name, ...options];
      const pairs = args.flatMap((flag, i) => (i % 2 === 0 ? [`${flag}=${args[i + 1]}`] : []));
      const execute = (argv: string[]) => {
        writeFileSync(join(w.dir, "aws.log"), "");
        const result = run(w, runner, argv, { env: { WD_LOCAL_EXIT: verb === "go" ? "73" : "79" } });
        expect(result.status, result.stderr).toBe(0);
        expect(result.stderr).not.toContain("is not supported");
        return { args: argvOf(w).slice(-args.length - 2), stderr: result.stderr, log: awsLog(w) };
      };
      const joined = execute(["setup", verb, `--root-sha256=${pin}`, ...pairs]);
      expect(joined.args).toEqual(["setup", verb, ...args]);
      expect(execute(["--root-sha256", pin, "setup", verb, ...args])).toEqual(joined);
    }
  });
});

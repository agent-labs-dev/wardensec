// biome-ignore lint/style/noRestrictedImports: test only. The cases run real shells and launcher processes.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  DEPLOYED_OPTION_NAMES,
  LAUNCHER_COMMAND_OPTIONS,
  LAUNCHER_HELP,
  LAUNCHER_SETUP_VERBS,
} from "../src/cli/catalogue.js";
import { ExitCode, launcherStopExit } from "../src/model/exit.js";
import { curator, feedKey, type RootSpec, rootText } from "../src/release/__fixtures__/roots.js";
import { signer, type TestSigner } from "../src/release/__fixtures__/sshsig/sign.js";
import { ROOT_NAMESPACE } from "../src/release/root.js";
import { ED25519 } from "../src/release/sshsig.js";
import { buildLauncher, launcherTemplate } from "../tools/launcher.js";
import { shellCode } from "../tools/release/bash32.js";
import { launcherRunShell } from "../tools/setup-cmd.js";
import {
  ago,
  DAY,
  EXPORTED,
  env,
  HOST_ARCH,
  INDEX_NS,
  ROOT1,
  ROOT1_REL,
  ROOT1_ROOT,
  ROOT2_REL,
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
  argvOf,
  awsLog,
  type CurlFault,
  code,
  fresh,
  installFaultHarness,
  stateOf,
  storedSha,
  trustOf,
  V1,
  V2,
  worlds,
  YOUNG,
} from "./launcher-world.js";

vi.setConfig({ testTimeout: 120_000, hookTimeout: 120_000 });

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

    // Production root 1 carries the advisory feed's curator and feed keys, which the launcher accepts and never
    // counts: the posture and the signer lines are the release keys' alone, and a curator's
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
    expect(firstExp.stderr).toContain("Repeat this command with --to <release>");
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
      const result = run(w, shell, ["help", name, "--all"]);
      expect(result.status, name).toBe(0);
      const forms = result.stdout.split("\n").filter((l) => /^ {2}warden (?!.* {2,}[A-Z])/.test(l));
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

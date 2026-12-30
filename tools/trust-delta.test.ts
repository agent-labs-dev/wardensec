import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { archivedRelease, ownTrust, resolveTrust, trustDelta, trustHashes } from "../src/authority/kernel/trust.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import {
  archiveRelease,
  checkHistory,
  deltaFromArchive,
  deltaWords,
  HISTORY_DIR,
  indexText,
  jsonText,
  main,
  naturalCompare,
} from "./trust-delta.js";

// The history archive at release time: every earlier release's trust files under the sha256 of their canonical JSON,
// each release's manifest, and an index the kernel imports, held to itself by `check`.

const RELEASE = { version: "1.0.0", release_sha256: "1".repeat(64), kernel_sha256: "2".repeat(64) };
// The sha256 of the signed v0.1.0 release.txt.
const V010_RELEASE_SHA256 = "44f535085097cc752ab1b000a554a6917ef3b6c008a0249d62b7c69b5776ee23";
const dirs: string[] = [];
function tempDir(): string {
  const d = makeTempDir("wd-history-");
  dirs.push(d);
  return d;
}
afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

describe("archive", () => {
  it("writes each trust file under its hash, the manifest and the index, and is idempotent", () => {
    const dir = tempDir();
    const r = archiveRelease(RELEASE, ownTrust(), dir);
    const hashes = trustHashes(ownTrust());
    expect(r.trust).toEqual(hashes);
    expect([...r.added].sort()).toEqual([...new Set(Object.values(hashes ?? {}))].sort());
    const releases = JSON.parse(readFileSync(join(dir, "releases.json"), "utf8"));
    expect(releases[RELEASE.release_sha256]).toEqual({
      version: "1.0.0",
      kernel_sha256: RELEASE.kernel_sha256,
      trust: hashes,
    });
    expect(readFileSync(join(dir, "index.ts"), "utf8")).toBe(indexText(r.added));
    expect(checkHistory(dir)).toEqual([]);
    expect(archiveRelease(RELEASE, ownTrust(), dir).added).toEqual([]);
    expect(() => archiveRelease({ ...RELEASE, version: "1.0.9" }, ownTrust(), dir)).toThrow(/different manifest/);
  });

  it("refuses hashes that are not sha256 hex", () => {
    expect(() => archiveRelease({ ...RELEASE, release_sha256: "nope" }, ownTrust(), tempDir())).toThrow();
  });
});

describe("check", () => {
  it("finds a file that does not hash to its name, a stray file, a manifest naming a missing file, a stale index", () => {
    const dir = tempDir();
    const r = archiveRelease(RELEASE, ownTrust(), dir);
    const victim = r.trust.floors;
    writeFileSync(join(dir, `${victim}.json`), jsonText({ edited: true }));
    writeFileSync(join(dir, "notes.txt"), "x");
    writeFileSync(join(dir, "index.ts"), "// stale\n");
    const issues = checkHistory(dir);
    expect(issues).toContain(`${victim}.json: content does not hash to its name`);
    expect(issues).toContain("notes.txt: not an archived trust file");
    expect(issues.some((i) => i.endsWith("names floors not held"))).toBe(true);
    expect(issues).toContain("index.ts: differs from what archive writes");
  });

  it("holds v0.1.0 and can resolve its trust files", () => {
    const v010 = archivedRelease(V010_RELEASE_SHA256);
    expect(v010?.kernel_sha256).toBe("32b4cd5cd471e4a4854595c634b232235ec9bb914442f5b0386d3cdc2d3d2a3b");
    expect(v010?.guards).not.toBeNull();
    expect(v010 && resolveTrust(v010.trust, ownTrust())).toEqual(ownTrust());
  });

  it("holds the committed archive, whose index is exactly what archive writes", () => {
    expect(checkHistory(HISTORY_DIR)).toEqual([]);
    expect(main(["check"], () => undefined)).toBe(0);
    expect(main(["nonsense"], () => undefined)).toBe(2);
  });
});

describe("delta and formatting", () => {
  it("says in words whether adoption waits the widening or ordinary row", () => {
    const same = trustDelta(ownTrust(), ownTrust(), { adopted: "a".repeat(64), next: "a".repeat(64) });
    expect(deltaWords(same)).toEqual([
      "Does not widen trust: adoption takes effect at once with two approvers, 1 hour with one approver.",
    ]);
    const kernel = trustDelta(ownTrust(), ownTrust(), { adopted: "a".repeat(64), next: "b".repeat(64) });
    expect(deltaWords(kernel)).toEqual([
      "Widens trust: adoption waits 1 hour with two approvers, 24 hours with one approver.",
      "kernel: changes the kernel (kernel)",
    ]);
  });

  // trust data gains the Witness duty manifest, and dropping a duty widens.
  it("names a removed Witness duty in words, and adoption waits the widening row", () => {
    const duty = { id: "D-RUN-OVERDUE", scenario: "silence/scanner-suspended", codes: ["RUN_OVERDUE"] };
    const adopted = { ...ownTrust(), duties: { v: 1, duties: [duty] } };
    const k = { adopted: "a".repeat(64), next: "a".repeat(64) };
    expect(deltaWords(trustDelta(adopted, ownTrust(), k))).toEqual([
      "Widens trust: adoption waits 1 hour with two approvers, 24 hours with one approver.",
      "duties: removes a Witness duty (D-RUN-OVERDUE)",
    ]);
    expect(deltaWords(trustDelta(ownTrust(), adopted, k))).toEqual([
      "Does not widen trust: adoption takes effect at once with two approvers, 1 hour with one approver.",
      "duties: adds a Witness duty (D-RUN-OVERDUE)",
    ]);
  });

  it("archives the duty manifest with the other trust files, and check holds a manifest to it", () => {
    const dir = tempDir();
    const r = archiveRelease(RELEASE, ownTrust(), dir);
    expect(r.trust.duties).toMatch(/^[0-9a-f]{64}$/);
    expect(readFileSync(join(dir, `${r.trust.duties}.json`), "utf8")).toBe(jsonText(ownTrust().duties));
    const releases = JSON.parse(readFileSync(join(dir, "releases.json"), "utf8"));
    delete releases[RELEASE.release_sha256].trust.duties;
    writeFileSync(join(dir, "releases.json"), jsonText(releases));
    expect(checkHistory(dir).some((i) => i.endsWith("names duties not held"))).toBe(true);
  });

  it("orders import paths as the formatter does and keeps short arrays on one line", () => {
    expect(["./7968.json", "./03e.json", "./7a3b.json", "./10.json", "./9.json"].sort(naturalCompare)).toEqual([
      "./7a3b.json",
      "./9.json",
      "./03e.json",
      "./10.json",
      "./7968.json",
    ]);
    expect(jsonText({ a: [1, 2], b: {} })).toBe('{\n  "a": [1, 2],\n  "b": {}\n}\n');
  });
});

// The archive records each release's guarded code, and the release-time delta compares it; a change to the verifier,
// the fence writer or the enclave image widens, and so does an archive without it.
describe("guarded code at release time", () => {
  const G = { verifier: "3".repeat(64), fence_writer: "4".repeat(64), enclave: "5".repeat(64) };

  it("archives a release's guarded code with its manifest, and check refuses a malformed one", () => {
    const dir = tempDir();
    archiveRelease({ ...RELEASE, guards: G }, ownTrust(), dir);
    const releases = JSON.parse(readFileSync(join(dir, "releases.json"), "utf8"));
    expect(releases[RELEASE.release_sha256].guards).toEqual(G);
    expect(checkHistory(dir)).toEqual([]);
    releases[RELEASE.release_sha256].guards = { verifier: "x" };
    writeFileSync(join(dir, "releases.json"), JSON.stringify(releases));
    expect(checkHistory(dir)).toContain(`releases.json: ${RELEASE.release_sha256.slice(0, 16)} names malformed guards`);
  });

  it("widens on changed guarded code, and on an archived release that names none", () => {
    const dir = tempDir();
    archiveRelease({ ...RELEASE, guards: G }, ownTrust(), dir);
    const k = RELEASE.kernel_sha256;
    expect(deltaWords(deltaFromArchive(RELEASE.release_sha256, k, G, dir))).toEqual([
      "Does not widen trust: adoption takes effect at once with two approvers, 1 hour with one approver.",
    ]);
    expect(deltaWords(deltaFromArchive(RELEASE.release_sha256, k, { ...G, verifier: "6".repeat(64) }, dir))).toEqual([
      "Widens trust: adoption waits 1 hour with two approvers, 24 hours with one approver.",
      "guard: changes the verifier, the fence writer or the enclave image (verifier)",
    ]);
    const old = tempDir();
    archiveRelease(RELEASE, ownTrust(), old);
    expect(deltaWords(deltaFromArchive(RELEASE.release_sha256, k, G, old))).toEqual([
      "Widens trust: adoption waits 1 hour with two approvers, 24 hours with one approver.",
      "guard: names no guarded code to compare (adopted)",
    ]);
  });

  it("asks for this release's guarded code on the command line", () => {
    const lines: string[] = [];
    expect(main(["delta", "--from", "1".repeat(64), "--kernel-sha", "2".repeat(64)], (l) => lines.push(l))).toBe(1);
    expect(lines).toEqual(["--verifier-sha is required"]);
  });
});

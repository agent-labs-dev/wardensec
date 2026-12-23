import { createHash } from "node:crypto";
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { moduleTemplate, renderModule } from "../../src/proof/module/template.js";
import { referenceArena } from "../../src/proof/reference.js";
import { RUNNER_OWED } from "../../src/proof/runner/io/index.js";
import { reachGaps } from "../../src/proof/runner/io/reach.js";
import { TEARDOWN_OWED } from "../../src/proof/runner/io/teardown.js";
import { PROOF_FILES } from "../../src/release/files.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { ROOT } from "../build-lambda.js";
import { moduleFile, PROOF_SOURCES, ProofTreeError, proofGaps, proofTreeFiles } from "./proof.js";

// This internal check verifies the reference arena and module template against their renderers, and the catalogue and
// registry against their source bytes. Release builds omit all four files.

const sha = (b: Uint8Array) => createHash("sha256").update(b).digest("hex");
const dirs: string[] = [];

/** A root holding only what proofTreeFiles reads, copied from the checkout. */
function rootCopy(): string {
  const d = makeTempDir("wd-proof-tree-");
  dirs.push(d);
  mkdirSync(join(d, "src/proof"), { recursive: true });
  cpSync(join(ROOT, "src/proof/packs"), join(d, "src/proof/packs"), { recursive: true });
  cpSync(join(ROOT, "techniques.json"), join(d, "techniques.json"));
  return d;
}

afterEach(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

// No release lists a Proof file while a Proof cannot run from it.
describe("the Proof release gate", () => {
  it("refuses the tree while a runner port, a CLI verb or a module stack piece is owed", () => {
    const gaps = proofGaps();
    expect(gaps).not.toContain("the runner carries no actuator (RELEASE_IO)");
    expect(gaps.filter((g) => g.startsWith("the runner: "))).toEqual(
      RUNNER_OWED.map((m) => `the runner: ${m} is not wired`),
    );
    expect(gaps.some((g) => g.startsWith("the proof command's"))).toBe(false);
    expect(gaps.some((g) => g.includes("R8 Proof-Referee"))).toBe(false);
    expect(gaps.some((g) => g.includes("R6 Proof-Stop:"))).toBe(false);
    expect(gaps.some((g) => g.includes("Proof-Stop's own role in each member account"))).toBe(true);
    // E2E-3: a stack nothing launches is a gap, however many files the release carries.
    expect(gaps.some((g) => g.includes("wardensec-proof-module") && g.includes("launch"))).toBe(true);
    expect(gaps.filter((g) => g.startsWith("the attestor function: "))).toHaveLength(2);
    expect(gaps.filter((g) => g.startsWith("the run's reach: "))).toEqual(
      reachGaps().map((g) => `the run's reach: ${g}`),
    );
    expect(gaps.some((g) => g.startsWith("the run's reach: ") && g.includes(" does not allow "))).toBe(false);
    // The open safety items keep the gate shut until each is fixed.
    expect(gaps).toContain(`the teardown: ${TEARDOWN_OWED[0]}`);
    expect(gaps.filter((g) => g.startsWith("the teardown: ") && g.includes("Lake keep"))).toHaveLength(1);
    expect(gaps.filter((g) => g.startsWith("the kill switch: ") && g.includes("300 s"))).toHaveLength(1);
    expect(gaps.filter((g) => g.startsWith("the statement: ") && g.includes("live_false_positives"))).toHaveLength(1);
    expect(() => proofTreeFiles(ROOT)).toThrow(ProofTreeError);
    expect(() => proofTreeFiles(ROOT)).toThrow(/a Proof cannot run from this release/);
  });

  it("still checks the sources while it writes none", () => {
    const d = rootCopy();
    const p = join(d, PROOF_SOURCES.expect);
    writeFileSync(p, `${readFileSync(p, "utf8")}| S-99 | typed by hand |\n`);
    expect(() => proofTreeFiles(d)).toThrow(/expect table/);
  });
});

describe("proofTreeFiles, once a Proof can run", () => {
  const runnable = (root: string) => proofTreeFiles(root, []);
  it("writes the reference arena, the module template and the source catalog and registry under their release names", () => {
    const files = runnable(ROOT);
    expect([...files.keys()].sort()).toEqual([
      PROOF_FILES.arena,
      PROOF_FILES.catalogue,
      PROOF_FILES.module,
      PROOF_FILES.registry,
    ]);
    expect(files.get(PROOF_FILES.module)?.toString("utf8")).toBe(moduleTemplate().body);
    expect(files.get(PROOF_FILES.arena)?.toString("utf8")).toBe(referenceArena().body);
    expect(sha(files.get(PROOF_FILES.arena) as Buffer)).toBe(referenceArena().sha256);
    expect(files.get(PROOF_FILES.catalogue)?.equals(readFileSync(join(ROOT, PROOF_SOURCES.catalogue)))).toBe(true);
    expect(files.get(PROOF_FILES.registry)?.equals(readFileSync(join(ROOT, PROOF_SOURCES.registry)))).toBe(true);
  });

  it("is the same bytes from two calls", () => {
    const [a, b] = [runnable(ROOT), runnable(ROOT)];
    for (const [name, bytes] of a) expect(bytes.equals(b.get(name) as Buffer), name).toBe(true);
  });

  it("refuses a registry that is not the one this build makes", () => {
    const d = rootCopy();
    const p = join(d, PROOF_SOURCES.registry);
    writeFileSync(p, readFileSync(p, "utf8").replace('"V-001"', '"V-999"'));
    expect(() => runnable(d)).toThrow(ProofTreeError);
    expect(() => runnable(d)).toThrow(/not the registry this build makes/);
  });

  it("refuses a catalog whose live mutating step targets a real resource", () => {
    const d = rootCopy();
    const p = join(d, PROOF_SOURCES.catalogue);
    const pack = JSON.parse(readFileSync(p, "utf8"));
    pack.scenarios[0].steps[0] = {
      id: "s1",
      mode: "live",
      call: { service: "s3", op: "DeleteBucket", params: { Bucket: "payments-export" }, as: "F2" },
      targets: ["arn:aws:s3:::payments-export"],
    };
    writeFileSync(p, `${JSON.stringify(pack, null, 1)}\n`);
    expect(() => runnable(d)).toThrow(/not a flag or proof ARN/);
  });

  it("refuses an expect table that is not the one the pack makes", () => {
    const d = rootCopy();
    const p = join(d, PROOF_SOURCES.expect);
    writeFileSync(p, `${readFileSync(p, "utf8")}| S-99 | typed by hand |\n`);
    expect(() => runnable(d)).toThrow(/expect table/);
  });
});

// E2E-3: the module template is a release file, and it launches only what the release carries.
describe("the Proof module template as a release file", () => {
  it("is the render for the reference install, byte-equal on a second render and in its canonical form", () => {
    const first = moduleFile();
    const second = moduleFile();
    expect(first.equals(second)).toBe(true);
    expect(first.toString("utf8")).toBe(`${JSON.stringify(renderModule(), null, 1)}\n`);
    expect(sha(first)).toBe(moduleTemplate().sha256);
  });

  it("names, by S3 key, exactly the three functions' zips, each a Proof file of the release", () => {
    const keys = [
      ...moduleFile()
        .toString("utf8")
        .matchAll(/releases\/\$\{Release\}\/([^"\\\s]+)/g),
    ].map((m) => m[1]);
    expect([...new Set(keys)].sort()).toEqual([PROOF_FILES.attestor, PROOF_FILES.runner, PROOF_FILES.stop].sort());
    for (const k of keys) expect(Object.values(PROOF_FILES) as string[]).toContain(k);
  });

  it("holds no account, Region or install name of its own: those are slots filled by the stack's parameters", () => {
    const body = moduleFile().toString("utf8");
    expect(body).not.toMatch(/\b[0-9]{12}\b/);
  });
});

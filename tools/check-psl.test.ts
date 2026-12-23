import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { UsageError } from "../src/model/errors.js";
import { PSL_SECTION_MARKERS } from "../src/model/psl.js";
import { makeTempDir } from "../src/testing/__fixtures__/temp.js";
import {
  comparePublic,
  main,
  PSL_PATH,
  parseArgs,
  provenanceIssues,
  pslFacts,
  README_PATH,
  ROOT,
  readProvenance,
  SECTION,
} from "./check-psl.js";

const tmp = makeTempDir("warden-check-psl-");
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

const PINNED = readFileSync(join(ROOT, PSL_PATH));
const README = readFileSync(join(ROOT, README_PATH), "utf8");

function list(version: string, rules: readonly string[]): Buffer {
  const [bi, ei, bp, ep] = PSL_SECTION_MARKERS;
  return Buffer.from(
    `// VERSION: ${version}\n// COMMIT: ${"c".repeat(40)}\n${bi}\n${rules.join("\n")}\n${ei}\n${bp}\n${ep}\n`,
  );
}

describe("check-psl", () => {
  it("finds the pinned file's VERSION, COMMIT, sha256, size and rule count exactly as data/README.md states them", () => {
    expect(SECTION).toBe("§8.13");
    const facts = pslFacts(PINNED);
    const rows = readProvenance(README);
    expect(facts).toEqual({
      version: "2026-09-08_12-18-37_UTC",
      commit: "3955e3ec29b94c3cca7bd4509c5f14a7c0959e26",
      sha256: "4b673689999dbaca60b93fa3e1da5752505ef9717b1c4dc44acbfdafd35679ea",
      bytes: 334129,
      rules: 10325,
    });
    expect(rows.VERSION).toBe(facts.version);
    expect(rows.COMMIT).toBe(facts.commit);
    expect(rows.sha256).toBe(facts.sha256);
    expect(provenanceIssues(facts, rows)).toEqual([]);
  });

  it("names every field the README misstates or leaves out", () => {
    const facts = pslFacts(PINNED);
    const rows = { ...readProvenance(README), sha256: "0".repeat(64) } as Record<string, string>;
    delete rows.rules;
    expect(provenanceIssues(facts, rows)).toEqual([
      `${PSL_PATH}: sha256 is ${facts.sha256}, but ${README_PATH} states ${"0".repeat(64)}`,
      `${README_PATH} states no rules for ${PSL_PATH}`,
    ]);
    expect(() => readProvenance("# data\n\n## ip-ranges.json\n")).toThrow(/no "## public-suffix-list.dat" section/);
  });

  it("compares the pin with a fresh download: identical, lagging, altered, or impossibly newer", () => {
    const old = pslFacts(list("2026-01-01_00-00-00_UTC", ["com"]));
    expect(comparePublic(old, old).current).toBe(true);
    const newer = pslFacts(list("2026-02-01_00-00-00_UTC", ["com", "org"]));
    const lag = comparePublic(old, newer);
    expect(lag.current).toBe(true);
    expect(lag.lines[0]).toMatch(
      /pinned at VERSION 2026-01-01_00-00-00_UTC \(1 rules\); the publication is 2026-02-01/,
    );
    expect(comparePublic(newer, old).current).toBe(false);
    const altered = pslFacts(list("2026-01-01_00-00-00_UTC", ["com", "net"]));
    expect(comparePublic(old, altered)).toMatchObject({ current: false });
  });

  it("exits 0 on the repository's files and 1 on a copy that differs from its row", async () => {
    const out: string[] = [];
    expect(await main([], (s) => out.push(s))).toBe(0);
    expect(out.join("")).toContain("10325 rules: as data/README.md states");
    const tampered = join(tmp, "psl.dat");
    writeFileSync(tampered, Buffer.concat([PINNED, Buffer.from("\n")]));
    const lines: string[] = [];
    expect(await main(["--baked", tampered], (s) => lines.push(s))).toBe(1);
    expect(lines.join("")).toMatch(/bytes is 334130, but data\/README\.md states 334129/);
    expect(await main(["--public", join(ROOT, PSL_PATH)], () => undefined)).toBe(0);
    expect(() => parseArgs(["--baked"])).toThrow(UsageError);
    expect(() => parseArgs(["--nope", "x"])).toThrow(/unknown argument --nope/);
  });
});

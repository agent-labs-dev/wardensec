import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { parseIndex } from "../../src/release/index.js";
import { readRulePack, rulePackSha256 } from "../../src/release/rulepack.js";
import { rule } from "../../src/rules/custom/__fixtures__/estate.js";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";
import { main as appendMain, nextIndex } from "./index-append.js";
import { buildRulePack, RulePackBuildError, rulePackEntry, main as rulepackMain } from "./rulepack.js";

// the ceremony's tools for a rule pack. A pack is built only from rules the validator reads, with a changelog that says
// exactly what changed; its line is appended to the index, which the release keys then sign.

const R1 = rule(
  { over: "asset", kind: "s3.bucket", where: { ne: ["Versioning.Status", "Enabled"] } },
  { id: "P-001" as never, severity: "high" as never, title: "Buckets without versioning" },
);
const R2 = rule(
  { over: "asset", kind: "iam.access_key", where: { eq: ["Status", "Active"] } },
  { id: "P-002" as never, severity: "critical" as never, title: "Active keys" },
);
const change = (id: string, kind: "added" | "changed" | "retired") => ({
  id,
  change: kind,
  words: `Rule ${id} ${kind}.`,
  why: "Because the estate needs it.",
  techniques: [],
});
const source = (serial: number, rules: unknown[], changes: unknown[], min = "1.0.0") => ({
  serial,
  issued: `2026-10-2${serial}T06:00:00Z`,
  min_release: min,
  rules,
  changes,
});

describe("building a rule pack", () => {
  it("writes the canonical bytes, whose line the index verifier and the loader both read", () => {
    const built = buildRulePack(source(1, [R1, R2], [change("P-001", "added"), change("P-002", "added")]), null);
    expect(built.line).toBe(`rulepack 1 ${rulePackSha256(built.bytes)} 2026-10-21T06:00:00Z`);
    const read = readRulePack(built.bytes, { serial: 1, sha256: built.sha256, issued: built.pack.issued }, "1.0.0");
    expect(read.ok).toBe(true);
    expect(rulePackEntry(built.bytes)).toEqual({ serial: 1, sha256: built.sha256, issued: built.pack.issued });
  });

  it("requires a changelog that says what was added, changed and retired, and nothing else", () => {
    const first = buildRulePack(source(1, [R1, R2], [change("P-001", "added"), change("P-002", "added")]), null);
    const raised = { ...R1, severity: "critical" };
    const next = buildRulePack(
      source(2, [raised], [change("P-001", "changed"), change("P-002", "retired")]),
      first.bytes,
    );
    expect(next.pack.changes.map((c) => c.change)).toEqual(["changed", "retired"]);
    expect(() => buildRulePack(source(2, [raised], [change("P-001", "changed")]), first.bytes)).toThrow(
      /P-002 was retired/,
    );
    expect(() => buildRulePack(source(2, [R1, R2], [change("P-001", "changed")]), first.bytes)).toThrow(
      /names P-001, which did not change/,
    );
    expect(() => buildRulePack(source(1, [R1], []), null)).toThrow(/P-001 was added/);
  });

  it("refuses a serial that does not rise, a minimum release that goes back, and a rule the validator refuses", () => {
    const first = buildRulePack(source(2, [R1], [change("P-001", "added")], "1.2.0"), null);
    expect(() => buildRulePack(source(2, [R1], [], "1.2.0"), first.bytes)).toThrow(/not above/);
    expect(() => buildRulePack(source(3, [R1], [], "1.1.0"), first.bytes)).toThrow(/goes backwards/);
    const bad = rule(
      { over: "asset", kind: "s3.bucket", where: { eq: ["NoSuchField", "x"] } },
      { id: "P-003" as never, severity: "low" as never },
    );
    expect(() => buildRulePack(source(1, [bad], [change("P-003", "added")]), null)).toThrow(RulePackBuildError);
    const vendorId = { ...R1, id: "V-002" };
    expect(() => buildRulePack(source(1, [vendorId], [change("P-001", "added")]), null)).toThrow(/not well formed/);
    const flagged = { ...R1, never_quiet: true };
    expect(() => buildRulePack(source(1, [flagged], [change("P-001", "added")]), null)).toThrow(/not well formed/);
  });
});

describe("appending a pack to the index", () => {
  const pack = buildRulePack(source(1, [R1], [change("P-001", "added")]), null);
  const base = {
    root: 1,
    issued: "2026-10-22T06:00:00Z",
    // The building machine's clock, after every index these tests issue.
    now: Date.parse("2026-10-25T00:00:00Z"),
    installer: "e".repeat(64),
  };

  it("adds the pack's line, then a withdraw or a revoke, each carried by the next index", () => {
    const one = nextIndex({ ...base, prev: null, change: { op: "rulepack", pack: rulePackEntry(pack.bytes) } });
    const p1 = parseIndex(one);
    expect(p1.ok && p1.index.rulepacks.map((p) => p.line)).toEqual([pack.line]);
    const two = nextIndex({
      ...base,
      issued: "2026-10-23T06:00:00Z",
      prev: one,
      change: { op: "rulepack-revoke", serial: 1, reason: "cve" },
    });
    const p2 = parseIndex(two);
    expect(p2.ok && [p2.index.rulepacks.length, p2.index.packRevokes.map((r) => r.reason)]).toEqual([1, ["cve"]]);
    const three = nextIndex({
      ...base,
      issued: "2026-10-24T06:00:00Z",
      prev: two,
      change: { op: "rulepack-withdraw", serial: 1 },
    });
    const p3 = parseIndex(three);
    expect(p3.ok && [p3.index.packRevokes.length, p3.index.packWithdraws.map((w) => w.serial)]).toEqual([1, [1]]);
  });

  it("refuses a serial that does not rise, and a withdraw or revoke of a pack the index does not list", () => {
    const one = nextIndex({ ...base, prev: null, change: { op: "rulepack", pack: rulePackEntry(pack.bytes) } });
    const next = { ...base, issued: "2026-10-23T06:00:00Z", prev: one };
    expect(() => nextIndex({ ...next, change: { op: "rulepack", pack: rulePackEntry(pack.bytes) } })).toThrow(
      /not above/,
    );
    expect(() => nextIndex({ ...next, change: { op: "rulepack-withdraw", serial: 7 } })).toThrow(/not in the index/);
    expect(() => nextIndex({ ...next, change: { op: "rulepack-revoke", serial: 7, reason: "cve" } })).toThrow(
      /not in the index/,
    );
    expect(() =>
      nextIndex({ ...next, change: { op: "rulepack-revoke", serial: 1, reason: "bored" as never } }),
    ).toThrow(/reason/);
  });

  it("runs from the command line: build the pack, then append its line", () => {
    const dir = makeTempDir("rulepack-");
    try {
      const src = join(dir, "source.json");
      writeFileSync(src, JSON.stringify(source(1, [R1], [change("P-001", "added")])));
      const said: string[] = [];
      expect(rulepackMain(["build", src, "--out", join(dir, "rulepack.json")], (s) => said.push(s))).toBe(0);
      expect(said.join("")).toBe(`${pack.line}\n`);
      expect(readFileSync(join(dir, "rulepack.json"))).toEqual(Buffer.from(pack.bytes));
      const out: string[] = [];
      const code = appendMain(
        [
          "rulepack",
          join(dir, "rulepack.json"),
          "--prev",
          "genesis",
          "--root",
          "1",
          "--out",
          join(dir, "index.txt"),
          "--installer",
          "e".repeat(64),
          "--issued",
          "2026-10-22T06:00:00Z",
        ],
        (s) => out.push(s),
      );
      expect(code).toBe(0);
      expect(out.join("")).toContain(`+ ${pack.line}`);
      expect(rulepackMain(["build", src, "--out", join(dir, "rulepack.json")], () => undefined)).toBe(1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// the release tree carries the pack the ceremony built, `RULEPACK_SOURCE`, as `rulepack.json`, only in the canonical
// bytes whose hash the index line names; a checkout with none ships none.
describe("the pack in the release tree", () => {
  it("takes the ceremony's canonical pack, ships none without one, and stops on anything else", async () => {
    const { rulePackTreeFile, RULEPACK_SOURCE, TreeError } = await import("./tree.js");
    const root = makeTempDir("wd-pack-tree-");
    try {
      expect(rulePackTreeFile(root)).toBeNull();
      const built = buildRulePack(source(1, [R1], [change("P-001", "added")]), null);
      mkdirSync(join(root, "data"), { recursive: true });
      writeFileSync(join(root, RULEPACK_SOURCE), built.bytes);
      expect(rulePackSha256(rulePackTreeFile(root) as Uint8Array)).toBe(built.sha256);
      writeFileSync(join(root, RULEPACK_SOURCE), `${JSON.stringify(built.pack, null, 2)}\n`);
      expect(() => rulePackTreeFile(root)).toThrow(TreeError);
      writeFileSync(join(root, RULEPACK_SOURCE), '{"v":1}');
      expect(() => rulePackTreeFile(root)).toThrow(/not a rule pack/);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});

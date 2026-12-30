import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import rootConfig from "../vitest.config.js";
import { parseDurations } from "./test-durations.js";
import toolsConfig from "./vitest.tools.config.js";
import DurationSequencer, { assignShards, IMPORT_MS, median, readDurations, WORKERS } from "./vitest-sequencer.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const TABLE = fileURLToPath(new URL("./test-durations.gen.json", import.meta.url));
const SMALL_TABLE = { "a.test.ts": 100, "b.test.ts": 200, "c.test.ts": 350 };

vi.mock("node:fs", async (importOriginal) => {
  const original = await importOriginal<typeof import("node:fs")>();
  return { ...original, readFileSync: vi.fn(original.readFileSync) };
});

function configDirs(): string[] {
  return (rootConfig.test?.include ?? []).map((pattern) => {
    const m = /^([^/*]+)\/\*\*\/\*\.test\.ts$/.exec(pattern);
    if (!m?.[1]) throw new Error(`unexpected vitest.config.ts include pattern: ${pattern}`);
    return m[1];
  });
}

function testFiles(dir: string): string[] {
  const full = join(ROOT, dir);
  if (!existsSync(full)) return [];
  const out: string[] = [];
  for (const e of readdirSync(full, { withFileTypes: true })) {
    if (e.name === "node_modules") continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) out.push(...testFiles(p));
    else if (e.name.endsWith(".test.ts")) out.push(relative(".", p));
  }
  return out;
}

function makeSpec(file: string) {
  return {
    moduleId: join(ROOT, file),
    project: { name: "", config: { isolate: true, sequence: { groupOrder: 0 } } },
  };
}

function makeSequencer(index: number, count: number): DurationSequencer {
  const ctx = {
    config: { root: ROOT, shard: { index, count } },
    cache: { getFileTestResults: () => undefined, getFileStats: () => undefined },
  };
  return new DurationSequencer(ctx as unknown as ConstructorParameters<typeof DurationSequencer>[0]);
}

function makeSmallSequencer(index: number, count: number): DurationSequencer {
  vi.mocked(readFileSync).mockReturnValueOnce(JSON.stringify({ ms: SMALL_TABLE }));
  return makeSequencer(index, count);
}

async function shardFiles(sequencer: DurationSequencer, files: string[]): Promise<string[]> {
  const specs = files.map(makeSpec) as unknown as Parameters<DurationSequencer["shard"]>[0];
  return (await sequencer.shard(specs)).map((spec) => relative(ROOT, spec.moduleId));
}

describe("duration sharding (tools/vitest-sequencer.ts)", () => {
  const files = configDirs()
    .flatMap(testFiles)
    .filter((file) => !rootConfig.test?.exclude?.includes(file));
  const table = readDurations(TABLE);
  const fallback = median([...table.values()]);
  const weight = (f: string) => (table.get(f) ?? fallback) + IMPORT_MS;

  it("wires DurationSequencer in both vitest.config.ts and tools/vitest.tools.config.ts", () => {
    expect(rootConfig.test?.sequence?.sequencer).toBe(DurationSequencer);
    expect(toolsConfig.test?.sequence?.sequencer).toBe(DurationSequencer);
  });

  it("scans test/ alongside the other directories included by the root config", () => {
    expect(configDirs()).toContain("test");
  });

  it("reads the generated duration table by default", () => {
    expect(readDurations()).toEqual(table);
  });

  it("reads a missing duration table as empty, so a tree without it still runs", () => {
    expect(readDurations(join(ROOT, "tools/no-such-durations.json"))).toEqual(new Map());
  });

  it.each([
    { name: "checked-in", durations: table, create: makeSequencer },
    { name: "synthetic", durations: new Map(Object.entries(SMALL_TABLE)), create: makeSmallSequencer },
  ])("gives unlisted files exactly the $name table's median weight", async ({ durations, create }) => {
    const values = [...durations.values()].sort((a, b) => a - b);
    const middle = values[Math.floor(values.length / 2)];
    const measured = [...durations].find(([, duration]) => duration === middle)?.[0];
    if (measured === undefined) throw new Error("no measured file at the median");

    // Equal weights are ordered by file name, so both sides must tie the measured file.
    const before = `!unlisted/${measured}`;
    const after = `${measured}.unlisted.test.ts`;
    expect(durations.has(before) || durations.has(after)).toBe(false);
    expect(await shardFiles(create(1, 1), [after, measured, before])).toEqual([before, measured, after]);
  });

  it("places an unlisted file with other files when the median is small", async () => {
    const unlisted = "unlisted.test.ts";
    const files = [...Object.keys(SMALL_TABLE), unlisted];
    const parts = await Promise.all([1, 2].map((index) => shardFiles(makeSmallSequencer(index, 2), files)));
    expect(parts.flat().sort()).toEqual([...files].sort());
    expect(parts.find((part) => part.includes(unlisted))?.length).toBeGreaterThan(1);
  });

  it("has measured times for regular tests added since the initial timing capture", () => {
    expect(table.has("src/run/e2e.burst-watch-start.test.ts")).toBe(true);
    expect(table.has("tools/visual-system.test.ts")).toBe(true);
  });

  it("splits the general suite into disjoint parts that together hold every general test file", () => {
    for (const count of [1, 2, 3, 4, 5]) {
      const parts = assignShards(files, weight, count);
      expect(parts).toHaveLength(count);
      const all = parts.flat();
      expect(new Set(all).size).toBe(all.length);
      expect([...all].sort()).toEqual([...new Set(files)].sort());
      for (const p of parts) expect(p.length).toBeGreaterThan(0);
    }
  });

  it("spreads equal-weight files across shards in index order", () => {
    expect(assignShards(["a.test.ts", "b.test.ts", "c.test.ts", "d.test.ts"], () => 1000, 2)).toEqual([
      ["a.test.ts", "c.test.ts"],
      ["b.test.ts", "d.test.ts"],
    ]);
  });

  it("leaves no shard empty when there are at least as many files as shards", async () => {
    for (const count of [1, 2, 3, 4, 5]) {
      const equal = Array.from({ length: count }, (_, i) => `eq-${i}.test.ts`);
      for (const w of [() => 1000, () => 0]) {
        const parts = assignShards(equal, w, count);
        expect(parts.map((p) => p.length)).toEqual(Array(count).fill(1));
      }
      const skewed = Array.from({ length: count }, (_, i) => `sk-${i}.test.ts`);
      const skParts = assignShards(skewed, (f) => (f === "sk-0.test.ts" ? 500_000 : 1000), count);
      expect(skParts.every((p) => p.length > 0)).toBe(true);
    }
    const unmeasured = ["src/__unmeasured_a__.test.ts", "src/__unmeasured_b__.test.ts"].map(makeSpec);
    const part1 = await makeSequencer(1, 2).shard(unmeasured as unknown as Parameters<DurationSequencer["shard"]>[0]);
    const part2 = await makeSequencer(2, 2).shard(unmeasured as unknown as Parameters<DurationSequencer["shard"]>[0]);
    expect(part1.map((s) => relative(ROOT, s.moduleId))).toEqual(["src/__unmeasured_a__.test.ts"]);
    expect(part2.map((s) => relative(ROOT, s.moduleId))).toEqual(["src/__unmeasured_b__.test.ts"]);
  });

  it("hands vitest each part's files from the class it runs, every file in exactly one part", async () => {
    const specs = files.map(makeSpec);
    const seen: string[] = [];
    for (const index of [1, 2, 3]) {
      const mine = await makeSequencer(index, 3).shard(specs as unknown as Parameters<DurationSequencer["shard"]>[0]);
      seen.push(...mine.map((s) => relative(ROOT, s.moduleId)));
    }
    expect(seen.sort()).toEqual([...files].sort());
  });

  it("shards a known input by measured duration rather than hash count", async () => {
    const byDuration = [...table.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
    const slowest = byDuration[0]?.[0];
    expect(slowest).toBeDefined();
    const fastest = byDuration.slice(-5).map(([f]) => f);
    const sample = [slowest as string, ...fastest];
    const specs = sample.map(makeSpec);
    const shard1 = await makeSequencer(1, 2).shard(specs as unknown as Parameters<DurationSequencer["shard"]>[0]);
    const shard2 = await makeSequencer(2, 2).shard(specs as unknown as Parameters<DurationSequencer["shard"]>[0]);
    const expectedFast = [...fastest].sort((a, b) => weight(b) - weight(a) || (a < b ? -1 : a > b ? 1 : 0));
    expect(shard1.map((s) => relative(ROOT, s.moduleId))).toEqual([slowest]);
    expect(shard2.map((s) => relative(ROOT, s.moduleId))).toEqual(expectedFast);
  });

  it("sorts files slowest first by measured duration", async () => {
    const byDuration = [...table.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
    const slow = byDuration[0];
    const fast = byDuration[byDuration.length - 1];
    const mid = byDuration.find(([, ms]) => ms < (slow?.[1] ?? 0) && ms > (fast?.[1] ?? 0));
    expect(slow && mid && fast).toBeTruthy();
    const asc = [fast as [string, number], mid as [string, number], slow as [string, number]].map(([f]) => f);
    const sorted = await makeSequencer(1, 1).sort(
      asc.map(makeSpec) as unknown as Parameters<DurationSequencer["sort"]>[0],
    );
    expect(sorted.map((s) => relative(ROOT, s.moduleId))).toEqual([...asc].reverse());
  });

  it("gives every part the same answer whatever order the files arrive in", () => {
    expect(assignShards([...files].reverse(), weight, 3)).toEqual(assignShards(files, weight, 3));
  });

  it("keeps the slowest files apart and no part past the longest file plus its share", () => {
    const parts = assignShards(files, weight, 3);
    const slow = [...files].sort((a, b) => weight(b) - weight(a)).slice(0, 3);
    expect(new Set(slow.map((f) => parts.findIndex((p) => p.includes(f)))).size).toBe(3);
    const total = files.reduce((s, f) => s + weight(f), 0);
    const longest = Math.max(...files.map(weight));
    for (const p of parts) {
      const finish = Math.max(p.reduce((s, f) => s + weight(f), 0) / WORKERS, ...p.map(weight));
      expect(finish).toBeLessThanOrEqual(Math.max(longest, total / WORKERS / 3) * 1.25);
    }
  });

  it("reads the file lines vitest prints, colour codes and log prefixes included", () => {
    const log = [
      "2026-11-09T20:17:26.8Z #15 354.8  \u001b[32m✓\u001b[39m tools/demo-export.test.ts \u001b[2m(\u001b[22m\u001b[2m71 tests\u001b[22m\u001b[2m)\u001b[22m\u001b[33m 349672\u001b[2mms\u001b[22m\u001b[39m",
      " ✓ src/a.test.ts (3 tests | 1 skipped) 1249ms",
      " ✓ src/b.test.ts > a slow test 900ms",
    ].join("\n");
    expect([...parseDurations([log])]).toEqual([
      ["tools/demo-export.test.ts", 349700],
      ["src/a.test.ts", 1200],
    ]);
  });

  it("takes the median of a file's samples across logs, so one slow run cannot move its weight", () => {
    const line = (ms: number) => ` ✓ src/a.test.ts (3 tests) ${ms}ms`;
    expect([...parseDurations([line(1000), line(9000), line(1249)])]).toEqual([["src/a.test.ts", 1200]]);
  });
});

import { existsSync, readFileSync } from "node:fs";
import { relative } from "node:path";
import { fileURLToPath } from "node:url";
import { BaseSequencer, type TestSpecification } from "vitest/node";

// `--shard=i/N` by measured file time (tools/test-durations.gen.json). Same table and file list in every part, so the parts
// stay disjoint and whole; an unknown file weighs the median; a stale table costs balance, never a test.

const TABLE = fileURLToPath(new URL("./test-durations.gen.json", import.meta.url));

// What a worker spends on a file beyond its test time: loading modules and setting up the environment.
export const IMPORT_MS = 1250;
// The workers a CI shard actually runs: the configs cap workers at eight and at one below the core count, and the
// shard runners have eight cores, so seven. The assignment models a part's finish as its load over this many.
export const WORKERS = 7;

type DurationNode = number | { [segment: string]: DurationNode };

function flattenDurations(node: DurationNode, prefix: string, out: Map<string, number>, scale: number): void {
  if (typeof node === "number") {
    out.set(prefix, Math.round(node * scale));
    return;
  }
  for (const [k, v] of Object.entries(node)) flattenDurations(v, prefix ? `${prefix}/${k}` : k, out, scale);
}

export function readDurations(path = TABLE): Map<string, number> {
  // The public source snapshot does not carry the measured table; a missing table costs balance, never a test.
  if (!existsSync(path)) return new Map();
  const table = JSON.parse(readFileSync(path, "utf8")) as {
    s?: Record<string, DurationNode>;
    ms?: Record<string, DurationNode>;
  };
  const out = new Map<string, number>();
  if (table.s) flattenDurations(table.s, "", out, 1000);
  else if (table.ms) flattenDurations(table.ms, "", out, 1);
  return out;
}

export function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.floor(sorted.length / 2)] ?? 0;
}

// Longest first onto the part that would finish soonest: its load over its workers, or its longest file if longer.
export function assignShards(files: string[], weight: (file: string) => number, count: number): string[][] {
  const order = [...new Set(files)].sort((a, b) => weight(b) - weight(a) || (a < b ? -1 : a > b ? 1 : 0));
  const parts = Array.from({ length: count }, () => ({ load: 0, longest: 0, files: [] as string[] }));
  const finish = (p: (typeof parts)[number], extra: number) => Math.max((p.load + extra) / WORKERS, p.longest, extra);
  for (const file of order) {
    const w = weight(file);
    let best = 0;
    for (let i = 1; i < count; i++) {
      const a = parts[i];
      const b = parts[best];
      if (!a || !b) continue;
      const fa = finish(a, w);
      const fb = finish(b, w);
      if (fa < fb || (fa === fb && (a.load < b.load || (a.load === b.load && a.files.length < b.files.length)))) {
        best = i;
      }
    }
    const part = parts[best];
    if (!part) throw new Error(`no part ${best} of ${count}`);
    part.files.push(file);
    part.load += w;
    part.longest = Math.max(part.longest, w);
  }
  return parts.map((p) => p.files);
}

export default class DurationSequencer extends BaseSequencer {
  private readonly durations = readDurations();
  private readonly fallback = median([...this.durations.values()]);

  private key(spec: TestSpecification): string {
    return relative(this.ctx.config.root, spec.moduleId).split("\\").join("/");
  }

  private weight(key: string): number {
    return (this.durations.get(key) ?? this.fallback) + IMPORT_MS;
  }

  override shard(files: TestSpecification[]): Promise<TestSpecification[]> {
    const { index, count } = this.ctx.config.shard as { index: number; count: number };
    const byKey = new Map(files.map((f) => [this.key(f), f]));
    const mine = assignShards([...byKey.keys()], (k) => this.weight(k), count)[index - 1] ?? [];
    return Promise.resolve(mine.map((k) => byKey.get(k)).filter((f): f is TestSpecification => f !== undefined));
  }

  // Slowest first, so no long file starts last.
  override async sort(files: TestSpecification[]): Promise<TestSpecification[]> {
    const sorted = await super.sort(files);
    return sorted.sort((a, b) => this.weight(this.key(b)) - this.weight(this.key(a)));
  }
}

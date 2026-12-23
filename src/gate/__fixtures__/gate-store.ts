import type { GateStore } from "../lease.js";

/** The gate prefix in memory: write-once like the release bucket, listed ascending, with S3's time per key. */
export class MemoryGateStore implements GateStore {
  readonly objects = new Map<string, { bytes: Uint8Array; modified_ms: number }>();
  /** Runs before each put lands: a test interleaves another caller here. */
  beforePut: ((key: string) => Promise<void>) | null = null;
  constructor(readonly clock: () => number) {}

  list(prefix: string, max: number) {
    return Promise.resolve(
      [...this.objects.entries()]
        .filter(([k]) => k.startsWith(prefix))
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .slice(0, max)
        .map(([key, o]) => ({ key, modified_ms: o.modified_ms })),
    );
  }
  get(key: string) {
    return Promise.resolve(this.objects.get(key)?.bytes ?? null);
  }
  async putIfAbsent(key: string, bytes: Uint8Array) {
    const hook = this.beforePut;
    if (hook !== null) await hook(key);
    if (this.objects.has(key)) return "exists" as const;
    this.objects.set(key, { bytes, modified_ms: this.clock() });
    return "put" as const;
  }
  keys(prefix: string): string[] {
    return [...this.objects.keys()].filter((k) => k.startsWith(prefix)).sort();
  }
  json(key: string): unknown {
    const o = this.objects.get(key);
    return o === undefined ? undefined : JSON.parse(new TextDecoder().decode(o.bytes));
  }
}

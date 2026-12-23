// The run's memory, as RunTelemetry carries it (.1 capture points). The scanner's permission flags grant that one file
// (`--allow-fs-read=/sys/fs/cgroup/memory.max`); any failed read, a denied one included, gives null, never a guess.

import { readFileSync } from "node:fs";
import { PerformanceObserver } from "node:perf_hooks";
import { getHeapStatistics } from "node:v8";

export const MEMORY_SAMPLE_MS = 250;

// The cgroup v2 memory limit of this container. The one path the scanner's permission flags add.
export const CGROUP_MEMORY_MAX = "/sys/fs/cgroup/memory.max";

const MiB = 1024 * 1024;

// A plain decimal count of bytes, as the kernel writes it, with one optional newline. `max` means no limit.
const CGROUP_BYTES = /^[0-9]{1,19}\n?$/;

// The limit in whole MiB, rounded down (the part above the last whole MiB is not usable). Null for `max`, for zero, and
// for anything that is not a plain count: a value we cannot read is unknown, never a number we made up.
export function parseCgroupMemoryMax(text: string): number | null {
  if (!CGROUP_BYTES.test(text)) return null;
  const bytes = Number(text.trim());
  if (!Number.isSafeInteger(bytes) || bytes <= 0) return null;
  const mb = Math.floor(bytes / MiB);
  return mb > 0 ? mb : null;
}

// Read the container limit once. `read` is the file reader; tests pass their own.
export function readContainerLimitMb(read: (path: string) => string = (p) => readFileSync(p, "utf8")): number | null {
  try {
    return parseCgroupMemoryMax(read(CGROUP_MEMORY_MAX));
  } catch {
    // No file (not Linux, cgroup v1), no permission (the flag missing), or anything else: unknown.
    return null;
  }
}

// The V8 heap ceiling this process was started with (`--max-old-space-size`), in whole MiB.
export function heapLimitMb(): number {
  return Math.floor(getHeapStatistics().heap_size_limit / MiB);
}

export interface MemoryReading {
  heap_bytes: number;
  rss_bytes: number;
}

export type MemoryReader = () => MemoryReading;

const processMemory: MemoryReader = () => {
  const m = process.memoryUsage();
  return { heap_bytes: m.heapUsed, rss_bytes: m.rss };
};

export interface Peaks {
  heap_peak_mb: number;
  rss_peak_mb: number;
}

export interface SamplerTimers {
  setInterval(fn: () => void, ms: number): { unref?(): unknown };
  clearInterval(handle: { unref?(): unknown }): void;
}

const realTimers: SamplerTimers = {
  setInterval: (fn, ms) => setInterval(fn, ms),
  clearInterval: (h) => clearInterval(h as ReturnType<typeof setInterval>),
};

// Calls `onGc` after each garbage collection until disconnected.
export type GcObserve = (onGc: () => void) => { disconnect(): void };

const gcObserver: GcObserve = (onGc) => {
  const observer = new PerformanceObserver(() => onGc());
  observer.observe({ entryTypes: ["gc"] });
  return { disconnect: () => observer.disconnect() };
};

export interface SamplerOptions {
  read?: MemoryReader;
  timers?: SamplerTimers;
  // The GC hook; null for none.
  observeGc?: GcObserve | null;
  everyMs?: number;
}

function guard(f: () => void): void {
  try {
    f();
  } catch {
    // A sample, a timer or an observer that fails costs that one thing, never the run.
  }
}

function toMb(bytes: number): number {
  return Math.round(bytes / MiB);
}

// A reading the sampler keeps: finite, non-negative bytes. Anything else is dropped.
function usable(r: unknown): r is MemoryReading {
  if (typeof r !== "object" || r === null) return false;
  const { heap_bytes, rss_bytes } = r as Partial<MemoryReading>;
  return (
    typeof heap_bytes === "number" &&
    typeof rss_bytes === "number" &&
    Number.isFinite(heap_bytes) &&
    Number.isFinite(rss_bytes) &&
    heap_bytes >= 0 &&
    rss_bytes >= 0
  );
}

export class MemorySampler {
  private readonly read: MemoryReader;
  private readonly timers: SamplerTimers;
  private readonly observeGc: GcObserve | null;
  private readonly everyMs: number;
  private handle: { unref?(): unknown } | null = null;
  private observer: { disconnect(): void } | null = null;
  private state: "new" | "running" | "stopped" = "new";
  private run: Peaks = { heap_peak_mb: 0, rss_peak_mb: 0 };
  private win: Peaks = { heap_peak_mb: 0, rss_peak_mb: 0 };
  private last: Peaks | null = null;

  constructor(opts: SamplerOptions = {}) {
    this.read = opts.read ?? processMemory;
    this.timers = opts.timers ?? realTimers;
    this.observeGc = opts.observeGc === undefined ? gcObserver : opts.observeGc;
    this.everyMs = opts.everyMs ?? MEMORY_SAMPLE_MS;
  }

  // Take the first sample and arm the interval and the GC hook. Once only.
  start(): void {
    if (this.state !== "new") return;
    this.state = "running";
    this.sample();
    guard(() => {
      const h = this.timers.setInterval(() => this.sample(), this.everyMs);
      this.handle = h;
      // The sampler never keeps the process alive.
      h.unref?.();
    });
    const observe = this.observeGc;
    if (observe !== null) {
      guard(() => {
        this.observer = observe(() => this.sample());
      });
    }
  }

  // One reading, folded into the run's and the window's peaks. Nothing after stop.
  sample(): void {
    if (this.state !== "running") return;
    guard(() => {
      const r = this.read();
      if (!usable(r)) return;
      const now: Peaks = { heap_peak_mb: toMb(r.heap_bytes), rss_peak_mb: toMb(r.rss_bytes) };
      this.last = now;
      this.run = max(this.run, now);
      this.win = max(this.win, now);
    });
  }

  // Close the current window: take a closing sample and return the window's peaks.
  window(): Peaks {
    this.sample();
    const out = { ...this.win };
    this.win = this.last === null ? { heap_peak_mb: 0, rss_peak_mb: 0 } : { ...this.last };
    return out;
  }

  // The run's peaks so far.
  peaks(): Peaks {
    return { ...this.run };
  }

  // A closing sample, then disarm. Idempotent; nothing samples after it.
  stop(): void {
    if (this.state === "stopped") return;
    if (this.state === "running") this.sample();
    this.state = "stopped";
    const h = this.handle;
    this.handle = null;
    if (h !== null) guard(() => this.timers.clearInterval(h));
    const o = this.observer;
    this.observer = null;
    if (o !== null) guard(() => o.disconnect());
  }
}

function max(a: Peaks, b: Peaks): Peaks {
  return {
    heap_peak_mb: Math.max(a.heap_peak_mb, b.heap_peak_mb),
    rss_peak_mb: Math.max(a.rss_peak_mb, b.rss_peak_mb),
  };
}

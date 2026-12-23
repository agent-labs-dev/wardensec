import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { parseAllDocuments } from "yaml";
import { chartValues, readChart, renderChart } from "../chart/render.js";
import {
  CGROUP_MEMORY_MAX,
  heapLimitMb,
  MEMORY_SAMPLE_MS,
  type MemoryReading,
  MemorySampler,
  parseCgroupMemoryMax,
  readContainerLimitMb,
  type SamplerTimers,
} from "./memory.js";

// The memory sampler and the container limit (.1 capture points): a 250 ms process.memoryUsage sampler plus a GC
// observer, started in boot and stopped in exit; the cgroup limit read once from /sys/fs/cgroup/memory.max, null when
// the read fails. The scanner's permission flags grant that one file.

const MiB = 1024 * 1024;

// Timers the test drives by hand: one interval at most, fired with tick().
function manualTimers() {
  let fn: (() => void) | null = null;
  let every = 0;
  let cleared = 0;
  let unrefed = 0;
  const timers: SamplerTimers = {
    setInterval(f, ms) {
      fn = f;
      every = ms;
      return {
        unref() {
          unrefed += 1;
        },
      };
    },
    clearInterval() {
      fn = null;
      cleared += 1;
    },
  };
  return {
    timers,
    tick: () => fn?.(),
    get armed() {
      return fn !== null;
    },
    get every() {
      return every;
    },
    get cleared() {
      return cleared;
    },
    get unrefed() {
      return unrefed;
    },
  };
}

// A reader that returns the queued readings in order and repeats the last one.
function reader(readings: Array<[heapMb: number, rssMb: number]>) {
  let i = 0;
  const calls = { n: 0 };
  const read = (): MemoryReading => {
    calls.n += 1;
    const [heap, rss] = readings[Math.min(i, readings.length - 1)] ?? [0, 0];
    i += 1;
    return { heap_bytes: heap * MiB, rss_bytes: rss * MiB };
  };
  return { read, calls };
}

function gcHook() {
  let onGc: (() => void) | null = null;
  let disconnected = 0;
  return {
    observe(f: () => void) {
      onGc = f;
      return {
        disconnect() {
          disconnected += 1;
          onGc = null;
        },
      };
    },
    fire: () => onGc?.(),
    get disconnected() {
      return disconnected;
    },
  };
}

describe("the container limit", () => {
  it("reads memory.max as bytes and gives whole MiB", () => {
    expect(parseCgroupMemoryMax("2684354560\n")).toBe(2560);
    expect(parseCgroupMemoryMax("536870912")).toBe(512);
    // A limit that is not a whole MiB rounds down: the pod cannot use the part above it.
    expect(parseCgroupMemoryMax(String(512 * MiB + MiB - 1))).toBe(512);
  });

  it("reads `max` (no limit) as null", () => {
    expect(parseCgroupMemoryMax("max\n")).toBeNull();
  });

  it("refuses anything that is not a plain count as null, never a guess", () => {
    for (const bad of ["", "\n", "-1", "1e9", "12 MB", "0x10", " 1024", "1024\n\n", "１０２４", "9".repeat(40), "0"]) {
      expect(parseCgroupMemoryMax(bad), JSON.stringify(bad)).toBeNull();
    }
  });

  it("reads the cgroup v2 file once, at its fixed path", () => {
    const read = vi.fn((_path: string) => "1073741824\n");
    expect(readContainerLimitMb(read)).toBe(1024);
    expect(read).toHaveBeenCalledTimes(1);
    expect(read).toHaveBeenCalledWith(CGROUP_MEMORY_MAX);
    expect(CGROUP_MEMORY_MAX).toBe("/sys/fs/cgroup/memory.max");
  });

  it("gives null when the read fails: no file, no permission, anything", () => {
    const denied = Object.assign(new Error("Access to this API has been restricted"), { code: "ERR_ACCESS_DENIED" });
    const missing = Object.assign(new Error("no such file"), { code: "ENOENT" });
    for (const e of [denied, missing, new TypeError("odd"), "a string"]) {
      expect(
        readContainerLimitMb(() => {
          throw e;
        }),
      ).toBeNull();
    }
  });

  it("reads the real file on this host without throwing", () => {
    const limit = readContainerLimitMb();
    expect(limit === null || (Number.isInteger(limit) && limit > 0)).toBe(true);
  });
});

describe("the heap limit", () => {
  it("is the runtime's own ceiling in whole MiB", () => {
    const limit = heapLimitMb();
    expect(Number.isInteger(limit)).toBe(true);
    expect(limit).toBeGreaterThan(0);
  });
});

describe("the sampler", () => {
  it("samples every 250 ms on an unref'd interval from start to stop", () => {
    const t = manualTimers();
    const r = reader([[10, 100]]);
    const s = new MemorySampler({ read: r.read, timers: t.timers, observeGc: null });
    expect(t.armed).toBe(false);
    s.start();
    expect(t.armed).toBe(true);
    expect(t.every).toBe(MEMORY_SAMPLE_MS);
    expect(MEMORY_SAMPLE_MS).toBe(250);
    // The interval never keeps the process alive.
    expect(t.unrefed).toBe(1);
    const atStart = r.calls.n;
    t.tick();
    t.tick();
    expect(r.calls.n).toBe(atStart + 2);
    s.stop();
    expect(t.armed).toBe(false);
    expect(t.cleared).toBe(1);
  });

  it("keeps the run-wide peaks of heap and resident set separately", () => {
    const t = manualTimers();
    const r = reader([
      [10, 300],
      [50, 120],
      [20, 140],
    ]);
    const s = new MemorySampler({ read: r.read, timers: t.timers, observeGc: null });
    s.start();
    t.tick();
    t.tick();
    s.stop();
    expect(s.peaks()).toEqual({ heap_peak_mb: 50, rss_peak_mb: 300 });
  });

  it("gives each window its own peaks and starts the next window from the closing sample", () => {
    const t = manualTimers();
    const r = reader([
      [10, 100], // start
      [80, 200], // tick inside window 1
      [30, 150], // closing sample of window 1
      [40, 160], // tick inside window 2
      [35, 155], // closing sample of window 2
    ]);
    const s = new MemorySampler({ read: r.read, timers: t.timers, observeGc: null });
    s.start();
    t.tick();
    expect(s.window()).toEqual({ heap_peak_mb: 80, rss_peak_mb: 200 });
    t.tick();
    // Window 2 starts from window 1's closing sample (30, 150), so its peak is at least that.
    expect(s.window()).toEqual({ heap_peak_mb: 40, rss_peak_mb: 160 });
    expect(s.peaks()).toEqual({ heap_peak_mb: 80, rss_peak_mb: 200 });
    s.stop();
  });

  it("samples on every garbage collection, and disconnects the observer at stop", () => {
    const t = manualTimers();
    const gc = gcHook();
    const r = reader([
      [10, 100],
      [90, 400],
    ]);
    const s = new MemorySampler({ read: r.read, timers: t.timers, observeGc: gc.observe });
    s.start();
    gc.fire();
    expect(s.peaks()).toEqual({ heap_peak_mb: 90, rss_peak_mb: 400 });
    s.stop();
    expect(gc.disconnected).toBe(1);
    gc.fire();
    expect(r.calls.n).toBe(3); // start, gc, stop
  });

  it("stop is idempotent, and nothing samples after it", () => {
    const t = manualTimers();
    const r = reader([[10, 100]]);
    const s = new MemorySampler({ read: r.read, timers: t.timers, observeGc: null });
    s.start();
    s.stop();
    const n = r.calls.n;
    s.stop();
    t.tick();
    s.sample();
    expect(r.calls.n).toBe(n);
    expect(t.cleared).toBe(1);
  });

  it("start is idempotent: one interval, one observer", () => {
    const t = manualTimers();
    const gc = gcHook();
    let observers = 0;
    const s = new MemorySampler({
      read: reader([[1, 1]]).read,
      timers: t.timers,
      observeGc: (f) => {
        observers += 1;
        return gc.observe(f);
      },
    });
    s.start();
    s.start();
    expect(observers).toBe(1);
    expect(t.unrefed).toBe(1);
    s.stop();
  });

  it("a reader that throws costs one sample, never the run", () => {
    const t = manualTimers();
    let n = 0;
    const s = new MemorySampler({
      read: () => {
        n += 1;
        if (n === 2) throw new Error("boom");
        return { heap_bytes: 5 * MiB, rss_bytes: 6 * MiB };
      },
      timers: t.timers,
      observeGc: () => {
        throw new Error("no observer here");
      },
    });
    expect(() => s.start()).not.toThrow();
    expect(() => t.tick()).not.toThrow();
    expect(() => s.window()).not.toThrow();
    s.stop();
    expect(s.peaks()).toEqual({ heap_peak_mb: 5, rss_peak_mb: 6 });
  });

  it("refuses readings that are not finite non-negative numbers", () => {
    const t = manualTimers();
    const bad: MemoryReading[] = [
      { heap_bytes: Number.NaN, rss_bytes: 1 },
      { heap_bytes: -5 * MiB, rss_bytes: Number.POSITIVE_INFINITY },
      { heap_bytes: 7 * MiB, rss_bytes: 8 * MiB },
    ];
    let i = 0;
    const s = new MemorySampler({
      read: () => bad[Math.min(i++, bad.length - 1)] as MemoryReading,
      timers: t.timers,
      observeGc: null,
    });
    s.start();
    t.tick();
    t.tick();
    s.stop();
    expect(s.peaks()).toEqual({ heap_peak_mb: 7, rss_peak_mb: 8 });
  });

  it("before any sample, peaks are zero, never undefined", () => {
    const s = new MemorySampler({ read: reader([[1, 1]]).read, timers: manualTimers().timers, observeGc: null });
    expect(s.peaks()).toEqual({ heap_peak_mb: 0, rss_peak_mb: 0 });
    expect(s.window()).toEqual({ heap_peak_mb: 0, rss_peak_mb: 0 });
  });

  it("the default sampler reads this process and stops cleanly", () => {
    const s = new MemorySampler();
    s.start();
    const w = s.window();
    s.stop();
    expect(w.heap_peak_mb).toBeGreaterThan(0);
    expect(w.rss_peak_mb).toBeGreaterThanOrEqual(w.heap_peak_mb);
  });
});

// The chart change: the chart's scanner CronJob carries the flag, read here from the chart's reference render.
describe("the scanner's permission flags", () => {
  const FLAG = `--allow-fs-read=${CGROUP_MEMORY_MAX}`;
  type Doc = {
    kind?: string;
    metadata?: { name?: string };
    spec?: {
      jobTemplate?: { spec?: { template?: { spec?: { containers?: { args?: string[] }[] } } } };
      template?: { spec?: { containers?: { args?: string[] }[] } };
    };
  };
  const argsOf = (d: Doc): string[] =>
    (d.kind === "CronJob" ? d.spec?.jobTemplate?.spec?.template?.spec : d.spec?.template?.spec)?.containers?.[0]
      ?.args ?? [];

  // the deploy template and its overlay are deleted; the chart's reference render is the one source.
  const sources: readonly (readonly [string, () => string])[] = [
    [
      "the chart's reference render",
      () => {
        const chart = readChart(fileURLToPath(new URL("../../charts/wardensec", import.meta.url)));
        return [...renderChart(chart, chartValues(chart)).files.values()].join("\n---\n");
      },
    ],
  ];
  for (const [file, read] of sources) {
    // folded the log profile into the one CronJob's due list: its pod is the one that reads the limit.
    it(`${file}: the one CronJob reads the cgroup limit, nothing else gains a read`, {
      timeout: 30_000,
    }, () => {
      const docs = parseAllDocuments(read())
        .map((d) => d.toJS() as Doc | null)
        .filter((d): d is Doc => d !== null);
      const withFlag = docs.filter((d) => argsOf(d).includes(FLAG)).map((d) => `${d.kind}/${d.metadata?.name}`);
      expect(withFlag.sort()).toEqual(["CronJob/wardensec"]);
      for (const d of docs) {
        const args = argsOf(d);
        // The flag sits with the other permission flags, before the entry point, and grants one file only.
        if (args.includes(FLAG)) {
          expect(args.indexOf(FLAG)).toBeLessThan(args.indexOf("/app/dist/main.js"));
          expect(args.indexOf("--permission")).toBeLessThan(args.indexOf(FLAG));
        }
        expect(args.filter((a) => a.startsWith("--allow-fs-read=/sys"))).toEqual(args.includes(FLAG) ? [FLAG] : []);
      }
    });
  }
});

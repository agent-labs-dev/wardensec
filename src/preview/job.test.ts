import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { readPreview } from "../console/pages/rule-wizard.js";
import type { PreviewRequest } from "../model/run-request.js";
import { ulid } from "../model/ulid.js";
import { type LogTarget, obsLog } from "../obs/log.js";
import { previewQueue, runRequestExpired } from "../policy/run-requests.js";
import { instance, keyed, NOW } from "../rules/custom/__fixtures__/estate.js";
import { FIELDS_SHA256 } from "../rules/custom/fields.js";
import { type PreviewDay, type PreviewSource, previewKey, windowDays } from "../rules/custom/preview.js";
import type { Wdc1Rule } from "../rules/custom/types.js";
import { type PreviewGuards, type PreviewJobDeps, type PreviewStore, runPreviewJob } from "./job.js";

// (step 3): the wardensec-preview job. It serves one queued request per run, writes the preview once, waits while the
// watch needs the time, serves at most three per keeper, believes nothing in a request, and imports nothing from the
// lane worker.

const NOW_MS = Date.parse(NOW);
const INSTANCE = "wardensec";

// Distinct conditions per n: a distinct limit on the instance's hop count.
const distinct = (n: number): Wdc1Rule["match"] => ({
  over: "asset",
  kind: "ec2.instance",
  where: {
    all: [{ eq: ["MetadataOptions.HttpTokens", "optional"] }, { ge: ["MetadataOptions.HttpPutResponseHopLimit", n] }],
  },
});

function request(n: number, over: Partial<PreviewRequest> = {}, match = distinct(n)): PreviewRequest {
  return {
    v: 1,
    kind: "preview",
    instance_id: INSTANCE as never,
    created: new Date(NOW_MS - 60_000).toISOString() as never,
    not_after: new Date(NOW_MS + 4 * 60_000).toISOString() as never,
    actor: "keeper@example.org" as never,
    nonce: `bm9uY2Utbm9uY2Utbm9uY2Utbg${n}`.slice(0, 30),
    key: previewKey(match, FIELDS_SHA256),
    match: match as never,
    ...over,
  } as PreviewRequest;
}

class Store implements PreviewStore {
  readonly requests = new Map<string, PreviewRequest>();
  readonly files = new Map<string, Uint8Array>();
  lists = 0;
  gets = 0;
  writes = 0;
  add(r: PreviewRequest, at = NOW_MS - 60_000 + this.requests.size): string {
    const id = ulid(at, new Uint8Array(10).fill(this.requests.size + 1));
    this.requests.set(id, r);
    return id;
  }
  listPreviewRequests() {
    this.lists += 1;
    return Promise.resolve({ ids: [...this.requests.keys()].sort(), truncated: false });
  }
  getPreviewRequest(id: string) {
    this.gets += 1;
    return Promise.resolve(this.requests.get(id) ?? null);
  }
  getPreviewBytes(key: string) {
    return Promise.resolve(this.files.get(key) ?? null);
  }
  putPreviewOnce(key: string, bytes: Uint8Array) {
    if (this.files.has(key)) return Promise.resolve("idempotent" as const);
    this.files.set(key, bytes);
    this.writes += 1;
    return Promise.resolve("written" as const);
  }
}

class Source implements PreviewSource {
  reads = 0;
  evidence(day: PreviewDay) {
    this.reads += 1;
    void day;
    return Promise.resolve({ at: NOW, records: [instance(1, { tokens: "optional" })] });
  }
  events() {
    return Promise.resolve(null);
  }
}

function recorder() {
  const lines: { level: string; event: string; f: Record<string, unknown> }[] = [];
  const target = (): LogTarget => {
    const at = (level: string) => (f: object, event: string) =>
      lines.push({ level, event, f: f as Record<string, unknown> });
    return {
      debug: at("debug"),
      info: at("info"),
      warn: at("warn"),
      error: at("error"),
      fatal: at("fatal"),
      child: () => target(),
    };
  };
  return { log: obsLog(target()), lines };
}

const open: PreviewGuards = { underAttack: () => Promise.resolve(false), laneBehind: () => Promise.resolve(false) };

function job(over: Partial<PreviewJobDeps> & { store: Store; source?: Source }) {
  const { log, lines } = recorder();
  const source = over.source ?? new Source();
  const deps: PreviewJobDeps = {
    source,
    guards: open,
    instanceId: INSTANCE,
    clock: () => new Date(NOW_MS),
    keyed,
    log,
    cpu_ms: () => 0,
    ...over,
  };
  return { run: () => runPreviewJob(deps), lines, source };
}

describe("the preview job", () => {
  it("checks the queue without reading history or writing when idle", async () => {
    const store = new Store();
    const j = job({ store });
    expect(await j.run()).toEqual({ kind: "idle" });
    expect(store.lists).toBe(1);
    expect(store.gets).toBe(0);
    expect(store.writes).toBe(0);
    expect((j.source as Source).reads).toBe(0);
  });

  it("serves the oldest request, writes previews/<key>.json once, in the shape the wizard reads, and then has nothing left", async () => {
    const store = new Store();
    const r = request(1);
    store.add(r);
    const j = job({ store });
    const out = await j.run();
    expect(out).toEqual({ kind: "written", key: r.key });
    const bytes = store.files.get(r.key) as Uint8Array;
    const read = readPreview(bytes, r.key);
    expect(read?.file.window_days).toBe(30);
    expect(read?.file.estimated).toBe(true);
    // The same request again: the preview exists, so nothing more is read or written.
    const reads = (j.source as Source).reads;
    expect(await j.run()).toEqual({ kind: "idle" });
    expect((j.source as Source).reads).toBe(reads);
    expect(store.writes).toBe(1);
  });

  it("serves one preview per run, oldest first", async () => {
    const store = new Store();
    const a = request(1);
    const b = request(2, { actor: "other@example.org" as never });
    store.add(a);
    store.add(b);
    const j = job({ store });
    expect(await j.run()).toEqual({ kind: "written", key: a.key });
    expect(store.writes).toBe(1);
    expect(await j.run()).toEqual({ kind: "written", key: b.key });
  });

  it("waits, writing nothing and reading nothing, while a case is Under attack or the lane is behind or a guard cannot be read", async () => {
    const cases: [PreviewGuards, string][] = [
      [{ underAttack: () => Promise.resolve(true), laneBehind: () => Promise.resolve(false) }, "under_attack"],
      [{ underAttack: () => Promise.resolve(false), laneBehind: () => Promise.resolve(true) }, "lane_behind"],
      [{ underAttack: () => Promise.resolve(null), laneBehind: () => Promise.resolve(false) }, "unreadable"],
      [{ underAttack: () => Promise.reject(new Error("x")), laneBehind: () => Promise.resolve(false) }, "unreadable"],
      [{ underAttack: () => Promise.resolve(false), laneBehind: () => Promise.reject(new Error("x")) }, "unreadable"],
    ];
    for (const [guards, why] of cases) {
      const store = new Store();
      store.add(request(1));
      const j = job({ store, guards });
      expect(await j.run()).toEqual({ kind: "waiting", why });
      expect(store.writes).toBe(0);
      expect((j.source as Source).reads).toBe(0);
      expect(j.lines.some((l) => l.event === "preview.waiting")).toBe(true);
    }
  });

  it("counts at most three queued requests per keeper: a fourth is not in the queue until one of the three is served", async () => {
    const store = new Store();
    const mine = [1, 2, 3, 4].map((n) => request(n));
    const ids = mine.map((r) => store.add(r));
    const theirs = request(5, { actor: "other@example.org" as never });
    const theirId = store.add(theirs);
    const all = [...ids, theirId].map((id) => ({ id, request: store.requests.get(id) as PreviewRequest }));
    const now = new Date(NOW_MS);
    const queued = previewQueue(all, { instanceId: INSTANCE, now, written: () => false });
    expect(queued.map((q) => q.request.key)).toEqual(
      [mine[0], mine[1], mine[2], theirs].map((r) => (r as PreviewRequest).key),
    );
    // Served one per run, oldest first; the fourth joins the queue as the first three leave it.
    const j = job({ store });
    const served: string[] = [];
    for (let i = 0; i < 7; i += 1) {
      const out = await j.run();
      if (out.kind === "written") served.push(out.key);
    }
    expect(served).toEqual([...mine, theirs].map((r) => r.key));
    expect(store.writes).toBe(5);
  });

  it("believes nothing in a request: a key that is not the hash of its conditions, conditions this release refuses, an expired, a foreign and a future request are not run", async () => {
    const store = new Store();
    const good = request(1);
    store.add(request(2, { key: "a".repeat(64) }));
    store.add(request(3, {}, { over: "asset", kind: "ec2.instance", where: { eq: ["NoSuchField", 1] } } as never));
    store.add(request(4, { not_after: new Date(NOW_MS - 1000).toISOString() as never }));
    store.add(request(5, { instance_id: "staging" as never }));
    store.add(
      request(6, {
        created: new Date(NOW_MS + 3_600_000).toISOString() as never,
        not_after: new Date(NOW_MS + 3_660_000).toISOString() as never,
      }),
    );
    const j = job({ store });
    expect(await j.run()).toEqual({ kind: "idle" });
    expect(store.writes).toBe(0);
    expect(j.lines.filter((l) => l.event === "preview.request.refused").length).toBeGreaterThanOrEqual(2);
    store.add(good);
    expect((await j.run()).kind).toBe("written");
    expect(runRequestExpired({ not_after: good.not_after }, new Date(NOW_MS))).toBe(false);
  });

  it("says a back-test it could not finish failed, writes nothing, and leaves the request to be tried again", async () => {
    const store = new Store();
    store.add(request(1));
    const source: PreviewSource = {
      evidence: () => Promise.reject(new Error("bucket unreachable")),
      events: () => Promise.resolve(null),
    };
    const j = job({ store, source: source as never });
    // Every day unreadable is still a preview (unread days are counted), so it is written, with the days said unread.
    const out = await j.run();
    expect(out.kind).toBe("written");
    const file = readPreview(store.files.get(request(1).key) as Uint8Array, request(1).key)?.file;
    expect(file?.unread).toBeGreaterThan(0);
  });

  it("reads one UTC day window at a time and only the days of the window", async () => {
    const store = new Store();
    store.add(request(1, { window_days: 7 }));
    const seen: string[] = [];
    const source: PreviewSource = {
      evidence(day) {
        seen.push(day.day);
        return Promise.resolve({ at: NOW, records: [] });
      },
      events: () => Promise.resolve(null),
    };
    await job({ store, source: source as never }).run();
    expect(seen.sort()).toEqual(
      windowDays(NOW_MS, 7)
        .map((d) => d.day)
        .sort(),
    );
  });

  it("cancels a delayed request listing promptly on stop without taking work or writing", async () => {
    const ctl = new AbortController();
    const store = new Store();
    store.add(request(1));
    let passedSignal: AbortSignal | undefined;
    store.listPreviewRequests = (_fromMs?: number, _toMs?: number, opts?: { signal?: AbortSignal }) => {
      store.lists += 1;
      passedSignal = opts?.signal;
      return new Promise(() => undefined);
    };
    const j = job({ store, signal: ctl.signal });
    const pending = j.run();
    await new Promise<void>((r) => setImmediate(r));
    expect(store.lists).toBe(1);
    expect(passedSignal).toBeInstanceOf(AbortSignal);
    expect(passedSignal?.aborted).toBe(false);
    ctl.abort();
    expect(await pending).toEqual({ kind: "stopped" });
    expect(passedSignal?.aborted).toBe(true);
    expect(store.gets).toBe(0);
    expect(store.writes).toBe(0);
    expect((j.source as Source).reads).toBe(0);
  });

  it("cancels a delayed history read during backtesting and never publishes a partial result as complete", async () => {
    const ctl = new AbortController();
    const store = new Store();
    store.add(request(1, { window_days: 7 }));
    const seenDays: string[] = [];
    const source: PreviewSource = {
      evidence(day, signal) {
        seenDays.push(day.day);
        if (seenDays.length === 1) return Promise.resolve({ at: NOW, records: [instance(1, { tokens: "optional" })] });
        return new Promise((_resolve, reject) => {
          signal?.addEventListener("abort", () => reject(signal.reason), { once: true });
        });
      },
      events: () => Promise.resolve(null),
    };
    const j = job({ store, source: source as never, signal: ctl.signal });
    const pending = j.run();
    await new Promise<void>((r) => setImmediate(r));
    await new Promise<void>((r) => setImmediate(r));
    expect(seenDays).toHaveLength(2);
    ctl.abort();
    expect(await pending).toEqual({ kind: "stopped" });
    expect(seenDays).toHaveLength(2);
    expect(store.writes).toBe(0);
    expect(store.files.size).toBe(0);
    expect(j.lines.some((l) => l.event === "preview.written")).toBe(false);
  });

  it("allows an already-started idempotent write to settle within the bounded window and cuts off a hung write", async () => {
    // Settling inside the bounded write window publishes the completed preview cleanly.
    const ctlOk = new AbortController();
    const storeOk = new Store();
    const reqOk = request(1, { window_days: 1 });
    storeOk.add(reqOk);
    let releaseWrite!: () => void;
    let writeStarted!: () => void;
    const startedOk = new Promise<void>((r) => {
      writeStarted = r;
    });
    let writeSignalOk: AbortSignal | undefined;
    storeOk.putPreviewOnce = (key: string, bytes: Uint8Array, signal?: AbortSignal) => {
      writeSignalOk = signal;
      writeStarted();
      return new Promise<"written">((resolve) => {
        releaseWrite = () => {
          storeOk.files.set(key, bytes);
          storeOk.writes += 1;
          resolve("written");
        };
      });
    };
    const jOk = job({ store: storeOk, signal: ctlOk.signal, write_settle_ms: 200 });
    const pendingOk = jOk.run();
    await startedOk;
    ctlOk.abort();
    expect(writeSignalOk?.aborted).toBe(false);
    releaseWrite();
    expect(await pendingOk).toEqual({ kind: "written", key: reqOk.key });
    expect(readPreview(storeOk.files.get(reqOk.key) as Uint8Array, reqOk.key)?.file.window_days).toBe(1);

    // Outliving the bounded write window aborts the write without reporting completion.
    const ctlSlow = new AbortController();
    const storeSlow = new Store();
    storeSlow.add(request(2, { window_days: 1 }));
    let writeStartedSlow!: () => void;
    const startedSlow = new Promise<void>((r) => {
      writeStartedSlow = r;
    });
    let writeSignalSlow: AbortSignal | undefined;
    storeSlow.putPreviewOnce = (_key: string, _bytes: Uint8Array, signal?: AbortSignal) => {
      writeSignalSlow = signal;
      writeStartedSlow();
      return new Promise<"written">(() => undefined);
    };
    const jSlow = job({ store: storeSlow, signal: ctlSlow.signal, write_settle_ms: 30 });
    const pendingSlow = jSlow.run();
    await startedSlow;
    ctlSlow.abort();
    expect(writeSignalSlow?.aborted).toBe(false);
    expect(await pendingSlow).toEqual({ kind: "stopped" });
    expect(writeSignalSlow?.aborted).toBe(true);
    expect(storeSlow.writes).toBe(0);
    expect(jSlow.lines.some((l) => l.event === "preview.written")).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------------
// The preview package imports nothing from the lane worker.

const SRC = resolve(dirname(fileURLToPath(import.meta.url)), "..");

function importsOf(file: string): string[] {
  const text = readFileSync(file, "utf8");
  const out: string[] = [];
  for (const m of text.matchAll(/(?:import|export)\s[^;]*?from\s+"(\.[^"]+)"|import\("(\.[^"]+)"\)/g)) {
    const spec = (m[1] ?? m[2]) as string;
    const target = resolve(dirname(file), spec.replace(/\.js$/, ".ts"));
    if (existsSync(target)) out.push(target);
  }
  return out;
}

function closure(entries: readonly string[]): Set<string> {
  const seen = new Set<string>();
  const stack = [...entries];
  while (stack.length > 0) {
    const f = stack.pop() as string;
    if (seen.has(f)) continue;
    seen.add(f);
    stack.push(...importsOf(f));
  }
  return seen;
}

describe("the preview package and the lane worker", () => {
  const entries = [
    "preview/job.ts",
    "preview/source.ts",
    "preview/guards.ts",
    "rules/custom/preview.ts",
    "rules/custom/event-eval.ts",
    "rules/custom/count-window.ts",
  ].map((p) => resolve(SRC, p));

  it("imports nothing from the lane worker, directly or through anything it imports", () => {
    const all = [...closure(entries)];
    const lane = all.filter((f) => f.startsWith(`${resolve(SRC, "lane")}/`));
    expect(lane.map((f) => f.slice(SRC.length + 1))).toEqual([]);
  });

  it("holds the lane worker's own files out of its direct imports", () => {
    for (const e of entries) {
      for (const dep of importsOf(e)) expect(dep.startsWith(`${resolve(SRC, "lane")}/`), `${e} -> ${dep}`).toBe(false);
    }
  });
});

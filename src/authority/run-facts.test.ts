import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { RunLedgerRecord } from "../model/ledger.js";
import { chainHash, GENESIS_CHAIN_HASH as MODEL_GENESIS } from "../model/manifest.js";
import type { RunId, Sha256Hex } from "../model/primitives.js";
import { foldInputOf, notaryRunLedger } from "../notary/store.js";
import { ulid } from "../run/lifecycle.js";
import { ledgerFor } from "../state/__fixtures__/fakes.js";
import { FLOORS } from "./kernel/classes.js";
import {
  chainedRunOf,
  chainHashOf,
  GENESIS_CHAIN_HASH,
  RUN_FACTS_PAGE_SIZE,
  type RunLedgerPort,
  readRunFacts,
  readRunFactsOrNone,
  runStreamPrefix,
  ulidMs,
} from "./run-facts.js";

// the run facts every folder hands the kernel, read from the chained run ledger walked forward from genesis.

const INSTANCE = "wardensec";
const HOUR = 3600_000;
const DAY = 24 * HOUR;
const T0 = Date.UTC(2026, 9, 5, 12);
const WINDOW = FLOORS.caps.baseline.window_s * 1000;

interface Run {
  readonly id: RunId;
  readonly record: RunLedgerRecord;
  readonly at: number;
}

// A chain of runs, `states[i]` landing `i` hours after T0 (or at `at[i]`), each chained to the one before.
function chain(
  states: readonly RunLedgerRecord["state"][],
  o: { at?: readonly number[]; critical?: number } = {},
): Run[] {
  const out: Run[] = [];
  let prev = MODEL_GENESIS as Sha256Hex;
  states.forEach((state, i) => {
    const at = o.at?.[i] ?? T0 + i * HOUR;
    const id = ulid(at - 60_000) as RunId;
    const record = ledgerFor(id, prev, {
      state,
      counts: {
        ...ledgerFor(id, prev).counts,
        open_critical: o.critical === i ? 1 : 0,
        by_severity: { info: 0, low: 0, medium: 0, high: 0, critical: 0 },
      },
    });
    out.push({ id, record, at });
    prev = record.chain_hash;
  });
  return out;
}

function port(runs: readonly Run[], extra: Record<string, { message: string; ingested_at: number }> = {}) {
  const streams = new Map<string, { message: string; ingested_at: number }>();
  for (const r of runs) streams.set(`${INSTANCE}/${r.id}`, { message: JSON.stringify(r.record), ingested_at: r.at });
  for (const [k, v] of Object.entries(extra)) streams.set(k, v);
  const reads: string[] = [];
  const p: RunLedgerPort = {
    async streams(prefix, token) {
      await Promise.resolve();
      const all = [...streams.keys()].filter((k) => k.startsWith(prefix)).sort();
      const from = token === null ? 0 : Number(token);
      const names = all.slice(from, from + RUN_FACTS_PAGE_SIZE);
      return { names, next: from + RUN_FACTS_PAGE_SIZE < all.length ? String(from + RUN_FACTS_PAGE_SIZE) : null };
    },
    async first(stream) {
      await Promise.resolve();
      reads.push(stream);
      return streams.get(stream) ?? null;
    },
  };
  return { p, reads };
}

describe("run facts from the chained run ledger", () => {
  it("names the first complete run and every proven run by the time AWS ingested its record", async () => {
    const runs = chain(["PARTIAL", "COMPLETE", "COMPLETE"], { critical: 2 });
    for (const r of runs) RunLedgerRecord.parse(r.record);
    const f = await readRunFacts(port(runs).p, INSTANCE);
    expect(f.first_complete_ms).toBe(runs[1]?.at);
    expect(f.runs).toEqual(runs.map((r, i) => ({ run_id: r.id, at_ms: r.at, critical: i === 2 })));
  });

  it("is null for the first complete run while none has completed, and empty with no runs", async () => {
    expect((await readRunFacts(port(chain(["PARTIAL", "FAILED"])).p, INSTANCE)).first_complete_ms).toBeNull();
    expect(await readRunFacts(port([]).p, INSTANCE)).toEqual({ first_complete_ms: null, runs: [] });
  });

  it("keeps only runs that landed before the window closed, and stops reading soon after", async () => {
    const at = [T0, T0 + DAY, T0 + WINDOW - 1, T0 + WINDOW, T0 + WINDOW + 3 * DAY, T0 + WINDOW + 4 * DAY];
    const runs = chain(["COMPLETE", "COMPLETE", "COMPLETE", "COMPLETE", "COMPLETE", "COMPLETE"], { at });
    const { p, reads } = port(runs);
    const f = await readRunFacts(p, INSTANCE);
    expect(f.runs.map((r) => r.run_id)).toEqual(runs.slice(0, 3).map((r) => r.id));
    expect(reads).not.toContain(`${INSTANCE}/${runs[5]?.id}`);
  });

  it("gives the same facts however long the ledger grows", async () => {
    const states = [
      "PARTIAL",
      "COMPLETE",
      "COMPLETE",
      ...Array.from({ length: 37 }, () => "COMPLETE" as const),
    ] as const;
    const at = [T0, T0 + HOUR, T0 + 2 * HOUR, ...Array.from({ length: 37 }, (_, i) => T0 + 8 * DAY + i * DAY)];
    const all = chain(states, { at });
    const early = await readRunFacts(port(all.slice(0, 3)).p, INSTANCE);
    const grown = port(all);
    expect(await readRunFacts(grown.p, INSTANCE)).toEqual(early);
    expect(early.first_complete_ms).toBe(T0 + HOUR);
    expect(grown.reads.length).toBeLessThan(6);
  });

  it("ends the proof at a gap, a fork or a record that does not recompute", async () => {
    const runs = chain(["PARTIAL", "COMPLETE", "COMPLETE"]);
    // A gap: the second run's stream is missing, so nothing after genesis' successor is proven.
    const gap = await readRunFacts(port([runs[0] as Run, runs[2] as Run]).p, INSTANCE);
    expect(gap).toEqual({
      first_complete_ms: null,
      runs: [{ run_id: runs[0]?.id, at_ms: runs[0]?.at, critical: false }],
    });
    // A fork: a second record claims the same predecessor.
    const forkId = ulid(T0 + 30 * 60_000) as RunId;
    const fork = ledgerFor(forkId, runs[0]?.record.chain_hash as Sha256Hex, { state: "COMPLETE" });
    const forked = await readRunFacts(
      port(runs, { [`${INSTANCE}/${forkId}`]: { message: JSON.stringify(fork), ingested_at: T0 + HOUR } }).p,
      INSTANCE,
    );
    expect(forked.first_complete_ms).toBeNull();
    expect(forked.runs.map((r) => r.run_id)).toEqual([runs[0]?.id]);
    // A record whose chain hash does not recompute.
    const lying = { ...runs[1], record: { ...runs[1]?.record, report_hash: "f".repeat(64) } } as Run;
    const lied = await readRunFacts(port([runs[0] as Run, lying, runs[2] as Run]).p, INSTANCE);
    expect(lied.runs.map((r) => r.run_id)).toEqual([runs[0]?.id]);
  });

  it("reads only full-run streams of this instance, and never a record filed under another run's name", async () => {
    const runs = chain(["COMPLETE"]);
    const { p, reads } = port(runs, {
      [`${INSTANCE}/log/${ulid(T0)}`]: { message: JSON.stringify(runs[0]?.record), ingested_at: T0 },
      [`${INSTANCE}/0notaulid`]: { message: "{}", ingested_at: T0 },
    });
    expect(runStreamPrefix(INSTANCE)).toBe(`${INSTANCE}/0`);
    await readRunFacts(p, INSTANCE);
    expect(reads).toEqual([`${INSTANCE}/${runs[0]?.id}`]);
    const renamed = ulid(T0 + 1) as RunId;
    const misfiled = port([], {
      [`${INSTANCE}/${renamed}`]: { message: JSON.stringify(runs[0]?.record), ingested_at: T0 },
    });
    expect((await readRunFacts(misfiled.p, INSTANCE)).runs).toEqual([]);
  });

  it("reads a record's fields strictly and its CRITICAL from the open count or the severity count", () => {
    const [r] = chain(["COMPLETE"]);
    const rec = r?.record as RunLedgerRecord;
    expect(chainedRunOf(JSON.stringify(rec), 5)?.critical).toBe(false);
    const sev = { ...rec, counts: { ...rec.counts, by_severity: { critical: 2 } } };
    expect(chainedRunOf(JSON.stringify(sev), 5)?.critical).toBe(true);
    for (const bad of [
      "not json",
      "[]",
      JSON.stringify({ ...rec, state: "DONE" }),
      JSON.stringify({ ...rec, counts: 1 }),
    ]) {
      expect(chainedRunOf(bad, 5)).toBeNull();
    }
    expect(chainedRunOf(JSON.stringify(rec), -1)).toBeNull();
  });

  it("hashes and dates as the ledger does", () => {
    expect(GENESIS_CHAIN_HASH).toBe(MODEL_GENESIS);
    expect(chainHashOf("a".repeat(64), "b".repeat(64), "01JA0000000000000000000000")).toBe(
      chainHash("a".repeat(64) as Sha256Hex, "b".repeat(64) as Sha256Hex, "01JA0000000000000000000000" as RunId),
    );
    expect(ulidMs(ulid(T0))).toBe(T0);
  });

  it("gives no facts on a read error or when the read is slow, and never throws", async () => {
    const failing: RunLedgerPort = {
      streams: () => Promise.reject(new Error("AccessDenied")),
      first: async () => null,
    };
    expect(await readRunFactsOrNone(failing, INSTANCE)).toBeNull();
    vi.useFakeTimers();
    try {
      const hanging: RunLedgerPort = { streams: () => new Promise(() => undefined), first: async () => null };
      const out = readRunFactsOrNone(hanging, INSTANCE, 100);
      await vi.advanceTimersByTimeAsync(100);
      expect(await out).toBeNull();
    } finally {
      vi.useRealTimers();
    }
  });

  it("reach the notary's fold input as they reach every other folder's", () => {
    const facts = { first_complete_ms: 5, runs: [] };
    const read = { hub: [], mailbox: [], commitments: { genesis: null, recovery: null }, checkpoint: null };
    const f = { bucket: "b", generation: 1, sts_account_id: "111122223333", trust: { models: [] } };
    expect(foldInputOf({ ...read, run_facts: facts }, f).run_facts).toEqual(facts);
    expect(foldInputOf(read, f)).not.toHaveProperty("run_facts");
  });

  it("asks the package-free client for streams oldest first and each stream's first event", async () => {
    const describeLogStreams = vi.fn(async () => ({ items: [{ logStreamName: "wardensec/0X" }], next: null }));
    const getLogEvents = vi.fn(async () => ({
      events: [{ message: "m", ingestionTime: 7, timestamp: 1 }],
      nextForwardToken: null,
      nextBackwardToken: null,
    }));
    const p = notaryRunLedger({ describeLogStreams, getLogEvents } as never, "/wardensec/ledger/x");
    expect(await p.streams("wardensec/0", null)).toEqual({ names: ["wardensec/0X"], next: null });
    expect(describeLogStreams).toHaveBeenCalledWith(
      "/wardensec/ledger/x",
      { logStreamNamePrefix: "wardensec/0", orderBy: "LogStreamName", descending: false, limit: 50 },
      null,
    );
    expect(await p.first("wardensec/0X")).toEqual({ message: "m", ingested_at: 7 });
    expect(getLogEvents).toHaveBeenCalledWith(
      "/wardensec/ledger/x",
      "wardensec/0X",
      { startFromHead: true, limit: 1 },
      null,
    );
  });

  it("imports no package: the notary reads the same facts from a package-free zip", () => {
    const src = readFileSync(new URL("./run-facts.ts", import.meta.url), "utf8");
    const specs = [...src.matchAll(/^import (?:type )?[\s\S]*? from "([^"]+)";$/gm)].map((m) => m[1] ?? "");
    expect(specs.length).toBeGreaterThan(0);
    for (const spec of specs) expect(spec === "node:crypto" || spec.startsWith("./kernel/"), spec).toBe(true);
  });
});

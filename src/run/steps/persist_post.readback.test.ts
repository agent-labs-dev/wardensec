import type { DestinationStream } from "pino";
import { describe, expect, it, vi } from "vitest";
import { readSnapshot } from "../../console/model/cases.js";
import { createObsLogger } from "../../log.js";
import { CaseIndex } from "../../model/case-index.js";
import { stateKeys } from "../../model/index.js";
import type { LedgerStreamRead } from "../../state/ledger.js";
import { StateStore } from "../../state/s3.js";
import { makeOfflineEstate } from "../__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "../__fixtures__/live-runs.js";
import { readBackRecord } from "../ledger-readback.js";

// LIVE-DIAGNOSIS fault 1: CloudWatch Logs may not show a record it accepted for a moment. The run's read-back of its own
// record waits for it with backoff for a bounded time, tells "not there yet" from "a different record", logs a hold
// with its reason, and the next run publishes what a held run left.

function capture(): { lines: () => Record<string, unknown>[]; destination: DestinationStream } {
  const raw: string[] = [];
  return {
    lines: () => raw.map((l) => JSON.parse(l) as Record<string, unknown>),
    destination: { write: (msg: string) => void raw.push(msg) },
  };
}

const events = (lines: Record<string, unknown>[], msg: string) => lines.filter((l) => l.msg === msg);

const EMPTY: LedgerStreamRead = { record: null, rewritten: false, refused: null, events: 0, ingested_at: null };

function virtualClock() {
  let t = 0;
  return {
    now: () => t,
    sleep: (ms: number) => {
      t += ms;
      return Promise.resolve();
    },
  };
}

describe("the ledger read-back (readBackRecord)", () => {
  const record = { rc: { hash: "a".repeat(64) } } as unknown as NonNullable<LedgerStreamRead["record"]>;

  it("waits for a record that is not there yet, within its budget", async () => {
    let n = 0;
    const clock = virtualClock();
    const v = await readBackRecord(
      () => Promise.resolve(++n < 4 ? EMPTY : { ...EMPTY, record }),
      "a".repeat(64),
      clock,
    );
    expect(v).toMatchObject({ kind: "committed", tries: 4 });
    expect(clock.now()).toBe(250 + 500 + 1000);
  });

  it("holds with EMPTY once the budget runs out, never waiting past it", async () => {
    const clock = virtualClock();
    const v = await readBackRecord(() => Promise.resolve(EMPTY), "a".repeat(64), clock, 5000);
    expect(v).toMatchObject({ kind: "held", code: "LEDGER_READBACK_EMPTY" });
    expect(clock.now()).toBeLessThanOrEqual(5000);
  });

  it("holds with ERROR when the last read failed, and retries a failed read", async () => {
    const clock = virtualClock();
    let n = 0;
    const errors: unknown[] = [];
    const read = () => (++n === 1 ? Promise.reject(new Error("throttled")) : Promise.resolve({ ...EMPTY, record }));
    expect(await readBackRecord(read, "a".repeat(64), clock, 5000, (e) => errors.push(e))).toMatchObject({
      kind: "committed",
      tries: 2,
    });
    expect(errors).toHaveLength(1);
    const failing = await readBackRecord(() => Promise.reject(new Error("down")), "a".repeat(64), virtualClock(), 2000);
    expect(failing).toMatchObject({ kind: "held", code: "LEDGER_READBACK_ERROR" });
  });

  it("a different record is final at once: it is never waited out", async () => {
    let n = 0;
    const v = await readBackRecord(
      () => {
        n += 1;
        return Promise.resolve({ ...EMPTY, record });
      },
      "b".repeat(64),
      virtualClock(),
    );
    expect(v).toMatchObject({ kind: "held", code: "LEDGER_READBACK_MISMATCH", tries: 1 });
    expect(n).toBe(1);
    const rewritten = await readBackRecord(
      () => Promise.resolve({ ...EMPTY, record, rewritten: true }),
      "a".repeat(64),
      virtualClock(),
    );
    expect(rewritten).toMatchObject({ kind: "held", code: "LEDGER_READBACK_MISMATCH" });
    const refused = await readBackRecord(
      () => Promise.resolve({ ...EMPTY, refused: "flooded" }),
      "a".repeat(64),
      virtualClock(),
    );
    expect(refused).toMatchObject({ kind: "held", code: "LEDGER_READBACK_REFUSED" });
  });
});

describe("persist_post publishes the cases of a run whose ledger answers late", () => {
  it("a store that answers late: the full scan still writes the live record and the case pointer", async () => {
    const estate = makeOfflineEstate();
    // The first reads after the write come back empty, as CloudWatch Logs answered on the sandbox install.
    estate.group.lateGets = 3;
    const log = capture();
    const run = await liveRun(estate, 1, { log: createObsLogger({ level: "debug", destination: log.destination }) });
    expect(run.state).toBe("COMPLETE");
    const snap = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    expect(snap.ok).toBe(true);
    expect(estate.bucket.getJson(stateKeys.casesCurrent(LIVE_INSTANCE))).toMatchObject({ run_id: run.run_id });
    expect(events(log.lines(), "cases.publication_held")).toEqual([]);
    expect(events(log.lines(), "live.snapshot.written").length).toBeGreaterThan(0);
  }, 60_000);

  it.each(["full", "log"] as const)(
    "bounds a stalled held-index read before the next %s scan decides cases",
    async (profile) => {
      const estate = makeOfflineEstate();
      estate.group.lateGets = 1000;
      const held = await liveRun(estate, 1, { deps: { readbackBudgetMs: 2000 } });
      const pointer = stateKeys.casesCurrent(LIVE_INSTANCE);
      expect(estate.bucket.objects.has(pointer)).toBe(false);
      const historical = stateKeys.runCases(LIVE_INSTANCE, held.run_id);
      expect(estate.bucket.objects.has(historical)).toBe(true);
      estate.group.lateGets = 0;
      estate.clock.advance(3_600_000);
      const read = StateStore.prototype.getBytes;
      let pending: AbortSignal | undefined;
      let abortedBeforeCases = false;
      let recovered = false;
      const get = vi.spyOn(StateStore.prototype, "getBytes").mockImplementation(function (
        this: StateStore,
        key,
        max,
        signal,
      ) {
        if (key !== historical) return read.call(this, key, max, signal);
        pending = signal;
        // This read deliberately ignores cancellation. Scope must stop waiting on its own.
        return new Promise(() => undefined);
      });
      try {
        const next = await liveRun(estate, 2, {
          again: true,
          ...(profile === "log" ? { profile } : {}),
          around: (stages) => ({
            ...stages,
            cases: (ctx, artifacts) => {
              abortedBeforeCases = pending?.aborted === true;
              recovered = estate.bucket.objects.has(pointer);
              return stages.cases(ctx, artifacts);
            },
          }),
        });
        expect(abortedBeforeCases).toBe(true);
        expect(recovered).toBe(false);
        const scope = next.steps.find((step) => step.name === "scope");
        expect(scope?.outcome).toBe("ok");
        expect(next.steps.find((step) => step.name === "cases")?.outcome).toBe("ok");
        const key = stateKeys.runCases({ instance_id: LIVE_INSTANCE, profile }, next.run_id);
        expect(CaseIndex.parse(estate.bucket.getJson(key)).run_id).toBe(next.run_id);
      } finally {
        get.mockRestore();
      }
    },
  );

  it("a record that never reads back in time is held and logged, and the next run publishes it", async () => {
    const estate = makeOfflineEstate();
    estate.group.lateGets = 1000;
    const first = capture();
    const held = await liveRun(estate, 1, {
      log: createObsLogger({ level: "warn", destination: first.destination }),
      deps: { readbackBudgetMs: 2000 },
    });
    expect(held.state).toBe("COMPLETE");
    // Held: no live record and no case pointer, and the hold says why.
    expect(estate.bucket.objects.has(stateKeys.liveSnapshot(LIVE_INSTANCE))).toBe(false);
    expect(estate.bucket.objects.has(stateKeys.casesCurrent(LIVE_INSTANCE))).toBe(false);
    const hold = events(first.lines(), "cases.publication_held");
    expect(hold).toHaveLength(1);
    expect(hold[0]).toMatchObject({ code: "LEDGER_READBACK_EMPTY" });

    // The record has landed by the next run, which publishes the held pointer before deciding its own cases.
    estate.group.lateGets = 0;
    estate.clock.advance(60 * 60 * 1000);
    const next = capture();
    const after = await liveRun(estate, 2, {
      again: true,
      log: createObsLogger({ level: "warn", destination: next.destination }),
    });
    expect(events(next.lines(), "cases.publication_recovered")).toEqual([
      expect.objectContaining({ recovered: true, run_id: held.run_id }),
    ]);
    expect(events(next.lines(), "cases.publication_held")).toEqual([]);
    expect(estate.bucket.getJson(stateKeys.casesCurrent(LIVE_INSTANCE))).toMatchObject({ run_id: after.run_id });
    expect(readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE))).ok).toBe(true);
  }, 120_000);

  it("a change check after a held full scan writes the first live record, so the console does not wait a day", async () => {
    const estate = makeOfflineEstate();
    estate.group.lateGets = 1000;
    await liveRun(estate, 1, { deps: { readbackBudgetMs: 2000 } });
    expect(estate.bucket.objects.has(stateKeys.liveSnapshot(LIVE_INSTANCE))).toBe(false);
    estate.group.lateGets = 0;
    estate.clock.advance(10 * 60 * 1000);
    const log = capture();
    await liveRun(estate, 2, {
      profile: "log",
      again: true,
      log: createObsLogger({ level: "info", destination: log.destination }),
    });
    expect(events(log.lines(), "live.snapshot.merged")).toContainEqual(
      expect.objectContaining({ written: true, reason: "first" }),
    );
    expect(readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE))).ok).toBe(true);
  }, 120_000);
  it("a working case publication with a failed snapshot does not let a change check write the first snapshot", async () => {
    const estate = makeOfflineEstate();
    const key = stateKeys.liveSnapshot(LIVE_INSTANCE);
    estate.bucket.failPut = (target) => (target === key ? new Error("snapshot write failed") : null);
    const first = capture();
    const full = await liveRun(estate, 1, {
      log: createObsLogger({ level: "warn", destination: first.destination }),
    });
    expect(full.state).toBe("COMPLETE");
    expect(estate.bucket.getJson(stateKeys.casesCurrent(LIVE_INSTANCE))).toMatchObject({ run_id: full.run_id });
    expect(estate.bucket.objects.has(key)).toBe(false);
    expect(events(first.lines(), "live.snapshot.failed")).toContainEqual(
      expect.objectContaining({ code: "LIVE_SNAPSHOT_WRITE_FAILED" }),
    );
    estate.bucket.failPut = () => null;
    estate.clock.advance(10 * 60 * 1000);
    await liveRun(estate, 2, { profile: "log", again: true });
    expect(estate.bucket.objects.has(key)).toBe(false);
  }, 120_000);
});

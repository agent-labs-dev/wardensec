import { describe, expect, it, vi } from "vitest";
import { CaseIndex, type CaseIndexEntry } from "../../model/case-index.js";
import { stateKeys } from "../../model/index.js";
import { type Estate, makeOfflineEstate } from "../__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "../__fixtures__/live-runs.js";
import { compositionOf } from "../composition.js";
import { type PriorVerdict, unpublishedVerdicts } from "./cases.js";
import { casesOf } from "./common.js";

// A run that cannot read the earlier cases never publishes its own list: it would drop what it could not see. Its
// findings are on the board all the same, so to the next run none of them is new, and a case is seeded by new findings
// alone. Without a hand-over the case one run found is then found by nobody, for good.

const HOUR = 3_600_000;
const POINTER = stateKeys.casesCurrent(LIVE_INSTANCE);
const indexOf = (estate: Estate, runId: string) =>
  CaseIndex.parse(estate.bucket.getJson(stateKeys.runCases(LIVE_INSTANCE, runId)));
const open = (rows: readonly CaseIndexEntry[]) => rows.filter((row) => row.status !== "closed");
const ids = (rows: readonly CaseIndexEntry[]) => open(rows).map((row) => row.case_id);
/** Every finding an open case holds. */
const held = (rows: readonly CaseIndexEntry[]) => new Set(open(rows).flatMap((row) => row.seed_fingerprints));

/** A run whose read of the earlier cases fails. */
async function unreadRun(estate: Estate, n: number) {
  let unread = false;
  const result = await liveRun(estate, n, {
    again: true,
    around: (stages) => ({
      ...stages,
      cases: async (ctx, artifacts) => {
        const c = compositionOf(artifacts);
        if (!c.store) throw new Error("no case store");
        const original = c.store.getBytesWithEtag.bind(c.store);
        const get = vi
          .spyOn(c.store, "getBytesWithEtag")
          .mockImplementation((k, limit, need, stop) =>
            k === POINTER ? Promise.reject(new Error("read failed")) : original(k, limit, need, stop),
          );
        try {
          const out = await stages.cases(ctx, artifacts);
          unread = casesOf(c)?.prior_unread === true;
          return out;
        } finally {
          get.mockRestore();
        }
      },
    }),
  });
  expect(unread).toBe(true);
  return result;
}

/** A run that reads everything, and how many new suspected cases it told of. */
async function readRun(estate: Estate, n: number) {
  let told = -1;
  const result = await liveRun(estate, n, {
    again: true,
    around: (stages) => ({
      ...stages,
      cases: async (ctx, artifacts) => {
        const out = await stages.cases(ctx, artifacts);
        told = casesOf(compositionOf(artifacts))?.new_suspected ?? -1;
        return out;
      },
    }),
  });
  return { ...result, told };
}

/** A quiet first run, then the attack, half an hour before the next. */
async function attackAfterBaseline() {
  const estate = makeOfflineEstate();
  const first = await liveRun(estate, 1);
  estate.clock.advance(HOUR);
  estate.scenario.plants = true;
  estate.scenario.planted_at = new Date(estate.clock.now() - HOUR / 2).toISOString();
  return { estate, first };
}

describe("a case found by a run that could not read the earlier cases", () => {
  it("is published by the next run, and told of as new then", async () => {
    const { estate, first } = await attackAfterBaseline();
    const pointer = estate.bucket.getJson(POINTER);
    expect(pointer).toMatchObject({ run_id: first.run_id });
    const before = ids(indexOf(estate, first.run_id).cases);

    const attacked = await unreadRun(estate, 2);
    const found = indexOf(estate, attacked.run_id);
    expect(found.prior_unread).toBe(true);
    const lost = found.cases.filter((row) => row.status !== "closed" && !before.includes(row.case_id));
    expect(lost.length).toBeGreaterThan(0);
    // Nobody has been told of them: the pointer still names the run before the attack.
    expect(estate.bucket.getJson(POINTER)).toEqual(pointer);

    estate.clock.advance(HOUR);
    const next = await readRun(estate, 3);
    expect(estate.bucket.getJson(POINTER)).toMatchObject({ run_id: next.run_id });
    const published = indexOf(estate, next.run_id);
    expect(published.prior_unread).not.toBe(true);
    for (const row of lost) {
      const now = published.cases.find((x) => x.case_id === row.case_id);
      expect(now, row.case_id).toBeDefined();
      expect(now?.status, row.case_id).toBe(row.status);
      expect(now?.opened_at, row.case_id).toBe(row.opened_at);
      // Every finding it was found with, whatever a later read adds.
      expect(now?.seed_fingerprints).toEqual(expect.arrayContaining(row.seed_fingerprints));
    }
    // Told of beside whatever this run found itself.
    const unseen = published.cases.filter((row) => row.status === "suspected" && !before.includes(row.case_id));
    expect(next.told).toBe(unseen.length);
    const snapshot = JSON.stringify(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    for (const row of lost) expect(snapshot).toContain(row.case_id);

    // Published once: the run after that counts none of them as new.
    estate.clock.advance(HOUR);
    const after = await readRun(estate, 4);
    expect(after.told).toBe(0);
    expect(ids(indexOf(estate, after.run_id).cases).sort()).toEqual(ids(published.cases).sort());
  });

  it("outlasts several unread runs in a row", async () => {
    const { estate, first } = await attackAfterBaseline();
    const attacked = await unreadRun(estate, 2);
    const lost = ids(indexOf(estate, attacked.run_id).cases);
    expect(lost.length).toBeGreaterThan(0);
    estate.clock.advance(HOUR);
    const again = await unreadRun(estate, 3);
    expect(ids(indexOf(estate, again.run_id).cases)).toEqual(expect.arrayContaining(lost));
    expect(estate.bucket.getJson(POINTER)).toMatchObject({ run_id: first.run_id });
    estate.clock.advance(HOUR);
    const next = await readRun(estate, 4);
    expect(estate.bucket.getJson(POINTER)).toMatchObject({ run_id: next.run_id });
    expect(ids(indexOf(estate, next.run_id).cases)).toEqual(expect.arrayContaining(lost));
  });

  // The list the unread run sealed does not match its seal, so nothing in it is believed. The board says all the same
  // which findings were new to that run.
  it("is seeded again from the board when that run's own list cannot be proved", async () => {
    const { estate } = await attackAfterBaseline();
    const attacked = await unreadRun(estate, 2);
    const lost = held(indexOf(estate, attacked.run_id).cases);
    expect(lost.size).toBeGreaterThan(0);
    estate.bucket.putJson(stateKeys.runCases(LIVE_INSTANCE, attacked.run_id), { v: 1 });
    estate.clock.advance(HOUR);
    const next = await readRun(estate, 3);
    expect(estate.bucket.getJson(POINTER)).toMatchObject({ run_id: next.run_id });
    const now = held(indexOf(estate, next.run_id).cases);
    for (const fingerprint of lost) expect(now).toContain(fingerprint);
  });
});

describe("unpublishedVerdicts", () => {
  const id = (c: string) => c.repeat(64);
  const entry = (over: Partial<CaseIndexEntry>): CaseIndexEntry =>
    ({
      case_id: id("a"),
      merged_from: [],
      seed_fingerprints: [id("a")],
      status: "attack",
      origin: "code-seeded",
      opened_at: "2026-09-08T06:00:00.000Z",
      ...over,
    }) as unknown as CaseIndexEntry;
  const verdict = (e: CaseIndexEntry): PriorVerdict => ({ entry: e, prior: e }) as unknown as PriorVerdict;

  it("keeps a case no published index holds as it was decided", () => {
    const e = entry({ seed_fingerprints: [id("a"), id("b")] });
    const [v, ...more] = unpublishedVerdicts([e], []);
    expect(more).toEqual([]);
    expect(v?.entry).toMatchObject({ case_id: id("a"), status: "attack", seed_fingerprints: [id("a"), id("b")] });
    expect(v?.prior).toMatchObject({ case_id: id("a"), opened_at: e.opened_at });
  });

  it("leaves to the published index what it already holds, by case, by merge and by finding", () => {
    const e = entry({});
    expect(unpublishedVerdicts([e], [verdict(entry({}))])).toEqual([]);
    expect(
      unpublishedVerdicts([e], [verdict(entry({ case_id: id("c"), merged_from: [id("a")], seed_fingerprints: [] }))]),
    ).toEqual([]);
    expect(
      unpublishedVerdicts([e], [verdict(entry({ case_id: id("c"), seed_fingerprints: [id("c"), id("a")] }))]),
    ).toEqual([]);
  });

  it("keeps the findings of its own when a published case has the others, and no attack verdict with them", () => {
    const e = entry({ seed_fingerprints: [id("a"), id("b")] });
    const [v] = unpublishedVerdicts([e], [verdict(entry({}))]);
    expect(v?.entry).toMatchObject({ case_id: id("b"), status: "suspected", seed_fingerprints: [id("b")] });
  });

  it("does not bring back a closed case or a model's", () => {
    expect(unpublishedVerdicts([entry({ status: "closed" }), entry({ origin: "model-found" })], [])).toEqual([]);
  });
});

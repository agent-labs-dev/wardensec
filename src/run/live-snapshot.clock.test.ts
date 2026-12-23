import { describe, expect, it } from "vitest";
import { baseSnapshot } from "../console/__fixtures__/harden.js";
import { DemoScenario } from "../console/__fixtures__/scenarios.js";
import { type LiveSnapshot, readSnapshot } from "../console/model/cases.js";
import { caseBody } from "../console/pages/case.js";
import { CASE_CHANGE_MAX, CASE_INDEX_MAX, CaseIndex } from "../model/case-index.js";
import { type IsoDateTime, RunId, Sha256Hex } from "../model/index.js";
import { StateError } from "../state/errors.js";
import {
  advanceLastEvent,
  caseIndexOf,
  type FullSnapshotStore,
  indexedHistories,
  snapshotBytes,
  writeCaseIndex,
} from "./live-snapshot.js";

// The tick's write of the header's clock against the full snapshot: it moves only to a later, plausible time, never to
// none, and a snapshot that changed under it is left for the next tick.

const NOW = Date.parse("2026-10-19T14:10:00Z");
const MIN = 60_000;
const at = (min: number) => new Date(NOW + min * MIN).toISOString() as IsoDateTime;
const log = { info: () => undefined };

async function store(last: IsoDateTime | null, put?: () => Promise<never>) {
  const base = await baseSnapshot();
  const snap: LiveSnapshot = { ...base, now: { ...base.now, last_event_at: last } };
  const writes: LiveSnapshot[] = [];
  const full: FullSnapshotStore = {
    liveSnapshotKey: () => "wardensec/live/snapshot.json",
    getBytesWithEtag: () => Promise.resolve({ bytes: snapshotBytes(snap), etag: '"e1"' }) as never,
    putBytesConditional: (_key: string, bytes: Uint8Array) => {
      if (put !== undefined) return put();
      const read = readSnapshot(JSON.parse(Buffer.from(bytes).toString("utf8")));
      if (!read.ok) throw new Error(`refused: ${read.path}`);
      writes.push(read.value);
      return Promise.resolve({ version_id: null, sha256: "" }) as never;
    },
  };
  return { full, writes };
}

describe("the tick's write of the header's clock", () => {
  it("moves the clock to a later time and never back", async () => {
    const later = await store(at(-30));
    expect(await advanceLastEvent(later.full, log, at(-2), NOW)).toBe(true);
    expect(later.writes.map((s) => s.now.last_event_at)).toEqual([at(-2)]);
    const earlier = await store(at(-2));
    expect(await advanceLastEvent(earlier.full, log, at(-30), NOW)).toBe(false);
    expect(earlier.writes).toEqual([]);
  });

  it("never writes no clock: a stored time and a new one both past the limit leave the snapshot as it is", async () => {
    const s = await store(at(60));
    expect(await advanceLastEvent(s.full, log, at(90), NOW)).toBe(false);
    expect(s.writes).toEqual([]);
  });

  it("leaves a snapshot changed under it to the next tick, and passes any other write failure up", async () => {
    const conflict = await store(at(-30), () => Promise.reject(new StateError("STATE_PRECONDITION_FAILED", "changed")));
    expect(await advanceLastEvent(conflict.full, log, at(-2), NOW)).toBe(false);
    const broken = await store(at(-30), () => Promise.reject(new Error("network")));
    await expect(advanceLastEvent(broken.full, log, at(-2), NOW)).rejects.toThrow("network");
  });
});

it("keeps case identities and new transition causes inside the index read budget", async () => {
  const hash = (n: number) => Sha256Hex.parse(n.toString(16).padStart(64, "0"));
  const run = RunId.parse("01J9Q7ZZZZZZZZZZZZZZZZZZZZ");
  const closed = Array.from({ length: CASE_INDEX_MAX }, (_, n) => {
    const case_id = hash(n);
    return {
      case_id,
      merged_from: Array.from({ length: 32 }, (_, i) => hash(800 + i)),
      seed_fingerprints: Array.from({ length: 64 }, (_, i) => hash(1000 + i)),
      opened_at: at(-60),
      updated_at: at(0),
      status: "closed" as const,
      phase: "quiet" as const,
      severity: "high" as const,
      case_sha256: hash(900),
      history: {
        title_sha256: hash(1200),
        changes: Array.from({ length: CASE_CHANGE_MAX }, (_, i) => ({
          at: at(i - CASE_CHANGE_MAX),
          case_id,
          kind: "merge" as const,
          absorbed: hash(800 + i),
          overlap: hash(1000 + i),
        })),
      },
    };
  });
  const current = closed.map(({ history: _history, ...row }) => ({
    entry: {
      ...row,
      status: "active_attack" as const,
      phase: "blind" as const,
      dark: Array.from({ length: 12 }, (_, i) => ({
        source: `trail:source-${i}`,
        since: at(-60),
        trails: Array.from({ length: 8 }, (_, j) => hash(j).slice(0, 32)),
      })),
    },
    view: null,
    status: {
      status: "active_attack" as const,
      open_status: "active_attack" as const,
      basis: "carried" as const,
      quiet_since: null,
    },
  }));
  const oversize = caseIndexOf(run, at(0), { cases: [], notices: [], carried: current });
  expect(oversize.cases).toHaveLength(CASE_INDEX_MAX);
  let writes = 0;
  const faults: string[] = [];
  const saved = await writeCaseIndex(
    {
      putRunCases: () => {
        writes++;
        return Promise.resolve();
      },
    },
    {
      error: (message) => {
        faults.push(message);
      },
    },
    oversize,
  );
  expect(saved).toBeNull();
  expect(writes).toBe(0);
  expect(faults).toEqual(["cases.index_failed"]);
  const previous = { v: 1, run_id: run, at: at(0), cases: closed };
  expect(Buffer.byteLength(JSON.stringify(previous))).toBeGreaterThan(4 * 1024 * 1024);
  const result = caseIndexOf(run, at(0), { cases: [], notices: [], closed });
  const serialized = JSON.stringify(result);
  expect(Buffer.byteLength(serialized)).toBeLessThanOrEqual(4 * 1024 * 1024);
  const read = CaseIndex.parse(JSON.parse(serialized));
  expect(read.cases.map((c) => c.case_id)).toEqual(closed.map((c) => c.case_id));
  const history = read.cases[0]?.history;
  if (history === undefined) throw new Error("missing history");
  expect(history.trimmed).toBe(true);
  expect(history.changes.length).toBeLessThan(CASE_CHANGE_MAX);
  let wall = NOW;
  const demo = new DemoScenario("attack", { wall: () => wall });
  wall = demo.clock.start + 200_000;
  const snap = await demo.snapshot();
  const view = snap.cases[0];
  if (!view) throw new Error("missing case");
  const first = closed[0];
  if (!first) throw new Error("missing fixture");
  const full = { ...view, case_id: first.case_id, history: first.history };
  const decided = {
    cases: [],
    notices: [],
    carried: [
      {
        entry: first,
        view: full,
        status: {
          status: "closed" as const,
          basis: "quiet_close" as const,
          open_status: "suspected" as const,
          quiet_since: at(0),
        },
      },
    ],
  };
  const published = indexedHistories(decided, read).carried?.[0]?.view;
  if (!published) throw new Error("missing carried view");
  expect(published.history).toEqual(history);
  const page = caseBody(snap, published);
  expect(page).toContain("Older case changes were trimmed.");
  expect(caseBody(snap, full)).not.toContain("Older case changes were trimmed.");
  expect(read.cases[0]?.history?.changes.at(-1)).toEqual(closed[0]?.history.changes.at(-1));
});

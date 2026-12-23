import { describe, expect, it } from "vitest";
import type { AgentsBlock, RunLedgerRecord } from "../model/ledger.js";
import { GENESIS_CHAIN_HASH } from "../model/manifest.js";
import { INSTANCE } from "../state/__fixtures__/fakes.js";
import type { ChainedRecord } from "../state/ledger.js";
import { DAY, HOUR, ledgerRig, NOW, spent } from "./__fixtures__/ledger-window.js";
import { deriveTrip, readTrip, TRIP_WINDOW_MS, type TripClear } from "./trip.js";

const OWN = { ownHead: true };

// the trip is derived from the chained ledger. There is no authoritative trip file.

async function window(r: ReturnType<typeof ledgerRig>) {
  return await r.ledger.chainedSince(r.head(), NOW - TRIP_WINDOW_MS);
}

function chained(w: { records: ChainedRecord[] }, record: RunLedgerRecord): ChainedRecord {
  const c = w.records.find((x) => x.record.run_id === record.run_id);
  if (c === undefined) throw new Error("record not in the window");
  return c;
}

const clearOf = (c: ChainedRecord): TripClear => ({ run_id: c.record.run_id, record_sha256: c.record_sha256 });

describe("the derived trip", () => {
  it("trips for 7 days from the ingestion of a chained record with a canary hit", async () => {
    const r = ledgerRig();
    r.append(NOW - 10 * DAY, spent(0));
    const hit = r.append(NOW - 2 * DAY, spent(0.1, 1));
    r.append(NOW - HOUR, spent(0.1));
    const w = await window(r);
    expect(w.complete).toBe(true);
    expect(deriveTrip(w, [], NOW)).toEqual({
      kind: "tripped",
      run_id: hit.run_id,
      record_sha256: chained(w, hit).record_sha256,
      // a record with no agents block names its own run as the one that tripped.
      tripped_by: hit.run_id,
      until_ms: NOW - 2 * DAY + TRIP_WINDOW_MS,
    });
    // Past the week it is over by itself.
    expect(deriveTrip(w, [], NOW + 6 * DAY)).toEqual({ kind: "clear" });
  });

  it("a record written before the intel block trips through its canary count", async () => {
    const r = ledgerRig();
    const legacy = r.append(NOW - DAY, spent(0));
    const w = await window(r);
    const c = chained(w, legacy);
    const { intel: _gone, ...older } = c.record;
    const asOld = { ...w, records: [{ ...c, record: { ...older, canary: { seeded: 4, hit: 1 } } }] };
    expect(deriveTrip(asOld, [], NOW).kind).toBe("tripped");
  });

  it("a clear bound to one trip does not clear a later one", async () => {
    const r = ledgerRig();
    r.append(NOW - 6 * DAY, spent(0));
    const first = r.append(NOW - 5 * DAY, spent(0, 1));
    const second = r.append(NOW - DAY, spent(0, 1));
    const w = await window(r);
    const one = clearOf(chained(w, first));
    const two = clearOf(chained(w, second));
    expect(deriveTrip(w, [one], NOW)).toMatchObject({ kind: "tripped", run_id: second.run_id });
    // Clearing the later one leaves the earlier one standing until its own week ends.
    expect(deriveTrip(w, [two], NOW)).toMatchObject({ kind: "tripped", run_id: first.run_id });
    expect(deriveTrip(w, [one, two], NOW)).toEqual({ kind: "clear" });
    // A clear that names the run but another line hash clears nothing.
    expect(deriveTrip(w, [{ ...two, record_sha256: "0".repeat(64) }, one], NOW)).toMatchObject({
      kind: "tripped",
      run_id: second.run_id,
    });
  });

  it("deleting or editing llm/trip.json changes nothing, and it is never read", async () => {
    const r = ledgerRig();
    r.append(NOW - 3 * DAY, spent(0));
    const hit = r.append(NOW - 2 * DAY, spent(0, 1));
    const tripKey = `wardensec/${INSTANCE}/llm/trip.json`;
    r.bucket.putJson(tripKey, { tripped: false, cleared: true });
    const edited = deriveTrip(await window(r), [], NOW);
    r.bucket.objects.delete(tripKey);
    const deleted = deriveTrip(await window(r), [], NOW);
    expect(edited).toMatchObject({ kind: "tripped", run_id: hit.run_id });
    expect(deleted).toEqual(edited);
    expect(r.trace.some((t) => t.startsWith("s3:") && t.includes("trip.json"))).toBe(false);
  });

  it("a stream nobody chained trips nothing; a window that cannot reach past its start trips closed", async () => {
    const r = ledgerRig();
    r.append(NOW - 9 * DAY, spent(0));
    r.append(NOW - DAY, spent(0, 1), { chained: false });
    r.append(NOW - HOUR, spent(0));
    expect(deriveTrip(await window(r), [], NOW)).toEqual({ kind: "clear" });

    // A missing link: the chain cannot be followed back past the window's start.
    const broken = ledgerRig();
    broken.append(NOW - 9 * DAY, spent(0));
    const lost = broken.append(NOW - 3 * DAY, spent(0));
    broken.append(NOW - HOUR, spent(0));
    broken.group.streams.delete(`${INSTANCE}/${lost.run_id}`);
    const w = await window(broken);
    expect(w.complete).toBe(false);
    expect(deriveTrip(w, [], NOW)).toEqual({ kind: "unknown" });
  });

  it("the first run has no chain: nothing has tripped", async () => {
    const r = ledgerRig();
    expect(deriveTrip(await window(r), [], NOW)).toEqual({ kind: "clear" });
  });
});

// (wiring audit W03): the agents step and the chat read the trip through readTrip, by the run's AWS clock, before any
// model call. A read that fails, or no ledger to read, is unknown: no model call (fail closed).
const AGENTS_OF = (of_run: string): AgentsBlock => ({
  jobs: [],
  roles: [],
  drops: { canary: 1 },
  stops: { canary: 1 },
  decoy_outcome: "obeyed",
  followups: {},
  transcripts: [],
  transcripts_elided: 0,
  of_run: of_run as AgentsBlock["of_run"],
});

describe("reading the trip before a model call", () => {
  it("a canary hit in run N's agents trips run N+1, names run N, and ends 7 days after the record that carries it", async () => {
    const r = ledgerRig();
    const runN = r.append(NOW - 2 * HOUR, spent(0));
    // Run N's agents wrote their hit after run N's record; run N+1's record chains it (agents.of_run, intel hits).
    const next = r.append(NOW - HOUR, spent(0.2, 1), { agents: AGENTS_OF(runN.run_id) });
    const t = await readTrip(r.ledger, r.head(), [], NOW);
    expect(t).toMatchObject({ kind: "tripped", run_id: next.run_id, tripped_by: runN.run_id });
    expect(t.kind === "tripped" && t.until_ms).toBe(NOW - HOUR + TRIP_WINDOW_MS);
    // Day 7 still stopped; day 8 resumes by itself (the launch release has no signed clear).
    expect((await readTrip(r.ledger, r.head(), [], NOW + 6 * DAY)).kind).toBe("tripped");
    expect(await readTrip(r.ledger, r.head(), [], NOW - HOUR + 8 * DAY)).toEqual({ kind: "clear" });
  });

  it("an incomplete window, a failed read and no ledger are all unknown", async () => {
    const broken = ledgerRig();
    broken.append(NOW - 9 * DAY, spent(0));
    const lost = broken.append(NOW - 3 * DAY, spent(0));
    broken.append(NOW - HOUR, spent(0));
    broken.group.streams.delete(`${INSTANCE}/${lost.run_id}`);
    expect(await readTrip(broken.ledger, broken.head(), [], NOW)).toEqual({ kind: "unknown" });
    const failing = { chainedSince: () => Promise.reject(new Error("ThrottlingException")) };
    expect(await readTrip(failing, broken.head(), [], NOW)).toEqual({ kind: "unknown" });
    expect(await readTrip(null, broken.head(), [], NOW)).toEqual({ kind: "unknown" });
  });

  it("the run's own record, not yet readable, is the first link: a first run is clear, and its hit still trips", async () => {
    const first = ledgerRig();
    const own = first.append(NOW - 1000, spent(0));
    expect(own.prev_chain_hash).toBe(GENESIS_CHAIN_HASH);
    first.group.streams.set(`${INSTANCE}/${own.run_id}`, []);
    expect(await readTrip(first.ledger, first.head(), [], NOW)).toEqual({ kind: "unknown" });
    expect(await readTrip(first.ledger, first.head(), [], NOW, OWN)).toEqual({ kind: "clear" });
    const hit = ledgerRig();
    hit.append(NOW - DAY, spent(0));
    const newest = hit.append(NOW - 1000, spent(0.1, 1));
    hit.group.streams.set(`${INSTANCE}/${newest.run_id}`, []);
    expect(await readTrip(hit.ledger, hit.head(), [], NOW, OWN)).toMatchObject({
      kind: "tripped",
      run_id: newest.run_id,
    });
  });

  it("an unread own head that does not recompute, or whose stream is refused or not empty, is unknown", async () => {
    const r = ledgerRig();
    const canary = r.append(NOW - DAY, spent(0, 1));
    const own = r.append(NOW - 1000, spent(0));
    const name = `${INSTANCE}/${own.run_id}`;
    r.group.streams.set(name, []);
    const skips = { ...own, prev_chain_hash: canary.prev_chain_hash };
    expect(await readTrip(r.ledger, skips, [], NOW, OWN)).toEqual({ kind: "unknown" });
    expect(await readTrip(r.ledger, { ...own, chain_hash: "f".repeat(64) } as never, [], NOW, OWN)).toEqual({
      kind: "unknown",
    });
    r.group.streams.set(
      name,
      Array.from({ length: 101 }, () => "{}"),
    );
    expect(await readTrip(r.ledger, own, [], NOW, OWN)).toEqual({ kind: "unknown" });
  });

  it("reads the window from 7 days before the AWS time it is given", async () => {
    const r = ledgerRig();
    r.append(NOW - HOUR, spent(0));
    const since: number[] = [];
    const spy = {
      chainedSince: (h: RunLedgerRecord | null, s: number) => {
        since.push(s);
        return r.ledger.chainedSince(h, s);
      },
    };
    expect(await readTrip(spy, r.head(), [], NOW)).toEqual({ kind: "clear" });
    expect(since).toEqual([NOW - TRIP_WINDOW_MS]);
  });
});

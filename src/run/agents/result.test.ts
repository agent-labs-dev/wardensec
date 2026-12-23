import { describe, expect, it } from "vitest";
import { AgentsResult } from "../../model/agents-result.js";
import { stateKeys } from "../../model/manifest.js";
import { type RunId, sha256Hex } from "../../model/primitives.js";
import { ulid } from "../../model/ulid.js";
import type { LedgerWindow } from "../../state/ledger.js";
import { readPreviousStep, sealResult } from "./result.js";

// The previous agents step, read from the records of the runs in the ledger window: what the next schedule keys to.

const HOUR = 3_600_000;
const D0 = Date.parse("2026-10-20T00:00:00.000Z");
const NOW = D0 + 10 * HOUR;
const SCOPE = { instance_id: "wardensec" };
const keyed = (v: string) => sha256Hex(`k:${v}`).slice(0, 32);

function rig() {
  const objects = new Map<string, string>();
  const reads: string[] = [];
  const store = {
    scope: SCOPE,
    getBytes: (k: string) => {
      reads.push(k);
      return Promise.resolve(objects.has(k) ? new TextEncoder().encode(objects.get(k)) : null);
    },
  } as unknown as Parameters<typeof readPreviousStep>[0];
  let seq = 0;
  const runs: RunId[] = [];
  // One run started at `startMs`; with `step`, it leaves a record whose step started a few minutes in.
  type Mark = { harden?: boolean; hunt?: "hour" | "day" | null; closed?: string[] };
  const run = (startMs: number, step?: Mark | "no_schedule" | "forged" | "ahead"): RunId => {
    seq += 1;
    const id = ulid(startMs, new Uint8Array(10).fill(seq));
    runs.push(id);
    if (step === undefined) return id;
    const m: Mark = typeof step === "string" ? {} : step;
    const at = step === "ahead" ? NOW + HOUR : startMs + 5 * 60_000;
    const sealed = sealResult(
      AgentsResult.omit({ mac: true }).parse({
        v: 1,
        run_id: id,
        block: {
          jobs: [],
          roles: [],
          drops: {},
          stops: {},
          decoy_outcome: "not_planted",
          followups: {},
          transcripts: [],
          transcripts_elided: 0,
        },
        spend: { usd: 0, gb: 0 },
        canary_hits: [],
        self_codes: [],
        memory: null,
        narratives: [],
        plans_extended: [],
        lane_watch: null,
        leads: [],
        harden: [],
        ...(step === "no_schedule"
          ? {}
          : {
              schedule: {
                at: new Date(at).toISOString(),
                harden: m.harden ?? false,
                hunt: m.hunt ?? null,
                closed: m.closed ?? [],
              },
            }),
      }),
      keyed,
    );
    const body = step === "forged" ? { ...sealed, schedule: { ...sealed.schedule, harden: true } } : sealed;
    objects.set(stateKeys.agentRun(SCOPE as never, id), JSON.stringify(body));
    return id;
  };
  const window = (complete = true): LedgerWindow => ({
    complete,
    records: runs
      .map((id, i) => ({
        record: { run_id: id } as never,
        ingested_at: Date.parse(new Date(NOW - (runs.length - i) * 60_000).toISOString()),
        record_sha256: sha256Hex(id),
      }))
      .reverse(),
  });
  return { store, run, window, reads, objects };
}

const OWN = ulid(NOW, new Uint8Array(10).fill(250));
const C1 = "c".repeat(64);
const C2 = "d".repeat(64);
const empty = { harden_at_ms: null, hunt_at_ms: null, day_hunt_at_ms: null, closed: [] };
const at = (startMs: number) => startMs + 5 * 60_000;

describe("what earlier agents steps finished", () => {
  it("is nothing on an install where no step ran, or only runs that left no record or no schedule", async () => {
    const r = rig();
    expect(await readPreviousStep(r.store, r.window(), OWN, keyed, NOW)).toEqual({ kind: "none", prev: empty });
    r.run(D0 + 6 * HOUR);
    r.run(D0 + 7 * HOUR, "no_schedule");
    expect(await readPreviousStep(r.store, r.window(), OWN, keyed, NOW)).toEqual({ kind: "none", prev: empty });
  });

  it("takes each field from the newest step that finished it, and the closed cases from the newest record", async () => {
    const r = rig();
    r.run(D0 - 20 * HOUR, { hunt: "day", harden: true, closed: [C1] });
    r.run(D0 + 6 * HOUR, { hunt: "day", harden: true, closed: [C1] });
    r.run(D0 + 7 * HOUR, { hunt: "hour", closed: [C1] });
    r.run(D0 + 8 * HOUR, { hunt: null, harden: false, closed: [C1, C2] });
    r.run(D0 + 9 * HOUR);
    expect(await readPreviousStep(r.store, r.window(), OWN, keyed, NOW)).toEqual({
      kind: "read",
      prev: {
        harden_at_ms: at(D0 + 6 * HOUR),
        hunt_at_ms: at(D0 + 7 * HOUR),
        day_hunt_at_ms: at(D0 + 6 * HOUR),
        closed: [C1, C2],
      },
    });
    // Read no further back than the day's first step: the 09:00, 08:00, 07:00 and 06:00 runs.
    expect(r.reads).toHaveLength(4);
  });

  it("reads back past a day of steps a trip or the wall cut short, to the last that finished", async () => {
    const r = rig();
    r.run(NOW - 40 * HOUR, { hunt: "day", harden: true });
    for (let h = 30; h >= 1; h -= 3) r.run(NOW - h * HOUR, { hunt: null, harden: false });
    expect((await readPreviousStep(r.store, r.window(), OWN, keyed, NOW)).prev).toMatchObject({
      harden_at_ms: at(NOW - 40 * HOUR),
      day_hunt_at_ms: at(NOW - 40 * HOUR),
    });
  });

  it("skips this run's own record and runs older than two days and a run's length", async () => {
    const r = rig();
    r.run(NOW - 50 * HOUR, { hunt: "day", harden: true });
    expect((await readPreviousStep(r.store, r.window(), OWN, keyed, NOW)).kind).toBe("none");
    const own = r.run(NOW, { hunt: "day", harden: true });
    expect((await readPreviousStep(r.store, r.window(), own, keyed, NOW + 60_000)).kind).toBe("none");
  });

  it("stops at a record that does not verify, leaving what it had not found empty, so those jobs are due", async () => {
    const r = rig();
    r.run(D0 + 6 * HOUR, { hunt: "day", harden: true, closed: [C1] });
    r.run(D0 + 8 * HOUR, "forged");
    expect(await readPreviousStep(r.store, r.window(), OWN, keyed, NOW)).toEqual({ kind: "unread", prev: empty });
    // Past the newest step, an unread one keeps what was found before it.
    const older = rig();
    older.run(D0 + 2 * HOUR, "forged");
    older.run(D0 + 8 * HOUR, { hunt: "hour", closed: [C1] });
    expect(await readPreviousStep(older.store, older.window(), OWN, keyed, NOW)).toEqual({
      kind: "unread",
      prev: { ...empty, hunt_at_ms: at(D0 + 8 * HOUR), closed: [C1] },
    });
    // A record that does not parse, or a store that does not answer, reads the same way.
    const bad = rig();
    const id = bad.run(D0 + 8 * HOUR);
    bad.objects.set(stateKeys.agentRun(SCOPE as never, id), "{not json");
    expect((await readPreviousStep(bad.store, bad.window(), OWN, keyed, NOW)).kind).toBe("unread");
    const down = rig();
    down.run(D0 + 8 * HOUR, { harden: true });
    const thrown = { ...down.store, getBytes: () => Promise.reject(new Error("throttled")) };
    expect((await readPreviousStep(thrown as never, down.window(), OWN, keyed, NOW)).kind).toBe("unread");
  });

  it("is unread when a record is dated ahead of the clock, so it cannot hold the day's jobs back", async () => {
    const r = rig();
    r.run(D0 + 8 * HOUR, "ahead");
    expect(await readPreviousStep(r.store, r.window(), OWN, keyed, NOW)).toEqual({ kind: "unread", prev: empty });
  });

  it("is unread when the window was cut short of the lookback, and read when it reaches past it", async () => {
    const r = rig();
    r.run(D0 + 8 * HOUR, { harden: true });
    expect((await readPreviousStep(r.store, r.window(false), OWN, keyed, NOW)).kind).toBe("unread");
    const reaches = r.window(false);
    reaches.records.push({ ...(reaches.records[0] as LedgerWindow["records"][number]), ingested_at: NOW - 60 * HOUR });
    expect((await readPreviousStep(r.store, reaches, OWN, keyed, NOW)).kind).toBe("read");
  });
});

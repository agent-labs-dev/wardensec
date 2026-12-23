import { Writable } from "node:stream";
import { describe, expect, it } from "vitest";
import { createObsLogger } from "../log.js";
import { stateKeys } from "../model/manifest.js";
import { HOME_REGION, HUB, makeOfflineEstate } from "./__fixtures__/estate.js";
import { liveRun } from "./__fixtures__/live-runs.js";

// The hourly check on an estate whose home region logs two names more often than the read's time holds in the 25 h
// window: each reads on past its page cap and stops there capped. The read is newest first, so the cap drops only the
// oldest part of the window, which the previous hourly check already read: a run whose capped read reaches back past the previous read's end has no gap and ends COMPLETE.
// The first check after the install, and a check after missed hours, have a real gap and name it.

const HOUR = 60 * 60 * 1000;
const TIMEOUT = 240_000;
const BUSY = ["GetParameter", "GetParameters"] as const;
const FLOODED = { names: BUSY, everyMs: 5_000, pageCostMs: 3_000 };

interface Line {
  msg?: string;
  [k: string]: unknown;
}

function capture() {
  const lines: Line[] = [];
  const log = createObsLogger({
    level: "info",
    destination: new Writable({
      write: (chunk, _e, cb) => {
        for (const text of String(chunk).split("\n")) if (text.trim() !== "") lines.push(JSON.parse(text) as Line);
        cb();
      },
    }),
  });
  return { log, lines };
}

// The events read that names a gap: what it read from and to, and whether a previous hourly read was there to join.
const gapOf = (lines: readonly Line[]) => lines.find((l) => l.msg === "collect.events.read" && l.gap_to !== undefined);

type Run = Awaited<ReturnType<typeof liveRun>>;

// The start marker the gate writes as a run commits, naming what started it; the harness runs past the gate.
function marked(estate: ReturnType<typeof makeOfflineEstate>, r: Run, trigger: "scheduled" | "tick"): Run {
  const scope = { instance_id: r.summary.instance_id, profile: "log" as const };
  estate.bucket.putJson(stateKeys.runStart(scope, r.run_id), {
    v: 1,
    run_id: r.run_id,
    instance_id: r.summary.instance_id,
    started: r.summary.started,
    trigger,
    profile: "log",
  });
  return r;
}

const homeEvents = (r: Awaited<ReturnType<typeof liveRun>>) =>
  r.artifacts.receipts.find(
    (x) => x.collector === "cloudtrail-events" && x.account === HUB && x.region === HOME_REGION,
  );

describe("the hourly check judges a capped read by continuity with the previous read", () => {
  it(
    "ends COMPLETE from the second hourly check on, and PARTIAL with the gap named after missed hours",
    async () => {
      const estate = makeOfflineEstate();
      estate.scenario.flooded = FLOODED;
      await liveRun(estate, 1);

      estate.clock.advance(HOUR / 4);
      const first = capture();
      const r1 = marked(estate, await liveRun(estate, 2, { again: true, profile: "log", log: first.log }), "scheduled");
      // Still capped and said so: the cap is never hidden, and the first check has no previous read to join.
      expect(homeEvents(r1)).toMatchObject({ status: "PARTIAL" });
      expect(r1.state).toBe("PARTIAL");
      expect(gapOf(first.lines)).toMatchObject({ gap_since_last_read: false });

      for (const index of [3, 4]) {
        estate.clock.advance(HOUR);
        const steady = capture();
        const r = marked(
          estate,
          await liveRun(estate, index, { again: true, profile: "log", log: steady.log }),
          "scheduled",
        );
        expect(homeEvents(r)).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete" });
        expect(r.state).toBe("COMPLETE");
        expect(gapOf(steady.lines)).toBeUndefined();
      }

      // Six hours with no check: the cap now stops short of where the last read ended.
      estate.clock.advance(6 * HOUR);
      const late = capture();
      const r5 = marked(estate, await liveRun(estate, 5, { again: true, profile: "log", log: late.log }), "scheduled");
      expect(r5.state).toBe("PARTIAL");
      const gap = gapOf(late.lines);
      expect(gap).toMatchObject({ gap_since_last_read: true });
      const from = Date.parse(String(gap?.gap_from));
      const to = Date.parse(String(gap?.gap_to));
      expect(to - from).toBeGreaterThan(HOUR);
      expect(to).toBe(Date.parse(String(homeEvents(r5)?.reached_from)));
    },
    TIMEOUT,
  );

  for (const triggered of [1, 3]) {
    it(
      `joins the last hourly read past ${triggered} triggered check${triggered === 1 ? "" : "s"} since, which read only the lane`,
      async () => {
        const estate = makeOfflineEstate();
        estate.scenario.flooded = FLOODED;
        await liveRun(estate, 1);
        estate.clock.advance(HOUR / 4);
        marked(estate, await liveRun(estate, 2, { again: true, profile: "log" }), "scheduled");
        let index = 3;
        for (let t = 0; t < triggered; t++) {
          estate.clock.advance(HOUR / (triggered + 1));
          marked(estate, await liveRun(estate, index++, { again: true, profile: "log" }), "tick");
        }
        estate.clock.advance(HOUR / (triggered + 1));
        const next = capture();
        const r = await liveRun(estate, index, { again: true, profile: "log", log: next.log });
        expect(homeEvents(r)).toMatchObject({ status: "PARTIAL", reason: "PaginationIncomplete" });
        expect(r.state).toBe("COMPLETE");
        expect(gapOf(next.lines)).toBeUndefined();
      },
      TIMEOUT,
    );
  }
});

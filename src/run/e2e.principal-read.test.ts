import { Writable } from "node:stream";
import { describe, expect, it } from "vitest";
import { createObsLogger } from "../log.js";
import type { Finding } from "../model/finding.js";
import { CODES } from "../rules/core/V-003.js";
import { BENCH_ROLE_EVENT_ID, makeOfflineEstate } from "./__fixtures__/estate.js";
import { liveRun } from "./__fixtures__/live-runs.js";

// End-to-end through the production stages: a full run, then a person makes a role between two scans while the hub region's
// trail is busy with the install's own churn. Every named lookup there costs half a minute, so each slice reads one name
// and `rest` reaches CreateUser only; the principal-creation read still reads CreateRole first. V-003 reports the role
// on the change check and on the next full run, and the run log names the read's numbers.

const HOUR = 60 * 60 * 1000;
const CHURN = 300;
const TIMEOUT = 240_000;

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

const newRole = (findings: readonly Finding[]) =>
  findings.filter(
    (f) =>
      f.rule_id === "V-003" &&
      f.facts.code === CODES.new_role &&
      f.evidence.some((e) => e.ref === `t/${BENCH_ROLE_EVENT_ID}`),
  );

describe("a role made between two scans behind the install's churn", () => {
  it(
    "is reported by the next change check and the next full run, and the log names what each read",
    async () => {
      const estate = makeOfflineEstate();
      await liveRun(estate, 1);
      // The change checks' own first run sets their baseline; the role comes after it.
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });
      estate.clock.advance(HOUR);
      estate.scenario.bench = {
        at: new Date(estate.clock.now() - 20 * 60_000).toISOString(),
        churn: CHURN,
        pageCostMs: 30_000,
      };

      const check = capture();
      const hourly = await liveRun(estate, 3, { again: true, profile: "log", log: check.log });
      expect(newRole(hourly.artifacts.findings).map((f) => f.state)).toEqual(["NEW"]);
      const announced = newRole(hourly.artifacts.findings)[0] as Finding;

      estate.clock.advance(HOUR);
      const sweep = capture();
      const full = await liveRun(estate, 4, { again: true, log: sweep.log });
      // The hourly check announced it: the full board holds it open from then, never NEW a second time.
      const [f] = newRole(full.artifacts.findings);
      expect(f).toMatchObject({
        state: "PERSISTING",
        finding_id: announced.finding_id,
        first_seen: announced.first_seen,
        title: "IAM role created",
        facts: { by_deployer: false },
      });

      for (const { lines } of [check, sweep]) {
        // The hub region's read ran out of time, says so, and still read CreateRole whole.
        const reads = lines.filter((l) => l.msg === "collect.events.read" && l.status === "PARTIAL");
        expect(reads.length).toBeGreaterThan(0);
        expect(reads[0]).toMatchObject({
          principal_whole: true,
          principal_unread: 0,
          names_unread: expect.any(Number),
        });
        expect(reads[0]?.names_unread as number).toBeGreaterThan(0);
        // V-003's input on its rules.totals row: the CreateRole it was handed, and its watched names left unread.
        const totals = lines.find((l) => l.msg === "rules.totals") as {
          rules_status: { rule: string; events?: number }[];
        };
        const v003 = totals.rules_status.find((r) => r.rule === "V-003");
        expect(v003?.events).toBeGreaterThan(0);
        expect(v003).toMatchObject({ names_unread: expect.any(Number), names_whole: expect.any(Number) });
      }
    },
    TIMEOUT,
  );
});

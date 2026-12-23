import { describe, expect, it } from "vitest";
import { ALB_ENI_DESCRIPTION, edgeEni, guardDutyEndpointEni } from "../../collectors/aws/__fixtures__/ec2.js";
import { isWardenAlbEni } from "../../collectors/aws/ec2.js";
import { answersOnly } from "../../model/edge-interface.js";
import { baseDraft, iso, T0, witnessView } from "../../obs/__fixtures__/telemetry.js";
import {
  defendDeployingTold,
  defendSweepState,
  type HealthInput,
  healthOf,
  recentRunOf,
  unansweredOf,
} from "../../obs/health.js";
import { buildTelemetry, type RunTelemetry } from "../../obs/telemetry.js";
import { ASSURANCE_ROWS } from "../../rules/selfcodes/core.js";
import type { ConsoleHealthRead } from "../types.js";
import { consoleHeadline, healthChrome, tileRow, validHealth, verdictLine } from "./health.js";

// A healthy install a few minutes after its first full scan: Defend on and reported, its verifier not yet through its
// first healthy sweep inside its bound, and GuardDuty's own endpoint interface beside the load balancer's two in a
// console endpoint subnet. Neither leads the status line: Defend's tile is not due yet, and the endpoint is no row.

const HOUR = 3_600_000;
const FINISH = T0 + 600_000;
const NOW = FINISH + 600_000;
const SILENT = 2_147_483_647;

const ENIS = [
  edgeEni("alb", "eni-0a00000000000000a"),
  edgeEni("alb", "eni-0a00000000000000b"),
  guardDutyEndpointEni("eni-0d000000000000001"),
];

function telemetry(profile: "full" | "log", codes: RunTelemetry["self_codes"] = []): RunTelemetry {
  const d = baseDraft();
  d.profile = profile;
  d.collect.status.OK = 900;
  d.collect.cells_expected = 900;
  d.alarms_read_at = iso(T0);
  d.integrity.authority = { seq: 1, ok: true, refused_new: 0, pending_locked: 0, active_quiet: 0, keepers: 2 };
  if (profile === "full") {
    d.integrity.defend = {
      seq: 0,
      live: 0,
      applied_24h: 0,
      reverted_24h: 0,
      refused_24h: 0,
      paused: false,
      tick_age_s: SILENT,
    };
    d.self_codes = [...codes];
  }
  return buildTelemetry(d, { scopeSize: 50 });
}

// The read the console builds from the health input, as consoleReaders does.
function consoleRead(): ConsoleHealthRead {
  const foreign = ENIS.filter(
    (e) => !isWardenAlbEni(e, { alb_eni_description: ALB_ENI_DESCRIPTION }) && !answersOnly(e),
  );
  const deploying = { code: "DEFEND_DEPLOYING" as const, band: "high" as const, since: iso(T0), first_this_run: true };
  const edge = { code: "CONSOLE_EDGE_SUBNET" as const, band: "high" as const, since: iso(T0), first_this_run: true };
  const full = telemetry("full", [deploying, ...(foreign.length > 0 ? [edge] : [])]);
  const log = telemetry("log");
  const w = witnessView();
  w.at = iso(FINISH + 300_000);
  w.heads = { full: full.run_id, log: log.run_id };
  const input: HealthInput = {
    telemetry: { full, log, orders: null },
    heads: {
      full: { run_id: full.run_id, state: "COMPLETE", finished_at: iso(FINISH), ingested_at: iso(FINISH + 5_000) },
      log: { run_id: log.run_id, state: "COMPLETE", finished_at: iso(FINISH), ingested_at: iso(FINISH + 5_000) },
      orders: null,
    },
    recent_full: [recentRunOf(full)],
    orders_on: false,
    witness: w,
    witness_prev: null,
    witness_absent: false,
    intervals_s: { full: 6 * 3600, log: 3600 },
    exports: [],
    scrape: null,
    projection_at: null,
    filters: "match",
    rollups: { missing: 0, unsealed: 0 },
    now: {
      local_ms: NOW,
      aws_ms: NOW,
      skew_ms: 0,
      now: { early: NOW, late: NOW },
      skewed: false,
      slow_readings: 0,
    },
    assurance: { rows: ASSURANCE_ROWS.map((id) => ({ id, drift: false })) },
    defend_fold: "on",
    defend_first_due: null,
    defend_reported_at: T0 - 5 * 60_000,
    defend_deploy_until: NOW + HOUR,
  };
  const verdict = healthOf(input, "full");
  const own = defendDeployingTold(input)
    ? full.self_codes.filter((c) => c.code !== "DEFEND_DEPLOYING")
    : full.self_codes;
  const sweep = defendSweepState(input);
  const read = validHealth({
    full: verdict as ConsoleHealthRead["full"],
    integrity: healthOf(input, "integrity") as ConsoleHealthRead["integrity"],
    reads: { ok: 900, wanted: 900, unwatched: 0 },
    defend_on: true,
    self_codes: own.flatMap((c) =>
      c.band === "critical" || c.band === "high" ? [{ code: c.code, band: c.band }] : [],
    ),
    unanswered: unansweredOf(input, verdict),
    ...(sweep === null ? {} : { defend_sweep: sweep }),
  });
  if (read === null) throw new Error("the health read did not validate");
  return read;
}

const text = (html: string): string => html.replace(/<[^>]+>/g, "").replace(/&#39;/g, "'");

describe("a healthy install with a young reported Defend and GuardDuty's endpoint beside the console", () => {
  it("leads the status line with neither, and Defend's tile reads Not due yet", () => {
    const v = consoleRead();
    expect(v.defend_sweep).toBe("young");
    const status = [consoleHeadline(v), text(verdictLine(v)), healthChrome(v, NOW).healthHeadline].join("\n");
    for (const words of ["Defend is paused", "still being deployed", "foreign", "console endpoint subnet"]) {
      expect(status, words).not.toContain(words);
    }
    expect(status).not.toMatch(/foreign/i);
    const tile = /<a class="tile tile-(\w+)"[^>]*><span class="tile-name">Defend<\/span>(.*?)<\/a>/.exec(tileRow(v));
    expect(tile?.[1]).toBe("due");
    expect(text(tile?.[2] ?? "")).toBe("Not due yet");
  });
});

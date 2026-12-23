import { describe, expect, it } from "vitest";
import { estateBoard, ownHealthOf } from "../console/model/own-health.js";
import { renderFindings } from "../console/pages/findings.js";
import { needRows, validHealth } from "../console/pages/health.js";
import { consoleReaders } from "../console/readers.js";
import { createObsLogger } from "../log.js";
import type { InstanceId } from "../model/index.js";
import { sweepDashboardInput } from "../render/dashboard.js";
import type { DashboardInput } from "../render/dashboard-types.js";
import { type DeadmanReads, deadmanAlarmName } from "../selfcheck/deadman.js";
import { StateStore } from "../state/s3.js";
import { type Estate, healthyDeadmanReads, makeOfflineEstate } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";

// A healthy new install after its first full scan, with one thing of Warden's own not done yet: the pager topic's
// e-mail subscription is unconfirmed. That is Install's to say, not the estate's: Findings' counts and list hold no
// self code, and Install's Needs a person holds it. A change check answers the row from its own read of the daily alarm
// it is about, never from the hourly one.

const HOUR = 60 * 60 * 1000;
const TIMEOUT = 240_000;
const CODE = "DEADMAN_UNSUBSCRIBED";
const quiet = createObsLogger({ level: "silent" });

function pending(): DeadmanReads {
  return {
    ...healthyDeadmanReads(),
    listSubscriptionsByTopic: () =>
      Promise.resolve({
        Subscriptions: [{ SubscriptionArn: "PendingConfirmation", Protocol: "email", Endpoint: "ops@example.com" }],
      }),
  };
}

function refused(): DeadmanReads {
  const denied = () => {
    const e = new Error("not authorized");
    e.name = "AccessDeniedException";
    Object.assign(e, { $metadata: { httpStatusCode: 403 }, $fault: "client" });
    return Promise.reject(e);
  };
  return { ...healthyDeadmanReads(), listSubscriptionsByTopic: denied };
}

function store(estate: Estate): StateStore {
  return new StateStore({
    s3: estate.bucket.client,
    bucket: "unused",
    instance_id: LIVE_INSTANCE as InstanceId,
    log: quiet,
  });
}

// What Install's Needs a person lists, as the console reads it.
async function installCodes(estate: Estate): Promise<string[]> {
  const readers = consoleReaders({
    state: store(estate),
    defendOn: () => Promise.resolve(false),
    dashboard: () => Promise.resolve(null),
    nowMs: () => estate.clock.now(),
    ttlMs: 0,
  });
  const v = validHealth(await readers.health());
  if (v === null) throw new Error("the health read did not validate");
  return needRows(v).flatMap((r) => (r.code === null ? [] : [r.code]));
}

async function boards(estate: Estate): Promise<{ full: DashboardInput; log: DashboardInput | null }> {
  const s = store(estate);
  const full = (await s.getDashboardCurrent())?.input;
  if (full === undefined) throw new Error("no full board");
  const log = (await s.withProfile("log").getDashboardCurrent())?.input ?? null;
  return { full, log };
}

const ownOf = (b: DashboardInput, state?: string) =>
  ownHealthOf(b).filter(
    (f) => f.title === "Dead-man alarm has no confirmed subscription" && (state === undefined || f.state === state),
  );

async function firstScan(): Promise<Estate> {
  const estate = makeOfflineEstate();
  estate.deadman = pending();
  await liveRun(estate, 1);
  return estate;
}

// The daily dead-man alarm with its actions switched off, while the hourly one pages as it should.
function dailyOff(): DeadmanReads {
  const healthy = healthyDeadmanReads();
  return {
    ...healthy,
    describeAlarms: async (input: { alarmNames?: readonly string[] }) => {
      const out = (await healthy.describeAlarms(input as never)) as { MetricAlarms: { AlarmName: string }[] };
      return {
        MetricAlarms: out.MetricAlarms.map((a) =>
          a.AlarmName === deadmanAlarmName("", "full") ? { ...a, ActionsEnabled: false } : a,
        ),
      };
    },
  };
}

describe("Warden's own health on a healthy new install", () => {
  it(
    "is Install's after the first full scan, never the estate's Findings",
    async () => {
      const estate = await firstScan();
      const { full } = await boards(estate);
      expect(ownOf(full).map((f) => f.state)).toEqual(["BASELINE"]);

      // The estate's view: no self code in its list or its counts, and the page never names one.
      const seen = estateBoard(sweepDashboardInput(full));
      expect(seen.findings.some((f) => f.rule_id === "V-025")).toBe(false);
      expect(full.findings.some((f) => f.rule_id === "V-025" && f.severity === "high")).toBe(true);
      const page = renderFindings(seen, new URLSearchParams());
      expect(page.body).not.toContain("Dead-man alarm has no confirmed subscription");
      expect(page.body).not.toContain("V-025");
      // Install's view holds it.
      expect(await installCodes(estate)).toContain(CODE);
    },
    TIMEOUT,
  );

  it(
    "clears from Install at the change check that reads the daily alarm's subscription confirmed",
    async () => {
      const estate = await firstScan();
      estate.deadman = healthyDeadmanReads();
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });
      const after = await boards(estate);
      expect(after.log === null ? [] : ownOf(after.log, "RESOLVED")).toHaveLength(1);
      expect(await installCodes(estate)).not.toContain(CODE);
    },
    TIMEOUT,
  );

  it(
    "stays on Install when the daily alarm cannot page while the change check's own hourly alarm is healthy",
    async () => {
      const estate = makeOfflineEstate();
      estate.deadman = dailyOff();
      await liveRun(estate, 1);
      expect(await installCodes(estate)).toContain(CODE);
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });
      expect(await installCodes(estate)).toContain(CODE);
    },
    TIMEOUT,
  );

  it(
    "stays on Install when the change check could not list the topic's subscriptions",
    async () => {
      const estate = await firstScan();
      estate.deadman = refused();
      estate.clock.advance(HOUR / 4);
      await liveRun(estate, 2, { again: true, profile: "log" });
      const after = await boards(estate);
      expect(after.log === null ? [] : ownOf(after.log, "UNOBSERVED")).toHaveLength(1);
      expect(await installCodes(estate)).toContain(CODE);
    },
    TIMEOUT,
  );
});

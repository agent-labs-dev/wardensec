import { describe, expect, it, vi } from "vitest";
import { FoldClock } from "../authority/time.js";
import type { TrailEvent } from "../collectors/aws/trail-event.js";
import { readSnapshot } from "../console/model/cases.js";
import { dateTimeWords } from "../console/words/when.js";
import { CaseIndex } from "../model/case-index.js";
import { stateKeys } from "../model/index.js";
import { keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS, testLicense } from "../testing/authority-run.js";
import { HOME_REGION, HUB, makeOfflineEstate, TRAIL_ARN } from "./__fixtures__/estate.js";
import { LIVE_INSTANCE, liveRun } from "./__fixtures__/live-runs.js";

// A fresh install whose account logged a trail stop and its restart hours before the install existed, inside the 25 h
// the first runs read back. A key minted before that stop is used after the install began watching, so the change
// check opens a case one of whose actors was last seen before the stop.

vi.mock("../authority/kernel/licstate.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/licstate.js")>();
  return { ...real, builtInLicenseKeys: () => TEST_LICENSE_KEYS };
});
vi.mock("../authority/kernel/trust.js", async (importOriginal) => {
  const real = await importOriginal<typeof import("../authority/kernel/trust.js")>();
  return {
    ...real,
    ownTrust: (models?: Parameters<typeof real.ownTrust>[0]) => ({
      ...real.ownTrust(models),
      license_keys: TEST_LICENSE_KEY_FILE.map((k) => ({ ...k })),
    }),
  };
});

const HOUR = 60 * 60 * 1000;
const TIMEOUT = 240_000;
// The could-not-check lines about a log source; a case also lists its unchecked reach and reads there.
const trailLines = <T>(lines: readonly T[]): T[] => lines.filter((l) => JSON.stringify(l).includes("trail"));
const KEY = "AKIAEXAMPLETRAILGAP1";

let serial = 0;
const uuid = () => `7d2e3f40-5162-4a73-8c84-${(++serial).toString(16).padStart(12, "0")}`;

function call(name: string, source: string, at: number, request: Record<string, unknown>): TrailEvent {
  return {
    eventVersion: "1.09",
    eventID: uuid(),
    eventTime: new Date(at).toISOString(),
    eventName: name,
    eventSource: `${source}.amazonaws.com`,
    awsRegion: HOME_REGION,
    readOnly: false,
    sourceIPAddress: "198.51.100.41",
    userAgent: "aws-cli/2.17.0 md/awscrt#0.20 os/linux",
    recipientAccountId: HUB,
    userIdentity: {
      type: "AssumedRole",
      principalId: "AROAEXAMPLEOPSADMIN:ops",
      arn: `arn:aws:sts::${HUB}:assumed-role/ops-admin/ops`,
      accountId: HUB,
      accessKeyId: "ASIAEXAMPLETRAILGAP1",
      sessionContext: {
        sessionIssuer: {
          type: "Role",
          principalId: "AROAEXAMPLEOPSADMIN",
          arn: `arn:aws:iam::${HUB}:role/ops-admin`,
          accountId: HUB,
          userName: "ops-admin",
        },
        attributes: { creationDate: new Date(at).toISOString(), mfaAuthenticated: "true" },
      },
    },
    requestParameters: request,
    responseElements: null,
  } as TrailEvent;
}

describe("a trail stop and start before the install existed", () => {
  it(
    "with a ledger that cannot be read, each chain judges from its own first read end: the stop stays untold",
    async () => {
      const estate = makeOfflineEstate();
      const t0 = estate.clock.now();
      const mint = {
        ...call("CreateAccessKey", "iam", t0 - 7 * HOUR, { userName: "deploy-bot" }),
        responseElements: { accessKey: { accessKeyId: KEY, userName: "deploy-bot", status: "Active" } },
      } as TrailEvent;
      estate.scenario.history = [
        mint,
        call("StopLogging", "cloudtrail", t0 - 6 * HOUR, { name: TRAIL_ARN }),
        call("StartLogging", "cloudtrail", t0 - 6 * HOUR + 92_000, { name: TRAIL_ARN }),
      ];
      // No ledger wired: no fold reads genesis, so nothing is recorded and each run falls back.
      const full = await liveRun(estate, 1);
      expect(full.artifacts.manifest?.watching_since).toBeUndefined();
      estate.clock.advance(HOUR / 4);
      const first = await liveRun(estate, 2, { again: true, profile: "log" });
      expect(first.artifacts.manifest?.watching_since).toBeUndefined();
      const use = {
        ...call("UpdateTrail", "cloudtrail", t0 + HOUR, { name: TRAIL_ARN, isMultiRegionTrail: false }),
        userIdentity: {
          type: "IAMUser",
          principalId: "AIDAEXAMPLEDEPLOYBOT",
          arn: `arn:aws:iam::${HUB}:user/deploy-bot`,
          accountId: HUB,
          accessKeyId: KEY,
          userName: "deploy-bot",
        },
      } as TrailEvent;
      estate.scenario.history = [...estate.scenario.history, use];
      estate.clock.advance(HOUR);
      const hourly = await liveRun(estate, 3, { again: true, profile: "log" });
      expect(hourly.artifacts.manifest?.watching_since).toBeUndefined();

      const scope = { instance_id: LIVE_INSTANCE, profile: "log" as const };
      const index = CaseIndex.parse(estate.bucket.getJson(stateKeys.runCases(scope, hourly.run_id)));
      expect(index.cases.filter((c) => c.status !== "closed").length).toBeGreaterThan(0);
      expect(index.cases.filter((c) => c.phase === "blind")).toEqual([]);
      const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
      if (!read.ok) throw new Error(`snapshot: ${read.path}`);
      expect(read.value.now.state).not.toBe("blinded");
      expect(read.value.cases.filter((c) => c.phase === "blind" || (c.dark ?? []).length > 0)).toEqual([]);
      expect(read.value.cases.flatMap((c) => trailLines(c.could_not_check))).toEqual([]);
    },
    TIMEOUT,
  );

  it(
    "darkens nothing on the change checks: no Blinded case, Now and the cases read the same state",
    async () => {
      const estate = makeOfflineEstate();
      const t0 = estate.clock.now();
      const mint = {
        ...call("CreateAccessKey", "iam", t0 - 7 * HOUR, { userName: "deploy-bot" }),
        responseElements: { accessKey: { accessKeyId: KEY, userName: "deploy-bot", status: "Active" } },
      } as TrailEvent;
      estate.scenario.history = [
        mint,
        call("StopLogging", "cloudtrail", t0 - 6 * HOUR, { name: TRAIL_ARN }),
        call("StartLogging", "cloudtrail", t0 - 6 * HOUR + 92_000, { name: TRAIL_ARN }),
      ];
      // The owner signed genesis an hour before the first full run: the install watches from it.
      const L = new Ledger(HUB, LIVE_INSTANCE);
      L.t = t0 - HOUR;
      L.genesis([newKey(keeperId(1))], undefined, {
        license: testLicense({ hub: HUB, issued: L.t - 24 * HOUR, expires: L.t + 7200 * HOUR, features: ["watch"] }),
      });
      const deps = {
        authority: () => ledgerSources(L, () => ({})),
        authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
      };
      const full = await liveRun(estate, 1, { deps });
      const since = full.artifacts.manifest?.watching_since;
      expect(since).toBe(new Date(t0 - HOUR).toISOString());
      estate.clock.advance(HOUR / 4);
      const first = await liveRun(estate, 2, { again: true, profile: "log", deps });
      // The minted key turns a trail single-region an hour into the watch.
      const use = {
        ...call("UpdateTrail", "cloudtrail", t0 + HOUR, { name: TRAIL_ARN, isMultiRegionTrail: false }),
        userIdentity: {
          type: "IAMUser",
          principalId: "AIDAEXAMPLEDEPLOYBOT",
          arn: `arn:aws:iam::${HUB}:user/deploy-bot`,
          accountId: HUB,
          accessKeyId: KEY,
          userName: "deploy-bot",
        },
      } as TrailEvent;
      estate.scenario.history = [...estate.scenario.history, use];
      estate.clock.advance(HOUR);
      const hourly = await liveRun(estate, 3, { again: true, profile: "log", deps });
      // The change checks judge from the install's own watch start, the one the full run recorded.
      expect(first.artifacts.manifest?.watching_since).toBe(since);
      expect(hourly.artifacts.manifest?.watching_since).toBe(since);

      const scope = { instance_id: LIVE_INSTANCE, profile: "log" as const };
      const index = CaseIndex.parse(estate.bucket.getJson(stateKeys.runCases(scope, hourly.run_id)));
      expect(index.cases.filter((c) => c.status !== "closed").length).toBeGreaterThan(0);
      expect(index.cases.filter((c) => c.phase === "blind")).toEqual([]);
      const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
      if (!read.ok) throw new Error(`snapshot: ${read.path}`);
      const live = read.value;
      expect(live.now.state).not.toBe("blinded");
      expect(live.cases.filter((c) => c.phase === "blind" || (c.dark ?? []).length > 0)).toEqual([]);
      // The gap ended before the watch began: nothing to tell on any case.
      expect(live.cases.flatMap((c) => trailLines(c.could_not_check))).toEqual([]);

      // After the key's last call, the trail is stopped and logging again by the next change check.
      const at = estate.clock.now();
      // As LookupEvents' CloudTrailEvent carries them: no resources, the trail named by the request alone.
      estate.scenario.history = [
        ...estate.scenario.history,
        call("StopLogging", "cloudtrail", at + 5 * 60_000, { name: "org-trail" }),
        call("StartLogging", "cloudtrail", at + 15 * 60_000, { name: TRAIL_ARN }),
      ];
      estate.clock.advance(HOUR);
      const next = await liveRun(estate, 4, { again: true, profile: "log", deps });
      const after = CaseIndex.parse(estate.bucket.getJson(stateKeys.runCases(scope, next.run_id)));
      expect(after.cases.filter((c) => c.phase === "blind")).toEqual([]);
      const reread = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
      if (!reread.ok) throw new Error(`snapshot: ${reread.path}`);
      // Now, the cases and the case page agree: nothing dark now, and the closed gap told once on the case.
      expect(reread.value.now.state).not.toBe("blinded");
      expect(reread.value.cases.filter((c) => c.phase === "blind" || (c.dark ?? []).length > 0)).toEqual([]);
      const told = reread.value.cases.map((c) => trailLines(c.could_not_check).map((l) => JSON.stringify(l)));
      expect(told.some((l) => l.length === 1 && l[0]?.includes("was off from"))).toBe(true);
      expect(told.flat().filter((l) => !l.includes("was off from"))).toEqual([]);
      // From the stop's own event time to the restart's, on the case of the session that made both.
      const window = `was off from ${dateTimeWords(at + 5 * 60_000)} to ${dateTimeWords(at + 15 * 60_000)};`;
      expect(told.flat().every((l) => l.includes(window))).toBe(true);
      const ops = reread.value.cases.filter((c) => trailLines(c.could_not_check).length > 0);
      expect(ops.length).toBeGreaterThan(0);
      expect(ops.every((c) => JSON.stringify(c.actors).includes("ops-admin"))).toBe(true);
    },
    TIMEOUT,
  );
});

// A first day, run by run: the trail stopped and started again before the owner's first signature, a re-apply's
// StartLogging on the trail while it logs after it, then a real stop and its start. Stops are read by name over the whole
// window; a StartLogging only through the write sample, which a starved lookup quota cuts short.
async function theDay(
  capped: boolean,
  revert = false,
): Promise<{ quiet: string[]; noop: string[]; real: string[]; window: string }> {
  const estate = makeOfflineEstate();
  const t0 = estate.clock.now();
  const mint = {
    ...call("CreateAccessKey", "iam", t0 - 7 * HOUR, { userName: "deploy-bot" }),
    responseElements: { accessKey: { accessKeyId: KEY, userName: "deploy-bot", status: "Active" } },
  } as TrailEvent;
  const used = (at: number) =>
    ({
      ...call("UpdateTrail", "cloudtrail", at, { name: TRAIL_ARN, isMultiRegionTrail: false }),
      userIdentity: {
        type: "IAMUser",
        principalId: "AIDAEXAMPLEDEPLOYBOT",
        arn: `arn:aws:iam::${HUB}:user/deploy-bot`,
        accountId: HUB,
        accessKeyId: KEY,
        userName: "deploy-bot",
      },
    }) as TrailEvent;
  estate.scenario.history = [
    mint,
    call("StopLogging", "cloudtrail", t0 - 35 * 60_000, { name: TRAIL_ARN }),
    call("StartLogging", "cloudtrail", t0 - 35 * 60_000 + 91_000, { name: "org-trail" }),
  ];
  // Genesis after the pair, before the first full run.
  const L = new Ledger(HUB, LIVE_INSTANCE);
  L.t = t0 - 10 * 60_000;
  L.genesis([newKey(keeperId(1))], undefined, {
    license: testLicense({ hub: HUB, issued: L.t - 24 * HOUR, expires: L.t + 7200 * HOUR, features: ["watch"] }),
  });
  const deps = {
    authority: () => ledgerSources(L, () => ({})),
    authorityClock: () => new FoldClock({ wall: () => estate.clock.now(), mono: () => 0 }),
  };
  const told = () => {
    const read = readSnapshot(estate.bucket.getJson(stateKeys.liveSnapshot(LIVE_INSTANCE)));
    if (!read.ok) throw new Error(`snapshot: ${read.path}`);
    return read.value.cases.flatMap((c) => trailLines(c.could_not_check).map((l) => JSON.stringify(l)));
  };
  await liveRun(estate, 1, { deps });
  estate.clock.advance(HOUR / 4);
  await liveRun(estate, 2, { again: true, profile: "log", deps });
  let at = estate.clock.now();
  estate.scenario.history = [...estate.scenario.history, used(at + 5 * 60_000)];
  estate.clock.advance(HOUR);
  const first = await liveRun(estate, 3, { again: true, profile: "log", deps });
  const scope = { instance_id: LIVE_INSTANCE, profile: "log" as const };
  const open = CaseIndex.parse(estate.bucket.getJson(stateKeys.runCases(scope, first.run_id)));
  expect(open.cases.filter((c) => c.status !== "closed").length).toBeGreaterThan(0);
  const quiet = told();
  if (revert) return theRevert(estate, deps, told, quiet, capped);
  // A re-apply calls StartLogging on the trail while it logs; the key is used again after it.
  at = estate.clock.now();
  if (capped) estate.scenario.writesThrottledBefore = new Date(at).toISOString();
  estate.scenario.history = [
    ...estate.scenario.history,
    call("StartLogging", "cloudtrail", at + 5 * 60_000, { name: "org-trail" }),
    used(at + 10 * 60_000),
  ];
  estate.clock.advance(HOUR);
  await liveRun(estate, 4, { again: true, profile: "log", deps });
  const noop = told();
  // A real stop and its start, the key used before and after.
  at = estate.clock.now();
  estate.scenario.history = [
    ...estate.scenario.history,
    used(at + 2 * 60_000),
    call("StopLogging", "cloudtrail", at + 5 * 60_000, { name: "org-trail" }),
    call("StartLogging", "cloudtrail", at + 5 * 60_000 + 92_000, { name: "org-trail" }),
    used(at + 10 * 60_000),
  ];
  estate.clock.advance(HOUR);
  await liveRun(estate, 5, { again: true, profile: "log", deps });
  const window = `was off from ${dateTimeWords(at + 5 * 60_000)} to ${dateTimeWords(at + 5 * 60_000 + 92_000)};`;
  return { quiet, noop, real: told(), window };
}

// After the change checks above: a real stop and its start, then a re-apply's StartLogging on the trail while it logs,
// the write sample of the last check cut short between the real start and the re-apply.
async function theRevert(
  estate: ReturnType<typeof makeOfflineEstate>,
  deps: NonNullable<Parameters<typeof liveRun>[2]>["deps"],
  told: () => string[],
  quiet: string[],
  capped: boolean,
): Promise<{ quiet: string[]; noop: string[]; real: string[]; window: string }> {
  const at = estate.clock.now();
  const stop = at + 5 * 60_000;
  const start = stop + 92_000;
  estate.scenario.history = [
    ...(estate.scenario.history ?? []),
    call("StopLogging", "cloudtrail", stop, { name: "org-trail" }),
    call("StartLogging", "cloudtrail", start, { name: "org-trail" }),
  ];
  const deployBot = (estate.scenario.history ?? []).find((d) => d.userIdentity?.type === "IAMUser");
  if (deployBot === undefined) throw new Error("the day holds the key's use");
  const used = (when: number) =>
    ({ ...deployBot, eventID: uuid(), eventTime: new Date(when).toISOString() }) as TrailEvent;
  estate.scenario.history = [...estate.scenario.history, used(stop + 60_000), used(stop + 10 * 60_000)];
  if (capped) estate.scenario.writesThrottledBefore = new Date(start + 30 * 60_000).toISOString();
  estate.scenario.history = [
    ...estate.scenario.history,
    call("StartLogging", "cloudtrail", start + 40 * 60_000, { name: "org-trail" }),
    used(start + 45 * 60_000),
  ];
  estate.clock.advance(HOUR);
  await liveRun(estate, 4, { again: true, profile: "log", deps });
  const window = `was off from ${dateTimeWords(stop)} to ${dateTimeWords(start)};`;
  return { quiet, noop: [], real: told(), window };
}

const gaps = (lines: readonly string[]) => lines.filter((l) => l.includes("was off from"));

describe("a StartLogging on a trail that is already logging", () => {
  for (const capped of [false, true]) {
    it(
      `${capped ? "a write sample cut short before the re-apply" : "a whole read"}: only the real stop's window is told`,
      async () => {
        const day = await theDay(capped);
        // The pair before the watch is history, and a start on a logging trail opens nothing.
        expect(gaps(day.quiet)).toEqual([]);
        expect(gaps(day.noop)).toEqual([]);
        // The real stop and start: told once a case, from the stop's own time to the start's.
        const real = gaps(day.real);
        expect(real.length).toBeGreaterThan(0);
        expect(real.every((l) => l.includes(day.window) && l.split("was off from").length === 2)).toBe(true);
      },
      TIMEOUT,
    );

    it(
      `${capped ? "a write sample cut short between a real start and a re-apply" : "a whole read"}: the real stop's window ends at its own start`,
      async () => {
        const day = await theDay(capped, true);
        expect(gaps(day.quiet)).toEqual([]);
        const real = gaps(day.real);
        expect(real.length).toBeGreaterThan(0);
        expect(real.every((l) => l.includes(day.window) && l.split("was off from").length === 2)).toBe(true);
      },
      TIMEOUT,
    );
  }
});

import { describe, expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { FoldClock } from "../authority/time.js";
import { dateTimeWords } from "../console/words/when.js";
import { type LoadedConfig, WardenConfig } from "../model/config.js";
import { stateKeys } from "../model/manifest.js";
import { ulid } from "../model/ulid.js";
import { BUCKET, fakeBucket, INSTANCE, silentLog } from "../state/__fixtures__/fakes.js";
import { StateStore } from "../state/s3.js";
import { DAY, HOUR, type Ledger, MIN } from "../testing/authority-ledger.js";
import { ledgerSources, TEST_LICENSE_KEY_FILE, TEST_LICENSE_KEYS } from "../testing/authority-run.js";
import { licensedLedger, signPolicy } from "../testing/policy-change.js";
import { dueAtOf, evaluateGate, type GateDeps } from "./gate.js";
import type { GateContext } from "./lifecycle.js";
import {
  defaultSchedule,
  LOG_CADENCE,
  pauseLines,
  pauseWords,
  plainName,
  type ScanSchedule,
  scheduleOf,
} from "./schedule.js";
import { runGate } from "./stages.js";

// The scheduled run decides its cadence from the signed `scan.*` keys it folds at use, and a signed `scan.paused` stops
// scheduled runs with words that say who paused and until when.

// Policy writes need a license the shipped keys would verify: the test key stands in for them (e2e.authority.test.ts).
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

const iso = (ms: number) => new Date(ms).toISOString();
const ledger = () => licensedLedger(undefined, INSTANCE);

const foldAt = (L: Ledger, offsetMs = 0) => fold(L.input(), L.now(offsetMs));

function loaded(profile: "full" | "log" = "full"): LoadedConfig {
  const config = WardenConfig.parse({
    instance_id: INSTANCE,
    state: { bucket: BUCKET },
    admission: { managers: ["system:serviceaccount:argocd:argocd-application-controller"] },
    scan: { profile },
  });
  return { config, secrets: undefined, operators: undefined } as unknown as LoadedConfig;
}

function gateDeps(bucket: ReturnType<typeof fakeBucket>, nowMs: number, schedule: ScanSchedule): GateDeps {
  return {
    config: loaded(),
    schedule,
    store: new StateStore({ s3: bucket.client, bucket: BUCKET, instance_id: INSTANCE, log: silentLog }),
    run_id: ulid(nowMs, new Uint8Array(10).fill(7)),
    now: new Date(nowMs),
    log: silentLog,
    hostname: "wardensec-29200680-abcde",
  };
}

function ranAt(bucket: ReturnType<typeof fakeBucket>, atMs: number): void {
  const runId = ulid(atMs, new Uint8Array(10).fill(3));
  bucket.putJson(stateKeys.runStart(INSTANCE, runId), { v: 1, run_id: runId });
  bucket.putJson(stateKeys.manifest(INSTANCE, runId), { run_id: runId });
}

describe("the schedule read from the fold", () => {
  it("is the release's defaults while nothing is signed", () => {
    const { L } = ledger();
    const s = scheduleOf(foldAt(L), L.t);
    expect(s).toMatchObject({
      interval_seconds: 86_400,
      anchor_utc: "06:00",
      manual_min_gap_seconds: 1800,
      manual_max_per_day: 6,
      paused: null,
      earlier: null,
      source: "ledger",
    });
  });

  it("takes a signed interval, anchor and manual limits at the next fold", () => {
    const { L, k } = ledger();
    signPolicy(L, k, { key: "scan.interval_seconds", op: "set", value: 21_600 });
    signPolicy(L, k, { key: "scan.manual_max_per_day", op: "set", value: 12 });
    const s = scheduleOf(foldAt(L), L.t);
    expect(s.interval_seconds).toBe(21_600);
    expect(s.manual_max_per_day).toBe(12);
    expect(s.source).toBe("ledger");
  });

  it("holds the defaults with no pause when the fold is degraded, keeping the last known good's shorter interval", () => {
    const { L, k } = ledger();
    signPolicy(L, k, { key: "scan.interval_seconds", op: "set", value: 21_600 });
    const good = foldAt(L);
    expect(scheduleOf(good, L.t).interval_seconds).toBe(21_600);
    const degraded = fold(L.input({ hub: null }), L.now());
    expect(degraded.degraded).not.toBeNull();
    expect(scheduleOf(degraded, L.t)).toMatchObject({ interval_seconds: 86_400, paused: null, source: "defaults" });
    expect(scheduleOf(degraded, L.t, { lkg: good })).toMatchObject({ interval_seconds: 21_600, source: "defaults" });
  });

  // A Proof order carries a scan interval, and Watch ignores it: a test run is measured at the signed interval. The
  // schedule still names the run whose window holds the reading.
  it("ignores a Proof order's scan interval, inside its window and out", () => {
    const { L, k } = ledger();
    const created = Math.floor((L.t + MIN - 10_000) / 1000) * 1000;
    const from = created + 25 * HOUR;
    const until = from + 12 * HOUR;
    const isoS = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
    L.put(
      "proof.order",
      k.keeper,
      {
        run_id: "r7k2m9qa",
        pack_sha256: "5".repeat(64),
        boundary_sha256: "6".repeat(64),
        change_set_sha256: "7".repeat(64),
        scope: { accounts: [L.account], regions: ["eu-west-1"], clusters: [] },
        ceiling_usd_cents: 25_000,
        lake_line_cents: 1_200,
        scan_interval_s: 300,
        anchor: "lake",
        not_before: isoS(from),
        expires: isoS(until),
      },
      { key: k },
    );
    L.wait(25 * HOUR);
    const s = foldAt(L);
    expect(s.proof_records.orders).toHaveLength(1);
    // Before the window: the signed interval.
    expect(scheduleOf(s, from - 1).interval_seconds).toBe(86_400);
    expect(scheduleOf(s, from - 1).proof).toBeUndefined();
    // Inside it: still the signed interval, never the order's 300 s; the schedule says which run.
    expect(scheduleOf(s, from)).toMatchObject({
      interval_seconds: 86_400,
      proof: { run_id: "r7k2m9qa", until_ms: until },
    });
    expect(scheduleOf(s, until - 1).interval_seconds).toBe(86_400);
    // The log run keeps its fixed hour.
    expect(scheduleOf(s, from, { profile: "log" }).interval_seconds).toBe(LOG_CADENCE.interval_seconds);
    // From the window's end: the signed interval again.
    expect(scheduleOf(s, until).interval_seconds).toBe(86_400);
    expect(scheduleOf(s, until).proof).toBeUndefined();
  });

  it("never lets a Proof order slow Watch down", () => {
    const { L, k } = ledger();
    signPolicy(L, k, { key: "scan.interval_seconds", op: "set", value: 3600 });
    const created = Math.floor((L.t + MIN - 10_000) / 1000) * 1000;
    const from = created + 25 * HOUR;
    const isoS = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
    L.put(
      "proof.order",
      k.keeper,
      {
        run_id: "r7k2m9qb",
        pack_sha256: "5".repeat(64),
        boundary_sha256: "6".repeat(64),
        change_set_sha256: "7".repeat(64),
        scope: { accounts: [L.account], regions: ["eu-west-1"], clusters: [] },
        ceiling_usd_cents: 25_000,
        lake_line_cents: 0,
        scan_interval_s: 7200,
        anchor: "trail",
        not_before: isoS(from),
        expires: isoS(from + 6 * HOUR),
      },
      { key: k },
    );
    L.wait(25 * HOUR);
    const s = foldAt(L);
    expect(s.proof_records.orders).toHaveLength(1);
    expect(scheduleOf(s, from + HOUR)).toMatchObject({ interval_seconds: 3600, proof: { run_id: "r7k2m9qb" } });
  });

  it("is the defaults, unread, when there is no fold", () => {
    expect(scheduleOf(null, Date.now())).toEqual(defaultSchedule("unread"));
  });

  it("keeps the log profile hourly whatever the sweep's interval, and holds it to the same pause", () => {
    const { L, k } = ledger();
    signPolicy(L, k, { key: "scan.interval_seconds", op: "set", value: 21_600 });
    const s = scheduleOf(foldAt(L), L.t, { profile: "log" });
    expect(s.interval_seconds).toBe(LOG_CADENCE.interval_seconds);
    expect(s.anchor_utc).toBe(LOG_CADENCE.anchor_utc);
  });
});

describe("a signed pause", () => {
  function paused(days = 2) {
    const { L, k } = ledger();
    const until = Math.floor((L.t + days * DAY) / 1000) * 1000;
    signPolicy(
      L,
      k,
      { key: "scan.paused", op: "set", value: { until: iso(until).replace(/\.\d{3}Z$/, "Z") } },
      {
        expires_ms: until,
      },
    );
    // One keeper: a quiet change waits its solo lock before it takes effect.
    L.wait(13 * HOUR);
    return { L, k, until };
  }

  it("is in force after its lock and names who signed it and until when", () => {
    const { L, until } = paused();
    const s = scheduleOf(foldAt(L), L.t);
    expect(s.paused).toEqual({ until_ms: until, by: "AB" });
    expect(pauseWords(s.paused as NonNullable<ScanSchedule["paused"]>)).toBe(
      `Paused by AB until ${dateTimeWords(until)}.`,
    );
  });

  it("holds the scheduled run with the pause's words, and writes nothing", async () => {
    const { L } = paused();
    const s = scheduleOf(foldAt(L), L.t);
    const bucket = fakeBucket();
    ranAt(bucket, L.t - 3 * DAY);
    const before = new Map(bucket.objects);
    const verdict = await evaluateGate(gateDeps(bucket, L.t, s));
    expect(verdict).toMatchObject({ run: false, reason: "paused" });
    expect(verdict.sentence).toMatch(/^Paused by AB until /);
    expect(bucket.objects).toEqual(before);
  });

  it("ends at its until: the next scan runs the overdue sweep", async () => {
    const { L, until } = paused(1);
    const after = until + MIN - L.t;
    const s = scheduleOf(foldAt(L, after), L.t + after);
    expect(s.paused).toBeNull();
    const bucket = fakeBucket();
    ranAt(bucket, L.t - 3 * DAY);
    expect(await evaluateGate(gateDeps(bucket, L.t + after, s))).toMatchObject({ run: true, trigger: "scheduled" });
  });

  it("is said in the digest of a run during it and of the first run after it", () => {
    const { L, until } = paused(1);
    const s0 = L.t - 2 * DAY;
    expect(pauseLines(foldAt(L), s0, L.t)).toEqual([`Paused by AB until ${dateTimeWords(until)}.`]);
    const later = until + HOUR - L.t;
    expect(pauseLines(foldAt(L, later), s0, L.t + later)).toEqual([
      `Watching was paused by AB until ${dateTimeWords(until)}.`,
    ]);
    // A run that started after the pause ended has nothing to say about it.
    expect(pauseLines(foldAt(L, later), until + MIN, L.t + later)).toEqual([]);
  });

  it("is resumed by a loud unset at once", () => {
    const { L, k, until } = paused();
    signPolicy(
      L,
      k,
      { key: "scan.paused", op: "set", value: null },
      { before: { until: iso(until).replace(/\.\d{3}Z$/, "Z") } },
    );
    expect(scheduleOf(foldAt(L), L.t).paused).toBeNull();
  });
});

describe("the pause's words", () => {
  it("carry an approver's name as plain text only: no markup, mention or link", () => {
    expect(plainName("Ana O'Neil-Smith")).toBe("Ana O'Neil-Smith");
    expect(plainName("<!channel> <https://x.example|click>")).toBe("channel httpsx.exampleclick");
    expect(plainName("***")).toBeNull();
    expect(pauseWords({ until_ms: Date.UTC(2026, 9, 7), by: null })).toBe(
      "Paused by an approver until 7 Oct 2026, 00:00 UTC.",
    );
  });
});

describe("a cadence change runs at the earlier of the two times", () => {
  it("consults the old grid for one old interval after the change", () => {
    const { L, k } = ledger();
    // 05:00 UTC on the day of the change; the old anchor is 06:00, the new 18:00.
    L.t = Date.UTC(2026, 9, 6, 5, 0, 0);
    signPolicy(L, k, { key: "scan.anchor_utc", op: "set", value: "18:00" });
    const at0600 = Date.UTC(2026, 9, 6, 6, 0, 0);
    const s = scheduleOf(fold(L.input(), { early: at0600, late: at0600 }), at0600);
    expect(s.anchor_utc).toBe("18:00");
    expect(s.earlier).toEqual({ interval_seconds: 86_400, anchor_utc: "06:00" });
    expect(iso(dueAtOf(s, at0600))).toBe("2026-10-06T06:00:00.000Z");
    // A day later the old grid is not consulted.
    const nextDay = at0600 + DAY;
    expect(scheduleOf(fold(L.input(), { early: nextDay, late: nextDay }), nextDay).earlier).toBeNull();
  });
});

describe("the production gate (stages.ts runGate) folds the ledger", () => {
  function ctx(L: Ledger, nowMs: number): GateContext {
    return {
      run: {
        run_id: ulid(nowMs, new Uint8Array(10).fill(9)),
        config: loaded(),
        clock: { now: () => nowMs, sleep: () => Promise.resolve() },
        env: { HOSTNAME: "wardensec-29200680-abcde" },
        home_region: "us-east-1",
      },
      log: silentLog,
      clients: {},
      broker: { hub: () => Promise.resolve({ account: L.account }) },
    } as unknown as GateContext;
  }

  it("answers a signed pause from the bucket's ledger and a signed interval after it", async () => {
    const { L, k } = ledger();
    const until = Math.floor((L.t + DAY) / 1000) * 1000;
    const untilIso = iso(until).replace(/\.\d{3}Z$/, "Z");
    signPolicy(L, k, { key: "scan.paused", op: "set", value: { until: untilIso } }, { expires_ms: until });
    L.wait(13 * HOUR);
    const bucket = fakeBucket();
    ranAt(bucket, L.t - 3 * DAY);
    const gate = runGate({
      gateState: () => bucket.client,
      gateAuthority: () => ledgerSources(L),
      gateClock: () => new FoldClock({ wall: () => L.t, mono: () => 0 }),
      startDelaySeconds: () => 0,
    });
    const verdict = await gate(ctx(L, L.t));
    expect(verdict).toMatchObject({
      run: false,
      reason: "paused",
      sentence: `Paused by AB until ${dateTimeWords(until)}.`,
    });

    // Resumed: the overdue run is due at the next tick.
    signPolicy(L, k, { key: "scan.paused", op: "set", value: null }, { before: { until: untilIso } });
    expect(await gate(ctx(L, L.t))).toMatchObject({
      run: true,
      trigger: "scheduled",
      interval_seconds: 86_400,
    });
  });

  // the run reads its watch scope before its own fold, from the gate's.
  it("hands the run the signed watch scope of the gate's fold", async () => {
    const home = "us-east-1";
    const { L, k } = licensedLedger(undefined, INSTANCE, home);
    const narrow = { mode: "only", regions: [home, "us-west-2"] };
    const scope = {
      hub_account_id: L.account,
      home_region: home,
      own_cluster_arn: null,
      held_accounts: [],
      held_clusters: [],
    };
    signPolicy(L, k, { key: "scope.regions", op: "set", value: narrow }, { scope });
    L.wait(13 * HOUR);
    const bucket = fakeBucket();
    ranAt(bucket, L.t - 3 * DAY);
    const gate = runGate({
      gateState: () => bucket.client,
      gateAuthority: () => ledgerSources(L),
      gateClock: () => new FoldClock({ wall: () => L.t, mono: () => 0 }),
      startDelaySeconds: () => 0,
    });
    const verdict = await gate(ctx(L, L.t));
    expect(verdict.run).toBe(true);
    expect(verdict.run && verdict.policy?.scope.regions).toEqual(narrow);
  });
});

import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { cycleId, isoSeconds, serialiseReceipt } from "../../lane/receipt.js";
import { RunId } from "../../model/primitives.js";
import { dashboardHistory, dashboardInput, dashRunId } from "../../render/__fixtures__/dashboard.js";
import { sweepDashboardInput } from "../../render/dashboard.js";
import type { DashboardHistory, DashboardInput } from "../../render/dashboard-types.js";
import { manifestFor } from "../../state/__fixtures__/fakes.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, browserHeaders, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { UNREAD_WORDS } from "../live-read.js";
import { stateLiveSource } from "../live-source.js";
import { estate, type LiveSnapshot, NOT_RUNNING_WORDS, say } from "../model/cases.js";
import { LANE_STALE_MS } from "../model/live-audit.js";
import { handleConsoleRequest } from "../server.js";
import { dayClockWords } from "../words/verdict.js";

vi.mock("../../render/dashboard.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../render/dashboard.js")>();
  return { ...actual, sweepDashboardInput: vi.fn(actual.sweepDashboardInput) };
});

// GET /live.json: behind the whole gate, conditional on the live source's version, and honest when there is none.

async function harness(source?: DemoScenario) {
  const h = await consoleHarness();
  if (source !== undefined) h.deps.live = source;
  const get = (email: string, extra: Record<string, string> = {}) =>
    handleConsoleRequest(
      {
        method: "GET",
        url: "/live.json",
        headers: { ...browserHeaders(h.deps.identity, email, "GET", "/live.json"), ...extra },
        body: "",
      },
      h.deps,
    );
  return { h, get };
}

function scenario(seconds = 20): DemoScenario {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + seconds * 1000;
  return sc;
}

describe("GET /live.json", () => {
  it("answers the not-running words when no live source is wired, as production does today", async () => {
    const { get } = await harness();
    const res = await get(ALICE);
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toBe("application/json; charset=utf-8");
    expect(res.headers.etag).toBeUndefined();
    expect(JSON.parse(res.body)).toMatchObject({ v: 1, live: false, reason: "none", words: NOT_RUNNING_WORDS });
  });

  it("refuses a request with no verified sign-in, like every page", async () => {
    const { h } = await harness(scenario());
    const res = await handleConsoleRequest(
      { method: "GET", url: "/live.json", headers: { host: "console.wardensec.example.com" }, body: "" },
      h.deps,
    );
    expect(res.status).toBe(401);
    expect(res.body).not.toContain("under_attack");
  });

  it("serves a viewer, with an ETag on the version, and a 304 with no body when nothing changed", async () => {
    const { get } = await harness(scenario());
    const first = await get(VIEWER);
    expect(first.status).toBe(200);
    const etag = first.headers.etag;
    expect(etag).toMatch(/^"p1\.attack\.[0-9.]+\.(fresh|stale)\.viewer(?:\.f[0-9a-f]{12})?"$/);
    const body = JSON.parse(first.body);
    expect(body).toMatchObject({ v: 1, live: true, label: "Demo accounts", now: { state: "under_attack" } });
    const again = await get(VIEWER, { "if-none-match": etag as string });
    expect(again.status).toBe(304);
    expect(again.body).toBe("");
    expect(again.headers["content-type"]).toBeUndefined();
    expect(again.headers["content-security-policy"]).toContain("default-src 'none'");
    // Another role never shares a cached answer.
    expect((await get(ALICE, { "if-none-match": etag as string })).status).toBe(200);
  });

  it("validates the storage revision actually drawn, including a replacement between HEAD and GET", async () => {
    const { h, get } = await harness();
    const snapshot = await scenario().snapshot();
    let revision = "first";
    let reads = 0;
    h.deps.live = stateLiveSource({
      key: "live",
      head() {
        return Promise.resolve(revision);
      },
      get() {
        reads++;
        if (reads === 1) revision = "second";
        return Promise.resolve({ etag: revision, bytes: Buffer.from(JSON.stringify(snapshot)) });
      },
    });
    const first = await get(VIEWER);
    const conditional = { "if-none-match": first.headers.etag as string };
    expect(first.status).toBe(200);
    expect((await get(VIEWER, conditional)).status).toBe(304);
    expect(reads).toBe(1);
    h.clock.now = new Date(Date.parse(snapshot.at) + 3 * 60 * 60 * 1000);
    const stale = await get(VIEWER, conditional);
    expect(stale.status).toBe(200);
    expect(JSON.parse(stale.body).live).toBe(false);
    expect(stale.headers.etag).not.toBe(first.headers.etag);
    revision = "third";
    expect((await get(VIEWER, conditional)).status).toBe(200);
    expect(reads).toBe(2);
  });

  it("changes its ETag when the scenario moves", async () => {
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("attack", { wall: () => wall });
    const { get } = await harness(sc);
    const a = (await get(ALICE)).headers.etag;
    wall += 40_000;
    const b = await get(ALICE, { "if-none-match": a as string });
    expect(b.status).toBe(200);
    expect(b.headers.etag).not.toBe(a);
  });

  it("answers unread, never a half-read record and never not running, when the seam refuses or the source throws", async () => {
    const sc = scenario();
    const bad = {
      version: () => sc.version(),
      snapshot: async () => ({ ...(await sc.snapshot()), narrative: "everything is fine" }) as unknown as LiveSnapshot,
    };
    const h = await consoleHarness();
    h.deps.live = bad;
    const res = await h.get(ALICE, "/live.json");
    expect(JSON.parse(res.body)).toMatchObject({ live: false, reason: "unread", words: UNREAD_WORDS });
    h.deps.live = { version: () => Promise.reject(new Error("down")), snapshot: () => sc.snapshot() };
    expect(JSON.parse((await h.get(ALICE, "/live.json")).body)).toMatchObject({ live: false, reason: "unread" });
    h.deps.live = { version: () => sc.version(), snapshot: () => Promise.reject(new Error("down")) };
    expect(JSON.parse((await h.get(ALICE, "/live.json")).body)).toMatchObject({ live: false, reason: "unread" });
  });

  it("carries estate names quarantined and inert, whatever an attacker named things", async () => {
    const sc = scenario(200);
    const snap = structuredClone(await sc.snapshot());
    const entry = snap.cases[0]?.timeline[0];
    if (entry !== undefined) entry.sentence = say`Created ${estate("</script><script>alert(1)</script>")}.`;
    const h = await consoleHarness();
    h.deps.live = { version: () => sc.version(), snapshot: () => Promise.resolve(snap) };
    const res = await h.get(ALICE, "/live.json");
    expect(res.status).toBe(200);
    expect(res.body).not.toMatch(/[<>]/);
    expect(res.body).not.toContain("arn:aws");
  });

  it("is a GET only", async () => {
    const { h } = await harness(scenario());
    expect((await h.post(ALICE, "/live.json", {})).status).toBe(405);
  });

  it("exposes staleness, lane, forwarding, defend, and install_window and flags stale/degraded states honestly", async () => {
    const sc = scenario(20);
    const snap = structuredClone(await sc.snapshot());
    const snapTime = Date.parse("2026-12-05T18:43:28.000Z");
    snap.at = new Date(snapTime).toISOString();
    snap.now = {
      ...snap.now,
      state: "watching",
      headline: say`Warden is watching. No case is open.`,
      cause: null,
      last_event_at: new Date(snapTime - 23 * 60_000).toISOString(),
    };
    snap.cases = [];
    snap.plans = [];
    snap.needs_you = [];

    const { h, get } = await harness();
    h.deps.live = { version: () => Promise.resolve("v1"), snapshot: () => Promise.resolve(snap) };
    // 31 minutes after snapshot (54 minutes after last event)
    h.clock.now = new Date(snapTime + 31 * 60_000);
    h.deps.installAlarms = async () => ({
      at: h.clock.now.toISOString(),
      alarms: [
        {
          name: "wardensec-lane-stalled",
          state: "ALARM",
          pages: true,
          since: new Date(snapTime).toISOString(),
          condition: null,
        },
      ],
    });
    const shaNo = createHash("sha256").update("no", "utf8").digest("hex");
    const fold = {
      status: "folded",
      degraded: null,
      decisions: [],
      policy: {},
      defend: { on: null, pending: [{ path: "readback" }], off_by: null },
      license: { state: "valid", features: ["defend"] },
      install_records: {
        params: [{ stack: "gate", name: "GateBootstrap", shown: "no", value_sha256: shaNo, by: null, until_ms: null }],
      },
    } as unknown as FoldState;
    h.deps.authority = {
      fold: () => Promise.resolve(fold),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: () => null,
      outcomes: {} as never,
    };
    h.deps.defendDeployment = async () => null;
    h.deps.hubParameterStack = async () => ({
      retryAt: h.clock.now.getTime() + 30_000,
      checks: {
        gate: { verified: true, createdMs: h.clock.now.getTime() - 60_000, params: { GateBootstrap: "yes" } },
      },
    });

    const res = await get(VIEWER);
    expect(res.status).toBe(200);
    const body = JSON.parse(res.body);
    expect(body.snapshot_at).toBe(snap.at);
    expect(body.snapshot_age_s).toBe(31 * 60);
    expect(body.last_event_age_s).toBe(54 * 60);
    expect(body.stale).toBe(true);
    expect(body.live).toBe(false);
    expect(body.lane).toMatchObject({ state: "stalled" });
    expect(body.forwarding).toEqual({ receiving_regions: 0, total_regions: 0 });
    expect(body.defend).toMatchObject({ state: "not_deployed" });
    expect(body.defend.read_at).toBe(h.clock.now.toISOString());
    expect(body.install_window).toMatchObject({
      live_open: true,
      live_marker: "yes",
      signed_open: false,
      read_at: h.clock.now.toISOString(),
    });
    expect(body.counters.needs_you).toBeGreaterThan(0);
    expect(body.now.headline).not.toContain("Warden is watching");
    expect(body.now.state).toBe("not_watching");
  });

  it("returns 304 on an advancing clock when nothing changed and 200 when projected lag or coverage facts change", async () => {
    const sc = scenario();
    const snap = await sc.snapshot();
    const { h, get } = await harness();
    h.deps.live = {
      version: () => Promise.resolve(snap.version),
      snapshot: () => Promise.resolve(snap),
    };
    h.clock.now = new Date(Date.parse(snap.at) + 10_000);
    const first = await get(VIEWER);
    expect(first.status).toBe(200);
    const etag1 = first.headers.etag as string;

    // Advance the clock by 1.5 s with no underlying fact change -> MUST return 304 Not Modified with identical ETag.
    h.clock.now = new Date(h.clock.now.getTime() + 1_500);
    const second = await get(VIEWER, { "if-none-match": etag1 });
    expect(second.status).toBe(304);
    expect(second.headers.etag).toBe(etag1);

    // Changing live_lag.last_forwarded_at (even with identical snapshot version and same lag minute) -> MUST return 200.
    let forwardedMs = h.clock.now.getTime() - 30_000;
    const endedMs = h.clock.now.getTime() - 10_000;
    const startMs = h.clock.now.getTime() - 55_000;
    h.deps.laneHealth = () =>
      Promise.resolve({
        now_ms: h.clock.now.getTime(),
        latency: [],
        receipts: [
          serialiseReceipt({
            cycle_id: cycleId(startMs, "0000cafe"),
            started: isoSeconds(startMs),
            ended: isoSeconds(endedMs),
            received: 10,
            persisted: 10,
            deleted: 10,
            rejected: 0,
            oldest_age_s: 20,
            newest_event_time: isoSeconds(forwardedMs),
            per_scope: [],
            hits_by_rule: {},
            cases_seeded: 0,
            plans_requested: 0,
            budget_stops: 0,
          }),
        ],
      });
    const withLane1 = await get(VIEWER, { "if-none-match": etag1 });
    expect(withLane1.status).toBe(200);
    const etagLane1 = withLane1.headers.etag as string;
    forwardedMs = h.clock.now.getTime() - 15_000;
    const withLane2 = await get(VIEWER, { "if-none-match": etagLane1 });
    expect(withLane2.status).toBe(200);
    expect(JSON.parse(withLane2.body).live_lag.last_forwarded_at).toBe(isoSeconds(forwardedMs));

    // Changing hourly_failure cause/sentence also invalidates the ETag and returns 200.
    const etagLane2 = withLane2.headers.etag as string;
    h.deps.store.hourly = () => Promise.reject(Object.assign(new Error("AccessDenied"), { name: "AccessDenied" }));
    const withHourlyErr = await get(VIEWER, { "if-none-match": etagLane2 });
    expect(withHourlyErr.status).toBe(200);
    expect(JSON.parse(withHourlyErr.body).hourly_failure?.cause).toBe("denied");

    // Wired defendDeployment with no receipt, failed read, or stale (> 20 min) receipt still returns 304 on +1.5 s.
    const staleAtMs = h.clock.now.getTime() - 3 * 24 * 60 * 60 * 1000;
    const defendModes: readonly (readonly [string, NonNullable<typeof h.deps.defendDeployment>])[] = [
      ["null receipt", async () => null],
      ["failed read", async () => Promise.reject(new Error("AccessDenied"))],
      [
        "stale 3-day receipt",
        async () => ({
          at_ms: staleAtMs,
          stacks: "absent",
          record: null,
          since_ms: null,
        }),
      ],
    ];
    for (const [label, reader] of defendModes) {
      h.deps.defendDeployment = reader;
      const r1 = await get(VIEWER);
      expect(r1.status, `${label} initial`).toBe(200);
      const etag = r1.headers.etag as string;
      h.clock.now = new Date(h.clock.now.getTime() + 1_500);
      const r2 = await get(VIEWER, { "if-none-match": etag });
      expect(r2.status, `${label} +1.5s 304`).toBe(304);
      expect(r2.headers.etag, `${label} ETag stable`).toBe(etag);
    }
  });

  it("returns 200 with the newer defend.read_at and a new ETag when a newer Defend observation arrives", async () => {
    const sc = scenario();
    const snap = await sc.snapshot();
    const { h, get } = await harness();
    h.deps.live = {
      version: () => Promise.resolve(snap.version),
      snapshot: () => Promise.resolve(snap),
    };
    h.clock.now = new Date(Date.parse(snap.at) + 10_000);
    // The same Defend state twice: only the install service's observation time moves.
    let observedMs = h.clock.now.getTime() - 60_000;
    h.deps.defendDeployment = async () => ({ at_ms: observedMs, stacks: "absent", record: null, since_ms: null });
    const t1 = await get(VIEWER);
    expect(t1.status).toBe(200);
    const etag1 = t1.headers.etag as string;
    expect(JSON.parse(t1.body).defend.read_at).toBe(new Date(observedMs).toISOString());

    // Control: the same observation on an advancing clock is not a change.
    h.clock.now = new Date(h.clock.now.getTime() + 1_500);
    const same = await get(VIEWER, { "if-none-match": etag1 });
    expect(same.status).toBe(304);
    expect(same.headers.etag).toBe(etag1);

    observedMs = h.clock.now.getTime() - 30_000;
    h.clock.now = new Date(h.clock.now.getTime() + 1_500);
    const t2 = await get(VIEWER, { "if-none-match": etag1 });
    expect(t2.status).toBe(200);
    expect(t2.headers.etag).not.toBe(etag1);
    expect(JSON.parse(t2.body).defend.read_at).toBe(new Date(observedMs).toISOString());
  });
});

it("invalidates an unchanged snapshot when a failed board read changes only the verdict", async () => {
  const { h, get } = await harness(scenario());
  const later = (ms: number) => {
    h.clock.now = new Date(h.clock.now.getTime() + ms);
  };
  const good = await get(VIEWER);
  expect(JSON.parse(good.body).verdict.kind).toBe("working");
  later(1000);
  expect((await get(VIEWER, { "if-none-match": good.headers.etag as string })).status).toBe(304);
  // The last known state stands for a quarter of an hour, and says when it was read.
  h.deps.store.dashboard = () => Promise.reject(new Error("denied"));
  const held = await get(VIEWER, { "if-none-match": good.headers.etag as string });
  expect(held.status).toBe(200);
  expect(held.headers.etag).not.toBe(good.headers.etag);
  expect(JSON.parse(held.body).verdict.summary).toMatch(/ Last read at \d\d:\d\d UTC\.$/);
  later(1000);
  expect((await get(VIEWER, { "if-none-match": held.headers.etag as string })).status).toBe(304);
  // After that the same failed read changes the state, and nothing else in the answer.
  later(LANE_STALE_MS);
  const changed = await get(VIEWER, { "if-none-match": held.headers.etag as string });
  expect(changed.status).toBe(200);
  expect(changed.headers.etag).not.toBe(held.headers.etag);
  expect(JSON.parse(changed.body).verdict).toMatchObject({ kind: "working_with_gaps", label: "Warden: state unknown" });
  const rest = (body: string) => ({
    ...JSON.parse(body),
    verdict: null,
    install_window: null,
    snapshot_age_s: null,
    last_event_age_s: null,
  });
  expect(rest(changed.body)).toEqual(rest(held.body));
});

// The one state on every page, and here: a full scan that could not write its run record is no read.
it("does not name a full scan that could not write its run record as the last full scan", async () => {
  const { h, get } = await harness(scenario());
  const board = await h.deps.store.dashboard();
  const row = board?.history.runs.at(-1);
  if (board === null || row === undefined) throw new Error("missing scans");
  const before = { ...row, started: "2026-09-09T06:00:00Z" };
  h.deps.store.dashboard = () => Promise.resolve({ ...board, history: { ...board.history, runs: [before] } });
  const run_id = RunId.parse(board.run.run_id);
  const { instance_id } = h.state;
  const said = async (): Promise<string> => JSON.parse((await get(VIEWER)).body).verdict.summary;
  const named = (at: string) => `Last full scan ${dayClockWords(at, h.clock.now.getTime())}`;
  await h.state.putRunStart({ v: 1, run_id, instance_id, started: board.run.started, trigger: "scheduled" });
  await h.state.putManifest(manifestFor(run_id, { instance_id, state: "COMPLETE" }));
  expect(await said()).toContain(named(board.run.started));
  await h.state.putUnrecorded({
    v: 1,
    run_id,
    instance_id,
    profile: "full",
    state: "COMPLETE",
    at: board.run.finished,
    failed: ["ledger"],
    codes: ["LEDGER_WRITE_FAILED"],
  });
  expect(await said()).toContain(named(before.started));
  expect(await said()).not.toContain(named(board.run.started));
});

describe("the sweep behind a live poll", () => {
  // A full scan with one of Warden's own findings on it, and two change checks since.
  async function polled(fresh: boolean) {
    const { h, get } = await harness(scenario());
    const full = (await h.deps.store.dashboard()) as DashboardInput;
    const own = full.findings.find((f) => f.rule_id === "V-025");
    if (own === undefined) throw new Error("the harness seeds one of Warden's own findings");
    const after = Date.parse(full.run.finished);
    const change = (i: number): DashboardInput => ({
      ...dashboardInput(),
      run: {
        ...dashboardInput().run,
        run_id: dashRunId(100 + i),
        started: new Date(after + i * 60_000).toISOString(),
        finished: new Date(after + i * 60_000 + 30_000).toISOString(),
      },
    });
    const base = dashboardHistory().runs.at(-1) as DashboardHistory["runs"][number];
    const boards = { full, newest: change(2), earlier: change(1) };
    const runs = [boards.earlier, boards.newest].map((b) => ({
      ...base,
      state: "COMPLETE" as const,
      run_id: b.run.run_id,
      started: b.run.started,
    }));
    const hand = (b: DashboardInput) => (fresh ? structuredClone(b) : b);
    h.deps.store.dashboard = async () => hand(boards.full);
    h.deps.store.hourly = async () => ({ history: { schema_version: 1, runs }, board: hand(boards.newest) });
    h.deps.store.earlierChangeBoards = async () => ({ boards: [hand(boards.earlier)], incomplete: false });
    return { h, get, boards };
  }

  it("sweeps each board once while the store hands out the same one, and a new board on its first poll", async () => {
    const { h, get, boards } = await polled(false);
    const sweeps = vi.mocked(sweepDashboardInput);
    sweeps.mockClear();
    const first = await get(VIEWER);
    expect(first.status).toBe(200);
    for (const board of [boards.full, boards.newest, boards.earlier]) {
      expect(sweeps.mock.calls.some(([raw]) => raw === board)).toBe(true);
    }
    sweeps.mockClear();
    const headers = { "if-none-match": first.headers.etag as string };
    expect((await get(VIEWER, headers)).status).toBe(304);
    expect((await get(VIEWER)).body).toBe(first.body);
    expect(sweeps).not.toHaveBeenCalled();

    const fewer = { ...boards.full, findings: boards.full.findings.filter((f) => f.severity !== "critical") };
    h.deps.store.dashboard = async () => fewer;
    const changed = await get(VIEWER, headers);
    expect(changed.status).toBe(200);
    expect(sweeps.mock.calls.filter(([raw]) => raw === fewer)).toHaveLength(1);
    expect(JSON.parse(changed.body).open_findings).not.toEqual(JSON.parse(first.body).open_findings);
  });

  it("answers every poll as a sweep of a newly read board does, body and ETag", async () => {
    const [held, read] = [await polled(false), await polled(true)];
    for (let i = 0; i < 3; i++) {
      const [a, b] = [await held.get(VIEWER), await read.get(VIEWER)];
      expect(a.status).toBe(200);
      expect(a.body).toBe(b.body);
      expect(a.headers.etag).toBe(b.headers.etag);
      for (const { h } of [held, read]) h.clock.now = new Date(h.clock.now.getTime() + 1_500);
    }
  });
});

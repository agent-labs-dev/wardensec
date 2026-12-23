import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { cycleId, ReceiptTally, receiptKey, serialiseReceipt } from "../../lane/receipt.js";
import { stateKeys } from "../../model/manifest.js";
import { healthVerdict } from "../../obs/__fixtures__/telemetry.js";
import { alarmNameOf } from "../../obs/plane.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, NOW } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { readInstallWindow } from "../model/install-window.js";
import { verdictOf } from "../model/verdict.js";
import { readConsoleVerdict, readOperatingState } from "../model/verdict-read.js";
import { consoleReaders } from "../readers.js";
import { ConsoleStore } from "../store.js";
import { run as foldLedger, K1, Ledger, newKey } from "./__fixtures__/authority.js";
import { healthChrome, validHealth } from "./health.js";

const sha256 = (v: string) => createHash("sha256").update(v, "utf8").digest("hex");
const isoSeconds = (ms: number) => `${new Date(ms).toISOString().slice(0, 19)}Z`;

const REGIONS_16 = [
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "eu-west-1",
  "eu-west-2",
  "eu-central-1",
  "ap-southeast-1",
  "ap-southeast-2",
  "ap-northeast-1",
  "ap-northeast-2",
  "ap-south-1",
  "ca-central-1",
  "sa-east-1",
  "eu-north-1",
  "eu-west-3",
] as const;

interface ScenarioOpts {
  readonly firstScanDone?: boolean;
  readonly openWindow?: boolean;
  readonly totalRegions?: number;
  readonly forwardingRegions?: number;
  readonly incompleteLane?: boolean;
  readonly defendLicensed?: boolean;
  readonly defendActive?: boolean;
}

async function buildConsole(opts: ScenarioOpts = {}) {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const folded = foldLedger(L);
  const defendLicensed = opts.defendLicensed ?? true;
  const license = defendLicensed
    ? {
        state: "valid" as const,
        features: ["defend"] as const,
        license: {
          license_id: "lic-agree-001",
          plan: "defend",
          kid: "k-1",
          issued_at: "2026-09-01T00:00:00Z",
          not_before: "2026-09-01T00:00:00Z",
          expires_at: "2027-09-01T00:00:00Z",
          hub_account_id: null,
        } as never,
      }
    : undefined;
  const regions = REGIONS_16.slice(0, opts.totalRegions ?? 1);
  const state: FoldState = {
    ...folded,
    ...(license === undefined ? {} : { license }),
    install: {
      ...(folded.install ?? {
        instance_id: "inst-test",
        generation: 1,
        hub_account_id: "111122223333",
        signing_rp_id: "console.example.test",
        signing_origin: "https://console.example.test",
        genesis_hash: "a".repeat(64),
        genesis_lm: NOW.getTime() - 3_600_000,
      }),
      hub_account_id: "111122223333",
    },
    genesis: {
      ...(folded.genesis as NonNullable<FoldState["genesis"]>),
      hub: {
        account_id: "111122223333",
        install_id: "inst-test",
        home_region: "us-east-1",
        cluster_arn: "arn:aws:eks:us-east-1:111122223333:cluster/main",
      },
    },
    policy: {
      ...folded.policy,
      "scope.regions": { mode: "only", regions },
    },
    install_records: {
      ...folded.install_records,
      params: [
        ...folded.install_records.params.filter((p) => !(p.stack === "gate" && p.name === "GateBootstrap")),
        {
          stack: "gate",
          name: "GateBootstrap",
          shown: "no",
          value_sha256: sha256("no"),
          by: null,
          until_ms: null,
        },
      ],
    },
  };
  const h = await consoleHarness();
  h.clock.now = new Date(NOW);
  const firstScanDone = opts.firstScanDone ?? true;
  const baseBoard = dashboardInput();
  const cleanBoard = {
    ...baseBoard,
    findings: [],
    accounts: [{ id: "111122223333", alias: "hub" }],
    coverage: { ...baseBoard.coverage, receipts: [] },
  };
  h.deps.store.dashboard = () => Promise.resolve(firstScanDone ? cleanBoard : null);
  h.deps.authority = {
    fold: () => Promise.resolve(state),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
  };
  if (license !== undefined) {
    h.deps.license = () => Promise.resolve({ status: license, now: L.now() });
  }
  h.deps.hubParameterStack = () =>
    Promise.resolve({
      retryAt: NOW.getTime() + 60_000,
      checks: {
        gate: {
          verified: true,
          createdMs: h.clock.now.getTime() - 73 * 3_600_000,
          params: { GateBootstrap: opts.openWindow === true ? "yes" : "no" },
        },
      },
    });
  if (opts.defendActive === true) {
    h.deps.defendDeployment = () =>
      Promise.resolve({
        v: 1,
        at_ms: NOW.getTime() - 60_000,
        since_ms: NOW.getTime() - 120_000,
        stacks: "confirmed",
        record: null,
      });
  } else {
    h.deps.defendDeployment = () => Promise.resolve(null);
  }
  h.deps.health = async () =>
    firstScanDone
      ? {
          full: healthVerdict("full"),
          integrity: healthVerdict("integrity"),
          reads: { ok: 900, wanted: 900, unwatched: 0 },
          defend_on: false,
        }
      : null;
  h.deps.installAlarms = async () => ({
    at: NOW.toISOString(),
    alarms: [{ name: alarmNameOf("deadman_full"), pages: true, state: "OK", condition: null, since: null }],
  });
  h.deps.installTopics = async () => ({
    at: NOW.toISOString(),
    pager: { confirmed: 1, pending: 0 },
    notice: { confirmed: 1, pending: 0 },
  });
  if (firstScanDone) {
    const started = NOW.getTime() - 120_000;
    const tally = new ReceiptTally(cycleId(started, "11111111"), started);
    tally.received(10, 1_000);
    tally.persisted(10);
    const count = opts.forwardingRegions ?? 1;
    for (let i = 0; i < count; i++) {
      tally.accepted(
        "111122223333",
        regions[i] ?? "us-east-1",
        isoSeconds(NOW.getTime() - 30_000),
        "ec2.amazonaws.com",
      );
    }
    const receipt = serialiseReceipt(
      tally.finish(
        NOW.getTime() - 15_000,
        opts.incompleteLane === true ? { receive: 1, persist: 0, delete: 0, fetch: 0 } : undefined,
      ),
    );
    h.deps.laneHealth = () => Promise.resolve({ now_ms: NOW.getTime(), receipts: [receipt], latency: [] });
  }
  const baseSnap = await new DemoScenario("quiet", { wall: () => NOW.getTime() - 60_000 }).snapshot();
  h.deps.live = {
    version: () => Promise.resolve("v1"),
    snapshot: () =>
      Promise.resolve({
        ...baseSnap,
        at: new Date(NOW.getTime() - 60_000).toISOString(),
        cases: [],
        plans: [],
        needs_you: [],
      }),
  };
  return h;
}

function extractVerdict(html: string): { kind: string | null; label: string | null; strip: string | null } {
  const kind = /data-verdict="([^"]+)"/.exec(html)?.[1] ?? null;
  const label = /data-verdict-label="([^"]+)"/.exec(html)?.[1] ?? null;
  const strip = /data-verdict-strip>([\s\S]*?)<\/(?:p|div)>/.exec(html)?.[1] ?? null;
  return { kind, label, strip };
}

describe("verdict agreement across Home, Install, Health, Defend, Cases and /live.json", () => {
  const states = [
    {
      name: "healthy (all Regions, closed window, Watch-only)",
      opts: { firstScanDone: true, defendLicensed: false, totalRegions: 1, forwardingRegions: 1, openWindow: false },
      expectedKind: "working",
      expectedLabel: "Working",
      expectedGap: null,
    },
    {
      name: "1 of 16 Regions forwarding",
      opts: { firstScanDone: true, defendLicensed: false, totalRegions: 16, forwardingRegions: 1, openWindow: false },
      expectedKind: "working_with_gaps",
      expectedLabel: "Working with gaps",
      expectedGap: "Live forwarding covers 1 of 16 watched Regions",
    },
    {
      name: "incomplete live-event lane",
      opts: { firstScanDone: true, defendLicensed: false, incompleteLane: true, openWindow: false },
      expectedKind: "working_with_gaps",
      expectedLabel: "Working with gaps",
      expectedGap: "Gaps in live events can delay alerts",
    },
    {
      name: "Defend licensed but not deployed",
      opts: { firstScanDone: true, defendLicensed: true, defendActive: false, openWindow: false },
      expectedKind: "working_with_gaps",
      expectedLabel: "Working with gaps",
      expectedGap: "Defend is licensed but not deployed",
    },
    {
      name: "expired install window with marker yes",
      opts: { firstScanDone: true, defendLicensed: false, openWindow: true },
      expectedKind: "action_needed",
      expectedLabel: "Action needed",
      expectedGap: "Unsigned setup access expired",
    },
    {
      name: "fresh empty before first scan",
      opts: { firstScanDone: false, defendLicensed: false, openWindow: false },
      expectedKind: "not_yet_watching",
      expectedLabel: "Not yet watching",
      expectedGap: null,
    },
  ] as const;

  for (const s of states) {
    it(`renders identical verdict across Home, Install, Health, Defend and /live.json: ${s.name}`, async () => {
      const h = await buildConsole(s.opts);
      const targets = ["/", "/install", "/install/reference/health", "/defend"] as const;
      const results = await Promise.all(targets.map(async (p) => ({ path: p, res: await h.get(ALICE, p) })));
      for (const { path, res } of results) {
        expect(res.status, path).toBe(200);
        const v = extractVerdict(res.body);
        expect(v.kind, `${path} kind`).toBe(s.expectedKind);
        expect(v.label, `${path} label`).toBe(s.expectedLabel);
        if (s.expectedKind === "working_with_gaps") {
          const pill = res.body.match(/class="pill health health-[a-z]+" href="[^"]*">([^<]+)/)?.[1];
          expect(pill, path).toBe(s.expectedLabel);
          expect(res.body, path).toContain(
            'class="pill health health-look" href="/install#health">Working with gaps</a>',
          );
          if (path.startsWith("/install")) expect(res.body, path).toContain("verdict-band verdict-attention");
          expect(res.body, path).not.toContain("install checks pass");
          if (path === "/") expect(res.body).toContain(`>Health ${s.expectedLabel}</a>`);
        }
        if (s.expectedGap !== null) {
          expect(res.body, `${path} gap sentence`).toContain(s.expectedGap);
        }
      }
      const liveRes = await h.get(ALICE, "/live.json");
      expect(liveRes.status).toBe(200);
      const live = JSON.parse(liveRes.body) as { verdict?: { kind: string; label: string } };
      expect(live.verdict?.kind).toBe(s.expectedKind);
      expect(live.verdict?.label).toBe(s.expectedLabel);

      if (s.name === "incomplete live-event lane") {
        const casesRes = await h.get(ALICE, "/cases");
        expect(casesRes.status).toBe(200);
        expect(casesRes.body).toContain("Quiet Cases may be incomplete.");
        expect(casesRes.body).toContain("Gaps in live events");
      }
      const homeRes = results[0]?.res;
      expect(homeRes?.body).not.toContain("Is anything attacking us now?");
    });
  }
});

it.each(["before", "denied", "window", "parameters"])(
  "keeps failed board reads and independent checks visible together (%s)",
  async (mode) => {
    const h = await buildConsole({
      firstScanDone: mode !== "before",
      defendLicensed: false,
      openWindow: mode === "window",
    });
    if (mode === "before") delete h.deps.authority;
    if (mode === "parameters") h.deps.hubParameterStack = () => Promise.reject(new Error("denied"));
    h.deps.store.state.listRuns = async () => [];
    const read = h.deps.store.dashboard;
    let calls = 0;
    h.deps.store.dashboard = () => {
      calls++;
      return Promise.reject(
        Object.assign(new Error("read failed"), {
          name: mode === "before" ? "ThrottlingException" : "AccessDenied",
        }),
      );
    };
    for (const path of ["/", "/needs", "/install", "/install/reference/health", "/overview", "/rules"]) {
      calls = 0;
      const { body, status } = await h.get(ALICE, path);
      expect(status, path).toBe(200);
      expect(body, path).toContain('data-verdict-label="Action needed"');
      expect(body, path).toContain(">Failing</a>");
      expect(body, path).toContain(
        mode === "window"
          ? "2 open · 2 Failing"
          : mode === "parameters"
            ? "3 open · 1 Failing · 2 Cannot tell"
            : "1 open · 1 Failing",
      );
      expect(body, path).not.toContain("No problems in the recorded health checks");
      if (path.startsWith("/install")) expect(body, path).toContain("verdict-band verdict-failing");
      if (path === "/" || path === "/needs") expect(body, path).toContain('data-key="health"');
      expect(calls, path).toBe(1);
    }
    h.deps.store.dashboard = read;
    expect((await h.get(ALICE, "/")).body).not.toContain("A required store read failed");
  },
);

it.each(["DEGRADED", "FAILED", "FAILED_POST", "absent"] as const)(
  "remembers the first scan despite a %s board",
  async (state) => {
    const h = await buildConsole({ defendLicensed: false });
    const board = await h.deps.store.dashboard();
    if (!board) throw new Error("missing board");
    h.deps.store.dashboard = async () => (state === "absent" ? null : { ...board, run: { ...board.run, state } });
    for (const path of ["/", "/install", "/needs", "/rules", "/overview", "/cases"]) {
      const { body } = await h.get(ALICE, path);
      expect(body, path).not.toMatch(/First scan pending|data-verdict-label="Not yet watching"/);
    }
    h.deps.installAlarms = async () => ({
      at: NOW.toISOString(),
      alarms: [{ name: alarmNameOf("deadman_full"), state: "ALARM", pages: true, condition: null, since: null }],
    });
    expect(JSON.parse((await h.get(ALICE, "/live.json")).body).verdict.kind).toBe("action_needed");
    expect((await h.get(ALICE, "/")).body).toContain("A Warden health alarm is active.");
  },
);

it.each(["deadman_log", "deadman_anchor", "self_critical_new"] as const)(
  "before a first scan only the full alarm waits alongside %s",
  async (token) => {
    const h = await buildConsole({ firstScanDone: false, defendLicensed: false });
    delete h.deps.authority;
    delete h.deps.hubParameterStack;
    h.deps.store.state.listRuns = async () => [];
    const name = alarmNameOf(token);
    h.deps.installAlarms = async () => ({
      at: NOW.toISOString(),
      alarms: [alarmNameOf("deadman_full"), name].map((name) => ({
        name,
        state: "ALARM",
        pages: true,
        condition: null,
        since: null,
      })),
    });
    for (const path of ["/", "/install", "/install/reference/health", "/needs"]) {
      const { body } = await h.get(ALICE, path);
      expect(body, path).toContain('data-verdict-label="Action needed"');
      expect(body, path).toContain("1 open · 1 Failing");
      const strip = body.match(/class="shell-verdict-strip"[^>]*>[\s\S]*?<\/div>/g) ?? [];
      expect(strip, path).toHaveLength(1);
      expect(strip[0], path).not.toContain(name);
      if (path === "/") {
        expect(body).toContain("A Warden health alarm is active. Monitoring may be degraded.");
        expect(body).toContain('href="/install#health-detail">Check Install Health</a>');
      }
      if (path.startsWith("/install")) {
        expect(body).toContain(`${name} in ALARM`);
        expect(body).not.toContain("wardensec-deadman in ALARM");
      }
    }
    expect(JSON.parse((await h.get(ALICE, "/live.json")).body).verdict.kind).toBe("action_needed");
  },
);

it.each(["recovered", "alarm", "missing alarm", "stale alarm", "future alarm", "newer scan", "reader fault"])(
  "reconciles a recorded startup stall with current evidence (%s)",
  async (mode) => {
    const h = await buildConsole({ defendLicensed: false, incompleteLane: mode === "reader fault" });
    const read = await h.deps.health?.();
    if (!read) throw new Error("missing scan");
    const as_of = isoSeconds(NOW.getTime() - (mode === "newer scan" ? 0 : 24 * 60_000));
    h.deps.health = async () => ({
      ...read,
      full: { ...read.full, as_of },
      self_codes: [{ code: "LANE_STALLED", band: "high" }],
    });
    h.deps.installAlarms = async () => ({
      at: new Date(
        NOW.getTime() + (mode === "stale alarm" ? -300_000 : mode === "future alarm" ? 1000 : 0),
      ).toISOString(),
      alarms:
        mode === "missing alarm"
          ? null
          : [
              {
                name: "wardensec-lane-stalled",
                state: mode === "alarm" ? "ALARM" : "OK",
                pages: true,
                condition: null,
                since: null,
              },
            ],
    });
    const stalled = mode !== "recovered";
    for (const path of ["/", "/install"]) {
      const { body } = await h.get(ALICE, path);
      expect(body.includes("Live events: <b>Stalled</b>"), path).toBe(stalled);
      if (path === "/install") expect(body.includes('data-code="LANE_STALLED"')).toBe(stalled);
    }
    const live = JSON.parse((await h.get(ALICE, "/live.json")).body);
    expect(live.lane.state).toBe(stalled ? "stalled" : "ok");
    expect(live.verdict.kind === "action_needed").toBe(stalled);
  },
);

it.each([
  "newer OK",
  "older OK",
  "same time",
  "future OK",
  "invalid time",
  "missing alarm",
  "unread",
  "denied",
  "ALARM",
  "INSUFFICIENT_DATA",
  "priority alarm",
  "another check failed",
  "another code failed",
  "attention",
] as const)("compares the live lane alarm with the scan that recorded the stall (%s)", async (mode) => {
  const h = await buildConsole({ defendLicensed: false });
  const read = await h.deps.health?.();
  if (!read) throw new Error("Missing scan");
  const recorded = NOW.getTime() - 20 * 60_000;
  h.deps.health = async () => ({
    ...read,
    full: {
      ...read.full,
      as_of: NOW.toISOString(),
      driver: "scanner",
      verdict: mode === "attention" ? "attention" : "failing",
      headline: mode === "attention" ? "attention" : "failing",
      slots: mode === "another check failed" ? { check: "run.state", n: 2 } : { check: "self.critical", n: 1 },
      checks: read.full.checks.map((row) =>
        row.id === "self.critical" || (mode === "another check failed" && row.id === "run.state")
          ? { ...row, status: mode === "attention" ? "attention" : "fail" }
          : row,
      ),
    },
    laneStalledAt: isoSeconds(recorded),
    integrity: { ...read.integrity, as_of: NOW.toISOString() },
    self_codes: [
      { code: "LANE_STALLED", band: mode === "attention" ? "high" : "critical" },
      ...(mode === "another code failed" ? [{ code: "PROXY_ALLOWLIST_DRIFT", band: "critical" as const }] : []),
    ],
  });
  h.deps.installAlarms = () => {
    if (mode === "denied") return Promise.reject(new Error("Alarm read refused"));
    const since =
      mode === "older OK"
        ? recorded - 1000
        : mode === "same time"
          ? recorded
          : mode === "future OK"
            ? NOW.getTime() + 1000
            : recorded + 1000;
    const alarm = {
      name: "wardensec-lane-stalled",
      state: mode === "ALARM" || mode === "INSUFFICIENT_DATA" ? mode : ("OK" as const),
      pages: true,
      condition: null,
      since: mode === "invalid time" ? "invalid" : isoSeconds(since),
    };
    const priority = {
      ...alarm,
      name: "wardensec-lane-priority-stalled",
      state: mode === "priority alarm" ? ("ALARM" as const) : ("OK" as const),
    };
    return Promise.resolve({
      at: NOW.toISOString(),
      alarms:
        mode === "unread"
          ? null
          : [
              { ...alarm, name: alarmNameOf("deadman_full"), state: "OK" as const, since: null },
              ...(mode === "missing alarm" ? [] : [alarm]),
              priority,
            ],
    });
  };
  const ctx = {
    deps: h.deps,
    now: NOW,
    identity: { email: ALICE, key: "cognito:alice" },
    role: "viewer",
    nonce: "",
    params: {},
    req: { method: "GET", path: "/", query: new URLSearchParams(), headers: {}, form: null },
  } as const;
  const operating = await readOperatingState(ctx, {}, () => []);
  const other = mode === "another check failed" || mode === "another code failed";
  const stalled = mode !== "newer OK" && mode !== "attention" && !other;
  expect(operating.laneStalledAlarm).toBe(stalled);
  expect(operating.lane.state).toBe(stalled ? "stalled" : "ok");
  expect(operating.checks.panel.rows.some((row) => row.code === "LANE_STALLED")).toBe(stalled);
  expect(operating.checks.grade).toBe(stalled || other ? "Failing" : null);
  if (mode === "newer OK" || mode === "attention") {
    const recovered = validHealth(operating.checks.read);
    expect(recovered?.full.slots).toEqual(read.integrity.slots);
    expect(healthChrome(operating.checks.read, NOW.getTime()).healthHeadline).not.toContain("at an unknown time");
  }
  if (mode === "another check failed") {
    const current = validHealth(operating.checks.read);
    expect(current?.full.slots).toMatchObject({ check: "run.state", n: 1 });
    expect(current?.full.checks.find((c) => c.id === "self.critical")?.status).toBe("pass");
  }
  expect((await readConsoleVerdict(ctx)).kind).toBe(stalled || other ? "action_needed" : "working");
});

it.each(["drained", "fault", "backlog", "active alarm", "no traffic"] as const)(
  "checks sustained live progress when the lane alarm stayed OK through an earlier scan (%s)",
  async (mode) => {
    const h = await buildConsole({ defendLicensed: false });
    const read = await h.deps.health?.();
    if (!read) throw new Error("missing scan");
    const now = NOW.getTime();
    const recorded = isoSeconds(now - 4 * 60_000);
    h.deps.health = async () => ({
      ...read,
      laneStalledAt: recorded,
      self_codes: [{ code: "LANE_STALLED", band: "high" }],
    });
    const receipts = [31, 91].map((seconds) => {
      const end = now - seconds * 1000;
      const tally = new ReceiptTally(cycleId(end - 50_000, "11111111"), end - 50_000);
      if (mode !== "no traffic") {
        tally.received(1, mode === "backlog" ? 950_000 : 8000);
        tally.persisted(1);
        tally.accepted("111122223333", "us-east-1", isoSeconds(end - 3000), "ec2.amazonaws.com");
      }
      return serialiseReceipt(
        tally.finish(end, mode === "fault" ? { receive: 1, persist: 0, delete: 0, fetch: 0 } : undefined),
      );
    });
    h.deps.laneHealth = () => Promise.resolve({ now_ms: now, latency: [], receipts });
    h.deps.installAlarms = () =>
      Promise.resolve({
        at: NOW.toISOString(),
        alarms: [alarmNameOf("deadman_full"), "wardensec-lane-stalled", "wardensec-lane-priority-stalled"].map(
          (name) => ({
            name,
            state: mode === "active alarm" && name === "wardensec-lane-stalled" ? ("ALARM" as const) : ("OK" as const),
            since: isoSeconds(now - 20 * 60_000),
            condition: null,
            pages: true,
          }),
        ),
      });
    for (const path of ["/agents", "/defend", "/install/reference/health"]) {
      const { body } = await h.get(ALICE, path);
      expect(body, path).not.toContain("Internal error");
      if (mode === "drained")
        expect(body, path).not.toMatch(/Live detection has stopped|Live events: <b>Stalled|data-code="LANE_STALLED"/);
    }
    const live = JSON.parse((await h.get(ALICE, "/live.json")).body);
    expect(live.lane.state).toBe(mode === "drained" ? "ok" : "stalled");
  },
);

it("uses the recorded stall for live status when the reader has no remaining cycle", async () => {
  const h = await buildConsole({ defendLicensed: false });
  const read = await h.deps.health?.();
  if (!read) throw new Error("missing scan");
  h.deps.health = async () => ({ ...read, self_codes: [{ code: "LANE_STALLED", band: "high" }] });
  h.deps.laneHealth = async () => ({ now_ms: NOW.getTime(), latency: [], receipts: [] });
  const live = JSON.parse((await h.get(ALICE, "/live.json")).body);
  expect(live.lane.state).toBe("stalled");
  expect(live.verdict.kind).toBe("action_needed");
});

it("never treats a failed board read or run listing as evidence to suppress an alarm", async () => {
  const h = await buildConsole({ defendLicensed: false, firstScanDone: false });
  h.deps.installAlarms = async () => ({
    at: NOW.toISOString(),
    alarms: [{ name: alarmNameOf("deadman_full"), state: "ALARM", pages: true, condition: null, since: null }],
  });
  h.deps.store.state.listRuns = async () => [];
  const failed = () => Promise.reject(new Error("denied"));
  h.deps.store.dashboard = failed;
  for (const mode of ["board", "listing"]) {
    if (mode === "listing") {
      h.deps.store.dashboard = async () => null;
      h.deps.store.state.listRuns = failed;
    }
    expect((await h.get(ALICE, "/")).body, mode).toContain("A Warden health alarm is active.");
    expect(JSON.parse((await h.get(ALICE, "/live.json")).body).verdict.kind, mode).toBe("action_needed");
  }
});

it.each([14, 15, 16, 30, 61, 62, 119, 200])(
  "applies the stall threshold to the live response without a second cycle reader at %i minutes",
  async (age) => {
    const h = await buildConsole({ defendLicensed: false });
    const now = NOW.getTime();
    const end = now - age * 60_000;
    const start = end - 30_000;
    const tally = new ReceiptTally(cycleId(start, "0000abba"), start);
    const receipt = tally.finish(end, age === 30 ? { receive: 1, persist: 0, delete: 0, fetch: 0 } : undefined);
    const source = async () => ({ now_ms: now, latency: [], receipts: [serialiseReceipt(receipt)] });
    h.deps.laneHealth = source;
    h.deps.laneReceipts = source;
    delete h.deps.laneLastCycle;
    const res = await h.get(ALICE, "/live.json");
    expect(res.status).toBe(200);
    const live = JSON.parse(res.body);
    expect(live.lane.last_cycle_at).toBe(receipt.ended);
    expect(live.lane.state).toBe(age >= 15 ? "stalled" : "ok");
    expect(live.verdict.kind === "action_needed").toBe(age >= 15);
  },
);

const statusPages = ["/", "/needs", "/overview", "/rules", "/cases", "/runs", "/install", "/install/reference/health"];
const boardFailure = "A required store read failed";
it.each([
  "skipped",
  "two findings",
  "two runs",
  "history",
  "combined",
  "newer",
  "board",
  "health",
  "gate",
  "pager",
  "parameters",
  "degraded",
] as const)("agrees on live and page evidence for %s", async (mode) => {
  const h = await buildConsole({ defendLicensed: false });
  const fail = () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" }));
  const b = await h.deps.store.dashboard();
  if (!b) throw new Error("board required");
  const skipped =
    mode === "combined" || mode === "two findings" || mode === "two runs"
      ? 2
      : mode === "skipped" || mode === "history"
        ? 1
        : 0;
  if (skipped || mode === "newer") {
    const kept = dashboardInput().findings[1];
    if (!kept) throw new Error("expected a usable finding");
    const raw = {
      ...b,
      run: { ...b.run, instance_id: h.state.instance_id },
      ...(mode === "newer" && { extra: true }),
      findings:
        mode === "two findings"
          ? [kept, {}, {}]
          : mode === "skipped" || mode === "combined"
            ? [kept, { bogus: true }]
            : [kept],
      history: {
        ...b.history,
        runs: mode === "two runs" ? [{}, {}] : mode === "history" || mode === "combined" ? [{ bogus: true }] : [],
      },
    };
    h.bucket.objects.set(stateKeys.dashboardCurrent(h.state.scope), Buffer.from(JSON.stringify(raw)));
    const store = new ConsoleStore(h.state, h.deps.config, () => h.clock.now, 0);
    h.deps.store.dashboard = store.dashboard.bind(store);
    await expect(h.deps.store.dashboard()).rejects.toMatchObject({ code: "STATE_OBJECT_INVALID" });
    const rows = await h.get(ALICE, "/findings/rows?view=all&page=1");
    expect(rows.status).toBe(200);
    expect(rows.body).toContain(`id="r-${kept.fid.slice(2)}"`);
    if (mode === "newer") {
      for (const path of statusPages) {
        const { status, body } = await h.get(ALICE, path);
        expect(status, path).toBe(200);
        expect(body, path).toContain("health-watching");
        expect(body, path).not.toContain("board record skipped");
        if (["/", "/install", "/install/reference/health"].includes(path))
          expect(extractVerdict(body).kind, path).toBe("working");
      }
      expect(JSON.parse((await h.get(ALICE, "/live.json")).body).verdict.kind).toBe("working");
      return;
    }
  }
  if (mode === "board") {
    h.deps.store.dashboard = fail;
    const rows = await h.get(ALICE, "/findings/rows");
    expect(rows.status).toBe(503);
    expect(rows.body).toContain(
      "Scan board read failed. The console role lacks permission. Ask an administrator to check its read permissions.",
    );
  }
  if (mode === "health") h.deps.health = fail;
  if (mode === "degraded") {
    h.deps.store.dashboard = async () => ({ ...b, run: { ...b.run, state: "DEGRADED" } });
    h.deps.health = async () => null;
  }
  if (mode === "parameters") h.deps.hubParameterStack = fail;
  if (mode === "gate")
    h.deps.hubParameterStack = async () => ({
      retryAt: NOW.getTime(),
      checks: { gate: { verified: false, failure: "AccessDenied" } },
    });
  if (mode === "pager")
    h.deps.installTopics = async () => ({
      at: NOW.toISOString(),
      pager: { confirmed: 0, pending: 1 },
      notice: { confirmed: 1, pending: 0 },
    });
  const label = mode === "board" ? "Action needed" : mode === "pager" ? "Look" : "Cannot tell";
  const kind = mode === "board" ? "action_needed" : "working_with_gaps";
  if (mode === "gate" || mode === "parameters") {
    const installWindow = await readInstallWindow({ deps: h.deps, now: NOW });
    expect(installWindow.kind).toBe("read_failed");
    expect(verdictOf({ nowMs: NOW.getTime(), firstScanDone: true, installWindow }).kind).toBe(kind);
  }
  for (const path of statusPages) {
    const { status, body } = await h.get(ALICE, path);
    expect(status, path).toBe(200);
    expect(extractVerdict(body).label, path).toBe(label);
    expect(body.match(/class="pill health health-[a-z]+" href="[^"]*">([^<]+)/)?.[1], path).toBe(
      mode === "board" ? "Failing" : label,
    );
    if (skipped) {
      expect(body, path).toContain("Self checks · 1 open · 1 Cannot tell");
      expect(body, path).not.toContain(boardFailure);
      if (path.startsWith("/install"))
        expect(body, path).toContain(skipped === 2 ? "2 board records skipped" : "1 board record skipped");
    }
    if (mode === "board" && ["/", "/needs", "/install"].includes(path)) expect(body, path).toContain(boardFailure);
  }
  const live = JSON.parse((await h.get(ALICE, "/live.json")).body);
  expect(live.verdict).toMatchObject({ kind, label });
  if (mode === "board") expect(live.verdict.summary).toContain(boardFailure);
});

it.each(["deadman_full", "deadman_log", "deadman_anchor", "defend_deadman"] as const)(
  "excludes only the settling alarm after the first scan for %s",
  async (alarm) => {
    const h = await buildConsole({ defendLicensed: false });
    const read = await h.deps.health?.();
    if (!read) throw new Error("missing scan");
    const at = NOW.toISOString();
    const setup = alarm === "defend_deadman";
    h.deps.health = async () => ({
      ...read,
      paging: [
        {
          alarm,
          read_at: at,
          since: at,
          starting: !setup,
          ...(setup
            ? { defend_setup: { kind: "deploying" as const, due: new Date(NOW.getTime() + 3600_000).toISOString() } }
            : {}),
        },
      ],
    });
    const names = [...new Set([alarmNameOf("deadman_full"), alarmNameOf(alarm)])];
    for (const other of [false, true]) {
      h.deps.installAlarms = async () => ({
        at,
        alarms: [...names, ...(other ? [alarmNameOf("self_critical_new")] : [])].map((name) => ({
          name,
          pages: true,
          condition: null,
          since: at,
          state: name === alarmNameOf(alarm) || name === alarmNameOf("self_critical_new") ? "ALARM" : "OK",
        })),
      });
      for (const path of ["/", "/install", "/install/reference/health"]) {
        const { body } = await h.get(ALICE, path);
        expect(extractVerdict(body).label, path).toBe(other ? "Action needed" : "Working");
        expect(body, path).not.toContain(`Warden self-health alarm firing (${alarmNameOf(alarm)}`);
        expect(body.includes("1 open · 1 Failing"), path).toBe(other);
      }
      expect(JSON.parse((await h.get(ALICE, "/live.json")).body).verdict.kind).toBe(
        other ? "action_needed" : "working",
      );
    }
  },
);

it.each([
  [30, 32],
  [62, 80],
  [62, 180],
  [30, 180],
  [62, 0],
  [30, 0],
  [30, 62],
] as const)("reports a refused cycle at %i minutes and keeps the valid cycle at %i", async (bad, good) => {
  const h = await buildConsole({ defendLicensed: false });
  delete h.deps.authority;
  const now = Date.UTC(2026, 9, 20, 12, 1);
  h.clock.now = new Date(now);
  for (const age of [bad, good]) {
    if (!age) continue;
    const end = now - age * 60000;
    const id = cycleId(end - 30000, "0000cafe");
    const data = serialiseReceipt(new ReceiptTally(id, end - 30000).finish(end));
    h.bucket.objects.set(`${h.state.prefix}/${receiptKey(id)}`, Buffer.from(age === bad ? "{}" : data));
  }
  const readers = consoleReaders({
    state: h.state,
    nowMs: () => now,
    defendOn: async () => false,
    dashboard: async () => null,
  });
  Object.assign(h.deps, {
    laneHealth: readers.laneHealth,
    laneReceipts: readers.laneReceipts,
    laneLastCycle: readers.laneLastCycle,
  });
  const ended = good ? isoSeconds(now - good * 60_000) : null;
  expect((await readers.laneLastCycle())?.ended ?? null).toBe(ended);
  for (const path of ["/", "/install", "/needs", "/install/reference/health"]) {
    const { body } = await h.get(ALICE, path);
    expect(body, path).toContain(good ? "2 open · 1 Failing · 1 Cannot tell" : "1 open · 1 Cannot tell");
    if (path.startsWith("/install")) expect(body, path).toContain("1 reader receipt refused");
    if (path !== "/needs")
      expect(body, path).toContain(good ? "Live events: <b>Stalled" : "Live events: <b>Incomplete");
  }
  const live = JSON.parse((await h.get(ALICE, "/live.json")).body);
  expect(live.lane).toMatchObject({ last_cycle_at: ended, state: good ? "stalled" : "incomplete", incomplete: true });
  expect(live.verdict.kind).toBe(good ? "action_needed" : "working_with_gaps");
});

it("reports the exact newest valid historical hour ahead of an older neighbor", async () => {
  const h = await buildConsole({ defendLicensed: false });
  const now = Date.UTC(2026, 9, 20, 12, 1);
  h.clock.now = new Date(now);
  for (const age of [180, 62]) {
    const end = now - age * 60_000;
    const id = cycleId(end - 30000, "0000cafe");
    h.bucket.objects.set(
      `${h.state.prefix}/${receiptKey(id)}`,
      Buffer.from(serialiseReceipt(new ReceiptTally(id, end - 30000).finish(end))),
    );
  }
  const r = consoleReaders({
    state: h.state,
    nowMs: () => now,
    defendOn: async () => false,
    dashboard: async () => null,
  });
  Object.assign(h.deps, { laneHealth: r.laneHealth, laneReceipts: r.laneReceipts, laneLastCycle: r.laneLastCycle });
  const ended = isoSeconds(now - 62 * 60_000);
  expect(JSON.parse((await h.get(ALICE, "/live.json")).body).lane.last_cycle_at).toBe(ended);
  expect((await h.get(ALICE, "/install")).body).toContain(`datetime="${ended}"`);
});

it.each([false, true])(
  "keeps a failed required store read in the live verdict before and after first scan (finished %s)",
  async (finished) => {
    const h = await buildConsole({ firstScanDone: finished, defendLicensed: false });
    h.deps.store.dashboard = () => Promise.reject(new Error("unreachable"));
    const result = await h.get(ALICE, "/live.json");
    expect(result.status).toBe(200);
    expect(JSON.parse(result.body).verdict).toMatchObject({
      kind: "action_needed",
      label: "Action needed",
      summary: expect.stringContaining("A required store read failed"),
    });
  },
);

it.each(["starting", "setup", "reported", "plain", "prior report"] as const)(
  "expires %s evidence and matches the current firing episode",
  async (mode) => {
    const h = await buildConsole({ defendLicensed: false });
    const read = await h.deps.health?.();
    if (!read) throw new Error("missing scan");
    const now = NOW.getTime();
    const alarm = mode === "starting" || mode === "plain" ? "deadman_full" : "defend_deadman";
    const name = alarmNameOf(alarm);
    const since = isoSeconds(now - 86400000 * 2);
    for (const [remaining, changed] of [
      [1000, false],
      [0, false],
      [-4380000, false],
      [1000, true],
    ] as const) {
      const due = now + remaining;
      const at = isoSeconds(due - (mode === "starting" ? 86400000 : 900000));
      h.deps.health = async () => ({
        ...read,
        paging: [
          {
            alarm,
            read_at: mode === "prior report" ? isoSeconds(now) : at,
            since,
            starting: mode === "starting",
            ...(mode === "setup" && { defend_setup: { kind: "deploying" as const, due: isoSeconds(due) } }),
            ...((mode === "reported" || mode === "prior report") && { defend_reported: at }),
          },
        ],
      });
      h.deps.installAlarms = async () => ({
        at: NOW.toISOString(),
        alarms: [...new Set([alarmNameOf("deadman_full"), name])].map((n) => ({
          name: n,
          pages: true,
          condition: null,
          since: changed ? isoSeconds(now) : since,
          state: n === name ? ("ALARM" as const) : ("OK" as const),
        })),
      });
      const active = mode === "plain" || remaining <= 0 || changed;
      for (const path of ["/", "/install", "/install/reference/health"]) {
        const { body } = await h.get(ALICE, path);
        expect(extractVerdict(body).label, `${path} ${remaining} ${changed}`).toBe(
          active ? "Action needed" : "Working",
        );
        expect(body.includes("A Warden health alarm is active."), path).toBe(active);
        if (active) {
          expect(body).not.toContain("it clears once CloudWatch counts that report");
          if (path === "/") {
            expect(body).not.toContain("it clears once CloudWatch counts that scan");
            expect(body).not.toContain("Defend is still being set up");
          }
        }
      }
      const live = JSON.parse((await h.get(ALICE, "/live.json")).body);
      expect(live.verdict.kind).toBe(active ? "action_needed" : "working");
      if (active) expect(live.verdict.summary).toContain(name);
      if (active) expect((await h.get(ALICE, "/needs")).body).toContain("A Warden health alarm is active.");
    }
  },
);

it.each(["recent", "dense", "sparse", "error"])("bounds and caches a failed %s lane search", async (shape) => {
  const h = await buildConsole();
  let now = Date.UTC(2026, 9, 20, 12, 1);
  for (let i = 0; i < 64; i++) {
    const start = now - (shape === "recent" ? 30000 : shape === "sparse" ? (3 + i) * 3600000 : 10800000) - i * 1000;
    const id = cycleId(start, "0000cafe");
    h.bucket.objects.set(`${h.state.prefix}/${receiptKey(id)}`, Buffer.from("{}"));
  }
  const list = h.state.listKeys.bind(h.state),
    get = h.state.getBytes.bind(h.state);
  let lists = 0,
    gets = 0;
  h.state.listKeys = (...args) => {
    lists++;
    if (shape === "error" && lists > 2) return Promise.reject(new Error("denied"));
    return list(...args);
  };
  h.state.getBytes = (...args) => {
    gets++;
    return get(...args);
  };
  const r = consoleReaders({
    state: h.state,
    nowMs: () => now,
    defendOn: async () => false,
    dashboard: async () => null,
  });
  const check = async () => {
    if (shape === "error") await expect(r.laneReceipts()).rejects.toThrow();
    else await expect(r.laneReceipts()).resolves.toMatchObject({ receiptsIncomplete: true });
  };
  await check();
  expect(gets).toBe(shape === "sparse" ? 2 : shape === "error" ? 0 : 32);
  expect(lists).toBeLessThanOrEqual(46);
  const first = lists;
  now += 5000;
  await check();
  expect(lists).toBe(first);
  now += 30000;
  await check();
  expect(lists).toBeGreaterThan(first);
});

it("caps the current metrics window even when a valid cycle is present", async () => {
  const h = await buildConsole();
  const now = Date.UTC(2026, 9, 20, 12, 55);
  for (let i = 0; i < 721; i++) {
    const end = now - 1000 * i;
    const id = cycleId(end - 500, "0000cafe");
    h.bucket.objects.set(
      `${h.state.prefix}/${receiptKey(id)}`,
      Buffer.from(serialiseReceipt(new ReceiptTally(id, end - 500).finish(end))),
    );
  }
  const r = consoleReaders({
    state: h.state,
    nowMs: () => now,
    defendOn: async () => false,
    dashboard: async () => null,
  });
  const result = await r.laneReceipts();
  expect(result?.receipts).toHaveLength(720);
  expect(result?.receiptsIncomplete).toBe(true);
  expect(result?.warnings).toContain(
    "The receipt search reached its limit. Check the reader version and recent cycles in Install.",
  );
  expect(await r.laneLastCycle()).toBeNull();
});

it.each(["AccessDenied", "ThrottlingException", "TimeoutError"])(
  "does not infer a first scan from a %s board failure on an unrecorded case",
  async (name) => {
    const h = await buildConsole();
    delete h.deps.live;
    const path = "/c/" + "a".repeat(64);
    h.deps.store.dashboard = () => Promise.resolve(null);
    expect((await h.get(ALICE, path)).body).toContain("No full scan has finished yet");
    h.deps.store.dashboard = () => Promise.reject(Object.assign(new Error("opaque"), { name }));
    const res = await h.get(ALICE, path);
    expect(res.status).toBe(503);
    expect(res.body).not.toContain("No full scan has finished");
    expect(res.body).toContain(
      name === "AccessDenied"
        ? "The console role lacks permission."
        : name === "TimeoutError"
          ? "The read timed out."
          : "The source throttled the request.",
    );
  },
);

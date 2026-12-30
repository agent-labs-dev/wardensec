import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import type { FoldState } from "../../authority/kernel/fold.js";
import { cycleId, ReceiptTally, receiptKey, serialiseReceipt } from "../../lane/receipt.js";
import { stateKeys } from "../../model/manifest.js";
import { OWN_HEALTH_RULE } from "../../model/own-finding.js";
import { ulid } from "../../model/ulid.js";
import { healthVerdict } from "../../obs/__fixtures__/telemetry.js";
import { alarmNameOf } from "../../obs/plane.js";
import { dashboardInput } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { ADVISORIES_STALE_CAUSES, selfCodeSpec } from "../../rules/selfcodes/index.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, NOW } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { readInstallWindow } from "../model/install-window.js";
import { verdictOf, WARDEN_STATES, type WardenState } from "../model/verdict.js";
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
    run: { ...baseBoard.run, state: "COMPLETE" as const },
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

/** Every place where a page says Warden's state: its own line or box, the foot of the menu and the mark behind both. */
function stateOf(html: string) {
  const one = (pattern: RegExp) => html.match(pattern)?.[1] ?? null;
  return {
    home: one(/data-warden-state="([^"]+)"/),
    health: one(/data-health-state="([^"]+)"/),
    box: one(/data-warden-alert="([^"]+)"/),
    state: one(/data-shell-state="([^"]+)"/),
    kind: one(/data-shell-verdict="([^"]+)"/),
    foot: one(/data-rail-checks[^>]*>([^<]+)</),
    // The state behind the foot stands in the page more than once on Health. It is always the same one.
    states: new Set([...html.matchAll(/data-shell-state="([^"]+)"/g)].map((m) => m[1])).size,
  };
}

const HEALTH_PAGES = ["/install", "/install/reference/health"] as const;
const OTHER_PAGES = ["/needs", "/findings", "/cases", "/defend", "/runs", "/settings"] as const;

/** Reads the state from every kind of page and from /live.json, and holds them to one answer. */
async function agreed(h: Awaited<ReturnType<typeof buildConsole>>, why = "") {
  const home = stateOf((await h.get(ALICE, "/")).body);
  const state = home.state;
  expect(state, `/ ${why}`).not.toBeNull();
  expect(home, `/ ${why}`).toMatchObject({ home: state, box: null, states: 1 });
  for (const path of [...HEALTH_PAGES, ...OTHER_PAGES]) {
    // Defend's page needs the signed record.
    if (path === "/defend" && h.deps.authority === undefined) continue;
    const { body, status } = await h.get(ALICE, path);
    expect(status, `${path} ${why}`).toBe(200);
    const said = stateOf(body);
    const health = (HEALTH_PAGES as readonly string[]).includes(path);
    // The box stands on every page but Home and Health, and only while the state is red.
    expect(said, `${path} ${why}`).toEqual({
      home: null,
      health: health ? state : null,
      box: !health && home.kind === "action_needed" ? state : null,
      state,
      kind: home.kind,
      foot: home.foot,
      states: 1,
    });
  }
  const live = JSON.parse((await h.get(ALICE, "/live.json")).body);
  expect(live.verdict, `/live.json ${why}`).toMatchObject({ kind: home.kind, label: home.foot });
  return { state, foot: home.foot, kind: home.kind, live };
}

const own = (over: Partial<DashboardInput["findings"][number]>): DashboardInput["findings"][number] => {
  const [sample] = dashboardInput().findings;
  if (sample === undefined) throw new Error("the fixture holds no finding");
  return { ...sample, parked: undefined, ...over };
};

describe("one state on Home, in the menu, on Health, on the other pages and in /live.json", () => {
  type Console = Awaited<ReturnType<typeof buildConsole>>;
  const withFindings = async (h: Console, findings: DashboardInput["findings"]) => {
    const board = await h.deps.store.dashboard();
    if (board === null) throw new Error("board required");
    h.deps.store.dashboard = async () => ({ ...board, findings });
  };
  const CASES: readonly [
    name: string,
    state: WardenState,
    foot: string,
    opts: ScenarioOpts,
    change?: (h: Console) => void | Promise<void>,
  ][] = [
    ["all is well", "working", "Warden: working", {}],
    ["Defend is licensed and not deployed", "working", "Warden: working", { defendLicensed: true }],
    [
      "15 of 16 Regions are silent",
      "gaps",
      "Warden: working, 1 gap",
      { totalRegions: 16, forwardingRegions: 1 },
      (h) => {
        h.deps.regionalAudit = async () => [];
      },
    ],
    [
      "one check could not be made",
      "gaps",
      "Warden: working, 1 gap",
      {},
      (h) => withFindings(h, [own({ state: "UNOBSERVED", cause: "failure" })]),
    ],
    ["the first scan has not ended", "starting", "Warden: starting", { firstScanDone: false }],
    [
      "somebody uses Warden's own access while the first scan runs",
      "check-install",
      "Warden: check the install",
      { firstScanDone: false },
      (h) => {
        const at = NOW.toISOString();
        h.deps.installAlarms = async () => ({
          at,
          alarms: [{ name: "wardensec-unexpected-write", state: "ALARM", since: at, pages: true, condition: null }],
        });
      },
    ],
    ["setup access is open past its time", "check-install", "Warden: check the install", { openWindow: true }],
    [
      "a critical problem with Warden itself is new",
      "check-install",
      "Warden: check the install",
      {},
      (h) =>
        withFindings(h, [
          own({
            rule_id: OWN_HEALTH_RULE,
            title: "Trail forwarder changed outside its template",
            severity: "critical",
            state: "NEW",
          }),
        ]),
    ],
    [
      "the first scan itself found a critical problem with Warden",
      "check-install",
      "Warden: check the install",
      {},
      (h) =>
        withFindings(h, [
          own({
            rule_id: OWN_HEALTH_RULE,
            title: selfCodeSpec("SELF_DRIFT").title,
            severity: "critical",
            state: "BASELINE",
          }),
        ]),
    ],
    [
      "the first scan found parts of a Defend that is off",
      "working",
      "Warden: working",
      {},
      (h) =>
        withFindings(h, [
          own({
            rule_id: OWN_HEALTH_RULE,
            title: selfCodeSpec("DEFEND_RESIDUE").title,
            severity: "critical",
            state: "BASELINE",
          }),
        ]),
    ],
    [
      "no address is confirmed",
      "alerts-reach-nobody",
      "Warden: alerts reach nobody",
      {},
      (h) => {
        h.deps.installTopics = async () => ({
          at: NOW.toISOString(),
          pager: { confirmed: 0, pending: 1 },
          notice: { confirmed: 1, pending: 0 },
        });
      },
    ],
    [
      "the reader has stopped",
      "not-watching",
      "Warden: not watching",
      {},
      (h) => {
        const end = NOW.getTime() - 40 * 60_000;
        const receipt = serialiseReceipt(new ReceiptTally(cycleId(end - 30_000, "0000abba"), end - 30_000).finish(end));
        h.deps.laneHealth = async () => ({ now_ms: NOW.getTime(), latency: [], receipts: [receipt] });
      },
    ],
    [
      "the last full scan failed and left no record of its own",
      "not-watching",
      "Warden: not watching",
      {},
      async (h) => {
        const last = Date.parse((await h.deps.store.dashboard())?.run.finished ?? "");
        const run = {
          run_id: ulid(last + 60_000),
          started: true,
          manifest: false,
          post: false,
          failed: true as const,
        };
        h.deps.store.state.listRunsSince = async () => ({ runs: [run], truncated: false });
      },
    ],
    [
      "the records cannot be read",
      "unknown",
      "Warden: state unknown",
      {},
      (h) => {
        h.deps.store.dashboard = () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" }));
      },
    ],
  ];

  it.each(CASES)("%s: %s", async (name, state, foot, opts, change) => {
    const h = await buildConsole({ defendLicensed: false, ...opts });
    await change?.(h);
    expect(await agreed(h, name)).toMatchObject({ state, foot });
  });

  const TAMPER = {
    at: NOW.toISOString(),
    alarms: [
      { name: "wardensec-unexpected-write", state: "ALARM", since: NOW.toISOString(), pages: true, condition: null },
    ],
  } as const;

  it("puts a hidden, empty red box on every page but Home and Health, for an alarm that starts later", async () => {
    const h = await buildConsole({ defendLicensed: false });
    const boxes = async (path: string) =>
      (await h.get(ALICE, path)).body.match(/<div class="warden-alert"[^>]*>/g) ?? [];
    for (const path of ["/", ...HEALTH_PAGES]) expect(await boxes(path), path).toEqual([]);
    for (const path of OTHER_PAGES) {
      const [box, ...more] = await boxes(path);
      expect(box, path).toMatch(/ data-warden-alert="" .*hidden>$|data-warden-alert="" hidden>$/);
      expect(more, path).toEqual([]);
    }
  });

  it("gives the polling page the words and the link of the red box", async () => {
    const h = await buildConsole({ defendLicensed: false });
    h.deps.installAlarms = async () => structuredClone(TAMPER) as never;
    const { verdict } = JSON.parse((await h.get(ALICE, "/live.json")).body);
    expect(verdict).toMatchObject({
      kind: "action_needed",
      state: "check-install",
      act: { href: "/runbooks/SELF-revoke", label: "See what to do" },
    });
    expect(`${verdict.lead} ${verdict.rest}`).toBe(verdict.summary);
    expect((await h.get(ALICE, "/findings")).body).toContain(`<b>${verdict.lead}</b>`);
  });

  it.each([
    ["is missing", "none", (h: Console) => Object.assign(h.deps, { live: undefined })],
    [
      "was never written",
      "none",
      (h: Console) =>
        Object.assign(h.deps, { live: { version: async () => "v1", snapshot: () => Promise.resolve(null) } }),
    ],
    [
      "cannot be read",
      "unread",
      (h: Console) =>
        Object.assign(h.deps, {
          live: { version: () => Promise.reject(new Error("down")), snapshot: async () => null },
        }),
    ],
    [
      "is broken",
      "unread",
      (h: Console) =>
        Object.assign(h.deps, { live: { version: async () => "v1", snapshot: async () => ({ v: 1 }) as never } }),
    ],
  ] as const)("still tells an open page about tampering when the live record %s", async (_, reason, breakIt) => {
    const h = await buildConsole({ defendLicensed: false });
    breakIt(h);
    const calm = JSON.parse((await h.get(ALICE, "/live.json")).body);
    expect(calm).toMatchObject({ live: false, reason, verdict: { label: expect.stringMatching(/^Warden: /) } });
    expect(calm.verdict.kind).not.toBe("action_needed");
    h.deps.installAlarms = async () => structuredClone(TAMPER) as never;
    const { live, verdict } = JSON.parse((await h.get(ALICE, "/live.json")).body);
    expect(live).toBe(false);
    expect(verdict).toMatchObject({ kind: "action_needed", label: "Warden: check the install" });
  });

  it("answers with a state that is not known, and never with an error, when a read of the state throws", async () => {
    const h = await buildConsole({ defendLicensed: false });
    const fold = await h.deps.authority?.fold();
    // Only the state reads the standing orders.
    const faulty = {
      ...fold,
      status: "folded",
      degraded: null,
      defend: fold?.defend ?? null,
      get defend_orders(): never {
        throw new Error("a fault nobody expected");
      },
    };
    Object.assign(h.deps.authority ?? {}, { fold: async () => faulty });
    for (const path of ["/", "/findings", ...HEALTH_PAGES]) {
      const { status, body } = await h.get(ALICE, path);
      expect(status, path).toBe(200);
      expect(stateOf(body), path).toMatchObject({ state: "unknown", foot: "Warden: state unknown" });
    }
    const { status, body } = await h.get(ALICE, "/live.json");
    expect(status).toBe(200);
    expect(JSON.parse(body)).toMatchObject({ live: false, verdict: { label: "Warden: state unknown" } });
  });

  const WHOLE = "Everything it should read was read";
  const changeBoard = async (h: Console, change: (b: DashboardInput) => DashboardInput) => {
    const board = await h.deps.store.dashboard();
    if (board === null) throw new Error("board required");
    const next = change(board);
    h.deps.store.dashboard = async () => next;
  };
  const receipt = (collector: string, over: object = {}) =>
    ({ collector, account: "111122223333", region: "us-east-1", status: "OK", ...over }) as never;
  const withReceipts = (b: DashboardInput, ...receipts: never[]): DashboardInput => ({
    ...b,
    coverage: { ...b.coverage, receipts },
  });
  const ownRow = (title: string) =>
    own({ rule_id: OWN_HEALTH_RULE, title, state: "BASELINE", severity: "info", resources: [] });

  it.each([
    [
      "the list of accounts of the organization",
      "accounts",
      (b: DashboardInput) => ({
        ...withReceipts(b, receipt("iam")),
        findings: [ownRow(selfCodeSpec("ORG_DELEGATION_MISSING").title)],
      }),
    ],
    [
      "what came after the point where the scan stopped",
      "scan",
      (b: DashboardInput) => ({ ...withReceipts(b, receipt("iam")), run: { ...b.run, state: "PARTIAL" as const } }),
    ],
    [
      "the part of a cluster's audit log above its limit",
      "reads",
      (b: DashboardInput) =>
        withReceipts(b, receipt("iam"), receipt("eks-audit", { status: "PARTIAL", reason: "HighVolumeSkipped" })),
    ],
  ] as const)("never says that everything was read when the last scan left out %s", async (_, key, change) => {
    const h = await buildConsole({ defendLicensed: false });
    await changeBoard(h, (b) => withReceipts(b, receipt("iam")));
    // The claim stands on a whole scan, so its absence below means something.
    expect((await h.get(ALICE, "/")).body).toContain(WHOLE);
    await changeBoard(h, change);
    const { state, foot, live } = await agreed(h, key);
    expect({ state, foot }).toEqual({ state: "gaps", foot: "Warden: working, 1 gap" });
    expect(live.coverage.whole).toBe(false);
    for (const path of ["/", "/overview", ...HEALTH_PAGES, ...OTHER_PAGES, "/live.json"])
      expect((await h.get(ALICE, path)).body, path).not.toContain(WHOLE);
    const ctx = { deps: h.deps, now: h.clock.now, operator: ALICE } as unknown as Parameters<
      typeof readOperatingState
    >[0];
    expect((await readOperatingState(ctx, {}, () => [])).verdict.gaps.map((g) => g.key)).toEqual([key]);
  });

  it("counts a read once when a check already says that it failed", async () => {
    const h = await buildConsole({ defendLicensed: false });
    await changeBoard(h, (b) => ({
      ...withReceipts(b, receipt("iam"), receipt("s3", { status: "FAILED", reason: "AccessDenied" })),
      run: { ...b.run, state: "PARTIAL" },
      findings: [own({ rule_id: "V-015", title: "Public bucket", state: "UNOBSERVED", cause: "failure" })],
    }));
    expect(await agreed(h)).toMatchObject({ state: "gaps", foot: "Warden: working, 1 gap" });
  });

  it("reads the coverage of the accounts and the checks from the same records as the pages", async () => {
    const h = await buildConsole({ defendLicensed: false });
    await changeBoard(h, (b) => withReceipts(b, receipt("iam")));
    const board = (await h.deps.store.dashboard()) as DashboardInput;
    const { run } = board;
    Object.assign(h.deps.store.state, {
      getLedgerHead: async () => ({ ...run, profile: "full" }),
      getDashboardAccountReads: async () => ({
        v: 2,
        generation: 1,
        scope_hash: "a".repeat(64),
        total_accounts: 1,
        rows: [
          {
            account: "111122223333",
            planned: 9,
            completed: 7,
            global: true,
            regions: ["us-east-1"],
            result: "partial",
            last_full: null,
          },
        ],
      }),
    });
    const { foot, live } = await agreed(h);
    expect({ foot, whole: live.coverage.whole }).toEqual({ foot: "Warden: working, 1 gap", whole: false });
    expect((await h.get(ALICE, "/")).body).not.toContain(WHOLE);
  });

  it("does not say that everything was read while a record of the coverage cannot be read", async () => {
    const h = await buildConsole({ defendLicensed: false });
    await changeBoard(h, (b) => withReceipts(b, receipt("iam")));
    h.deps.store.state.getRuleSummary = () => Promise.reject(new Error("unreachable"));
    const { body } = await h.get(ALICE, "/");
    expect(stateOf(body).state).toBe("working");
    expect(body).not.toContain(WHOLE);
    expect(body).toContain('aria-label="Read failures"');
  });

  describe("change checks since the full scan", () => {
    const at = (minutes: number) => new Date(NOW.getTime() - minutes * 60_000).toISOString();
    const FAULT = own({ rule_id: "V-015", title: "Public bucket", severity: "critical", state: "NEW" });
    const page = async (h: Console, path: string) => {
      const { status, body } = await h.get(ALICE, path);
      expect(status, path).toBe(200);
      const text = body.slice(Math.max(0, body.indexOf("<main")));
      return { title: /<h1[^>]*>([\s\S]*?)<\/h1>/.exec(text)?.[1] ?? "", text };
    };
    const key = async (h: Console) => JSON.parse((await h.get(ALICE, "/api/now")).body).key as string;
    /** A whole full scan with nothing open, and one change check after it that found a critical problem. */
    async function checked() {
      const h = await buildConsole({ defendLicensed: false });
      await changeBoard(h, (b) => ({
        ...withReceipts(b, receipt("iam")),
        run: { ...b.run, started: at(60), finished: at(50) },
      }));
      const full = (await h.deps.store.dashboard()) as DashboardInput;
      const run = { ...full.run, run_id: ulid(NOW.getTime() - 600_000), started: at(10), finished: at(9) };
      const board = { ...full, run, findings: [FAULT] };
      const last = full.history.runs.at(-1) as (typeof full.history.runs)[number];
      const runs = [{ ...last, run_id: run.run_id, started: run.started, state: "COMPLETE" }];
      const history = { schema_version: 1 as const, runs };
      h.deps.store.hourly = async () => ({ history, board });
      h.deps.store.earlierChangeBoards = async () => ({ boards: [], incomplete: false });
      const recording = h.deps.live as NonNullable<typeof h.deps.live>;
      h.deps.live = {
        ...recording,
        snapshot: async () => ({ ...((await recording.snapshot()) as object), label: null }) as never,
      };
      return { h, history, board, recording };
    }

    it("shows the critical problem of one, and says that all was read only while each could be read", async () => {
      const { h, board, history } = await checked();
      for (const path of ["/", "/now/live"]) {
        const { title, text } = await page(h, path);
        expect(title, path).toBe("1 critical problem is open.");
        expect(text, path).toContain(WHOLE);
        expect(text, path).not.toContain("data-changes-unread");
      }
      h.deps.store.hourly = async () => ({ history, board: { ...board, findings: [] } });
      expect((await page(h, "/")).title).toBe("No problems found.");
    });

    it.each([
      ["the newest one is not readable", { board: "unreadable" }],
      ["an earlier one is missing", { incomplete: true }],
      ["the earlier ones fail to read", { incomplete: "throws" }],
      ["their history fails to read", { history: "throws" }],
    ] as const)("never says that nothing is wrong when %s", async (_, fault: Record<string, unknown>) => {
      const { h, history: read, board } = await checked();
      const before = await key(h);
      const history = { ...read, runs: read.runs.map((r) => ({ ...r, run_id: ulid(NOW.getTime() - 300_000) })) };
      const refused = () => Promise.reject(new Error("unreachable"));
      const newest = fault.board === "unreadable" ? "unreadable" : { ...board, findings: [] };
      h.deps.store.hourly = fault.history === "throws" ? refused : async () => ({ history, board: newest as never });
      h.deps.store.earlierChangeBoards =
        fault.incomplete === "throws" ? refused : async () => ({ boards: [], incomplete: fault.incomplete === true });
      for (const path of ["/", "/now/live"]) {
        const { title, text } = await page(h, path);
        expect(title, path).toBe("No critical problems in what Warden could read.");
        expect(text, path).not.toContain(WHOLE);
        expect(text.match(/data-changes-unread/g), path).toHaveLength(1);
        expect(text, path).toContain("A newer problem may be missing here.");
      }
      // An open page asks for its parts again only when this key moves.
      expect(await key(h)).not.toBe(before);
    });

    it("counts the older checks that a recording leaves out as read, and never a read that failed", async () => {
      const { h, recording, history, board } = await checked();
      h.deps.live = recording;
      h.deps.store.hourly = async () => ({ history, board: { ...board, findings: [] } });
      h.deps.store.earlierChangeBoards = async () => ({ boards: [], incomplete: true });
      const whole = await page(h, "/");
      expect(whole.title).toBe("No problems found.");
      expect(whole.text).toContain(WHOLE);
      h.deps.store.earlierChangeBoards = () => Promise.reject(new Error("unreachable"));
      const failed = await page(h, "/");
      expect(failed.title).toBe("No critical problems in what Warden could read.");
      expect(failed.text).toContain("data-changes-unread");
    });

    it("speaks for the page's own read when an earlier page read the same checks in full", async () => {
      const { h } = await checked();
      expect((await page(h, "/")).text).toContain(WHOLE);
      h.deps.store.earlierChangeBoards = async () => ({ boards: [], incomplete: true });
      const { text } = await page(h, "/now/live");
      expect(text).not.toContain(WHOLE);
      expect(text).toContain("data-changes-unread");
    });

    it.each([
      ["fails to read", () => Promise.reject(new Error("unreachable"))],
      ["is gone", () => Promise.resolve(null)],
    ])(
      "moves the key of an open page when the board of an earlier one %s, and again when it is back",
      async (_, fault) => {
        const { h, history, board } = await checked();
        const [newest] = history.runs;
        const early = { ...board.run, run_id: ulid(NOW.getTime() - 480_000), started: at(8), finished: at(7) };
        const late = { ...board.run, run_id: ulid(NOW.getTime() - 240_000), started: at(4), finished: at(3) };
        const runs = [early, late].map((run) => ({ ...newest, run_id: run.run_id, started: run.started }));
        h.deps.store.hourly = async () => ({
          history: { ...history, runs } as never,
          board: { ...board, run: late, findings: [] },
        });
        // The store's own reading of the earlier boards, over a bucket that can fail.
        h.deps.store.earlierChangeBoards = ConsoleStore.prototype.earlierChangeBoards;
        const whole = async () => ({ ...board, run: early, findings: [] });
        let read: () => Promise<unknown> = whole;
        const { withProfile } = h.state;
        h.state.withProfile = (profile) =>
          Object.assign(withProfile.call(h.state, profile), { getDashboardRunInput: () => read() });
        const poll = async () => {
          h.clock.now = new Date(h.clock.now.getTime() + 15_000);
          const pages = [await page(h, "/"), await page(h, "/now/live")];
          return { key: await key(h), unread: pages.map(({ text }) => text.includes("data-changes-unread")), pages };
        };
        const before = await poll();
        expect(before.unread).toEqual([false, false]);
        for (const { title } of before.pages) expect(title).toBe("No problems found.");
        read = fault;
        const failed = await poll();
        expect(failed.unread).toEqual([true, true]);
        for (const { title, text } of failed.pages) {
          expect(title).toBe("No critical problems in what Warden could read.");
          expect(text).not.toContain(WHOLE);
        }
        expect(failed.key).not.toBe(before.key);
        read = whole;
        const back = await poll();
        expect(back.unread).toEqual([false, false]);
        expect(back.key).toBe(before.key);
      },
    );

    it("does not count a change check that a later full scan answers for", async () => {
      const { h, history } = await checked();
      await changeBoard(h, (b) => ({ ...b, run: { ...b.run, started: at(8), finished: at(5) } }));
      h.deps.store.hourly = async () => ({ history, board: "unreadable" });
      const { title, text } = await page(h, "/");
      expect(title).toBe("No problems found.");
      expect(text).toContain(WHOLE);
    });
  });

  describe("a run list that could not be read in full", () => {
    const PAGE = "The run list is incomplete. Page 2 could not be read (read failed).";
    const CUT = "The recent run list could not be read in full.";
    /** What both routes of Home say of the run list, and the key an open page compares. */
    const told = async (h: Console) => {
      const said: (string | undefined)[] = [];
      const keys: (string | undefined)[] = [];
      for (const path of ["/", "/now/live"]) {
        const { body } = await h.get(ALICE, path);
        said.push(/data-listing-unread[^>]*>([^<]*)/.exec(body)?.[1]);
        keys.push(/data-now="([^"]*)"/.exec(body)?.[1]);
      }
      const { key } = JSON.parse((await h.get(ALICE, "/api/now")).body);
      expect(keys).toEqual([key, key]);
      return { said, key };
    };

    const pageFails = async () => ({ runs: [], failure: { page: 2, reason: "read failed" as const } });

    it("moves the key of an open page when one page of it fails, and again when it is back", async () => {
      const h = await buildConsole({ defendLicensed: false });
      const { state } = h.deps.store;
      const { listRunsPartial } = state;
      const whole = await told(h);
      expect(whole.said).toEqual([undefined, undefined]);
      state.listRunsPartial = pageFails;
      const failed = await told(h);
      expect(failed.said).toEqual([PAGE, PAGE]);
      expect(failed.key).not.toBe(whole.key);
      state.listRunsPartial = listRunsPartial;
      expect(await told(h)).toEqual(whole);
    });

    it("names the page that failed when the recent runs are cut short as well", async () => {
      const h = await buildConsole({ defendLicensed: false });
      const { state } = h.deps.store;
      state.listRunsSince = async () => ({ runs: [], truncated: true });
      const cut = await told(h);
      for (const words of cut.said) expect(words).toContain(CUT);
      state.listRunsPartial = pageFails;
      const both = await told(h);
      expect(both.said).toEqual([PAGE, PAGE]);
      expect(both.key).not.toBe(cut.key);
    });
  });

  describe("an age in the health record that leads to no real time", () => {
    const corrupt = (h: Console, value: number) => {
      const full = healthVerdict("full");
      const checks = full.checks.map((c) => (c.id === "cadence.log" ? { ...c, value } : c));
      h.deps.health = async () => ({
        full: { ...full, checks },
        integrity: healthVerdict("integrity"),
        reads: { ok: 900, wanted: 900, unwatched: 0 },
        defend_on: false,
      });
    };
    const noRecord = { version: async () => "v1", snapshot: () => Promise.resolve(null) };

    it.each([
      ["readable", 1e13],
      ["missing", 1e13],
      ["readable", 1e11],
    ] as const)("keeps the alarm about tampering on every page, with a %s live record (%d s)", async (live, value) => {
      const h = await buildConsole({ defendLicensed: false });
      corrupt(h, value);
      if (live === "missing") Object.assign(h.deps, { live: noRecord });
      h.deps.installAlarms = async () => structuredClone(TAMPER) as never;
      expect(await agreed(h, live)).toMatchObject({ state: "check-install", foot: "Warden: check the install" });
    });

    it.each(["readable", "missing"])("is not read, and never an error, with a %s live record", async (live) => {
      const h = await buildConsole({ defendLicensed: false });
      corrupt(h, 1e13);
      if (live === "missing") Object.assign(h.deps, { live: noRecord });
      expect(await agreed(h, live)).toMatchObject({ state: "unknown" });
    });
  });

  describe("software that the first scan left for the check after the first signature", () => {
    const FIRST = ADVISORIES_STALE_CAUSES.first_signature.title;
    const waiting = { kind: "unmatched", reason: "matching_now", scan_ms: null, next_scan_ms: null } as const;
    const afterFirst = async (read: () => Promise<unknown>, ...titles: string[]) => {
      const h = await buildConsole({ defendLicensed: false });
      await changeBoard(h, (b) => ({ ...b, findings: [FIRST, ...titles].map(ownRow) }));
      Object.assign(h.deps, { vulnsState: read });
      const page = (await h.get(ALICE, "/install")).body.split('id="is-warden-running"')[0] ?? "";
      return { ...(await agreed(h)), page };
    };

    it("is no gap once that check compared it", async () => {
      const { state, page } = await afterFirst(async () => ({ kind: "model", model: {} }));
      expect(state).toBe("working");
      expect(page).not.toContain("known flaws");
    });

    it("says that the comparison runs while it runs", async () => {
      const { state, page } = await afterFirst(async () => waiting);
      expect(state).toBe("gaps");
      expect(page).toContain("Your software is being compared with known flaws now.");
      expect(page).toContain('href="/vulnerabilities"');
    });

    it.each([
      ["cannot be read", async () => ({ kind: "unread", part: "results", since_ms: 0 })],
      ["cannot be verified", () => Promise.reject(new Error("scan record mismatch"))],
      ["was not made for another reason", async () => ({ ...waiting, reason: "no_list" })],
    ] as const)("keeps the warning when that comparison %s", async (_, read) => {
      const { state, page } = await afterFirst(read);
      expect(state).toBe("gaps");
      expect(page).toContain("Your software has not been compared with known flaws yet");
    });

    it("keeps every other warning about the list of known flaws", async () => {
      for (const cause of ["unchecked", "not_fetched"] as const) {
        const { title } = ADVISORIES_STALE_CAUSES[cause];
        expect((await afterFirst(async () => ({ kind: "model", model: {} }), title)).state, title).toBe("gaps");
      }
    });
  });

  it("covers every state", () => {
    expect(new Set(CASES.map(([, state]) => state))).toEqual(new Set(WARDEN_STATES));
  });

  it("opens Health on the state, what was not checked, four lines with a time, and one closed fold", async () => {
    const h = await buildConsole({ defendLicensed: false });
    await withFindings(h, [
      own({ state: "UNOBSERVED", cause: "failure" }),
      own({ rule_id: "V-010", title: "Another check", state: "UNOBSERVED", cause: "policy" }),
    ]);
    for (const path of HEALTH_PAGES) {
      const { body } = await h.get(ALICE, path);
      const at = [
        "data-health-state=",
        'id="not-checked"',
        "<li data-gap",
        "<li data-choice",
        'id="is-warden-running"',
        '<details class="fold support" id="support">',
      ].map((mark) => body.indexOf(mark));
      expect(Math.min(...at), path).toBeGreaterThan(-1);
      expect(
        [...at].sort((a, b) => a - b),
        path,
      ).toEqual(at);
      const lines = [...body.matchAll(/<li data-part="([a-z]+)"[\s\S]*?<\/li>/g)];
      expect(
        lines.map((m) => m[1]),
        path,
      ).toEqual(["live", "scan", "alerts", "record"]);
      for (const [line] of lines) expect(line, path).toMatch(/\d\d:\d\d UTC| ago/);
    }
  });

  it("holds the last known state for a quarter of an hour when a read fails, with its time, and then says it is unknown", async () => {
    const h = await buildConsole({ defendLicensed: false });
    expect((await agreed(h)).state).toBe("working");
    const read = h.deps.store.dashboard;
    h.deps.store.dashboard = () => Promise.reject(new Error("unreachable"));
    const held = await h.get(ALICE, "/");
    expect(stateOf(held.body).state).toBe("working");
    expect(held.body).toContain("Last read at 10:00 UTC.");
    expect(held.body).not.toContain("No problems found");
    h.clock.now = new Date(NOW.getTime() + 16 * 60_000);
    h.deps.laneHealth = async () => null;
    expect(stateOf((await h.get(ALICE, "/")).body).state).toBe("unknown");
    h.clock.now = new Date(NOW);
    h.deps.store.dashboard = read;
  });

  it("never holds a calm state while Warden's own alarms cannot be read, and keeps a red one", async () => {
    const alarms = (state: "ALARM" | "OK") => ({
      at: NOW.toISOString(),
      alarms: [
        { name: "wardensec-unexpected-write", state, since: NOW.toISOString(), pages: true, condition: null } as const,
        // Tells of Warden's own silence, so without it there is a gap.
        { name: alarmNameOf("deadman_full"), state: "OK", since: null, pages: true, condition: null } as const,
      ],
    });
    const h = await buildConsole({ defendLicensed: false });
    h.deps.installAlarms = async () => alarms("OK");
    expect((await agreed(h)).state).toBe("working");
    h.deps.installAlarms = async () => ({ at: NOW.toISOString(), alarms: null });
    expect((await agreed(h, "alarms unread")).state).toBe("unknown");
    h.deps.installAlarms = async () => alarms("ALARM");
    expect((await agreed(h, "alarm")).state).toBe("check-install");
    h.deps.installAlarms = async () => ({ at: NOW.toISOString(), alarms: null });
    expect((await agreed(h, "alarms unread after red")).state).toBe("check-install");
  });
});

it.each([
  ["before", "unknown"],
  ["denied", "unknown"],
  ["window", "check-install"],
  ["parameters", "unknown"],
] as const)("never reads a failed board read as good news (%s: %s)", async (mode, state) => {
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
    expect(stateOf(body).state, path).toBe(state);
    expect(body, path).not.toMatch(/No problems (?:found|in the recorded health checks)|No critical problems/);
    expect(calls, path).toBe(1);
  }
  h.deps.store.dashboard = read;
  expect((await h.get(ALICE, "/")).body).not.toMatch(/board read failed|could not read Warden/);
});

it.each(["DEGRADED", "FAILED", "FAILED_POST", "absent"] as const)(
  "remembers the first scan despite a %s board",
  async (state) => {
    const h = await buildConsole({ defendLicensed: false });
    const board = await h.deps.store.dashboard();
    if (!board) throw new Error("missing board");
    h.deps.store.dashboard = async () => (state === "absent" ? null : { ...board, run: { ...board.run, state } });
    const before = (await agreed(h, state)).state;
    // A scan that failed did not read everything, whatever its receipts say.
    expect(before).toBe(state === "absent" ? "unknown" : state === "FAILED" ? "gaps" : "working");
    // An alarm about a late scan is no fact: a scan that is late or failed is one, and the health record says so.
    h.deps.installAlarms = async () => ({
      at: NOW.toISOString(),
      alarms: [{ name: alarmNameOf("deadman_full"), state: "ALARM", pages: true, condition: null, since: null }],
    });
    expect((await agreed(h, `${state} with an alarm`)).state).toBe(before);
  },
);

it.each(["deadman_log", "deadman_anchor"] as const)(
  "keeps an alarm of setup off Home and names it on Health (%s)",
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
    expect((await agreed(h, token)).state).toBe("starting");
    for (const path of ["/", "/needs"]) expect((await h.get(ALICE, path)).body, path).not.toContain(name);
    for (const path of HEALTH_PAGES) {
      const { body } = await h.get(ALICE, path);
      expect(body, path).toContain(`${name} in ALARM`);
      expect(body, path).not.toContain("wardensec-deadman in ALARM");
    }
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
              // The alarm that tells of Warden's own silence is there and has an address, as on every install.
              { name: alarmNameOf("deadman_full"), state: "OK", pages: true, condition: null, since: null },
            ],
    });
    const stalled = mode !== "recovered";
    const { body } = await h.get(ALICE, "/install");
    expect(body.includes('data-code="LANE_STALLED"')).toBe(stalled);
    // The reader finished a cycle seconds ago, so it works, whatever an older record or an alarm says about it. A list
    // of alarms that did not load may hold one that asks for a person.
    const { state, live } = await agreed(h, mode);
    expect(state).toBe(mode === "missing alarm" ? "unknown" : "working");
    expect(live.lane.state).toBe(stalled ? "stalled" : "ok");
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
  const verdict = await readConsoleVerdict(ctx);
  expect(verdict.state).toBe(
    mode === "another check failed" ? "not-watching" : mode === "unread" || mode === "denied" ? "unknown" : "working",
  );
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

it("never reads a failed board read or run listing as a first scan that has not ended", async () => {
  const h = await buildConsole({ defendLicensed: false, firstScanDone: false });
  h.deps.store.state.listRuns = async () => [];
  const failed = () => Promise.reject(new Error("denied"));
  h.deps.store.dashboard = failed;
  for (const mode of ["board", "listing"]) {
    if (mode === "listing") {
      h.deps.store.dashboard = async () => null;
      h.deps.store.state.listRuns = failed;
    }
    expect((await agreed(h, mode)).state, mode).toBe("unknown");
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
        expect(body, path).not.toContain("board record skipped");
        expect(stateOf(body).state, path).toBe("working");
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
      "Scan results read failed. The console role lacks permission. Ask an administrator to check its read permissions.",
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
  if (mode === "gate" || mode === "parameters") {
    const installWindow = await readInstallWindow({ deps: h.deps, now: NOW });
    expect(installWindow.kind).toBe("read_failed");
    expect(verdictOf({ nowMs: NOW.getTime(), firstScanDone: true, installWindow }).state).toBe("unknown");
  }
  const { state } = await agreed(h, mode);
  expect(state).toBe(skipped ? "working" : mode === "pager" ? "alerts-reach-nobody" : "unknown");
  for (const path of statusPages) {
    const { status, body } = await h.get(ALICE, path);
    expect(status, path).toBe(200);
    expect(stateOf(body).state, path).toBe(state);
    // A record that this page could not use is no gap of Warden's, but then not everything was read either.
    if (skipped) expect(body, path).not.toContain("Everything it should read was read");
    if (skipped && path.startsWith("/install"))
      expect(body, path).toContain(skipped === 2 ? "2 board records skipped" : "1 board record skipped");
    if (mode === "board" && ["/", "/needs", "/install"].includes(path)) expect(body, path).toContain("read failed");
  }
});

it.each(["deadman_full", "deadman_log", "deadman_anchor", "defend_deadman"] as const)(
  "lets an alarm change the state only when it is one of the three (%s)",
  async (alarm) => {
    const h = await buildConsole({ defendLicensed: false });
    const at = NOW.toISOString();
    for (const other of [false, true]) {
      h.deps.installAlarms = async () => ({
        at,
        alarms: [alarmNameOf("deadman_full"), alarmNameOf(alarm), alarmNameOf("self_critical_new")].map((name) => ({
          name,
          pages: true,
          condition: null,
          since: at,
          state: name === alarmNameOf(alarm) || (other && name === alarmNameOf("self_critical_new")) ? "ALARM" : "OK",
        })),
      });
      expect((await agreed(h, `${alarm} ${other}`)).state).toBe(other ? "check-install" : "working");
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
  // A record that was refused is no proof that the reader works. Alone it is no proof that it stopped either.
  const { state, live } = await agreed(h, `${bad} ${good}`);
  expect(state).toBe(good ? "not-watching" : "unknown");
  for (const path of HEALTH_PAGES) expect((await h.get(ALICE, path)).body, path).toContain("1 reader receipt refused");
  expect(live.lane).toMatchObject({ last_cycle_at: ended, state: good ? "stalled" : "incomplete", incomplete: true });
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
  "says in /live.json that the state is unknown when a record cannot be read (first scan finished: %s)",
  async (finished) => {
    const h = await buildConsole({ firstScanDone: finished, defendLicensed: false });
    h.deps.store.dashboard = () => Promise.reject(new Error("unreachable"));
    const result = await h.get(ALICE, "/live.json");
    expect(result.status).toBe(200);
    expect(JSON.parse(result.body).verdict).toMatchObject({
      kind: "working_with_gaps",
      label: "Warden: state unknown",
      summary: expect.stringContaining("Warden cannot tell if it is working."),
    });
  },
);

it.each(["starting", "setup", "reported", "plain", "prior report"] as const)(
  "keeps the state while a late check rings, and lets the excuse for it on Health expire (%s)",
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
        expect(stateOf(body).state, `${path} ${remaining} ${changed}`).toBe("working");
        if (path === "/") expect(body).not.toContain(name);
        if (active) expect(body, path).not.toMatch(/it clears once CloudWatch counts that (?:report|scan)/);
      }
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

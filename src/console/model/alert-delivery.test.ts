import { describe, expect, it } from "vitest";
import { type FoldState, fold } from "../../authority/kernel/fold.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { OWN_HEALTH_RULE } from "../../model/own-finding.js";
import {
  ALERT_DELIVERY_WORDS,
  type AlertDelivery,
  type AlertDeliveryKind,
  alertDelivery,
  type DatedPagerRead,
  type TopicRead,
} from "../../notify/alert-delivery.js";
import { alarmNameOf } from "../../obs/plane.js";
import { dashFid } from "../../render/__fixtures__/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { escHtml } from "../../render/html-escape.js";
import { selfCodeSpec } from "../../rules/selfcodes/index.js";
import { keeperId, Ledger, newKey } from "../../testing/authority-ledger.js";
import { everySection } from "../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { SignOutcomes } from "../authority/decide.js";
import { doorSealer } from "../door-seal.js";
import { alertsSection } from "../pages/settings/alerts.js";
import { hubParameterReader } from "../routes/footprint.js";
import { GAP_WORDS, STATE_LINES } from "../words/verdict.js";
import {
  alarmRouteRead,
  alertDeliveryHtml,
  alertDeliveryLine,
  currentPagerRead,
  deliveryEvidenceHtml,
  pagerEvidence,
  readAlertDelivery,
} from "./alert-delivery.js";
import { type AlarmRead, type ObservedAlarm, readInstallStacks } from "./own-health.js";

// SNS's own count decides the Pager subscription verdict; a failed alarm read keeps its own row,
// an unread reading never overrules a known one, and each page says the route once.

const AT = "2026-12-06T17:44:00.000Z";
const OLDER = "2026-12-06T16:00:00.000Z";
const NEWER = "2026-12-06T17:50:00.000Z";
const NOT_READ = /subscriptions not read|could not verify the Pager route/i;

const paging: ObservedAlarm = {
  name: alarmNameOf("deadman_full"),
  state: "OK",
  since: AT,
  pages: true,
  condition: null,
};
const silent: ObservedAlarm = { ...paging, pages: false };
const topics = (pager: TopicRead["pager"]): TopicRead => ({ at: AT, pager, notice: { confirmed: 1, pending: 0 } });
const alarmsAt = (alarms: ObservedAlarm[] | null): AlarmRead => ({ at: OLDER, alarms });
const one = { confirmed: 1, pending: 0 };

describe("currentPagerRead", () => {
  it.each<[string, AlarmRead | null, TopicRead | null, DatedPagerRead | undefined]>([
    ["SNS 1/0, alarm read denied", alarmsAt(null), topics(one), { at: AT, pager: "confirmed", active: 1 }],
    ["SNS 1/0, no alarm read at all", null, topics(one), { at: AT, pager: "confirmed", active: 1 }],
    ["SNS 1/0, alarms read and paging", alarmsAt([paging]), topics(one), { at: AT, pager: "confirmed", active: 1 }],
    [
      "SNS 2/1, alarm read denied",
      alarmsAt(null),
      topics({ confirmed: 2, pending: 1 }),
      { at: AT, pager: "confirmed", active: 2 },
    ],
    ["SNS 0/1", alarmsAt(null), topics({ confirmed: 0, pending: 1 }), { at: AT, pager: "pending" }],
    ["SNS 0/0", alarmsAt([paging]), topics({ confirmed: 0, pending: 0 }), { at: AT, pager: "none" }],
    ["SNS Pager unread, alarms paging", alarmsAt([paging]), topics(null), { at: OLDER, pager: "unread" }],
    ["SNS read failed, alarms paging", alarmsAt([paging]), null, { at: OLDER, pager: "unread" }],
    ["SNS read failed, alarm read denied", alarmsAt(null), null, { at: OLDER, pager: "unread" }],
    // The alarm's route is its own reading (alarmRouteRead): SNS's count is kept beside it, never replaced.
    ["alarms read and none page, SNS 1/0", alarmsAt([silent]), topics(one), { at: AT, pager: "confirmed", active: 1 }],
    [
      "alarms read and empty, SNS 0/1",
      alarmsAt([]),
      topics({ confirmed: 0, pending: 1 }),
      { at: AT, pager: "pending" },
    ],
    ["alarms read and none page, SNS unread", alarmsAt([silent]), topics(null), { at: OLDER, pager: "cannot_page" }],
    ["nothing read", null, null, undefined],
  ])("%s", (_, alarms, read, expected) => {
    expect(currentPagerRead(alarms, read)).toEqual(expected);
  });
});

describe("alarmRouteRead", () => {
  it.each<[string, AlarmRead | null, ReturnType<typeof alarmRouteRead>]>([
    ["paging", alarmsAt([paging]), { at: OLDER, pages: true, from: "alarms" }],
    ["none page", alarmsAt([silent]), { at: OLDER, pages: false, from: "alarms" }],
    ["empty", alarmsAt([]), { at: OLDER, pages: false, from: "alarms" }],
    ["denied", alarmsAt(null), null],
    ["not read", null, null],
  ])("%s", (_, alarms, expected) => {
    expect(alarmRouteRead(alarms)).toEqual(expected);
  });
});

const facts = { scan: null, change: null, check: null, defendWaiting: false };
const confirmed: DatedPagerRead = { at: AT, pager: "confirmed", active: 1 };

describe("alertDelivery with a known confirmed reading", () => {
  it.each<[string, Partial<Parameters<typeof alertDelivery>[0]>]>([
    [
      "an older and a newer unread reading",
      { scan: { at: OLDER, pager: "unread" }, change: { at: NEWER, pager: "unread" } },
    ],
    ["a newer unread scan", { scan: { at: NEWER, pager: "unread" } }],
    ["an older unread change check", { change: { at: OLDER, pager: "unread" } }],
  ])("stays confirmed beside %s", (_, readings) => {
    const d = alertDelivery({ ...facts, ...readings, current: confirmed });
    expect(d.kind).toBe("test_needed");
    expect(d.status).toBe("Confirmed (1 active)");
    expect(d.sentence).not.toMatch(NOT_READ);
    expect(pagerEvidence(d)).toEqual({ label: "SNS subscriptions checked at", at: AT });
  });

  it("still lets newer known trouble win, and keeps unread when SNS itself was not read", () => {
    expect(alertDelivery({ ...facts, scan: { at: NEWER, pager: "none" }, current: confirmed }).kind).toBe("none");
    expect(
      alertDelivery({ ...facts, scan: { at: OLDER, pager: "confirmed" }, current: { at: AT, pager: "unread" } }).kind,
    ).toBe("unread");
    // A confirmed reading without SNS's count (a full scan's) keeps the old words.
    expect(alertDelivery({ ...facts, scan: { at: AT, pager: "confirmed" } }).status).toBe("Pager test needed");
  });
});

describe("Cases and the evidence folds say the route once", () => {
  const noisy = alertDelivery({
    ...facts,
    scan: { at: OLDER, pager: "confirmed" },
    change: { at: NEWER, pager: "confirmed" },
    current: { at: AT, pager: "unread" },
  });

  // A known live reading is the one time; an unread one keeps the newest earlier reading beside it, so the scan's own
  // evidence is not lost when SNS could not be read (src/console/pages/first-visit.test.ts).
  it("Cases' line carries one status, one sentence and one time, two when the live read failed", () => {
    for (const [d, times] of [
      [noisy, 2],
      [alertDelivery({ ...facts, current: confirmed, scan: { at: OLDER, pager: "unread" } }), 1],
    ] as const) {
      const line = alertDeliveryLine(d);
      expect(line.match(/<time /g)).toHaveLength(times);
      expect(line.split(d.status)).toHaveLength(2);
      expect(line.split(d.sentence)).toHaveLength(2);
    }
  });

  it("an unread reading names at most one earlier reading beside it", () => {
    expect(alertDeliveryHtml(noisy).match(/<time /g)).toHaveLength(2);
  });

  it("the SNS count line carries the confirmed reading's time once", () => {
    const d = { ...alertDelivery({ ...facts, current: confirmed }), topics: topics(one) };
    for (const html of [
      deliveryEvidenceHtml(d, topics(one), true),
      alertDeliveryHtml(d, null, true, true, topics(one)),
    ]) {
      expect(html.match(/<time /g)).toHaveLength(1);
      expect(html).toContain("Confirmed (1 active)");
      expect(html).toContain("Pager has 1 confirmed and 0 pending");
    }
  });
});

// The rows of the customer's install: SNS says 1 confirmed and 0 pending on both topics, the alarm read is denied.
async function world(
  pager: TopicRead["pager"],
  alarms: () => AlarmRead = () => ({ at: AT, alarms: null }),
  genesis: Record<string, Json> = { channels: [] as unknown as Json },
) {
  const L = new Ledger();
  const K1 = keeperId(1);
  L.genesis([newKey(K1)], undefined, genesis);
  const state: FoldState = fold(L.input(), L.now());
  const h = await consoleHarness();
  h.clock.now = new Date(Date.parse(AT) + 60_000);
  const sealer = doorSealer(new Uint8Array(32).fill(9));
  h.deps.authority = {
    fold: () => Promise.resolve(state),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
    sealDoor: (v, sha) => sealer.seal(v, sha),
    openDoor: (t, sha) => sealer.open(t, sha),
  };
  h.deps.installAlarms = async () => alarms();
  h.deps.installTopics = async () => ({ at: AT, pager, notice: one });
  return h;
}

// Settings opens as an index now, so this is read on its section page.
const PAGES = ["/", "/needs", "/cases", "/install", "/health", "/settings?tab=alerts"];

it.each(["sub_authenticated", "sub_protection_unverified"] as const)(
  "keeps a confirmed Pager quiet during the automatic pre-scan email read (%s)",
  async (reason) => {
    const h = await world(one, () => alarmsAt([paging]));
    h.deps.store.dashboard = async () => null;
    const answer = {
      check: "email_confirmed",
      status: "needed",
      source: "aws",
      at: NEWER,
      items: [{ subject: "wardensec-pager", status: "needed", reason, detail: "1" }],
    } as const;
    h.deps.checks = async () => answer;
    const automatic = await readAlertDelivery(h, null, Date.parse(NEWER));
    expect(automatic.kind).toBe("test_needed");
    expect(automatic.status).toBe("Confirmed (1 active)");
    expect(automatic.check?.pager).toContain("Unsubscribe protection is not verified");
    expect((await readAlertDelivery(h, answer)).kind).toBe("protection_unverified");
    expect((await h.get(ALICE, "/")).body).not.toContain('data-key="pager"');
    h.deps.installAlarms = async () => alarmsAt([silent]);
    expect((await readAlertDelivery(h, null, Date.parse(NEWER))).kind).toBe("cannot_page");
  },
);

describe("every page with SNS 1 confirmed and the alarm read denied", () => {
  it("never says the Pager subscriptions were not read, and Cases says the route once", async () => {
    const h = await world(one);
    for (const path of PAGES) {
      const page = await h.get(ALICE, path);
      expect([200, 301, 302, 303], path).toContain(page.status);
      expect(page.body.match(NOT_READ)?.[0] ?? null, path).toBeNull();
      if (path === "/" || path === "/needs") expect(page.body).not.toContain('data-key="pager"');
    }
    const settings = (await everySection(h, ALICE)).body;
    const alerts = settings.slice(settings.indexOf('id="alerts"'), settings.indexOf('id="exceptions"'));
    expect(alerts).toContain("Confirmed (1 active)");
    expect(alerts.match(new RegExp(`datetime="${AT}"`, "g"))).toHaveLength(1);
    expect(alerts.match(/in Settings › Alerts|from Settings › Alerts/g)).toBeNull();
    const install = (await h.get(VIEWER, "/install")).body;
    expect(install).toContain("Confirmed (1 active)");
    expect(install).toContain("CloudWatch alarms could not be read");
    const cases = (await h.get(VIEWER, "/cases")).body;
    const line = cases.match(/<p class="delivery-line[^"]*"[\s\S]*?<\/p>/g) ?? [];
    expect(line).toHaveLength(1);
    expect(line[0]?.match(/<time /g)).toHaveLength(1);
    expect(line[0]).toContain("Confirmed (1 active)");
  });

  it("fails an unread alarm list independently on Install and Health", async () => {
    const h = await world(one);
    for (const path of ["/install", "/install/reference/health"]) {
      const body = (await h.get(VIEWER, path)).body;
      expect(body.match(/<li class="need need-fail" data-check="alarms.pager"[^>]*>.*?<\/li>/)?.[0]).toContain(
        "cloudwatch:DescribeAlarms",
      );
      if (path.endsWith("health")) expect(body).toContain("check for throttling");
    }
  });
  it("uses the verified Parameters stack status after a failed observation", async () => {
    const h = await world(one);
    h.deps.installStackObservation = () => Promise.reject(new Error("read failed"));
    h.deps.hubParameterStack = () =>
      Promise.resolve({
        readAt: Date.parse(AT),
        retryAt: Date.parse(AT) + 30000,
        checks: { hub: { verified: true, status: "UPDATE_COMPLETE" } },
      });
    const body = (await h.get(VIEWER, "/install")).body;
    expect(body).toMatch(/wardensec-hub<\/code> OK · <code>UPDATE_COMPLETE/);
    expect(body).not.toContain("CloudFormation read is unavailable");
  });
  it("with SNS 0 confirmed, Home and Needs you say once that the alerts reach nobody, with one way on", async () => {
    const h = await world({ confirmed: 0, pending: 0 }, undefined, {});
    for (const path of ["/", "/needs"]) {
      const body = (await h.get(VIEWER, path)).body;
      expect(body.split(NOBODY), path).toHaveLength(2);
      const said = /<(p|div)[^>]*data-warden-(?:state|alert)="alerts-reach-nobody"[\s\S]*?<\/\1>/.exec(body)?.[0] ?? "";
      expect(said, path).toContain(NOBODY);
      expect(said.match(/<a /g), path).toHaveLength(1);
      expect(said, path).toContain('href="/settings#alerts"');
    }
  });
});

describe("Settings › Alerts never sends a person to itself", () => {
  const L = new Ledger();
  L.genesis([newKey(keeperId(1))]);
  const state = fold(L.input(), L.now());
  const W = ALERT_DELIVERY_WORDS;
  const kinds = Object.keys(W.status) as AlertDeliveryKind[];

  it.each(kinds)("the %s step on Settings › Alerts", (kind) => {
    const base = alertDelivery({ ...facts, scan: { at: AT, pager: "unread" } });
    const delivery: AlertDelivery = {
      ...base,
      kind,
      status: W.status[kind],
      sentence: W.sentence[kind],
      todo: W.todo[kind],
    };
    const html = alertsSection({
      state,
      access: { kind: "keeper", intent: "tok" },
      now_ms: 0,
      runIntent: "run-tok",
      checkIntent: "check-tok",
      check: null,
      checkable: true,
      delivery: { ...delivery, topics: topics(one) },
    });
    expect(html).toContain(`data-delivery="${kind}"`);
    expect(html).not.toContain("Settings › Alerts");
  });
});

// The full scan's own row for an alarm with no working Pager route, as the dead-man check files it.
async function scanCannotPage(h: Awaited<ReturnType<typeof world>>, finished: string): Promise<void> {
  const board = await h.deps.store.dashboard();
  if (board === null) throw new Error("the harness seeds a board");
  const like = board.findings[0] as DashboardInput["findings"][number];
  const row = {
    ...like,
    fid: dashFid(40),
    rule_id: OWN_HEALTH_RULE,
    title: selfCodeSpec("DEADMAN_UNSUBSCRIBED").title,
    observed: "Dead-man alarm (alarm absent)",
    state: "NEW" as const,
  };
  const held = { ...board, run: { ...board.run, finished }, findings: [...board.findings, row] };
  h.deps.store.dashboard = async () => held;
}

// A newer full scan with nothing to say about the dead-man's subscriptions: its own verdict reads confirmed.
async function scanFinished(h: Awaited<ReturnType<typeof world>>, finished: string): Promise<void> {
  const board = await h.deps.store.dashboard();
  if (board === null) throw new Error("the harness seeds a board");
  const held = { ...board, run: { ...board.run, finished } };
  h.deps.store.dashboard = async () => held;
}

const ROUTE_PAGES = ["/cases", "/install", "/settings?tab=alerts"];
const NOBODY = STATE_LINES.alerts().lead;
const CANNOT = ALERT_DELIVERY_WORDS.status.cannot_page;
const W = ALERT_DELIVERY_WORDS;
const denied = (): AlarmRead => ({ at: NEWER, alarms: null });
const live = (alarms: ObservedAlarm[]) => (): AlarmRead => ({ at: NEWER, alarms });

interface RouteCase {
  readonly name: string;
  readonly pager: TopicRead["pager"];
  /** Each visit's alarm read: the earlier ones first, the one the pages are read with last. */
  readonly alarms: readonly (() => AlarmRead)[];
  readonly scan?: string;
  /** A newer full scan whose own subscription verdict reads confirmed. */
  readonly cleanScan?: string;
  readonly shows: readonly string[];
  readonly hides: readonly string[];
  /** Home's one line about Warden, and so the menu foot of every page: a gap, a red state, or nothing. A list of alarms
   * that never loaded may hold one that asks for a person, so the state is not known then. */
  readonly home: "silence" | "nobody" | "neither" | "unknown";
}

describe("ALERTS-BUDGET MEDIUM 4 the alarm route and the subscriptions are shown apart on every page", () => {
  const cases: RouteCase[] = [
    {
      name: "an earlier live read could not page, SNS 1/0, the alarm read now denied",
      pager: one,
      alarms: [() => ({ at: OLDER, alarms: [silent] }), denied],
      shows: [CANNOT, W.subscriptions_beside("Confirmed (1 active)")],
      hides: [],
      home: "unknown",
    },
    {
      // The alarm names only the Notice topic, whose subscription is confirmed: the scan finds nothing, the Pager route
      // still fails, and the live alarm read is now unavailable.
      name: "an earlier live read could not page, a newer scan finds confirmed subscriptions, the alarm read denied",
      pager: one,
      alarms: [() => ({ at: OLDER, alarms: [silent] }), denied],
      cleanScan: NEWER,
      shows: [CANNOT, W.subscriptions_beside("Confirmed (1 active)")],
      hides: [],
      home: "unknown",
    },
    {
      name: "the full scan could not page, SNS 1/0, the alarm read denied",
      pager: one,
      alarms: [denied],
      scan: OLDER,
      shows: [CANNOT, W.subscriptions_beside("Confirmed (1 active)")],
      hides: [],
      home: "unknown",
    },
    {
      name: "an earlier live read could not page, a newer alarm read pages, SNS 1/0",
      pager: one,
      alarms: [() => ({ at: OLDER, alarms: [silent] }), live([paging])],
      shows: ["Confirmed (1 active)"],
      hides: [CANNOT],
      home: "neither",
    },
    {
      name: "the full scan could not page, a newer alarm read pages, SNS 1/0",
      pager: one,
      alarms: [live([paging])],
      scan: OLDER,
      shows: ["Confirmed (1 active)"],
      hides: [CANNOT],
      home: "neither",
    },
    {
      name: "the alarms read do not page, SNS 0/1",
      pager: { confirmed: 0, pending: 1 },
      alarms: [live([silent])],
      shows: [CANNOT, W.subscriptions_beside(W.status.pending)],
      hides: [],
      home: "nobody",
    },
    {
      name: "the alarms read do not page, SNS 0/0",
      pager: { confirmed: 0, pending: 0 },
      alarms: [live([])],
      shows: [CANNOT, W.subscriptions_beside(W.status.none)],
      hides: [],
      home: "nobody",
    },
    {
      name: "the alarms read do not page, SNS 1/0",
      pager: one,
      alarms: [live([silent])],
      shows: [CANNOT, W.subscriptions_beside("Confirmed (1 active)")],
      hides: [],
      home: "silence",
    },
    {
      name: "no route failure known, SNS 1/0, the alarm read denied",
      pager: one,
      alarms: [denied],
      shows: ["Confirmed (1 active)"],
      hides: [CANNOT, "Pager subscriptions:"],
      home: "unknown",
    },
  ];

  it.each(cases)("$name", async (c) => {
    let visit = 0;
    const h = await world(c.pager, () => (c.alarms[Math.min(visit, c.alarms.length - 1)] as () => AlarmRead)(), {});
    if (c.scan !== undefined) await scanCannotPage(h, c.scan);
    if (c.cleanScan !== undefined) await scanFinished(h, c.cleanScan);
    for (; visit < c.alarms.length - 1; visit += 1) await h.get(ALICE, "/install");
    for (const path of ROUTE_PAGES) {
      const page = await h.get(ALICE, path);
      expect(page.status, path).toBe(200);
      const body = page.body.replaceAll("&#39;", "'");
      for (const text of c.shows) expect(body, `${path} shows ${text}`).toContain(text);
      for (const text of c.hides) expect(body, `${path} hides ${text}`).not.toContain(text);
      expect(body.match(NOT_READ)?.[0] ?? null, path).toBeNull();
    }
    const home = (await h.get(ALICE, "/")).body;
    expect(home.includes(NOBODY)).toBe(c.home === "nobody");
    // The alarm that tells of Warden's own silence is a gap of its own, also beside alerts that reach nobody.
    expect(home.includes(escHtml(GAP_WORDS.silence_alarm))).toBe(c.home === "silence" || c.home === "nobody");
    const foot = {
      silence: "Warden: working, 1 gap",
      nobody: "Warden: alerts reach nobody",
      neither: "Warden: working",
      unknown: "Warden: state unknown",
    };
    for (const path of ["/", "/needs"])
      expect(/data-rail-checks[^>]*>([^<]*)/.exec((await h.get(ALICE, path)).body)?.[1], path).toBe(foot[c.home]);
  });

  it("Cases says the route once, with the failure's own time", async () => {
    let first = true;
    const h = await world(one, () => (first ? { at: OLDER, alarms: [silent] } : denied()));
    await h.get(ALICE, "/install");
    first = false;
    const cases = (await h.get(VIEWER, "/cases")).body;
    const line = cases.match(/<p class="delivery-line[^"]*"[\s\S]*?<\/p>/g) ?? [];
    expect(line).toHaveLength(1);
    expect(line[0]?.split(CANNOT)).toHaveLength(2);
    expect(line[0]?.match(/<time /g)).toHaveLength(1);
    expect(line[0]).toContain(`datetime="${OLDER}"`);
  });
});

it("preserves stack observations without granting changes to unsettled or mismatched stacks", async () => {
  const h = await world(one);
  h.deps.installStackObservation = () => Promise.reject(new Error("unavailable"));
  h.deps.hubParameterStack = hubParameterReader(
    {
      describeStacks: (name: string) =>
        Promise.resolve({
          items: [
            {
              stackName: name,
              stackStatus:
                name === "wardensec-hub"
                  ? "UPDATE_ROLLBACK_FAILED"
                  : name === "wardensec-edge"
                    ? "UPDATE_IN_PROGRESS"
                    : "CREATE_COMPLETE",
              parameters: [{ key: "InstallId", value: name === "wardensec-cluster" ? "different" : "install" }],
              creationTime: new Date(AT),
            },
          ],
          next: null,
        }),
    } as never,
    "install",
    () => Date.parse(AT),
  );
  const direct = await h.deps.hubParameterStack();
  expect(direct.checks.hub?.verified).toBe(false);
  expect(direct.checks.edge?.verified).toBe(false);
  expect(direct.checks.cluster?.verified).toBe(false);
  expect(direct.checks.cluster?.params).toBeUndefined();
  const { stacks, failure } = await readInstallStacks(h.deps);
  expect(failure).toBe("unavailable");
  expect(stacks?.states).toMatchObject({
    hub: "UPDATE_ROLLBACK_FAILED",
    edge: "UPDATE_IN_PROGRESS",
    gate: "CREATE_COMPLETE",
    cluster: "mismatch",
  });
  for (const path of ["/install", "/install/reference/health"]) {
    const html = (await h.get(VIEWER, path)).body;
    expect(html, path).toContain("UPDATE_ROLLBACK_FAILED");
    expect(html, path).toContain("UPDATE_IN_PROGRESS");
    expect(html, path).not.toContain("could not read wardensec-hub");
    expect(html, path).toContain("wardensec-cluster has a different InstallId");
    if (path === "/install") expect(html).toContain("wardensec-cluster</code> InstallId does not match.");
    expect(html, path).not.toContain("could not read wardensec-cluster");
  }
});
it("distinguishes a missing stack from a failed parameter read on both fallback paths", async () => {
  const h = await world(one);
  h.deps.hubParameterStack = () =>
    Promise.resolve({
      readAt: Date.parse(AT),
      retryAt: 0,
      checks: { hub: { verified: false }, edge: { verified: false, failure: "Denied" } },
    });
  for (const observed of [null, { at_ms: 1, states: {} }]) {
    h.deps.installStackObservation = () => Promise.resolve(observed);
    expect((await readInstallStacks(h.deps)).stacks?.states).toEqual({ hub: "absent", edge: "unread" });
    const html = (await h.get(VIEWER, "/install")).body;
    expect(html).toContain("wardensec-hub</code> Not deployed");
    expect(html).toContain("wardensec-edge</code> Not checked");
  }
  h.deps.installStackObservation = async () => null;
  for (const [name, failure] of [
    ["AccessDenied", "denied"],
    ["ThrottlingException", "throttled"],
    ["Error", "unavailable"],
  ]) {
    h.deps.hubParameterStack = () => Promise.reject(Object.assign(new Error("Denied"), { name }));
    expect(await readInstallStacks(h.deps)).toEqual({ stacks: null, failure });
    const { body } = await h.get(VIEWER, "/install/pieces");
    expect(body).toContain("Install stack status read failed");
    expect(body).not.toContain("No install inventory or stack observation has been read yet");
  }
});

it("pairs every failed live observation with a cause and a way forward", async () => {
  const h = await world(null);
  h.deps.installStackObservation = () => Promise.resolve(null);
  h.deps.installDaemonSets = () => Promise.resolve(null);
  for (const path of ["/install", "/install/reference/health"]) {
    const html = (await h.get(VIEWER, path)).body;
    const main = html.split("<main")[1]?.split("</main>")[0] ?? "";
    const lines = main.match(/<(?:li|p)\b[^>]*>[\s\S]*?<\/(?:p|li)>/g) ?? [];
    const read = lines
      .map((line) => line.replace(/<[^>]+>/g, " "))
      .filter(
        (line) =>
          /(?:could not (?:be )?read|unavailable|cannot tell)/i.test(line) &&
          /CloudWatch|CloudFormation|SNS|DaemonSet/.test(line),
      );
    expect(read.length, path).toBeGreaterThan(0);
    for (const line of read) {
      expect(line, path).toMatch(
        /permission|no .*?(?:read|response|report|record|data)|access|missing|did not|incomplete|failed|denied|could not (?:be )?read .*?(?:at|from)/i,
      );
      expect(line, path).toMatch(/retry|reload|check |review |open |nothing to do/i);
    }
  }
});

it("keeps thrown alarm and topic reads distinct and actionable", async () => {
  const h = await world(one);
  h.deps.installAlarms = () => Promise.reject(new Error("read failed"));
  h.deps.installTopics = () => Promise.reject(new Error("read failed"));
  const page = await h.get(VIEWER, "/install");
  expect(page.body).toContain("cloudwatch:DescribeAlarms");
  expect(page.body).toContain("sns:GetTopicAttributes");
  expect(page.body).toContain('data-check="alarms.pager"');
  expect(page.body).toContain('data-check="delivery.notify"');
});

it("keeps the Pager explanation beside a short badge on a failed SNS read", async () => {
  const h = await world(null, () => alarmsAt([paging]));
  h.deps.installTopics = () => Promise.reject(new Error("denied"));
  const { body } = await everySection(h, ALICE);
  expect(body).toContain('<span class="pill warn">Pager check incomplete</span>');
  expect(body).toContain("Warden could not verify the Pager route.");
  expect(body).toContain("To read email subscriptions now, press Check");
});

it("retains a rejected stack read separately from an absent observation", async () => {
  const h = await world(one);
  delete h.deps.hubParameterStack;
  h.deps.installStackObservation = async () => null;
  expect(await readInstallStacks(h.deps)).toEqual({ stacks: null });
  h.deps.installStackObservation = () => Promise.reject(Object.assign(new Error("denied"), { name: "AccessDenied" }));
  expect(await readInstallStacks(h.deps)).toEqual({ stacks: null, failure: "denied" });
});

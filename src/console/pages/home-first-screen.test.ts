import { describe, expect, it } from "vitest";
import { alertDelivery } from "../../notify/alert-delivery.js";
import { healthVerdict, iso, T0 } from "../../obs/__fixtures__/telemetry.js";
import { healthFailureCode } from "../../obs/health.js";
import { HEALTH_CHECK_IDS } from "../../obs/labels.js";
import type { HealthVerdict } from "../../obs/telemetry.js";
import { dashboardInput, emptyDashboardInput } from "../../render/__fixtures__/dashboard.js";
import { SELF_CODE_LIST, selfCodeSpec } from "../../rules/selfcodes/index.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { recordsChat } from "../code-chat.js";
import { CONSOLE_CSS } from "../css.js";
import { fillChrome, healthPill, shell } from "../html.js";
import { type Case, type LiveSnapshot, type NeedsYou, say } from "../model/cases.js";
import { liveAudit } from "../model/live-audit.js";
import type { ConsoleHealthRead } from "../types.js";
import { EXAMPLES } from "../words/code-chat.js";
import { CHAT_FORM } from "./chat.js";
import { afterNeeds, firstHealthCheck, healthChrome, needsPerson } from "./health.js";
import { installAnchorOwners, type NeedRow } from "./health-links.js";
import { healthHref, homeNotices, liveHead, liveSections, needsSection } from "./now.js";

// Home's first screen: the case leads with its own action, every card keeps one, the containment count is visible,
// urgency is said once per group, a count of none never reads as quiet beside a gap, and the console's own status
// words and colours keep each state apart.

const START = Date.parse("2026-10-19T14:00:00Z");

async function attack(seconds = 40): Promise<{ s: LiveSnapshot; c: Case }> {
  let wall = START;
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + seconds * 1000;
  const s = structuredClone(await sc.snapshot());
  const c = s.cases.find((x) => x.status === "active_attack");
  if (c === undefined) throw new Error("no active case");
  return { s, c };
}

function task(c: Case, i: number, urgency: NeedsYou["urgency"] = "now"): NeedsYou {
  return {
    id: `n/manual-${i}`,
    kind: "keeper_task",
    urgency,
    since: new Date(START).toISOString(),
    case_id: c.case_id,
    sentence: say`Rotate copied key ${String(i + 1)}.`,
    why: say`The key was copied outside AWS.`,
    href: `/c/${c.case_id}#exposed`,
  };
}

describe("an active case on Home", () => {
  it("leads a quiet case's card with its action, and says Not watching after it", async () => {
    const { s, c } = await attack();
    const quiet: Case = { ...c, phase: "quiet" };
    const end = Date.parse(s.at);
    const html = liveSections({
      page: "now",
      snapshot: { ...s, cases: [quiet] },
      board: null,
      boardNotice: "",
      now: new Date(end),
      watch: { at: end, tickMs: 60 * 60_000, lastCompleteAt: new Date(end - 3 * 60 * 60_000).toISOString() },
    });
    const band = html.slice(html.indexOf('class="now-ember attack"'));
    const action = band.indexOf('class="band-act"');
    expect(action).toBeGreaterThan(-1);
    expect(band.indexOf("Not watching")).toBeGreaterThan(action);
    expect(band.indexOf("<article")).toBeLessThan(band.indexOf("Not watching"));
  });

  it("keeps a decision control on every card: a case still drafting and a contained case open as buttons", async () => {
    const drafting = await attack(5);
    const html = liveSections({
      page: "now",
      snapshot: drafting.s,
      board: null,
      boardNotice: "",
      now: new Date(drafting.s.at),
    });
    const card = /<article class="band"[\s\S]*?<\/article>/.exec(html)?.[0] ?? "";
    expect(card).toContain(`<a class="button secondary" href="/c/${drafting.c.case_id}">Open the case</a>`);
    const { s, c } = await attack();
    const held: Case = { ...c, status: "contained" };
    const done = liveSections({
      page: "now",
      snapshot: { ...s, cases: [held] },
      board: null,
      boardNotice: "",
      now: new Date(s.at),
    });
    expect(done).toMatch(
      /<article class="case-card contained"[\s\S]*?<a class="button secondary" href="\/c\/[0-9a-f]{64}#exposed">See what is left for you<\/a>/,
    );
  });

  it("bounds the manual work on a card, each step with its own button, and links the rest", async () => {
    const { s, c } = await attack();
    const tasks = Array.from({ length: 5 }, (_, i) => task(c, i));
    const html = liveSections({
      page: "now",
      snapshot: { ...s, needs_you: tasks },
      board: null,
      boardNotice: "",
      now: new Date(s.at),
    });
    const card = /<article class="band"[\s\S]*?<\/article>/.exec(html)?.[0] ?? "";
    const rows = card.match(/<li class="item need[\s\S]*?<\/li>/g) ?? [];
    expect(rows).toHaveLength(3);
    for (const row of rows) expect(row).toContain('<a class="act button"');
    expect(card).toContain(`<a href="/c/${c.case_id}">2 more manual steps on the case page</a>`);
  });

  it("gives the contained strip its own visible figures, and keeps the count readable when total is zero", async () => {
    const { s, c } = await attack();
    const html = liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
    const grid = html.slice(html.indexOf("<dt>Contained</dt>"));
    expect(grid.slice(0, grid.indexOf("</dd>"))).toMatch(
      /<span class="segs"[^>]*>(?:<i[^>]*><\/i>)+<\/span><span class="segs-n" aria-hidden="true">0 of 7<\/span>/,
    );
    const empty = liveSections({
      page: "now",
      snapshot: { ...s, cases: [{ ...c, actors: [] }] },
      board: null,
      boardNotice: "",
      now: new Date(s.at),
    });
    const zeroGrid = empty.slice(empty.indexOf("<dt>Contained</dt>"));
    const zeroDd = zeroGrid.slice(0, zeroGrid.indexOf("</dd>"));
    expect(zeroDd).toContain('<span class="segs-n">0 of 0</span>');
    expect(zeroDd).not.toContain('aria-hidden="true"');
  });

  it("shows at most three related cases sharing an actor and links the rest to Cases", async () => {
    const { s, c } = await attack();
    const siblings = Array.from({ length: 5 }, (_, i) => ({
      ...c,
      case_id: `${i + 1}`.repeat(64),
      opened_at: new Date(Date.parse(c.opened_at) + (i + 1) * 1000).toISOString(),
    }));
    const html = liveSections({
      page: "now",
      snapshot: { ...s, cases: [c, ...siblings] },
      board: null,
      boardNotice: "",
      now: new Date(s.at),
    });
    const related = /<div class="band-related">([\s\S]*?)<\/div>/.exec(html)?.[1] ?? "";
    expect(related).toContain("6 related cases: they share an actor");
    expect(related.match(/<li data-key="/g)).toHaveLength(3);
    expect(related).toContain('<p class="more"><a href="/cases">2 more on Cases</a></p>');
  });
});

describe("Needs you", () => {
  it("says each urgency once above its group, never in a column on each row, with one list or several", async () => {
    const { s, c } = await attack();
    const mixed = needsSection(
      { ...s, needs_you: [task(c, 0, "today"), task(c, 1, "now"), task(c, 2, "now")] },
      START,
      [
        '<li class="item need urgency-today" data-key="setup"><span class="when cap">Today</span><div class="what"><p>Setup is still open.</p></div></li>',
      ],
    );
    expect(mixed).not.toContain('class="when cap"');
    expect([...mixed.matchAll(/<p class="cap">([^<]*)<\/p>/g)].map((m) => m[1])).toEqual(["Now", "Today"]);
    const today = mixed.slice(mixed.indexOf('<p class="cap">Today</p>'));
    expect(today).toContain('data-key="setup"');
    expect(today).toContain('data-key="n/manual-0"');
    expect(mixed).toContain('<span class="cnt" data-count="needs_you">4</span>');
  });
});

describe("a finished scan with nothing critical", () => {
  function board(
    receipts: ReadonlyArray<{ collector: string; account: string; region?: string; status: string; reason?: string }>,
    state: "COMPLETE" | "PARTIAL" = "COMPLETE",
  ) {
    const b = emptyDashboardInput();
    b.run = { ...b.run, state };
    b.coverage.receipts = receipts as typeof b.coverage.receipts;
    return b;
  }
  const cleanReceipts = Array.from({ length: 4 }, (_, i) => ({
    collector: "cloudtrail-events",
    account: "111122223333",
    region: `us-east-${i + 1}`,
    status: "OK",
  }));
  const failedEvents = cleanReceipts.map((r, i) => (i < 3 ? { ...r, status: "FAILED", reason: "ReadFailed" } : r));
  const partialS3 = [
    ...cleanReceipts,
    { collector: "s3", account: "111122223333", region: "us-east-1", status: "PARTIAL", reason: "Throttled" },
  ];
  const pagingWatch = {
    at: START,
    tickMs: 60 * 60_000,
    lastCompleteAt: new Date(START - 60_000).toISOString(),
    alarms: [
      {
        name: "wardensec-deadman",
        readAt: new Date(START).toISOString(),
        since: new Date(START - 600_000).toISOString(),
        starting: false,
      },
    ],
  };

  it("never leads with a quiet count beside coverage gaps, paging alarms, denied accounts, or partial reads, with or without a live record", async () => {
    const { s } = await attack();
    const watching: LiveSnapshot = { ...s, cases: [], needs_you: [] };
    const h1 = (snapshot: LiveSnapshot | null, extra: Partial<Parameters<typeof liveSections>[0]> = {}) =>
      /<h1>([^<]*)<\/h1>/.exec(
        liveSections({
          page: "now",
          snapshot,
          board: board(cleanReceipts),
          boardNotice: "",
          now: new Date(START),
          ...extra,
        }),
      )?.[1] ?? "";
    const unsettled = /scan found no critical problem, but did not settle everything: see below\.$/;
    for (const snapshot of [null, watching]) {
      const tag = snapshot === null ? "no-snapshot" : "snapshot";
      expect(h1(snapshot), `${tag}:clean`).toMatch(/scan found 0 critical problems\.$/);
      expect(h1(snapshot, { board: board(failedEvents) }), `${tag}:events-gap`).toMatch(unsettled);
      expect(h1(snapshot, { openSevereGuardDuty: true }), `${tag}:guardduty`).toMatch(unsettled);
      expect(h1(snapshot, { watch: pagingWatch }), `${tag}:paging`).toMatch(unsettled);
      expect(h1(snapshot, { deniedAccounts: [1, 3] }), `${tag}:denied`).toMatch(unsettled);
      expect(h1(snapshot, { board: board(partialS3) }), `${tag}:partial-s3`).toMatch(unsettled);
      expect(h1(snapshot, { board: board(cleanReceipts, "PARTIAL") }), `${tag}:partial-run`).toMatch(unsettled);
    }
  });
});

describe("Risks", () => {
  it("puts the rule summary first, in one order, with a live record and without one", async () => {
    const { s } = await attack();
    const b = dashboardInput();
    const changed = structuredClone(b);
    changed.run = { ...changed.run, run_id: "01KC0000000000000000000000", finished: "2099-01-01T00:00:00Z" };
    const order = (html: string) => [
      html.indexOf("<h2>By rule, from the last full scan</h2>"),
      html.indexOf('class="board-groups"'),
    ];
    for (const snapshot of [s, null]) {
      const html = liveSections({
        page: "posture",
        snapshot,
        board: b,
        changeBoard: changed,
        boardNotice: "",
        now: new Date(START),
      });
      const [head, groups] = order(html);
      expect(head, String(snapshot === null)).toBeGreaterThan(-1);
      expect(groups).toBeGreaterThan(head as number);
    }
  });
});

describe("the header beside the newest event", () => {
  it("names Warden's own health in every liveHead state, including audit and null snapshot", async () => {
    const { s } = await attack();
    const at = Date.parse(s.at);
    const head = liveHead(s, at, false, undefined, null, undefined, "Failing");
    const event = head.indexOf("Last AWS event");
    expect(event).toBeGreaterThan(-1);
    expect(head.indexOf('<a class="head-health" href="/install#health">Health Failing</a>')).toBeGreaterThan(event);
    const separator = '<span class="sep" aria-hidden="true"></span>';
    expect(head).toContain(`${separator}<a class="head-health"`);
    expect(liveHead(null, at, false, "running")).toContain("livehead-wait");
    expect(liveHead(null, at, false, "due", null, undefined, "OK")).not.toContain(separator);
    const targeted = liveHead(s, at, false, undefined, null, undefined, "Failing", "cadence.log");
    expect(targeted).toContain('<a class="head-health" href="/install#check-cadence.log">Health Failing</a>');
    expect(liveHead(s, at)).not.toContain("head-health");
    const audit = liveAudit({ now_ms: at, receipts: [], latency: [] }, at);
    expect(liveHead(s, at, false, undefined, null, audit, "Failing", "cadence.log")).toContain(
      '<a class="head-health" href="/install#check-cadence.log">Health Failing</a>',
    );
    expect(liveHead(s, at, false, undefined, null, audit, "OK")).toContain(`${separator}<a class="head-health"`);
    for (const rendered of [
      liveHead(null, at, false, "running", null, undefined, "Failing", "cadence.log"),
      liveHead(null, at, false, "due", null, undefined, "Failing", "cadence.log"),
      liveHead(null, at, true, undefined, null, undefined, "Failing", "cadence.log"),
      liveHead(null, at, false, undefined, "14:00 UTC", undefined, "Failing", "cadence.log"),
      liveHead(null, at, false, undefined, null, undefined, "Failing", "cadence.log"),
    ]) {
      expect(rendered).toContain('<a class="head-health" href="/install#check-cadence.log">Health Failing</a>');
    }
    expect(liveHead(null, at, false, "due", null, undefined, "Failing", "cadence.log")).not.toContain("livehead-wait");
  });

  it("renders the header Health link on GET / with laneHealth wired and with no live snapshot", async () => {
    const { s } = await attack();
    const liveHeadOf = (body: string) =>
      /<span class="livehead[^"]*" data-livehead>[\s\S]*?<\/time><\/span>/.exec(body)?.[0] ?? "";
    const withLane = await consoleHarness();
    withLane.deps.health = async () => healthRead();
    withLane.deps.laneHealth = async () => ({ now_ms: Date.parse(s.at), receipts: [], latency: [] });
    withLane.deps.live = { snapshot: async () => s, version: async () => s.version };
    expect(liveHeadOf((await withLane.get(ALICE, "/")).body)).toContain(
      '<a class="head-health" href="/install#check-cadence.log">Health Failing</a>',
    );
    const noSnap = await consoleHarness();
    noSnap.deps.health = async () => healthRead();
    noSnap.deps.laneHealth = async () => ({ now_ms: Date.parse(s.at), receipts: [], latency: [] });
    expect(liveHeadOf((await noSnap.get(ALICE, "/")).body)).toContain(
      '<a class="head-health" href="/install#check-cadence.log">Health Failing</a>',
    );
  });
});

type Full = Extract<HealthVerdict, { scope: "full" }>;
function healthRead(
  checkId: Full["checks"][number]["id"] = "cadence.log",
  extra: Partial<ConsoleHealthRead> = {},
): ConsoleHealthRead {
  const base = healthVerdict("full");
  const full: Full = {
    ...base,
    verdict: "failing",
    headline: "failing",
    checks: base.checks.map((x) => ({
      ...x,
      since: null,
      ...(x.id === checkId ? { status: "fail" as const, since: iso(T0 - 60_000) } : {}),
    })),
  };
  return {
    full,
    integrity: healthVerdict("integrity"),
    reads: { ok: 900, wanted: 900, unwatched: 0 },
    defend_on: false,
    ...extra,
  };
}

describe("Home's Health notice", () => {
  it("opens the row of the check it counts, uses urgency-now, and anchors duplicate check rows once", async () => {
    expect(healthHref("cadence.log")).toBe("/install#check-cadence.log");
    expect(healthHref(undefined)).toBe("/install#needs");
    expect(healthHref('x"><b')).toBe("/install#needs");
    const notice = homeNotices({ health: "Failing", healthCheck: "cadence.log" }).join("");
    expect(notice).toContain('href="/install#check-cadence.log"');
    expect(notice).toContain('<li class="item need urgency-now" data-key="health">');
    expect(notice).not.toContain("urgency-today");
    expect(homeNotices({ setupOpen: true }).join("")).toContain(
      '<li class="item need urgency-today" data-key="setup">',
    );
    // The ledger-rules turn-on is not a Home notice: it lives on Install > Version and in the needs list only.
    expect(homeNotices({}).join("")).not.toContain("ledger-rules");
    expect(homeNotices({ health: "Failing", setupOpen: true }).join("")).not.toContain("ledger rules");
    const dup = needsPerson(
      healthRead("self.critical", {
        self_codes: [
          { code: "AUTHORITY_STRAY", band: "critical" },
          { code: "EVENT_READ_FLOODED", band: "high" },
        ],
      }),
    );
    expect(dup.match(/data-check="self\.critical"/g)).toHaveLength(2);
    expect(dup.match(/id="check-self\.critical"/g)).toHaveLength(1);
    const h = await consoleHarness();
    h.deps.health = async () => healthRead();
    const home = (await h.get(ALICE, "/")).body;
    expect(home).toContain('data-key="health"');
    expect(home).toContain('href="/install#check-cadence.log">Review Health checks</a>');
  });

  it("keeps a failing steps.budget row in Needs a person on Install and aims the rail pill at the first failing check", async () => {
    const budgetFail = healthRead("steps.budget");
    expect(healthPill("Failing", "steps.budget")).toContain('href="/install#check-steps.budget"');
    expect(healthPill("OK", "steps.budget")).toContain('href="/install#health"');
    expect(healthChrome(budgetFail).healthPill).toContain('href="/install#check-steps.budget"');
    const h = await consoleHarness();
    h.deps.health = async () => budgetFail;
    const install = (await h.get(ALICE, "/install")).body;
    const [needs, rest] = afterNeeds(install);
    expect(needs).toMatch(
      /<ol class="needs">[\s\S]*<li class="need need-fail" data-check="steps\.budget" id="check-steps\.budget">/,
    );
    expect(rest).not.toContain('id="own-limits"');
    const settings = (await h.get(ALICE, "/settings")).body;
    const foot = settings.slice(settings.indexOf('class="sidebar-foot"'));
    expect(foot).toContain('href="/install#check-steps.budget">Failing</a>');
  });

  it("keeps the failing check link and pill in the rail when a collect_aws overrun sets railFailure", async () => {
    const base = healthRead("steps.budget");
    const overrunFail: ConsoleHealthRead = {
      ...base,
      full: { ...base.full, slots: { ...base.full.slots, check: "steps.budget" } },
      overruns: [{ step: "collect_aws", duration_ms: 905_200, wall_ms: 900_000, cut: true, missing: 3 }],
    };
    const chrome = healthChrome(overrunFail);
    expect(chrome.railFailure).toBeDefined();
    expect(chrome.healthPill).toContain('href="/install#check-steps.budget">Failing</a>');
    const h = await consoleHarness();
    h.deps.health = async () => overrunFail;
    for (const path of ["/", "/needs", "/settings"]) {
      const body = (await h.get(ALICE, path)).body;
      const foot = body.slice(body.indexOf('class="sidebar-foot"'));
      const more = foot.slice(foot.indexOf('class="rail-more"'), foot.indexOf("</details>"));
      expect(more, path).toContain('href="/install#check-steps.budget"');
      expect(more, path).toContain(
        '<a class="pill health health-failing" href="/install#check-steps.budget">Failing</a>',
      );
      expect(more, path).not.toContain('href="/install#needs"');
    }
    const install = (await h.get(ALICE, "/install")).body;
    const [needs, rest] = afterNeeds(install);
    expect(needs).toMatch(
      /<ol class="needs">[\s\S]*<li class="need need-fail" data-check="steps\.budget" id="check-steps\.budget">/,
    );
    expect(rest).not.toContain('id="own-limits"');
  });

  it("anchors an attention-only own limit to #own-limits from the rail and Home, and a failing one to #needs", async () => {
    const base = healthVerdict("full");
    const memLook: ConsoleHealthRead = {
      full: {
        ...base,
        verdict: "attention",
        headline: "attention",
        slots: { n: 1, check: "memory" },
        checks: base.checks.map((x) => ({
          ...x,
          since: null,
          ...(x.id === "memory" ? { status: "attention" as const, since: iso(T0 - 60_000) } : {}),
        })),
      },
      integrity: healthVerdict("integrity"),
      reads: { ok: 900, wanted: 900, unwatched: 0 },
      defend_on: false,
    };
    expect(firstHealthCheck(memLook)).toBe("memory");
    const h = await consoleHarness();
    h.deps.health = async () => memLook;
    const homeLook = (await h.get(ALICE, "/")).body;
    expect(homeLook).toContain('<a class="head-health" href="/install#check-memory">Health Look</a>');
    expect(homeLook).toContain('href="/install#check-memory">Review Health checks</a>');
    expect(homeLook.slice(homeLook.indexOf('class="sidebar-foot"'))).toContain('href="/install#check-memory">Look</a>');
    const installLook = (await h.get(ALICE, "/install")).body;
    const [lookNeeds, lookRest] = afterNeeds(installLook);
    expect(lookNeeds).not.toContain('id="check-memory"');
    expect(lookRest).toMatch(
      /<section class="card" id="own-limits">[\s\S]*<li class="limit need-look" data-check="memory" id="check-memory">/,
    );
    expect(installLook.match(/id="check-memory"/g)).toHaveLength(1);

    const budgetFail = healthRead("steps.budget");
    expect(firstHealthCheck(budgetFail)).toBe("steps.budget");
    h.deps.health = async () => budgetFail;
    const homeFail = (await h.get(ALICE, "/")).body;
    expect(homeFail).toContain('<a class="head-health" href="/install#check-steps.budget">Health Failing</a>');
    expect(homeFail).toContain('href="/install#check-steps.budget">Review Health checks</a>');
    expect(homeFail.slice(homeFail.indexOf('class="sidebar-foot"'))).toContain(
      'href="/install#check-steps.budget">Failing</a>',
    );
    const installFail = (await h.get(ALICE, "/install")).body;
    const [failNeeds, failRest] = afterNeeds(installFail);
    expect(failNeeds).toMatch(
      /<ol class="needs">[\s\S]*<li class="need need-fail" data-check="steps\.budget" id="check-steps\.budget">/,
    );
    expect(failRest).not.toContain('id="own-limits"');
    expect(installFail.match(/id="check-steps\.budget"/g)).toHaveLength(1);
  });

  it("picks the worst NeedKind per check id when an observed look row precedes a failing row on the same check", () => {
    const observedLook: NeedRow = {
      check: "alarms.pager",
      kind: "look",
      text: "Pager alarm has not reported yet.",
      act: { text: "Open alert settings", href: "/settings#alerts" },
      since: iso(T0 - 120_000),
      due: null,
      code: null,
    };
    const failingRow: NeedRow = {
      check: "alarms.pager",
      kind: "fail",
      text: "No paging subscription is confirmed.",
      act: { text: "Open alert settings", href: "/settings#alerts" },
      since: iso(T0 - 60_000),
      due: null,
      code: "DEADMAN_UNSUBSCRIBED",
    };
    const owners = installAnchorOwners([observedLook, failingRow]);
    expect(owners.has(failingRow)).toBe(true);
    expect(owners.has(observedLook)).toBe(false);

    const noPager = alertDelivery({ scan: { at: iso(T0), pager: "none" }, defendWaiting: false });
    const block = needsPerson(
      healthRead("self.critical", { self_codes: [{ code: "DEADMAN_UNSUBSCRIBED", band: "high" }] }),
      null,
      [],
      [],
      noPager,
      null,
      null,
      [observedLook],
    );
    expect(block.match(/data-check="alarms\.pager"/g)).toHaveLength(2);
    expect(block.match(/id="check-alarms\.pager"/g)).toHaveLength(1);
    expect(block).toMatch(/<li class="need need-fail" data-check="alarms\.pager" id="check-alarms\.pager"/);
    expect(block).not.toMatch(/<li class="need need-look" data-check="alarms\.pager" id="check-alarms\.pager"/);
  });

  it("lands every failing check and self code anchor on a failing row on Install, mapping unsubscribed pager to check-alarms.pager", async () => {
    const noPager = alertDelivery({ scan: { at: iso(T0), pager: "none" }, defendWaiting: false });
    const neverFail = new Set(["model.canary", "model.spend", "license"]);
    const assertLandsOnFailingRow = (
      label: string,
      read: ConsoleHealthRead,
      delivery: ReturnType<typeof alertDelivery> | null,
      wantAnchor?: string,
    ) => {
      const anchor = firstHealthCheck(read, delivery);
      expect(anchor, label).toBeDefined();
      if (wantAnchor !== undefined) expect(anchor, label).toBe(wantAnchor);
      const href = `/install#check-${anchor}`;
      expect(healthChrome(read, undefined, null, null, delivery).healthPill, label).toContain(`href="${href}"`);
      expect(liveHead(null, T0, false, undefined, null, undefined, "Failing", anchor), label).toContain(
        `href="${href}"`,
      );
      expect(homeNotices({ health: "Failing", healthCheck: anchor }).join(""), label).toContain(`href="${href}"`);
      const block = needsPerson(read, null, [], [], delivery);
      const escaped = `check-${anchor}`.replace(/\./g, "\\.");
      expect(block.match(new RegExp(`id="${escaped}"`, "g")), label).toHaveLength(1);
      expect(block, label).toMatch(new RegExp(`<li class="need need-fail"[^>]* id="${escaped}"`));
    };

    for (const checkId of HEALTH_CHECK_IDS) {
      if (neverFail.has(checkId)) continue;
      for (const delivery of [null, noPager]) {
        const tag = `${checkId}:${delivery === null ? "null" : "none"}`;
        assertLandsOnFailingRow(`${tag}:alone`, healthRead(checkId), delivery);
        if (checkId !== "self.critical") {
          const withSelf = healthRead(checkId, {
            self_codes: [{ code: "EVENT_READ_FLOODED", band: "high" }],
          });
          assertLandsOnFailingRow(
            `${tag}:with-high-self`,
            {
              ...withSelf,
              full: {
                ...withSelf.full,
                checks: withSelf.full.checks.map((c) =>
                  c.id === "self.critical" ? { ...c, status: "attention" as const } : c,
                ),
              },
            },
            delivery,
          );
        }
      }
    }

    const failingSelfCodes = SELF_CODE_LIST.flatMap((code) => {
      const [lo, hi] = selfCodeSpec(code).band;
      const band: "high" | "critical" = hi === "critical" || lo === "critical" ? "critical" : "high";
      return healthFailureCode(code, band) ? [{ code, band }] : [];
    });
    expect(failingSelfCodes.some((x) => x.code === "DEADMAN_UNSUBSCRIBED")).toBe(true);

    for (const item of failingSelfCodes) {
      const wantOnNone = item.code === "DEADMAN_UNSUBSCRIBED" ? "alarms.pager" : "self.critical";
      assertLandsOnFailingRow(
        `self:${item.code}:alone:none`,
        healthRead("self.critical", { self_codes: [item] }),
        noPager,
        wantOnNone,
      );
      assertLandsOnFailingRow(
        `self:${item.code}:alone:null`,
        healthRead("self.critical", { self_codes: [item] }),
        null,
        "self.critical",
      );
      assertLandsOnFailingRow(
        `self:${item.code}:with-high-after`,
        healthRead("self.critical", {
          self_codes: [item, { code: "EVENT_READ_FLOODED", band: "high" }],
        }),
        noPager,
        wantOnNone,
      );
      assertLandsOnFailingRow(
        `self:${item.code}:with-high-before`,
        healthRead("self.critical", {
          self_codes: [{ code: "EVENT_READ_FLOODED", band: "high" }, item],
        }),
        noPager,
        wantOnNone,
      );
      const other =
        item.code === "DEADMAN_UNSUBSCRIBED"
          ? { code: "AUTHORITY_STRAY", band: "critical" as const }
          : { code: "DEADMAN_UNSUBSCRIBED", band: "high" as const };
      assertLandsOnFailingRow(
        `self:${item.code}:with-other-after`,
        healthRead("self.critical", { self_codes: [item, other] }),
        noPager,
      );
      assertLandsOnFailingRow(
        `self:${item.code}:with-other-before`,
        healthRead("self.critical", { self_codes: [other, item] }),
        noPager,
      );
    }

    // End-to-end across Home header, Home notice, /needs, rail, and /install for a fresh install with no pager.
    const deadmanOnly = healthRead("self.critical", {
      self_codes: [{ code: "DEADMAN_UNSUBSCRIBED", band: "high" }],
    });
    const h = await consoleHarness();
    h.deps.health = async () => deadmanOnly;
    h.deps.installTopics = async () => ({
      at: iso(T0),
      pager: { confirmed: 0, pending: 0 },
      notice: { confirmed: 0, pending: 0 },
    });
    const home = (await h.get(ALICE, "/")).body;
    expect(home).toContain('<a class="head-health" href="/install#check-alarms.pager">Health Failing</a>');
    expect(home).toContain('href="/install#check-alarms.pager">Review Health checks</a>');
    expect(home.slice(home.indexOf('class="sidebar-foot"'))).toContain(
      'href="/install#check-alarms.pager">Failing</a>',
    );
    const needs = (await h.get(ALICE, "/needs")).body;
    expect(needs).toContain('href="/install#check-alarms.pager">Review Health checks</a>');
    expect(needs.slice(needs.indexOf('class="sidebar-foot"'))).toContain(
      'href="/install#check-alarms.pager">Failing</a>',
    );
    const install = (await h.get(ALICE, "/install")).body;
    expect(install.match(/id="check-alarms\.pager"/g)).toHaveLength(1);
    expect(install).toMatch(
      /<li class="need need-fail" data-check="alarms\.pager" id="check-alarms\.pager" data-code="DEADMAN_UNSUBSCRIBED">/,
    );
    expect(install).not.toMatch(/<li class="need need-fail"[^>]* id="check-self\.critical"/);
    expect(needsPerson(deadmanOnly, null, [], [], noPager)).not.toContain('id="check-self.critical"');
  });
});

describe("an installed scanner, which runs no model", () => {
  it("names the record questions page by what it answers, including standalone answers and rejections", async () => {
    const h = await consoleHarness();
    h.deps.config.installedScanner = true;
    h.deps.recordsChat = recordsChat(h.deps);
    const page = (await h.get(ALICE, "/chat")).body;
    expect(page).toContain("<h1>Record questions</h1>");
    expect(page).toContain("<title>Record questions · Warden</title>");
    expect(page).not.toContain("<h1>Chat</h1>");
    const answered = await h.post(ALICE, "/chat", { q: EXAMPLES.attacks }, CHAT_FORM);
    expect(answered.status).toBe(200);
    expect(answered.body).toContain("<title>Record questions · Warden</title>");
    expect(answered.body).toContain("<h1>Record questions</h1>");
    expect(answered.body).toContain('<a href="/chat">Back to Record questions</a>');
    expect(answered.body).not.toContain("Back to the chat");
    const rejected = await h.post(ALICE, "/chat", { q: "" }, CHAT_FORM);
    expect(rejected.status).toBe(400);
    expect(rejected.body).not.toContain("Back to the chat");
    expect(rejected.body).toContain('<a href="/chat">Back to Record questions</a>');
    const noRecords = await consoleHarness();
    noRecords.deps.config.installedScanner = true;
    const unavailable = await noRecords.post(ALICE, "/chat", { q: EXAMPLES.attacks }, CHAT_FORM);
    expect(unavailable.status).toBe(503);
    expect(unavailable.body).not.toContain("Back to the chat");
    expect(unavailable.body).toContain('<a href="/">Back to Home</a>');
  });

  it("offers Agents nowhere: not on the rail, not under any tab, on every rail page", async () => {
    const h = await consoleHarness();
    h.deps.config.installedScanner = true;
    for (const path of [
      "/",
      "/posture",
      "/findings",
      "/cases",
      "/defend",
      "/runs",
      "/ledger",
      "/settings",
      "/install",
      "/rules",
    ]) {
      const res = await h.get(ALICE, path);
      // A page whose own source this harness does not wire still answers in the shell, rail and tabs included.
      expect([200, 503], path).toContain(res.status);
      expect(res.body, path).toContain('class="sidebar"');
      expect(res.body, path).not.toContain('href="/agents"');
      expect(res.body, path).not.toMatch(/Agents · Warden/);
    }
  });
});

describe("the rail's fold", () => {
  const page = () =>
    shell({ title: "Findings", nonce: "n0nce", instance: "wardensec", role: "keeper", active: "findings", body: "" });
  it("adds no second status sentence to a healthy line that already gives the scan's age", () => {
    const chrome = {
      signOut: false,
      setupOpenSince: null,
      now: new Date(0),
      healthScanHtml: "· full scan 4 hours ago",
    };
    const ok = fillChrome(page(), {
      ...chrome,
      healthPill: healthPill("OK"),
      healthHeadline: "Watching · full scan 4 hours ago",
    });
    expect(ok).not.toContain('class="health-line"');
    expect(ok.match(/full scan 4 hours ago/g)).toHaveLength(1);
    const failing = fillChrome(page(), { ...chrome, healthPill: healthPill("Failing"), healthHeadline: "1 failing" });
    expect(failing).toContain('<span class="health-line">1 failing</span>');
  });
});

describe("the console's state colours", () => {
  const root = new Map(
    [...(/:root\{([\s\S]*?)\}/.exec(CONSOLE_CSS)?.[1] ?? "").matchAll(/(--[\w-]+):([^;]+);/g)].map((m) => [
      m[1] as string,
      (m[2] as string).trim(),
    ]),
  );
  const resolve = (value: string): string =>
    value.replace(/var\((--[\w-]+)\)/g, (_m, name: string) => resolve(root.get(name) ?? name));
  const decl = (selector: string, prop: string): string => {
    const at = CONSOLE_CSS.indexOf(`\n${selector}{`);
    expect(at, selector).toBeGreaterThan(-1);
    const body = CONSOLE_CSS.slice(at + selector.length + 2, CONSOLE_CSS.indexOf("}", at));
    const value = new RegExp(`(?:^|;)${prop}:([^;]+)`).exec(body)?.[1] ?? "";
    return resolve(value);
  };

  it("draws Failing, Look and Cannot tell each in its own colouring, on the pill, the tile and the row", () => {
    const pill = ["failing", "look", "unknown"].map((s) => {
      const sel = `.health-${s},.rail-badge .health-${s}`;
      return `${decl(sel, "color")} ${decl(sel, "border") || decl(sel, "border-color")}`;
    });
    expect(new Set(pill).size).toBe(3);
    const text = ["failing", "look", "unknown"].map((s) => decl(`.health-${s},.rail-badge .health-${s}`, "color"));
    expect(text.filter((c) => c === resolve("var(--wd-caution)"))).toHaveLength(1);
    const tiles = ["fail", "look", "unknown"].map((s) => decl(`.tile-${s} .tile-state`, "color"));
    expect(tiles.filter((c) => c === resolve("var(--wd-caution)"))).toHaveLength(1);
    expect(decl(".need-fail .need-status", "color")).not.toBe(decl(".need-look .need-status", "color"));
  });

  it("gives Medium and Low different text colours", () => {
    expect(resolve("var(--sev-medium)")).not.toBe(resolve("var(--sev-low)"));
    expect(resolve("var(--sev-medium)")).toMatch(/^#[0-9A-F]{6}$/i);
  });
});

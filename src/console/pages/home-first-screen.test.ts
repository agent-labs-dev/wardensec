import { beforeAll, describe, expect, it } from "vitest";
import { type LocalConsole, localConsole } from "../../../tools/console-local.js";
import { alertDelivery } from "../../notify/alert-delivery.js";
import { healthVerdict, iso, T0 } from "../../obs/__fixtures__/telemetry.js";
import { healthFailureCode } from "../../obs/health.js";
import { HEALTH_CHECK_IDS } from "../../obs/labels.js";
import type { HealthVerdict } from "../../obs/telemetry.js";
import { dashboardInput, emptyDashboardInput } from "../../render/__fixtures__/dashboard.js";
import { SELF_CODE_LIST, selfCodeSpec } from "../../rules/selfcodes/index.js";
import { OWN_ALARMS } from "../../run/self.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { recordsChat } from "../code-chat.js";
import { CONSOLE_CSS } from "../css.js";
import { fillChrome, healthPill, shell } from "../html.js";
import { type Case, type LiveSnapshot, type NeedsYou, say } from "../model/cases.js";
import { STATE_ALARMS } from "../model/verdict.js";
import type { ConsoleHealthRead } from "../types.js";
import { EXAMPLES } from "../words/code-chat.js";
import { CHAT_FORM } from "./chat.js";
import { afterNeeds, firstHealthCheck, healthChrome, needsPerson } from "./health.js";
import { installAnchorOwners, type NeedRow } from "./health-links.js";
import { liveSections, needsSection } from "./now.js";

// Home's first screen: what is wrong in the account comes first and has a name, the case leads with its own action,
// every card keeps one, the containment count is visible, a count of none never reads as quiet beside a gap, and Warden
// says its own state once.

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

/** What a person reads: the tags, and everything the page hides, left out. */
const wordsOf = (html: string): string[] =>
  html
    .replace(/<(script|style|svg)[\s\S]*?<\/\1>/g, " ")
    .replace(/<([a-z]+)[^>]* hidden(?:=""|)[^>]*>[^<]*<\/\1>/g, " ")
    .replace(/<[^>]+>/g, " ")
    .trim()
    .split(/\s+/);

describe("the first scan of an install on ECS", () => {
  let demo: LocalConsole;
  beforeAll(async () => {
    demo = await localConsole({ WARDEN_LOCAL_SCENARIO: "ecs" }, { wall: () => START });
  }, 60_000);

  async function home(ringing: string | null) {
    demo.harness.deps.installAlarms = async () => ({
      at: new Date(START).toISOString(),
      alarms: OWN_ALARMS.map((name) => ({
        name,
        state: name === ringing ? ("ALARM" as const) : ("OK" as const),
        pages: true,
        condition: null,
        since: new Date(START - 60_000).toISOString(),
      })),
    });
    const res = await demo.serve({
      method: "GET",
      url: "/",
      headers: { cookie: "wardensec_local_as=alice" },
      body: "",
    });
    expect(res.status).toBe(200);
    const page = res.body.toString();
    const main = page.slice(page.indexOf("<main"), page.indexOf("</main>"));
    const from = page.indexOf('class="sidebar-foot"');
    const foot = page.slice(from, page.indexOf("</nav>", from));
    return { page, main, foot };
  }

  it("names the first problem in the first 40 words, and says Warden's state once there and once in the menu", async () => {
    const { page, main, foot } = await home(null);
    const first = main.indexOf('class="item fix"');
    expect(first).toBeGreaterThan(-1);
    const name = wordsOf(main.slice(first, main.indexOf("</li>", first)));
    expect(name.length).toBeGreaterThan(4);
    expect(wordsOf(main.slice(0, first)).length).toBeLessThan(40);
    expect(main.match(/data-warden-state="/g)).toHaveLength(1);
    expect(main.match(/data-warden-alert="/g)).toBeNull();
    expect(foot.match(/data-rail-checks/g)).toHaveLength(1);
    expect(wordsOf(foot).filter((w) => w === "Warden:")).toHaveLength(1);
    // The title counts the rows below it, and the menu counts them once more.
    const rows = main.match(/class="item fix"/g)?.length ?? 0;
    expect(Number(/<h1>[^<\d]*(\d+)/.exec(main)?.[1])).toBe(rows);
    expect(page).toMatch(new RegExp(`href="/needs"[^>]*>Needs you<span class="count">${rows}</span>`));
  });

  it("reads the same while any alarm of Warden's own rings that asks nobody to act", async () => {
    const calm = await home(null);
    for (const name of OWN_ALARMS.filter((a) => !Object.hasOwn(STATE_ALARMS, a))) {
      const { main, foot } = await home(name);
      expect(wordsOf(main), name).toEqual(wordsOf(calm.main));
      expect(wordsOf(foot), name).toEqual(wordsOf(calm.foot));
    }
  });
});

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
  it("lists the most urgent first and what is open from setup last, and is not drawn when nothing waits", async () => {
    const { s, c } = await attack();
    const setup =
      '<li class="item need" data-key="setup"><div class="what"><p>Make yourself the approver.</p></div></li>';
    const mixed = needsSection(
      { ...s, needs_you: [task(c, 0, "today"), task(c, 1, "now"), task(c, 2, "now")] },
      START,
      [setup],
    );
    const keys = [...mixed.matchAll(/data-key="([^"]+)"/g)].map((m) => m[1]);
    expect(new Set(keys.slice(0, 2))).toEqual(new Set(["n/manual-1", "n/manual-2"]));
    expect(keys.slice(2)).toEqual(["n/manual-0", "setup"]);
    expect(needsSection({ ...s, needs_you: [] }, START)).toBe("");
    expect(needsSection(null, START)).toBe("");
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
  it("says that nothing was found only when everything was read, with or without a live record", async () => {
    const { s } = await attack();
    const watching: LiveSnapshot = { ...s, cases: [], needs_you: [] };
    const h1 = (snapshot: LiveSnapshot | null, b = board(cleanReceipts)) =>
      /<h1>([^<]*)<\/h1>/.exec(
        liveSections({ page: "now", snapshot, board: b, boardNotice: "", now: new Date(START) }),
      )?.[1];
    for (const snapshot of [null, watching]) {
      const tag = snapshot === null ? "no-snapshot" : "snapshot";
      expect(h1(snapshot), `${tag}:clean`).toBe("No problems found.");
      for (const [why, b] of [
        ["events-gap", board(failedEvents)],
        ["partial-s3", board(partialS3)],
        ["partial-run", board(cleanReceipts, "PARTIAL")],
      ] as const)
        expect(h1(snapshot, b), `${tag}:${why}`).toBe("No critical problems in what Warden could read.");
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

describe("the page head", () => {
  it("holds the clock alone, with a live record and without one, while a check of Warden's own fails", async () => {
    const { s } = await attack();
    for (const live of [true, false]) {
      const h = await consoleHarness();
      h.deps.health = async () => healthRead();
      h.deps.laneHealth = async () => ({ now_ms: Date.parse(s.at), receipts: [], latency: [] });
      if (live) h.deps.live = { snapshot: async () => s, version: async () => s.version };
      const { body } = await h.get(ALICE, "/");
      const head = body.slice(body.indexOf('<header class="pagehead"'), body.indexOf("</header>"));
      expect(head).toMatch(
        /<span class="livehead[^"]*" data-livehead><time class="clock" data-clock>[^<]+<\/time><\/span>/,
      );
      const shown = body.slice(body.indexOf("<header"), body.indexOf("</main>"));
      expect(shown).not.toMatch(/head-health|Last AWS event|Reader cycle|Queue wait/);
    }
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

describe("the rows of Warden's own checks", () => {
  it("stand on Health alone, each anchor once", async () => {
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
    for (const path of ["/", "/needs"])
      expect((await h.get(ALICE, path)).body, path).not.toContain("check-cadence.log");
    expect((await h.get(ALICE, "/install")).body.match(/id="check-cadence\.log"/g)).toHaveLength(1);
  });

  it("keeps a failing steps.budget row in Needs a person on Install", async () => {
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
  });

  it("keeps the row when collect_aws ran over, and says nothing of a slow step elsewhere", async () => {
    const base = healthRead("steps.budget");
    const overrunFail: ConsoleHealthRead = {
      ...base,
      full: { ...base.full, slots: { ...base.full.slots, check: "steps.budget" } },
      overruns: [{ step: "collect_aws", duration_ms: 905_200, wall_ms: 900_000, cut: true, missing: 3 }],
    };
    const h = await consoleHarness();
    h.deps.health = async () => overrunFail;
    for (const path of ["/", "/needs", "/settings"]) {
      const { body } = await h.get(ALICE, path);
      expect(body, path).not.toContain("check-steps.budget");
      expect(body, path).toMatch(/data-rail-checks href="\/install#health">Warden: working</);
    }
    const install = (await h.get(ALICE, "/install")).body;
    const [needs, rest] = afterNeeds(install);
    expect(needs).toMatch(
      /<ol class="needs">[\s\S]*<li class="need need-fail" data-check="steps\.budget" id="check-steps\.budget">/,
    );
    expect(rest).not.toContain('id="own-limits"');
  });

  it("anchors an attention-only own limit to #own-limits, and a failing one to #needs", async () => {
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

    // On the pages: nobody can be reached, so that is the state everywhere, and Health holds the row once.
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
    for (const path of ["/", "/needs"])
      expect((await h.get(ALICE, path)).body, path).toContain(">Warden: alerts reach nobody</a>");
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
  it("holds the scan's age and what could not be read, and never a second word on Warden's state", () => {
    const chrome = {
      signOut: false,
      setupOpenSince: null,
      now: new Date(0),
      healthScanHtml: "Last full scan 4 hours ago",
      healthPill: healthPill("Failing"),
      healthHeadline: "1 failing",
    };
    const calm = fillChrome(page(), chrome);
    expect(calm.match(/full scan 4 hours ago/g)).toHaveLength(1);
    expect(calm).not.toMatch(/health-line|1 failing/);
    const unread = fillChrome(page(), { ...chrome, healthHeadlineHtml: "Scan health read failed." });
    expect(unread).toContain('<span class="health-line">Scan health read failed.</span>');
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

  it("draws Failing, Look and Not checked each in its own colouring, on the pill, the tile and the row", () => {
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

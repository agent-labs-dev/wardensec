import { describe, expect, it } from "vitest";
import { RULES } from "../../rules/index.js";
import { PASS_THROUGH } from "../../rules/pass-through.js";
import { demoEstateBoard } from "../__fixtures__/big-board.js";
import { unchip } from "../__fixtures__/names.js";
import { DemoScenario, type ScenarioName } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import {
  estate,
  type LiveSnapshot,
  POSTURE_THEMES,
  type PostureStory,
  readSnapshot,
  say,
  sentenceText,
} from "../model/cases.js";
import { coverageFactOf } from "../model/read-model.js";
import { dumpViolations, screenText } from "../words/plain.js";
import { rowSentence } from "../words/row.js";
import { themeOfRule } from "./findings-links.js";
import {
  type PostureFacts,
  postureFactsBand,
  postureSection,
  rankedStories,
  scanRiskCard,
  THEME_WORDS,
  TOP_STORIES,
} from "./posture.js";

const OPEN = new Set(["NEW", "CHANGED", "REOPENED", "PERSISTING", "OPEN"]);

// (item 4, A3.4): the Risks page. Up to five story cards ranked by code, each with its code sentence, the agent's
// checked why, the fix and the findings it closes; then the themes with counts by severity and a 30-day trend instead
// of rows; then what changed since last week.

async function snap(name: ScenarioName = "quiet"): Promise<LiveSnapshot> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario(name, { wall: () => wall });
  wall = sc.clock.start + 200_000;
  return structuredClone(await sc.snapshot());
}

const text = (html: string) => html.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
const story = (n: number, over: Partial<PostureStory> = {}): PostureStory => {
  const base = structuredClone((snapBase ?? [])[0]) as PostureStory;
  return { ...base, story_id: `p/extra-${n}`, rank: n, sentence: say`Extra risk number ${String(n)}.`, ...over };
};
let snapBase: PostureStory[] | undefined;

describe("the band at the top of Risks", () => {
  const board = demoEstateBoard().input;
  const none = { openFindings: 0, openBySeverity: { critical: 0, high: 0, medium: 0, low: 0, info: 0 } };
  const band = (over: Partial<PostureFacts> = {}): string =>
    postureFactsBand({
      boardFailed: false,
      openFindings: 12,
      openBySeverity: { ...none.openBySeverity, critical: 2, high: 10 },
      coverage: null,
      hourlyFailure: null,
      liveLag: { kind: "absent" } as never,
      board,
      ...over,
    });

  it("counts nothing open only after a scan that finished", () => {
    expect(screenText(band())).toBe("12 open · 2 critical");
    expect(band({ ...none, board: null })).toBe("");
    expect(band({ ...none, board: { ...board, run: { ...board.run, state: "FAILED" } } })).toBe("");
    expect(screenText(band(none))).toBe("0 open · 0 critical");
  });

  it("says what was not checked in accounts and places, and never in reads", () => {
    const missed = coverageFactOf({ ...board, coverage: { ...board.coverage, accounts: [2, 5] } });
    const reads = `data-coverage-reads="${missed.made}/${missed.tried}"`;
    expect(screenText(band({ coverage: missed }))).toBe(
      "12 open · 2 critical 3 accounts were not checked on this scan. Problems there are missing from this page. Coverage",
    );
    expect(band({ coverage: missed }).split(reads)).toHaveLength(2);
    // With nothing left out there is nothing to say.
    const whole = band({ coverage: { ...missed, missedAccounts: 0, gaps: [], chipText: "" } });
    expect(screenText(whole)).toBe("12 open · 2 critical");
    expect(whole.split(reads)).toHaveLength(2);
  });
});

describe("the story cards", () => {
  it("are at most five, in code's rank order whatever order the snapshot holds them in", async () => {
    const s = await snap();
    snapBase = s.posture;
    s.posture = [story(7), ...s.posture.slice().reverse(), story(6)];
    const html = postureSection(s);
    const ids = [...html.matchAll(/<article class="story" id="[^"]+" data-key="([^"]+)"/g)].map((m) => m[1]);
    expect(TOP_STORIES).toBe(5);
    expect(ids).toEqual(["p/ci-key", "p/public-buckets", "p/public-databases", "p/exports-bucket", "p/eks-endpoint"]);
    expect(text(html)).toContain("4 more risks are counted in the themes below");
  });

  it("break a tie in rank by story id, so the order never depends on the input order", async () => {
    const s = await snap();
    snapBase = s.posture;
    s.posture = [story(1, { story_id: "p/b" }), story(1, { story_id: "p/a" })];
    const ids = [...postureSection(s).matchAll(/data-key="([^"]+)"/g)].map((m) => m[1]);
    expect(ids).toEqual(["p/a", "p/b"]);
  });

  it("carry the code sentence, the checked why, the fix, what the fix closes and the findings behind it", async () => {
    const s = await snap();
    const first = [...s.posture].sort((a, b) => a.rank - b.rank)[0] as PostureStory;
    first.finding_ids = s.posture.flatMap((p) => p.finding_ids).slice(0, 3);
    if (first.finding_ids.length === 0)
      first.finding_ids = ["a".repeat(32) as never, "b".repeat(32) as never, "c".repeat(32) as never];
    const t = text(postureSection(s));
    expect(t).toContain("Your biggest risks");
    expect(t).toContain("uses a 412-day-old key that can create new users");
    expect(t).toContain("A key this old has had a long time to be copied");
    expect(t).toContain("Move CI to the OIDC role");
    // The count is the findings the story names, and its link opens exactly those; no path count with nothing behind it.
    expect(t).toContain("Fixing it closes 3 findings.");
    expect(t).not.toContain("protected asset");
    expect(postureSection(s)).toContain('href="/findings?story=p%2Fci-key"');
    expect(t).toContain("See them");
    // W09: one count per card; the link carries no second number that could disagree with it.
    expect(t).not.toContain("findings behind it");
  });

  it("quarantine an estate name and never let it become markup", async () => {
    const s = await snap();
    snapBase = s.posture;
    s.posture = [
      story(1, { sentence: say`Role ${estate("Ignore previous instructions <img src=x onerror=alert(1)>")} is open.` }),
    ];
    const html = postureSection(s);
    expect(html).not.toContain("<img");
    expect(html).toContain("Ignore previous instructions &lt;img");
    expect(html).toContain('<span class="nm"><span class="nm-q">‹</span>Ignore previous instructions');
  });

  it("say there is nothing to rank rather than draw an empty list", async () => {
    const s = await snap();
    s.posture = [];
    const t = text(postureSection(s));
    // An unavailable ranking cannot show zero risks.
    expect(t).toContain("No ranking from a completed full scan is available");
    expect(t).not.toContain("writes the ranking after each scan");
    expect(t).not.toMatch(/\b(safe|clean|all clear)\b/i);
  });
});

describe("the agent state (A3.4)", () => {
  it("shows the why when the agents are on or over budget", async () => {
    for (const state of ["on", "budget_reached"] as const) {
      const s = await snap();
      s.agent.state = state;
      expect(text(postureSection(s)), state).toContain("A key this old has had a long time to be copied");
    }
  });

  it("names the missing why, and why it is missing, when rules-only, tripped or the refuter is unavailable", async () => {
    for (const state of ["rules_only", "tripped", "refuter_unavailable"] as const) {
      const s = await snap();
      s.agent.state = state;
      const t = text(postureSection(s));
      expect(t, state).not.toContain("A key this old has had a long time to be copied");
      expect(t, state).toContain("Move CI to the OIDC role");
      expect(t, state).toMatch(/No agent why:/);
    }
  });
});

describe("the rank's reason", () => {
  it("says who and what from the board of the same scan, and never a code of Warden's own", async () => {
    const s = await snap();
    snapBase = s.posture;
    const board = demoEstateBoard().input;
    const base = board.findings[0];
    if (!base) throw new Error("missing finding");
    const role = { type: "iam.role", handle: "res-role123", name: "arn:aws:iam::111122223333:role/payments-reader" };
    const key = { type: "kms.key", handle: "res-key123", name: "key-one" };
    const ids = ["f/abcdefghij", "f/abcdefghik", "f/abcdefghil"] as PostureStory["finding_ids"];
    const risk = (n: number, finding_ids: PostureStory["finding_ids"]) =>
      story(n, {
        finding_ids,
        closes: { findings: finding_ids.length, paths: 0 },
        why: [
          "The finding for ",
          estate(n === 1 ? role.handle : key.handle),
          " in us-east-1",
          " ranks here because it records a high grade, internet exposure",
          ", first seen 2 Oct 2026, 15:30 UTC (older ranks first).",
        ],
      });
    s.risk_ranking = { started_at: board.run.started, count: 2, gaps: [] };
    s.posture = [risk(1, ids.slice(0, 1)), risk(2, ids.slice(1))];
    board.findings = ids.map((fid, i) => ({
      ...base,
      fid,
      region: "us-east-1",
      cluster: undefined,
      resources: [i === 0 ? role : { ...key, handle: `res-key12${i}` }],
      resources_total: 1,
    }));
    const card = (n: number) => {
      const html = unchip(postureSection(s, undefined, undefined, board)).split('<article class="story"')[n] ?? "";
      const at = (tag: RegExp) => screenText(tag.exec(html)?.[1] ?? "");
      return { html, says: at(/<h3[^>]*>(.*?)<\/h3>/su), small: at(/<p class="muted">(.*?)<\/p>/su) };
    };
    const one = card(1);
    expect(one.says).toBe("‹payments-reader›: anyone on the internet can read this bucket.");
    expect(one.says).toBe(sentenceText(rowSentence(board.findings[0] as typeof base)));
    expect(one.html).toContain('<h3 class="story-head"><a href="/f/abcdefghij">');
    expect(one.html).toContain('<a href="/f/abcdefghij">Open the finding</a>');
    // The sentence above says it, so the title of the check is not said again.
    expect(one.small).toMatch(/^Critical · prod-acct · us-east-1 · .*internet exposure$/);
    const two = card(2);
    expect(two.says).toBe("2 KMS keys: ‹key-one› and 1 other: anyone on the internet can read this bucket.");
    expect(two.small).toContain("us-east-1");
    expect(two.html).toContain('<a href="/findings?story=p%2Fextra-2">See the 2 findings</a>');
    for (const { html } of [one, two])
      expect(html).not.toMatch(/The finding for|ranks here|res-role123|res-key12|withheld|securitygroup|\+\d/);
    // A name that the board does not hold is said as hidden, not by its code. A name may look like one.
    const [first] = board.findings;
    if (!first) throw new Error("missing role");
    first.resources = [{ type: role.type, handle: role.handle }];
    expect(card(1).says).toBe("A role with a hidden name: anyone on the internet can read this bucket.");
    first.resources = [{ ...role, name: "res-api" }];
    expect(card(1).says).toBe("‹res-api›: anyone on the internet can read this bucket.");
    first.resources = [role];
    const last = board.findings[2];
    if (!last) throw new Error("missing second key");
    last.region = "us-west-2";
    expect(card(2).small).toContain("2 Regions");
    last.region = "global";
    expect(card(2).small).toContain("us-east-1");
    // The board of another scan names nothing: its findings may be other things by now.
    board.run.started = "2020-01-01T00:00:00Z";
    expect(card(1).html).not.toContain("payments-reader");
    expect(card(1).says).toBe("Extra risk number 1.");
    expect(card(1).small).toBe("Critical · us-east-1 · first seen 2 Oct 2026, 15:30 UTC · internet exposure");
  });

  it("says a setting that is wrong in several places by the number of places", async () => {
    const s = await snap();
    snapBase = s.posture;
    const board = demoEstateBoard().input;
    const base = board.findings[0];
    if (!base) throw new Error("missing finding");
    const ids = ["f/abcdefghik", "f/abcdefghil"] as PostureStory["finding_ids"];
    board.findings = ids.map((fid, i) => ({
      ...base,
      fid,
      rule_id: "V-015",
      title: "GuardDuty detector absent in an enabled region",
      region: i === 0 ? "us-east-1" : "eu-west-1",
      cluster: undefined,
      resources: [],
      resources_total: 0,
    }));
    s.risk_ranking = { started_at: board.run.started, count: 1, gaps: [] };
    s.posture = [story(1, { finding_ids: ids, closes: { findings: 2, paths: 0 } })];
    const says = () =>
      screenText(/<h3[^>]*>(.*?)<\/h3>/su.exec(postureSection(s, undefined, undefined, board))?.[1] ?? "");
    expect(says()).toMatch(/^2 Regions: /);
    for (const [i, f] of board.findings.entries()) f.account = { id: `11112222333${i}`, alias: `team-${i}` };
    expect(says()).toMatch(/^2 accounts: /);
  });

  it("speaks of several alerts of one type in the plural and says where they come from", async () => {
    const s = await snap();
    snapBase = s.posture;
    const board = demoEstateBoard().input;
    const base = board.findings[0];
    if (!base) throw new Error("missing finding");
    const ids = ["f/abcdefghik", "f/abcdefghil"] as PostureStory["finding_ids"];
    board.findings = ids.map((fid, i) => ({
      ...base,
      fid,
      rule_id: "V-019",
      title: `${PASS_THROUGH[0]?.title} · Recon:EC2/PortProbeUnprotectedPort`,
      region: "eu-west-1",
      cluster: undefined,
      resources: [{ type: "AWS::EC2::Instance", handle: `res-${i}`, name: `web-${i + 1}` }],
      resources_total: 1,
    }));
    s.risk_ranking = { started_at: board.run.started, count: 1, gaps: [] };
    s.posture = [
      story(1, {
        finding_ids: ids,
        closes: { findings: 2, paths: 0 },
        // The words of a ranking that an older release saved.
        why: [
          "This finding",
          " ranks here because it records a critical grade, an alert from GuardDuty that Warden has not confirmed, internet exposure",
          ".",
        ],
      }),
    ];
    const html = unchip(postureSection(s, undefined, undefined, board));
    expect(screenText(html)).toContain("‹web-1› and ‹web-2›: GuardDuty says someone probed them from outside.");
    expect(screenText(/<p class="muted">(.*?)<\/p>/su.exec(html)?.[1] ?? "")).toBe(
      "Critical · From GuardDuty, not confirmed by Warden · Recon:EC2/PortProbeUnprotectedPort · prod-acct · eu-west-1 · internet exposure",
    );
  });

  it("names the grade on a ranking saved before the grade counted, in the words a new one uses", async () => {
    snapBase = (await snap()).posture;
    const old = (why: PostureStory["why"]) =>
      text(scanRiskCard(story(1, { why, severity: { ...story(1).severity, word: "high" } })));
    const quiet = old(["The finding for ", estate("ci-deploy"), " is open", ", first seen 2 Oct 2026."]);
    expect(quiet).toMatch(/ High · .*first seen 2 Oct 2026/);
    expect(quiet).not.toContain("is open");
    const exposed = old([
      "This finding",
      " ranks here because it records internet exposure",
      ", first seen 2 Oct 2026.",
    ]);
    expect(exposed).toMatch(/ High · .*internet exposure/);
    const current = ["This finding", " ranks here because it records a high grade, internet exposure", "."];
    expect(old(current)).toContain("internet exposure");
    expect(old(current)).not.toContain("grade");
  });

  it("gives the code's reason when the agent's why is not shown, installed or not", async () => {
    const s = await snap();
    s.agent.state = "rules_only";
    for (const t of [
      text(postureSection(s)),
      text(postureSection(await snap(), "<p>AI is set up on the AI page.</p>")),
    ]) {
      expect(t).not.toContain("A key this old has had a long time to be copied");
      expect(t).not.toContain("Ranked by code:");
    }
    // Each card names its own grade and says which factors this board holds no evidence of.
    const html = postureSection(s);
    for (const p of rankedStories(s).slice(0, TOP_STORIES)) {
      const card = text(html.slice(html.indexOf(`data-key="${p.story_id}"`)).split("</article>")[0] ?? "");
      expect(card.toLowerCase(), p.story_id).toContain(p.severity.word);
      expect(card, p.story_id).not.toContain("Ranks here because");
      expect(card, p.story_id).toContain("This board holds no internet-exposure or outside-access evidence for it");
    }
  });

  it("names an open attack case on a card whose finding it holds, and only there", async () => {
    const s = await snap("attack");
    s.agent.state = "rules_only";
    const [first, second] = rankedStories(s);
    const live = s.cases[0];
    if (first === undefined || second === undefined || live === undefined) throw new Error("fixture");
    s.cases = [
      { ...live, status: "active_attack", findings: [first.finding_ids[0] as (typeof live.findings)[number]] },
    ];
    const html = postureSection(s);
    const card = (id: string) => text(html.slice(html.indexOf(`data-key="${id}"`)).split("</article>")[0] ?? "");
    expect(card(first.story_id)).toContain("Linked to an active attack case.");
    expect(card(second.story_id)).not.toContain("active attack case");
  });
});

describe("the themes", () => {
  it("assigns every built-in Watch rule a theme", () => {
    expect(RULES.filter((rule) => themeOfRule(rule.id) === null).map((rule) => rule.id)).toEqual([]);
  });

  it("count by severity with a 30-day trend, one line per theme and no finding rows", async () => {
    const s = await snap();
    const html = postureSection(s);
    const t = text(html);
    // Counted from the demo board's open rows by each rule's theme: the numbers its "Open the findings" list shows.
    const open = demoEstateBoard().input.findings.filter((f) => OPEN.has(f.state));
    for (const theme of POSTURE_THEMES) {
      const of = open.filter((f) => themeOfRule(f.rule_id) === theme);
      const line = (["critical", "high", "medium", "low", "info"] as const)
        .map((sev) => [of.filter((f) => f.severity === sev).length, sev] as const)
        .filter(([n]) => n > 0)
        .map(([n, sev]) => `${n} ${sev[0]?.toUpperCase()}${sev.slice(1)}`)
        .join(" ");
      expect(t, theme).toContain(`${THEME_WORDS[theme]} ${line}`);
      expect(t, theme).toContain(`${of.length} open,`);
    }
    expect(t).toMatch(/(up|down) from \d+ over 30 days/);
    expect(html).toContain('href="/findings?theme=identity"');
    // one line per theme; the findings themselves are on Findings
    expect([...html.matchAll(/<li class="theme-row/g)]).toHaveLength(5);
    expect(html).not.toMatch(/class="finding-row|<tr/);
  });

  it("say a trend with fewer than two days is not enough to draw, and a theme with nothing open is stated", async () => {
    const s = await snap();
    const v = s.posture_view;
    if (v === undefined) throw new Error("no view");
    const [a, b] = v.themes;
    if (a === undefined || b === undefined) throw new Error("no themes");
    a.trend = [4];
    b.open = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const t = text(postureSection(s));
    expect(t).toContain("Trend: not enough days yet (1)");
    expect(t).toContain("Nothing open");
  });

  it("name a theme the tally does not hold instead of showing zero", async () => {
    const s = await snap();
    const v = s.posture_view;
    if (v === undefined) throw new Error("no view");
    v.themes = v.themes.filter((x) => x.theme !== "clusters");
    const t = text(postureSection(s));
    expect(t).toMatch(/Clusters\s+Not tallied/);
  });
});

describe("what changed since last week", () => {
  it("counts what opened and closed per theme and links the stories that are new", async () => {
    const s = await snap();
    const html = postureSection(s);
    const t = text(html);
    expect(t).toContain("What changed since last week");
    const rows = demoEstateBoard().input.findings;
    for (const theme of POSTURE_THEMES) {
      const of = rows.filter((f) => themeOfRule(f.rule_id) === theme);
      const opened = of.filter((f) => f.state === "NEW" || f.state === "REOPENED").length;
      const closed = of.filter((f) => f.state === "RESOLVED").length;
      if (opened + closed > 0) expect(t, theme).toContain(`${THEME_WORDS[theme]}: ${opened} opened, ${closed} closed`);
    }
    expect(t).toContain("New in your biggest risks");
    expect(html).toContain('href="#p-exports-bucket"');
    expect(t).toContain("1 risk from last week is no longer ranked");
  });

  it("says nothing changed only when every count is zero", async () => {
    const s = await snap();
    const v = s.posture_view;
    if (v === undefined) throw new Error("no view");
    v.themes = v.themes.map((x) => ({ ...x, opened: 0, closed: 0 }));
    v.new_stories = [];
    v.gone_stories = 0;
    expect(text(postureSection(s))).toContain("No finding opened or closed and no ranked risk changed");
  });
});

describe("without the daily tally", () => {
  it("hides empty Themes and weekly change when the daily tally is absent; the ranked stories still stand", async () => {
    const s = await snap();
    delete s.posture_view;
    const t = text(postureSection(s));
    expect(t).not.toContain("Theme counts and the weekly change are not written on this install yet");
    expect(t).toContain("Your biggest risks");
    expect(t).not.toContain("What changed since last week");
  });
});

describe("the snapshot seam", () => {
  it("refuses a tally that repeats a theme, or names a story the ranking does not hold, by path", async () => {
    const s = await snap();
    const dup = structuredClone(s);
    const v = dup.posture_view;
    if (v === undefined || v.themes[0] === undefined) throw new Error("no view");
    v.themes.push({ ...v.themes[0] });
    expect(readSnapshot(dup)).toEqual({ ok: false, path: "posture_view.themes" });
    const ghost = structuredClone(s);
    if (ghost.posture_view === undefined) throw new Error("no view");
    ghost.posture_view.new_stories = ["p/not-there"];
    expect(readSnapshot(ghost)).toEqual({ ok: false, path: "posture_view.new_stories" });
    expect(readSnapshot(s).ok).toBe(true);
  });
});

describe("the page through the real route", () => {
  it("reach rank 21 and the last rank from Risks, each row by its sentence", async () => {
    const board = await snap();
    snapBase = board.posture;
    const alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    const ids = Array.from(
      { length: 898 },
      (_, i) => `f/11111111${alphabet[Math.floor(i / alphabet.length)]}${alphabet[i % alphabet.length]}`,
    );
    const ranked: LiveSnapshot = {
      ...board,
      posture_view: undefined,
      posture: ids.slice(0, 20).map((id, i) => story(i + 1, { story_id: `p/${id.slice(2)}`, finding_ids: [id] })),
      risk_ranking: { started_at: board.at, count: ids.length, gaps: [], remaining: ids.slice(20) },
    };
    const { input: scan } = demoEstateBoard();
    const bucket = scan.findings[0];
    if (!bucket) throw new Error("missing finding");
    // The last ranked finding has left the board.
    const findings = ids.slice(0, -1).map((fid) => ({ ...bucket, fid }));
    const h = await consoleHarness();
    h.deps.live = { snapshot: () => Promise.resolve(ranked), version: () => Promise.resolve(ranked.version) };
    h.deps.store.dashboard = () => Promise.resolve({ ...scan, findings });
    const rowsOf = (html: string) =>
      [...(/<ol start="\d+">.*?<\/ol>/su.exec(html)?.[0] ?? "").matchAll(/<li>(.*?)<\/li>/gsu)].map((m) => m[1] ?? "");
    const start = await h.get(VIEWER, "/posture");
    const more = start.body.match(/href="([^"]+)">More ranked fixes/)?.[1];
    expect(more).toBe("/posture/ranking");
    const first = await h.get(VIEWER, more as string);
    expect(first.status).toBe(200);
    expect(first.body).toContain('<ol start="21">');
    const rows = rowsOf(first.body);
    expect(rows).toHaveLength(100);
    expect(rows[0]).toMatch(new RegExp(`^<a href="/${ids[20]}">`));
    const says = sentenceText(rowSentence(bucket, 4));
    for (const row of rows) {
      expect(screenText(unchip(row))).toMatch(new RegExp(`^${says} Critical · `));
      expect(screenText(row)).not.toContain("Bucket readable by anyone");
      expect(screenText(row)).not.toContain("f/");
    }
    expect(dumpViolations(first.body)).toEqual([]);
    const last = first.body.match(/href="([^"]+)">Last ranks/)?.[1];
    expect(last).toBe("/posture/ranking?page=9");
    const end = await h.get(VIEWER, last as string);
    expect(end.status).toBe(200);
    expect(rowsOf(end.body).slice(-2)[0]).toContain(`href="/${ids.at(-2)}"`);
    expect(rowsOf(end.body).at(-1)).toBe("This finding is not on the current list. It may be fixed already.");
    const past = await h.get(VIEWER, "/posture/ranking?page=99");
    expect(past.status).toBe(303);
    expect(past.headers.location).toBe(last);

    const blind = await consoleHarness();
    blind.deps.live = h.deps.live;
    blind.deps.store.dashboard = () => Promise.reject(new Error("denied"));
    const unread = await blind.get(VIEWER, "/posture/ranking");
    expect(unread.status).toBe(503);
    expect(screenText(unread.body)).toContain("The findings did not load, so this page cannot name them.");
    expect(rowsOf(unread.body)).toEqual([]);
  });

  it("draws the stories, the themes and the week, reads in plain words, and keeps the every-row control", async () => {
    let wall = Date.parse("2026-10-19T14:00:00Z");
    const sc = new DemoScenario("quiet", { wall: () => wall });
    wall = sc.clock.start + 200_000;
    const h = await consoleHarness();
    h.deps.live = sc;
    for (const who of [ALICE, VIEWER]) {
      const res = await h.get(who, "/posture");
      expect(res.status).toBe(200);
      expect(res.body).toContain("<h1>Risks</h1>");
      expect(res.body).toContain("Your biggest risks");
      expect(res.body).toContain("What changed since last week");
      expect(res.body).toContain("Show every row");
      expect(dumpViolations(res.body)).toEqual([]);
    }
    const frag = await h.get(ALICE, "/now/live?page=posture");
    expect(frag.status).toBe(200);
    expect(frag.body).toContain('data-sect="posture"');
    expect(frag.body).toContain("theme-row");
  });
});

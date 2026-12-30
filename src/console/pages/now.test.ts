import { describe, expect, it } from "vitest";
import { healthVerdict } from "../../obs/__fixtures__/telemetry.js";
import { RUN_LATE_GRACE_S } from "../../plane/constants.js";
import { dashboardInput, dashFid, emptyDashboardInput } from "../../render/__fixtures__/dashboard.js";
import { escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { startCpuTimer } from "../../testing/__fixtures__/cpu-time.js";
import { demoChatResponder } from "../__fixtures__/demo-chat.js";
import { unchip } from "../__fixtures__/names.js";
import { DemoScenario, type ScenarioName } from "../__fixtures__/scenarios.js";
import { ALICE, browserHeaders, consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { UNREAD_WORDS } from "../live-read.js";
import {
  type Case,
  estate,
  type LiveSnapshot,
  type SeverityShown,
  type SignedPlanRecord,
  say,
  sentenceText,
} from "../model/cases.js";
import { readRouteGaps } from "../model/scan-read.js";
import { verdictOf } from "../model/verdict.js";
import {
  bandsOf,
  changeCheckLine,
  computeNow,
  firstLine,
  notWatchingAlone,
  nowJson,
  pagingLines,
  WATCH_LATE_MS,
  type WatchFacts,
  watchVerdict,
} from "../now.js";
import { handleConsoleRequest } from "../server.js";
import { defendSetupHtml } from "../terminal-command.js";
import { agentsSection, bandOrder, FIX_ROWS, HOME_WORDS, liveSections, spanWords, whoWords } from "./now.js";
import { planSignPath } from "./plan.js";
import { confidenceWhy, severityHtml } from "./severity.js";

// The record state's words for a finished scan whose record of cases has not arrived (model/live-state.ts).
const NOT_PUBLISHED = "did not publish its record of cases, so Warden cannot yet say whether it opened a case";

// the Now page as the console's home, its companion pages, and the one severity component. Rendered through the
// console's front door on the demo scenarios, and with no live source as production is today.

const START = Date.parse("2026-10-19T14:00:00Z");

function scenario(name: ScenarioName, seconds: number) {
  let wall = START;
  const sc = new DemoScenario(name, { wall: () => wall });
  const go = (s: number) => {
    wall = sc.clock.start + s * 1000;
  };
  go(seconds);
  return { sc, go };
}

async function harness(live?: DemoScenario | { version(): Promise<string>; snapshot(): Promise<LiveSnapshot> }) {
  const h = await consoleHarness();
  if (live !== undefined) h.deps.live = live;
  return h;
}

const signed = (s: LiveSnapshot, planId: string): SignedPlanRecord => ({
  plan_id: planId,
  plan_sha256: s.plans.find((p) => p.plan_id === planId)?.plan_sha256 as string,
  signed_at: s.at,
  keeper: "Alice",
  // A scenario built without `trust` records what it is handed; the routes' tests verify real assertions.
  assertion: {
    credential_id: "Y3JlZGVudGlhbC1hbGljZQ",
    authenticator_data: "A".repeat(64),
    client_data_json: "A".repeat(64),
    signature: "A".repeat(64),
  },
});

// Footprint left the companion pages for Install › Footprint (the live costs are drawn there).
const PAGES = ["/", "/cases", "/posture", "/agents"] as const;

/** The page's one title, as a person reads it. */
const titleOf = (html: string): string | undefined => /<h1[^>]*>(.*?)<\/h1>/s.exec(html)?.[1]?.replace(/<[^>]*>/g, "");
const fixesOf = (html: string): number => (html.match(/<li class="item fix"/g) ?? []).length;

describe("Home with no live source", () => {
  it("leads with the problems of the last full scan, says nothing of a missing record, and claims no quiet", async () => {
    const h = await harness();
    // The fixture's run finished 2026-09-10T06:04, an hour before this test's clock.
    h.clock.now = new Date("2026-09-10T07:04:10Z");
    const res = await h.get(ALICE, "/");
    expect(res.status).toBe(200);
    expect(titleOf(res.body)).toBe("1 critical problem is open.");
    expect(fixesOf(res.body)).toBe(1);
    expect(res.body).not.toMatch(/Live cases|Agent not running|No active or suspected case|now-ember/);
    // The rail leads with Now, and Now is the page.
    expect(res.body).toContain('<a href="/" aria-current="page">Home');
  });

  it("answers every companion page and the fragment with the same words, never an empty page", async () => {
    const h = await harness();
    for (const path of PAGES.slice(1)) {
      const res = await h.get(VIEWER, path);
      expect(res.status, path).toBe(200);
      expect(res.body, path).toContain(NOT_PUBLISHED);
    }
    const frag = await h.get(VIEWER, "/now/live?page=cases");
    expect(frag.status).toBe(200);
    expect(frag.body).toContain(NOT_PUBLISHED);
    expect(frag.body).not.toContain("<!doctype");
    // The Overview keeps its own address.
    expect((await h.get(VIEWER, "/overview")).body).toContain("<h1>Overview</h1>");
  });

  it("says it could not read, never not running and never quiet, when the source throws or the seam refuses it", async () => {
    const { sc } = scenario("attack", 30);
    const broken = {
      version: () => sc.version(),
      snapshot: async () => ({ ...(await sc.snapshot()), verdict: "all clear" }) as unknown as LiveSnapshot,
    };
    // A source that is wired and failed is not an agent that is not running: during an attack big enough to break a
    // cap, "not running, no cases" would read as quiet. Home says what that means for its reader.
    for (const source of [broken, { version: broken.version, snapshot: () => Promise.reject(new Error("down")) }]) {
      const res = await (await harness(source)).get(ALICE, "/");
      expect(res.status).toBe(200);
      expect(res.body).toContain(HOME_WORDS.cases_unread);
      expect(res.body).toContain('data-warden-state="unknown"');
      expect(res.body).not.toContain(NOT_PUBLISHED);
      expect(res.body).not.toContain("all clear");
    }
    const throwing = { version: () => sc.version(), snapshot: () => Promise.reject(new Error("down")) };
    const h = await harness(throwing);
    h.deps.chat = demoChatResponder;
    for (const path of ["/", "/posture", "/footprint", "/agents", "/chat", "/cases", "/findings"]) {
      const body = (await h.get(ALICE, path)).body;
      expect(body, path).not.toContain(NOT_PUBLISHED);
    }
    expect((await h.get(ALICE, "/agents")).body).toContain(escHtml(UNREAD_WORDS));
    expect((await h.get(ALICE, "/chat")).body).toContain(escHtml(UNREAD_WORDS));
    // Every other page says it under its header too.
    expect((await h.get(ALICE, "/findings")).body).toMatch(
      /class="attack-strip strip-unread"[^>]*><b>Could not read the agent/,
    );
  });
});

describe("an attack on every page", () => {
  it("moves every case badge and the critical case queue when the live record changes", async () => {
    const { sc, go } = scenario("quiet", 40);
    const h = await harness(sc);
    for (const state of ["quiet", "attack"] as const) {
      sc.reset(state);
      go(40);
      const active = state === "attack";
      for (const path of ["/", "/posture", "/cases", "/overview"]) {
        const { body, status } = await h.get(ALICE, path);
        expect(status, path).toBe(200);
        expect(body, path).toMatch(
          active
            ? /<a href="\/cases"[^>]*>Cases<span class="count">1<\/span><\/a>/
            : /<a href="\/cases"[^>]*>Cases<\/a>/,
        );
        if (path === "/overview") expect(body.includes(">1 open critical case</a>")).toBe(active);
        if (path === "/cases") expect(body.includes("1 attack in progress")).toBe(active);
      }
    }
  });

  // Review finding: the attack showed only on the Now family. Every other shell page carries a one-line strip under
  // the header that links to the case, and the rail's Now and Cases counts, from the server's one live read.
  it("puts the strip and the live rail counts on Findings, Decisions, Runs, Cases, the case, the chat and a plan", async () => {
    const { sc } = scenario("attack", 40);
    const h = await harness(sc);
    const s = await sc.snapshot();
    const c = s.cases[0];
    const plan = s.plans[0];
    if (c === undefined || plan === undefined) throw new Error("no case");
    const strip = new RegExp(
      `<p class="attack-strip" data-attack-strip data-attack="active_attack" role="alert"><b>Attack in progress</b><span data-attack-text>[^<]*</span><a data-attack-link href="/c/${c.case_id}">Open the case</a></p>`,
    );
    // A page about this case (it says so with data-attack-case) draws the strip hidden, never a link to
    // itself; every other page lights it.
    const hidden = /<p class="attack-strip" data-attack-strip data-attack="active_attack" role="status" hidden>/;
    const about = `<body data-attack-case="${c.case_id}">`;
    for (const path of ["/findings", "/runs", "/cases", `/c/${c.case_id}`, "/chat", `/plans/${plan.plan_id}`]) {
      const res = await h.get(ALICE, path);
      const own = res.body.includes(about);
      if (path.startsWith("/c/")) expect(own, path).toBe(true);
      expect(unchip(res.body), path).toMatch(own ? hidden : strip);
      expect(res.body, path).toMatch(/<a href="\/cases"[^>]*>Cases<span class="count">1<\/span><\/a>/);
      expect(res.body, path).toMatch(/<a href="\/"[^>]*>Home<\/a>/);
      expect(res.body, path).not.toContain("<!--warden:");
    }
    // Now draws the full-width state itself and no strip above it.
    expect((await h.get(ALICE, "/")).body).not.toContain('<p class="attack-strip');
  });

  it("draws the strip hidden when nothing is under attack, and nothing at all with no live source", async () => {
    const { sc } = scenario("quiet", 40);
    const quiet = await (await harness(sc)).get(ALICE, "/findings");
    expect(quiet.body).toMatch(
      /<p class="attack-strip" data-attack-strip data-attack="active_attack" role="status" hidden>/,
    );
    const none = await (await harness()).get(ALICE, "/findings");
    expect(none.body).not.toContain('<p class="attack-strip');
    expect(none.body).not.toContain("<!--warden:");
  });

  it("keeps hostile estate text in the strip as text", async () => {
    const { sc } = scenario("attack", 40);
    const real = await sc.snapshot();
    const hostile = '<img src=x onerror=alert(1)>"';
    const copy = structuredClone(real) as LiveSnapshot;
    const c = copy.cases[0];
    if (c === undefined) throw new Error("no case");
    c.headline = say`Swarm from ${estate(hostile)}.`;
    for (const actor of c.actors) {
      if (actor.role_in_case === "origin") actor.role_in_case = "member";
    }
    const h = await harness({ version: () => Promise.resolve(real.version), snapshot: () => Promise.resolve(copy) });
    const body = (await h.get(ALICE, "/findings")).body;
    expect(body).not.toContain("<img src=x");
    const strip = /<p class="attack-strip"[\s\S]*?<\/p>/.exec(body)?.[0] ?? "";
    expect(unchip(strip)).toContain("<span data-attack-text>Swarm from ‹&lt;img");
    expect(unchip(strip)).toContain("&gt;&quot;›.</span>");
  });
});

describe("Now under attack", () => {
  it("leads with one full-width Ember band: what, who, since when, reach, contained so far and the one button", async () => {
    const { sc } = scenario("attack", 40);
    const h = await harness(sc);
    const res = await h.get(ALICE, "/");
    expect(res.status).toBe(200);
    const s = await sc.snapshot();
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    const body = res.body;
    const band = body.slice(body.indexOf('class="now-ember attack"'), body.indexOf('data-sect="fix-first"'));
    // The case's own sentence is not said again under the headline: three numbers stand there.
    expect(band).toContain("<dt>Contained</dt>");
    expect(band).toContain('<span class="segs-n" aria-hidden="true">0 of 7</span>');
    expect(band).toMatch(/<summary>.*?prod-customer-exports.*?<\/summary>/);
    expect(band).toMatch(/data-for="2026-10-19T\d\d:\d\d:\d\d\.\d{3}Z"/);
    expect(band).toContain("What they can reach");
    expect(unchip(band)).toContain("‹prod-customer-exports›");
    expect(band).toMatch(/0 of \d+/);
    // The count's unit is said once, in the numbers row and the Response line; the meter repeats neither.
    expect(band).not.toContain('class="of"');
    // The case retains the qualification on the containment count.
    const detail = await h.get(ALICE, `/c/${c.case_id}`);
    expect(detail.body).toContain(
      "A role or user they created that has made no call is on the timeline, not in this count.",
    );
    // One headline, said once, as the page's h1, under the line that says for how long.
    expect(band).toMatch(/<span class="chip-live">Since \d\d:\d\d UTC, for <b class="tick" data-for="[^"]+">/);
    expect(titleOf(body)).toBe("Under attack: a leaked key ending V2KD is breaking in.");
    expect(body.match(/<h1/g)).toHaveLength(1);
    expect(body.slice(body.indexOf("<main"), body.indexOf("</main>"))).not.toMatch(/attacks? in progress/i);
    // No shouted mono labels and no wave squares on Now.
    expect(band).not.toContain('class="label');
    expect(band).not.toContain('class="swarm"');
    // W31: what the reach certainty means, in a sentence.
    expect(band).toMatch(
      /Can read; Warden did not check object reads\.|Can read; no read seen yet\.|A read was seen\.|A path exists; not confirmed\./,
    );
    const plan = s.plans.find((p) => p.plan_id === c.response.contain_plan_id);
    expect(band).toContain(`href="${planSignPath(plan?.plan_id ?? "")}">Review and sign</a>`);
    expect(band).toContain('<span class="sev sev-critical">Critical</span>');
    expect(detail.body).toContain("Leaked key spreading; can reach customer data");
    expect(detail.body).toContain("High confidence");
    // The case before Warden's own state, and both before the problems of the last scan.
    const order = ["now-ember attack", "data-warden-state=", 'data-sect="fix-first"'].map((mark) => body.indexOf(mark));
    expect(order).not.toContain(-1);
    expect(order).toEqual([...order].sort((a, b) => a - b));
    expect(body).not.toMatch(/What Warden costs|Make Warden better/);
    expect(body).not.toContain("Sign the plan to stop the attack");
    // The page head holds the clock and the demo label once.
    const head = body.slice(body.indexOf("<header"), body.indexOf("</header>"));
    expect(head).toContain("data-clock");
    expect(head).not.toMatch(/Last AWS event|Reader cycle|Queue wait|Health/);
    expect(body.match(/Demo accounts/g)).toHaveLength(1);
    expect(body).toContain('<span class="pill demo-tag">Demo accounts</span>');
    // One live root the client polls.
    expect(body).toContain(`data-live-root data-page="now" data-version="${s.version}"`);
  });

  it("changes as the demo moves: more actors, a ready plan, then steps running and actors held after the signature", async () => {
    const { sc, go } = scenario("attack", 5);
    const h = await harness(sc);
    const early = (await h.get(ALICE, "/")).body;
    // W06: the plan is drafted by fixed code and nothing runs before a signature.
    expect(early).toContain("Drafting the response plan.");
    expect(early).not.toContain(">Review and sign</a>");
    go(60);
    const later = (await h.get(ALICE, "/")).body;
    // Never write "Sign in 14 min", which reads as a login.
    // The step that cuts off sessions holds no actor of its own, so the count says why it is one more.
    expect(later).toMatch(/\d+ steps \(1 cuts off sessions already issued\) · <b data-left="[^"]+">[^<]+<\/b> to sign/);
    expect(later).toContain(">Review and sign</a>");
    expect(later.replace(/<script\b[\s\S]*?<\/script>/g, "")).not.toContain("Sign in ");
    expect(later).not.toBe(early);
    const s = await sc.snapshot();
    const plan = s.plans[0];
    if (plan === undefined) throw new Error("no plan");
    expect(await sc.executePlan(plan.plan_id, signed(s, plan.plan_id))).toMatchObject({ ok: true });
    go(70);
    const running = (await h.get(ALICE, "/")).body;
    expect(running).toMatch(/Signed by Alice at \d\d:\d\d:\d\d UTC; step \d+ of \d+ running\./);
    expect(running).toContain('class="segs steps"');
    go(200);
    const done = (await h.get(ALICE, "/")).body;
    expect(done).not.toContain('class="now-ember attack"');
    expect(done).toContain("Contained");
  });

  it("orders bands by reach, then growth, then depth, then recency", async () => {
    const { sc } = scenario("attack", 40);
    const c = (await sc.snapshot()).cases[0];
    if (c === undefined) throw new Error("no case");
    const noReach = { ...c, case_id: "b".repeat(64), blast_radius: { ...c.blast_radius, jewels: [] } };
    const older = { ...c, case_id: "c".repeat(64), updated_at: "2026-10-19T13:00:00Z" };
    expect(bandOrder([noReach, older, c]).map((x) => x.case_id)).toEqual([c.case_id, older.case_id, noReach.case_id]);
  });

  it("puts an observed attack first and preserves the blinding cause and remedy", async () => {
    const { sc } = scenario("attack", 40);
    const s = structuredClone(await sc.snapshot());
    s.now.state = "blinded";
    s.now.headline = say`Your CloudTrail trail ${estate("org-trail")} was stopped at 14:02.`;
    s.now.cause = say`A key in the case called StopLogging.`;
    s.now.fix = say`Start the trail again.`;
    const html = liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(START) });
    expect(html.indexOf("Blinded")).toBeGreaterThan(html.indexOf("Under attack:"));
    expect(html.indexOf("Under attack:")).toBeGreaterThan(-1);
    expect(unchip(html)).toContain("‹org-trail›");
    expect(html).toContain("A key in the case called StopLogging.");
    expect(html).toContain("Start the trail again.");
  });
});

describe("Now when nothing is active", () => {
  it("watching: the title counts the critical problems the rows below it list, never 'safe' and never Ember", async () => {
    const { sc } = scenario("quiet", 30);
    const body = (await (await harness(sc)).get(ALICE, "/")).body;
    expect(titleOf(body)).toBe("1 critical problem is open.");
    expect(fixesOf(body)).toBe(1);
    expect(body).not.toContain("now-ember");
    expect(body).not.toMatch(/\b(safe|clean|all clear)\b/i);
  });

  it("suspected: a card per case with its severity, reason and 'Look at it', and no Ember band", async () => {
    const { sc } = scenario("suspected", 30);
    const body = (await (await harness(sc)).get(ALICE, "/")).body;
    expect(body).toContain('class="case-card suspected"');
    expect(body).toContain("Look at it</a>");
    expect(body).toContain("because ");
    expect(body).not.toContain("now-ember");
  });
});

describe("attacker-chosen text", () => {
  const HOSTILE = `</h1><script>alert(1)</script><img src=x onerror="alert(2)">"'`;

  it("renders only quarantined and escaped, in every section and every companion page", async () => {
    const { sc } = scenario("attack", 120);
    const s = structuredClone(await sc.snapshot());
    const c = s.cases[0];
    if (c === undefined) throw new Error("no case");
    c.headline = say`Created ${estate(HOSTILE)}.`;
    c.severity.because = say`Because ${estate(HOSTILE)}.`;
    const jewel = c.blast_radius.jewels[0];
    if (jewel !== undefined) jewel.how = say`${estate(HOSTILE)} can be read.`;
    const a = s.activity[0];
    if (a !== undefined) a.what = say`Made ${estate(HOSTILE)}.`;
    const n = s.needs_you[0];
    if (n !== undefined) n.sentence = say`Sign for ${estate(HOSTILE)}.`;
    const p = s.posture[0];
    if (p !== undefined) p.sentence = say`${estate(HOSTILE)} is open.`;
    const h = await harness({ version: () => sc.version(), snapshot: () => Promise.resolve(s) });
    for (const path of [...PAGES, "/install", "/now/live?page=now"]) {
      const res = await h.get(ALICE, path);
      expect(res.status, path).toBe(200);
      expect(res.body, path).not.toContain("<script>alert");
      expect(res.body, path).not.toContain("<img src=x");
      expect(res.body, path).not.toContain('onerror="alert');
    }
    const home = (await h.get(ALICE, "/")).body;
    expect(unchip(home)).toContain("‹&lt;/h1&gt;&lt;script&gt;alert(1)&lt;/script&gt;");
  });
});

describe("the command center's routes", () => {
  it("refuse a request with no verified sign-in, like every page", async () => {
    const { sc } = scenario("attack", 30);
    const h = await harness(sc);
    for (const url of [...PAGES, "/now/live?page=now"]) {
      const res = await handleConsoleRequest(
        { method: "GET", url, headers: { host: "console.wardensec.example.com" }, body: "" },
        h.deps,
      );
      expect(res.status, url).toBe(401);
      expect(res.body, url).not.toContain("Under attack");
    }
  });

  it("are GET only, so nothing here can change state, and a POST without the console's form is refused", async () => {
    const { sc } = scenario("attack", 30);
    const h = await harness(sc);
    for (const url of [...PAGES, "/now/live"]) expect((await h.post(ALICE, url, {})).status, url).toBe(405);
    // A cross-site POST is refused before any route is matched.
    const cross = await handleConsoleRequest(
      {
        method: "POST",
        url: "/",
        headers: { ...browserHeaders(h.deps.identity, ALICE, "POST", "/"), origin: "https://evil.example" },
        body: "",
      },
      h.deps,
    );
    expect(cross.status).toBeGreaterThanOrEqual(400);
  });

  it("serve a viewer, and refuse a page name the fragment does not know", async () => {
    const { sc } = scenario("attack", 30);
    const h = await harness(sc);
    for (const path of PAGES) expect((await h.get(VIEWER, path)).status, path).toBe(200);
    expect((await h.get(VIEWER, "/now/live?page=../config")).status).toBe(400);
    const frag = await h.get(VIEWER, "/now/live?page=now");
    expect(frag.body.startsWith('<div class="now now-now" data-live-root')).toBe(true);
    expect(frag.body).toContain('data-sect="state"');
  });

  it("render server-side well under 100 ms on the fixtures", async () => {
    const { sc } = scenario("attack", 120);
    const h = await harness(sc);
    await h.get(ALICE, "/");
    const elapsedCpuMs = startCpuTimer();
    for (let i = 0; i < 10; i += 1) await h.get(ALICE, "/");
    expect(elapsedCpuMs() / 10).toBeLessThan(100);
  });

  it("opens Ask from an active case and leaves it off Home and its updates", async () => {
    const { sc } = scenario("attack", 60);
    const h = await harness(sc);
    h.deps.chat = { ask: () => Promise.reject(new Error("no answer requested")) };
    const home = (await h.get(ALICE, "/")).body;
    const href = home.match(/href="(\/c\/[a-f0-9]{64})"/)?.[1];
    expect(href).toBeDefined();
    expect((await h.get(ALICE, href ?? "/cases")).body).toContain(
      `href="/chat?case=${href?.split("/").at(-1)}">Ask about this case</a>`,
    );
    expect(home).not.toContain('class="chat chat-dock');
    expect((await h.get(ALICE, "/now/live?page=now")).body).not.toContain('class="chat chat-dock');
  });

  it("draw the companion pages from the same source: cases, risks, footprint and agents", async () => {
    const { sc } = scenario("attack", 120);
    const h = await harness(sc);
    // /cases is the dedicated Cases list (routes/cases.ts).
    expect((await h.get(ALICE, "/cases")).body).toContain("Attacks in progress");
    const risks = (await h.get(ALICE, "/posture")).body;
    expect(risks).toContain("<h1>Risks</h1>");
    expect(risks).toContain("Show every row");
    // the Footprint companion page is Install › Footprint now; /footprint redirects there.
    expect((await h.get(ALICE, "/footprint")).headers.location).toBe("/install/reference/footprint");
    const fp = (await h.get(ALICE, "/install")).body;
    expect(fp).toContain("Hub interface endpoints");
    expect(fp).toContain("a month, estimated");
    expect((await h.get(ALICE, "/agents")).body).toContain("What the agent is doing");
  });
});

describe("the one severity component", () => {
  const sev = (word: string): SeverityShown =>
    ({
      word,
      because: say`A key of ${estate("<b>x</b>")} is old.`,
      confidence: {
        level: "strong",
        basis: { statements_confirmed: 3, claim_kinds: 2, evidence_records: 1, independent_sources: 2, undecidable: 0 },
      },
    }) as SeverityShown;

  it("always says the word, why and how sure; the precise confidence and its fixed line are in the Details", () => {
    const out = severityHtml(sev("high"));
    expect(out).toContain('<span class="sev sev-high">High</span>');
    expect(unchip(out)).toContain('<span class="because">A key of ‹&lt;b&gt;x&lt;/b&gt;› is old</span>');
    expect(out).toContain(">High confidence</span>");
    expect(out).toContain('title="3 facts, each confirmed in AWS records (1 record, 2 sources)"');
    const why = confidenceWhy(sev("high").confidence);
    // W09: one scale, no "Precisely", no claim of activity a setting cannot have.
    expect(why).toBe("High confidence: 3 facts, each confirmed in AWS records (1 record, 2 sources).");
  });

  it("draws a word outside the closed list as info, never as a class or markup", () => {
    const out = severityHtml(sev('critical" onclick="x'));
    expect(out).not.toContain("onclick");
    expect(out).toContain("sev-info");
  });
});

describe("the words", () => {
  it("count actors by what they are and say spans plainly", () => {
    expect(spanWords(4_000)).toBe("4 s");
    expect(spanWords(192_000)).toBe("3 min 12 s");
    expect(spanWords(3_900_000)).toBe("1 h 5 min");
    expect(whoWords([])).toBe("no actor named yet");
  });
});

// ----: the state computed by code (src/console/now.ts) ---------------------------------------------------------

const HOUR = 3_600_000;

async function attackSnap(seconds = 40): Promise<{ s: LiveSnapshot; c: Case }> {
  const { sc } = scenario("attack", seconds);
  const s = structuredClone(await sc.snapshot());
  const c = s.cases.find((x) => x.status === "active_attack");
  if (c === undefined) throw new Error("no active case");
  return { s, c };
}

/** A copy of the case under a new id; `alone` gives every actor a value no other case has. */
function twin(c: Case, id: string, alone: boolean, over: Partial<Case> = {}): Case {
  const actors = alone ? c.actors.map((a) => ({ ...a, value: estate(`${a.value.estate}-${id}`) })) : c.actors;
  return { ...structuredClone(c), case_id: id.repeat(64).slice(0, 64), actors, ...over };
}

const facts = (s: LiveSnapshot, over: Partial<WatchFacts> = {}): WatchFacts => ({
  at: Date.parse(s.at),
  tickMs: 15 * 60_000,
  lastCompleteAt: s.now.last_full_read_at,
  ...over,
});

describe("the five states in precedence, computed by code", () => {
  it("Not watching outranks Blinded, which outranks Under attack, Suspected and Watching", async () => {
    const { s, c } = await attackSnap();
    const blind = { ...c, phase: "blind" as const };
    const at = (cases: Case[], over: Partial<WatchFacts> = {}) =>
      computeNow({ ...s, now: { ...s.now, state: "watching" }, cases }, facts(s, over)).state;
    expect(at([])).toBe("watching");
    expect(at([{ ...c, status: "suspected" }])).toBe("suspected");
    expect(at([c, { ...c, case_id: "d".repeat(64), status: "suspected" }])).toBe("under_attack");
    expect(at([c, blind])).toBe("blinded");
    // A firing paging alarm is named, never the state; a read past its window is Not watching.
    expect(at([], { alarms: [{ name: "wardensec-deadman", since: s.at, readAt: s.at, starting: false }] })).toBe(
      "watching",
    );
    expect(at([blind], { lastCompleteAt: new Date(Date.parse(s.at) - 61 * 60_000).toISOString() })).toBe(
      "not_watching",
    );
    expect(at([blind], { lastCompleteAt: null })).toBe("not_watching");
    // A closed case counts for nothing, a blind one included.
    expect(at([{ ...blind, status: "closed" }])).toBe("watching");
  });

  it("judges the watch by its own reads, late by the number Health fails each at, counted from the finish", () => {
    const at = Date.parse("2026-10-19T14:00:00Z");
    const tick = 15 * 60_000;
    const v = (last: string | null, over: Partial<WatchFacts> = {}) =>
      watchVerdict({ at, tickMs: tick, lastCompleteAt: last, ...over });
    // The interval and the 45-minute late-run grace Health's cadence check fails a full scan at.
    expect(WATCH_LATE_MS).toBe(RUN_LATE_GRACE_S * 1000);
    expect(v("2026-10-19T13:01:00Z")).toEqual({ watching: true });
    expect(v("2026-10-19T12:59:00Z")).toMatchObject({ watching: false, cause: "read_overdue" });
    // Counted from when the run finished, as Health counts it; the read stays what Now names.
    expect(v("2026-10-19T12:50:00Z", { lastCompleteFinishedAt: "2026-10-19T13:01:00Z" })).toEqual({ watching: true });
    expect(v("2026-10-19T12:50:00Z", { lastCompleteFinishedAt: null })).toMatchObject({
      watching: false,
      since: "2026-10-19T12:50:00.000Z",
    });
    expect(v(null)).toMatchObject({ watching: false, cause: "no_full_read" });
    // A paging alarm in alarm, dead-man or not, does not stop the watch the reads vouch for.
    const firing = [
      { name: "wardensec-deadman", since: "2026-10-19T13:00:00Z", readAt: "2026-10-19T13:50:00Z", starting: false },
    ];
    expect(v("2026-10-19T13:59:00Z", { alarms: firing })).toEqual({ watching: true });
    // The change check, once it has run, is judged by its newest complete or partial read against Health's own mark.
    const hourly = (lastAt: string | null) => ({ hourly: { lateMs: 90 * 60_000, lastAt } });
    expect(v("2026-10-19T13:59:00Z", hourly("2026-10-19T12:31:00Z"))).toEqual({ watching: true });
    expect(v("2026-10-19T13:59:00Z", hourly("2026-10-19T12:29:00Z"))).toMatchObject({
      watching: false,
      cause: "hourly_overdue",
      since: "2026-10-19T12:29:00.000Z",
    });
    // Change checks ran and none ended complete or partial: no read, so not watching changes.
    expect(v("2026-10-19T13:59:00Z", hourly(null))).toMatchObject({
      watching: false,
      cause: "hourly_overdue",
      since: null,
    });
    expect(watchVerdict({ at, tickMs: 0, lastCompleteAt: "2026-10-19T13:59:00Z" })).toMatchObject({
      watching: false,
    });
  });

  it("judges the change check at the instant Health judged it, by the one rule Health's row uses", () => {
    const at = Date.parse("2026-10-19T14:00:00Z");
    const v = (judged: string) =>
      watchVerdict({
        at,
        tickMs: 15 * 60_000,
        lastCompleteAt: "2026-10-19T13:59:00Z",
        hourly: { lateMs: 90 * 60_000, lastAt: "2026-10-19T12:29:00Z", at: Date.parse(judged) },
      });
    // Health judged it a minute before the page: 89 minutes then, so both still say it reads on time.
    expect(v("2026-10-19T13:58:00Z")).toEqual({ watching: true });
    // Inverted: judged at the page's own instant, 91 minutes, it is late.
    expect(v("2026-10-19T14:00:00Z")).toMatchObject({ watching: false, cause: "hourly_overdue" });
  });

  it("says what limited the newest hourly check that read, beside the watch, and nothing once it is late", () => {
    const at = Date.parse("2026-11-14T13:12:00Z");
    const rules = [{ step: "rules" as const, duration_ms: 15_848, wall_ms: 15_000 }];
    const facts = (limited: boolean, lastAt = "2026-11-14T12:40:41Z"): WatchFacts => ({
      at,
      tickMs: 86_400_000,
      lastCompleteAt: "2026-11-14T10:00:00Z",
      hourly: { lateMs: 90 * 60_000, lastAt, overran: { started: "2026-11-14T12:30:44Z", limited, steps: rules } },
    });
    expect(sentenceText(changeCheckLine(facts(true)) ?? [])).toBe(
      "The change check of 12:30 UTC finished with limits: its rules step ran longer than its budget (15.8 s of 15 s). It made its reads and wrote its results.",
    );
    expect(sentenceText(changeCheckLine(facts(false)) ?? [])).toBe(
      "The change check of 12:30 UTC finished: its rules step ran longer than its budget (15.8 s of 15 s). It made its reads and wrote its results.",
    );
    // Past its late mark Warden is not watching changes, and the line beside the watch is not drawn.
    expect(changeCheckLine(facts(true, "2026-11-14T11:40:15Z"))).toBeNull();
  });

  it("tells a newer hourly check that did not read beside the watch, from its record, with the newest read", () => {
    const at = Date.parse("2026-11-14T10:52:00Z");
    const missed = {
      started: "2026-11-14T10:30:44Z",
      state: "FAILED",
      failed: "collect_aws" as const,
      cut: [],
      marks: [],
    };
    const facts = (lastAt: string): WatchFacts => ({
      at,
      tickMs: 86_400_000,
      lastCompleteAt: "2026-11-14T10:00:00Z",
      hourly: { lateMs: 90 * 60_000, lastAt, by: "full", started: "2026-11-14T10:00:16Z", missed },
    });
    expect(watchVerdict(facts("2026-11-14T10:26:42Z"))).toEqual({ watching: true });
    expect(sentenceText(changeCheckLine(facts("2026-11-14T10:26:42Z")) ?? [])).toBe(
      "The change check of 10:30 UTC did not make its reads: it failed at its AWS read step. The newest read of changes is the full scan of 10:00 UTC, ended 10:26 UTC.",
    );
    // Inverted: once the newest read is past its mark, the watch stops and the cause says the same of that check.
    const late = notWatchingAlone(facts("2026-11-14T09:21:00Z"));
    expect(sentenceText(late?.cause ?? [])).toBe(
      "The change check of 10:30 UTC did not make its reads: it failed at its AWS read step.",
    );
  });

  it("names the step the run stopped waiting for when the newest hourly check does not count", () => {
    const at = Date.parse("2026-11-14T13:12:00Z");
    const facts = (missed?: WatchFacts["hourly"]): WatchFacts => ({
      at,
      tickMs: 86_400_000,
      lastCompleteAt: "2026-11-14T10:00:00Z",
      hourly: { lateMs: 90 * 60_000, lastAt: "2026-11-14T11:40:15Z", ...missed },
    });
    const cut = [{ step: "rules" as const, duration_ms: 20_002, wall_ms: 15_000 }];
    const n = notWatchingAlone(
      facts({
        lateMs: 90 * 60_000,
        lastAt: "2026-11-14T11:40:15Z",
        missed: { started: "2026-11-14T12:30:44Z", state: "DEGRADED", cut, marks: ["STEP_RULES_BREACHED"] },
      }),
    );
    expect(sentenceText(n?.headline ?? [])).toBe(
      "Warden is not watching changes: the newest read of changes ended 11:40 UTC (1 h 31 min ago). Until it reads again, it cannot tell you whether anything is happening. No usable current check. Review Runs.",
    );
    expect(sentenceText(n?.cause ?? [])).toBe(
      "The change check of 12:30 UTC did not make its reads: the run stopped waiting for its rules step at 20 s, past its 15 s budget, so its rules were not checked.",
    );
    // Inverted: no newer check on record, the words of a read that is simply old.
    expect(sentenceText(notWatchingAlone(facts())?.cause ?? [])).toBe(
      "Nothing has read changes in the 90 minutes since.",
    );
  });

  it("tells a paging alarm as read at its time, never as the present", () => {
    const at = Date.parse("2026-11-11T11:20:00Z");
    const alarm = { name: "wardensec-deadman", since: "2026-11-11T00:49:32Z", readAt: "2026-11-11T01:20:00Z" };
    const [starting] = pagingLines({ at, alarms: [{ ...alarm, starting: true }] });
    expect(sentenceText(starting ?? [])).toBe(
      "When Warden read it at 01:20 UTC, the dead-man alarm wardensec-deadman was in alarm (since 00:49 UTC, from before this install's first full scan started); it clears once CloudWatch counts that scan, and the next read says so.",
    );
    const [firing] = pagingLines({ at, alarms: [{ ...alarm, starting: false }] });
    expect(sentenceText(firing ?? [])).toBe(
      "When Warden read it at 01:20 UTC, the paging alarm wardensec-deadman was firing (since 00:49 UTC). Health says what it watches; whether Warden is watching is judged from its own reads.",
    );
  });

  it("withholds a deployment deadline when the stack observation is unavailable", () => {
    const lines = pagingLines({
      at: Date.parse("2026-11-13T16:27:00Z"),
      installedScanner: true,
      defendSetup: "deploying",
      alarms: [
        {
          name: "wardensec-defend-deadman",
          since: "2026-11-13T16:19:00Z",
          readAt: "2026-11-13T16:20:53Z",
          starting: false,
          setup: { kind: "deploying", due: "2026-11-13T18:19:00Z" },
        },
      ],
    });
    expect(lines.map(sentenceText)).toEqual([
      "Defend deployment could not be read. The stack check returned no usable result. Review the deployment in Install.",
    ]);
  });

  it("tells Defend's dead-man alarm while Defend is set up in the set-up's one sentence, and the set-up alone once", () => {
    const at = Date.parse("2026-11-13T16:27:00Z");
    const alarm = {
      name: "wardensec-defend-deadman",
      since: "2026-11-13T16:19:00Z",
      readAt: "2026-11-13T16:20:53Z",
      starting: false,
    };
    const [deploying, ...more] = pagingLines({
      at,
      alarms: [{ ...alarm, setup: { kind: "deploying", due: "2026-11-13T18:19:00Z" } }],
      defendSetup: "deploying",
    });
    expect(more).toEqual([]);
    expect(sentenceText(deploying ?? [])).toBe(
      "Defend is still being set up: when Warden read it at 16:20 UTC, its alarm wardensec-defend-deadman was on (since 16:19 UTC). It clears after Defend's first check. Still on after 18:19 UTC, it counts as failing.",
    );
    const [owed] = pagingLines({ at, alarms: [{ ...alarm, setup: { kind: "owed", due: "2026-11-13T18:19:00Z" } }] });
    const owedText = sentenceText(owed ?? []);
    expect(owedText).toBe(
      "Defend is not deployed yet: run warden defend on in your terminal; Defend's alarm wardensec-defend-deadman stays on until then (read at 16:20 UTC, on since 16:19 UTC).",
    );
    expect(owedText).not.toContain("`");
    const owedHtml = defendSetupHtml(escHtml(owedText));
    expect(owedHtml).toContain(
      '<code class="mono">warden defend on</code> <button type="button" data-copy>Copy</button>',
    );
    expect(owedHtml).not.toContain("`");
    // No alarm in alarm: the set-up is said on its own.
    expect(pagingLines({ at, alarms: [], defendSetup: "deploying" }).map(sentenceText)).toEqual([
      "Defend is still being set up. Its first check runs about a minute after the deployment finishes.",
    ]);
    const owedLines = pagingLines({ at, defendSetup: "owed" }).map(sentenceText);
    expect(owedLines).toEqual([
      "Defend is not deployed yet: run warden defend on in your terminal; Warden alerts and takes no action until then.",
    ]);
    expect(owedLines[0]).not.toContain("`");
    const standaloneOwedHtml = defendSetupHtml(escHtml(owedLines[0] ?? ""));
    expect(standaloneOwedHtml).toContain(
      '<code class="mono">warden defend on</code> <button type="button" data-copy>Copy</button>',
    );
    expect(standaloneOwedHtml).not.toContain("`");
    expect(standaloneOwedHtml).toContain('until then.<span class="copyrow">');
    expect(standaloneOwedHtml).not.toContain("</span>;");
    expect(owedHtml).toContain('on since 16:19 UTC).<span class="copyrow">');
    expect(pagingLines({ at, alarms: [] })).toEqual([]);
  });

  it("believes a source that says it cannot see, and never one that says all is well over the records", async () => {
    const { s, c } = await attackSnap();
    const claim = (state: LiveSnapshot["now"]["state"], cases: Case[]) =>
      computeNow({ ...s, now: { ...s.now, state }, cases }, facts(s)).state;
    expect(claim("watching", [c])).toBe("under_attack");
    expect(claim("suspected", [c])).toBe("under_attack");
    expect(claim("blinded", [c])).toBe("blinded");
    expect(claim("not_watching", [])).toBe("not_watching");
    // A claim of an attack with no active case on record draws no empty band.
    expect(claim("under_attack", [])).toBe("watching");
  });

  it("names the source that went dark and since when after the attack heading", async () => {
    const { s, c } = await attackSnap();
    const from = "2026-10-19T14:02:00.000Z";
    const blind: Case = {
      ...c,
      phase: "blind",
      dark: [{ kind: "trail", name: estate("org-trail"), from, by_case_actor: true, fallback: "event_history" }],
    };
    const snap = { ...s, now: { ...s.now, state: "under_attack" as const }, cases: [blind] };
    const html = liveSections({
      page: "now",
      snapshot: snap,
      board: null,
      boardNotice: "",
      now: new Date(START),
      watch: facts(snap),
    });
    const word = html.indexOf(">Blinded<");
    expect(html.indexOf("Under attack:")).toBeGreaterThan(-1);
    expect(word).toBeGreaterThan(html.indexOf("Under attack:"));
    expect(html).toContain('class="now-ember attack"');
    // The case is named by its headline, the words its band carries, never by a code.
    expect(unchip(html).replace(/&#39;/g, "'")).toContain(
      `Your CloudTrail trail ‹org-trail› was stopped at 14:02 UTC by an actor in the case \u201c${sentenceText(c.headline).replace(/\.$/, "")}\u201d; Warden cannot see what the case's actors did after 14:02 UTC.`,
    );
    expect(html).not.toContain(`k/${c.case_id.slice(0, 8)}`);
    expect(html).toContain("through Event history, slower");
    expect(html).toContain("since 14:02 UTC");
    expect(html).toContain(`data-for="${from}"`);
  });

  it("Blinded with no source named is still Blinded, and never says a source went dark", async () => {
    const { s, c } = await attackSnap();
    const n = computeNow({ ...s, cases: [{ ...c, phase: "blind", status: "suspected" }] }, facts(s));
    expect(n.state).toBe("blinded");
    expect(n.blind).toHaveLength(1);
    expect(n.headline.join("")).toContain("cannot vouch");
    expect(n.headline.join("")).not.toContain("went dark");
  });

  it("a capped read under a case Warden saw is a line beside what was read, never the Blinded headline", async () => {
    const { s, c } = await attackSnap();
    const ref = `the case \u201c${sentenceText(c.headline).replace(/\.$/, "")}\u201d`;
    const unread = [{ kind: "trail" as const, name: estate("trail:us-east-1") }];
    const seen: Case = { ...c, phase: "quiet", status: "suspected", unread };
    const snap = { ...s, now: { ...s.now, state: "suspected" as const }, cases: [seen] };
    const n = computeNow(snap, facts(s));
    expect(n.state).toBe("suspected");
    expect(n.blind).toEqual([]);
    expect(n.attention.map((b) => sentenceText(b.sentence))).toEqual([
      `Your CloudTrail trail ‹trail:us-east-1› was not read in full by this check. Coverage is incomplete. Review Runs. Warden cannot vouch for what the actors in ${ref} did in the part it did not read.`,
    ]);
    const at = new Date(s.at);
    const page = { page: "now" as const, snapshot: snap, board: null, boardNotice: "", now: at, watch: facts(s) };
    const html = liveSections(page).replace(/<[^>]*>/g, "");
    expect(html).not.toContain("Blinded");
    expect(html).toContain("was not read in full by this check");
    // Nothing was turned off, so there is no Fix to name.
    expect(html).toContain("Nothing was turned off: the read stopped at its page budget");
    expect(html).not.toContain("Fix Nothing");
    // Blind, the same case's line is the alert's, not an attention line.
    const blind = computeNow({ ...s, cases: [{ ...seen, phase: "blind" }] }, facts(s));
    expect(blind.attention).toEqual([]);
    expect(blind.state).toBe("blinded");
  });

  it("a source that was not read is named as not read, with its own fix, never as gone dark", async () => {
    const { s, c } = await attackSnap();
    const ref = `the case \u201c${sentenceText(c.headline).replace(/\.$/, "")}\u201d`;
    const unread = [
      { kind: "trail" as const, name: estate("trail:eu-west-1") },
      { kind: "trail" as const, name: estate("trail:us-east-1") },
    ];
    const blind: Case = { ...c, phase: "blind", status: "suspected", unread };
    const n = computeNow({ ...s, cases: [blind] }, facts(s));
    expect(n.state).toBe("blinded");
    expect(n.blind.map((b) => sentenceText(b.sentence))).toEqual(
      unread.map(
        (u) =>
          `Your CloudTrail trail ‹${u.name.estate}› was not read in full by this check. Coverage is incomplete. Review Runs. Warden cannot vouch for what the actors in ${ref} did in the part it did not read.`,
      ),
    );
    const words = `${n.headline.join("")} ${(n.cause ?? []).join("")} ${(n.fix ?? []).join("")}`;
    expect(words).toContain("2 log sources covering open cases were not read in full");
    expect(words).not.toContain("went dark");
    expect(words).not.toContain("Turn the source back on");
    expect(n.since).toBeNull();
    // Beside a source that went dark, the dark one leads and keeps its fix.
    const from = "2026-10-19T14:02:00.000Z";
    const dark = { ...blind, case_id: "b".repeat(64), unread: undefined };
    const both = computeNow(
      {
        ...s,
        cases: [
          blind,
          { ...dark, dark: [{ kind: "trail", name: estate("org-trail"), from, by_case_actor: false, fallback: null }] },
        ],
      },
      facts(s),
    );
    expect(both.headline).toEqual(both.blind.find((b) => !b.unread)?.sentence);
    expect((both.fix ?? []).join("")).toContain("Turn the source back on");
    expect(both.blind).toHaveLength(3);
  });

  it("ranks bands by code, folds related cases, and names the leading case first", async () => {
    const { s, c } = await attackSnap();
    const related = twin(c, "a", false, { blast_radius: { ...c.blast_radius, jewels: [] } });
    // No reach, but still growing: growth outranks depth.
    const other = twin(c, "b", true, {
      blast_radius: { ...c.blast_radius, jewels: [] },
      swarm: c.swarm === null ? null : { ...c.swarm, still_growing: true, generations: 0 },
    });
    const deeper = twin(c, "e", true, {
      blast_radius: { ...c.blast_radius, jewels: [] },
      swarm: c.swarm === null ? null : { ...c.swarm, still_growing: false, generations: 9 },
    });
    const shallow = twin(c, "f", true, {
      blast_radius: { ...c.blast_radius, jewels: [] },
      swarm: c.swarm === null ? null : { ...c.swarm, still_growing: false, generations: 1 },
      actors: c.actors.map((a) => ({ ...a, value: estate(`${a.value.estate}-f`), generation: 0 })),
    });
    const bands = bandsOf([shallow, other, related, deeper, c]);
    expect(bands.map((b) => b.lead.case_id)).toEqual([c.case_id, other.case_id, deeper.case_id, shallow.case_id]);
    expect(bands[0]?.related.map((x) => x.case_id)).toEqual([related.case_id]);
    const line = firstLine(5, bands).join("");
    expect(line).toContain("5 attacks in progress in 4 groups of related cases; the one that can reach ");
    const snap = { ...s, cases: [shallow, other, related, deeper, c] };
    const html = liveSections({ page: "now", snapshot: snap, board: null, boardNotice: "", now: new Date(START) });
    expect(titleOf(html)).toBe("Under attack: a leaked key ending V2KD is breaking in.");
    expect(html).toContain("2 related cases: they share an actor");
    expect(html).toContain(`href="/c/${related.case_id}"`);
    // Three bands drawn; the fourth band's one case is counted, not dropped.
    expect(html.match(/<article class="band"/g)).toHaveLength(3);
    expect(html).toContain('<a href="/cases">1 more on Cases</a>');
  });

  it("says how long a quiet active case has been quiet, and keeps it Ember", async () => {
    const { s, c } = await attackSnap();
    const last = new Date(START - 6 * HOUR).toISOString();
    const quiet: Case = { ...c, phase: "quiet", actors: c.actors.map((a) => ({ ...a, last_seen: last })) };
    const html = liveSections({
      page: "now",
      snapshot: { ...s, at: new Date(START).toISOString(), cases: [quiet] },
      board: null,
      boardNotice: "",
      now: new Date(START),
    });
    const card = html.match(/<article class="band"[^>]*>([\s\S]*?)<\/article>/)?.[1] ?? "";
    const text =
      card
        .split("</summary>")[0]
        ?.replace(/<p class="coach"[^>]*>[\s\S]*?<\/p>/g, "")
        .replace(/<[^>]+>/g, " ")
        .trim() ?? "";
    expect(text).toContain("Confirmed reach");
    expect(text.split(/\s+/).length).toBeLessThanOrEqual(25);
    expect(html).toContain("Quiet for 6 h · coverage complete. Contain or sign to close.");
    expect(html).toContain('class="now-ember attack"');
  });

  it("shows every contested action", async () => {
    const { sc } = scenario("quiet", 30);
    const s = await sc.snapshot();
    const contested = ["<p>First contested action</p>", "<p>Second contested action</p>"];
    const html = liveSections({
      page: "now",
      snapshot: { ...s, needs_you: [], posture: [], plans: [] },
      board: null,
      boardNotice: "",
      now: new Date(s.at),
      contested,
    });
    for (const row of contested) expect(html).toContain(row);
  });

  it("quiet never says safe: Watching and Suspected draw code words, whatever the source's headline says", async () => {
    const { sc } = scenario("quiet", 30);
    const s = structuredClone(await sc.snapshot());
    s.now.headline = say`All clear: you are safe and clean.`;
    const watching = liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(START) });
    expect(titleOf(watching)).toBe(HOME_WORDS.no_scan);
    const { c } = await attackSnap();
    const sus = { ...s, cases: [{ ...c, status: "suspected" as const }] };
    const suspected = liveSections({ page: "now", snapshot: sus, board: null, boardNotice: "", now: new Date(START) });
    expect(titleOf(suspected)).toMatch(/^Suspicious: a leaked /);
    expect(suspected).toContain('class="case-card suspected"');
    for (const html of [watching, suspected]) {
      const text = html.replace(/<[^>]*>/g, " ");
      expect(text).not.toMatch(/\b(safe|clean|all clear|secure)\b/i);
      expect(html).not.toContain("now-ember");
    }
  });
});

describe("the title and the rows below it say one number", () => {
  const at = Date.parse("2026-12-07T12:00:00Z");
  const good = {
    nowMs: at,
    firstScanDone: true,
    lane: { state: "ok" as const, lastCycleAt: new Date(at).toISOString() },
    forwarding: { receiving: 1, total: 1 },
    alerts: "confirmed" as const,
    lastFullScan: "2026-12-07T06:00:00Z",
    allRead: true,
  };
  const gap = (words: string) => ({ key: "kind", words: [words], impact: words, href: "/f/1", actionLabel: "See why" });
  const input = (over: Partial<Parameters<typeof liveSections>[0]>) => ({
    page: "now" as const,
    snapshot: null,
    board: null,
    boardNotice: "",
    now: new Date(at),
    verdict: verdictOf(good),
    ...over,
  });

  it("while the first scan runs: the title and the state, and nothing else", () => {
    const running = new Date(at - 4 * 60_000).toISOString();
    const html = liveSections(
      input({
        notWatching: notWatchingAlone({
          at,
          tickMs: 24 * HOUR,
          lastCompleteAt: null,
          runs: 1,
          first: { running, read: null },
        }),
        verdict: verdictOf({ ...good, firstScanDone: false, firstScanStarted: running }),
      }),
    );
    expect(titleOf(html)).toBe("Your first scan is running. Results come when it ends.");
    expect(html).toContain('data-warden-state="starting"');
    expect(html.match(/data-sect="/g)).toHaveLength(1);
    expect(html).not.toMatch(/<button|class="[^"]*button/);
  });

  it("nothing found: a clean zero only after a finished scan without gaps", () => {
    const board = emptyDashboardInput();
    expect(titleOf(liveSections(input({ board })))).toBe("No problems found.");
    const one = verdictOf({ ...good, found: [gap("Warden could not check one thing.")] });
    const less = "No critical problems in what Warden could read.";
    expect(titleOf(liveSections(input({ board, verdict: one })))).toBe(less);
    // One gap is said in full by the state line. From two on, they are listed.
    expect(liveSections(input({ board, verdict: one }))).not.toContain('id="not-checked"');
    const two = verdictOf({ ...good, found: [gap("Warden could not check one thing."), gap("Nor another.")] });
    const listed = liveSections(input({ board, verdict: two }));
    expect(listed.slice(listed.indexOf('id="not-checked"')).match(/<li>/g)).toHaveLength(2);
    // Warden does not watch, or cannot tell: its last word is not the word of today.
    for (const verdict of [
      verdictOf({ ...good, storeReadFailed: true }),
      verdictOf({ ...good, lane: { state: "stalled", lastCycleAt: new Date(at - HOUR).toISOString() } }),
    ])
      expect(titleOf(liveSections(input({ board, verdict }))), verdict.state).toBe(less);
    expect(titleOf(liveSections(input({ board: { ...board, run: { ...board.run, state: "DEGRADED" } } })))).toBe(less);
    expect(titleOf(liveSections(input({ board: null })))).toBe(HOME_WORDS.no_scan);
    expect(titleOf(liveSections(input({ board: null, boardUnread: true })))).toBe(HOME_WORDS.unread);
  });

  type Row = DashboardInput["findings"][number];
  async function board(make: (row: Row) => Row[], first = false) {
    const h = await consoleHarness();
    const read = await h.deps.store.dashboard();
    const row = read?.findings.find((f) => f.severity === "critical");
    const [run] = read?.history.runs ?? [];
    if (read === null || row === undefined || run === undefined) throw new Error("board with a critical row required");
    // The harness's history holds an earlier run. A first scan's holds that scan alone.
    const history = first ? { ...read.history, runs: [{ ...run, run_id: read.run.run_id }] } : read.history;
    h.deps.store.dashboard = async () => ({ ...read, history, findings: make({ ...row, parked: undefined }) });
    return h;
  }
  const alert = (row: Row, i: number, severity: Row["severity"]): Row => ({
    ...row,
    fid: dashFid(i),
    severity,
    rule_id: "V-019",
    title: `GuardDuty finding of high or critical severity to triage · Backdoor:EC2/C&CActivity.B (a1b2c3d${i % 9})`,
  });

  it("more than 10 critical: 10 rows, then a link with the number of the page it opens", async () => {
    const h = await board((row) => [
      ...Array.from({ length: 12 }, (_, i) => ({ ...row, fid: dashFid(i + 1) })),
      alert(row, 21, "critical"),
      alert(row, 22, "critical"),
    ]);
    const { body } = await h.get(ALICE, "/");
    expect(titleOf(body)).toBe("12 critical problems are open. AWS reports 2 critical alerts.");
    expect(fixesOf(body)).toBe(FIX_ROWS);
    const link = /<a href="([^"]+)">See all 12 critical problems and 2 AWS alerts<\/a>/.exec(body)?.[1] ?? "";
    const list = (await h.get(ALICE, link.replaceAll("&amp;", "&"))).body;
    expect(/<p class="sub">(.*?)<\/p>/.exec(list)?.[1]).toMatch(/^14 open · 12 critical .* 2 GuardDuty alerts/);
    expect(body).toContain('Needs you<span class="count">14</span>');
  });

  it("only AWS alerts: they are AWS's word, in the title and on each row", async () => {
    const h = await board((row) => [alert(row, 1, "critical"), alert(row, 2, "critical"), alert(row, 3, "high")]);
    const { body } = await h.get(ALICE, "/");
    expect(titleOf(body)).toBe("AWS reports 2 critical alerts.");
    expect(fixesOf(body)).toBe(2);
    expect(body.match(/From GuardDuty, not confirmed by Warden/g)).toHaveLength(2);
  });

  it("no critical one: what can wait is counted, Warden's own problems apart from AWS's alerts", async () => {
    const h = await board((row) => [
      ...Array.from({ length: 3 }, (_, i): Row => ({ ...row, fid: dashFid(i + 1), severity: "high" })),
      alert(row, 5, "high"),
    ]);
    const { body } = await h.get(ALICE, "/");
    expect(titleOf(body)).toMatch(
      /^No critical problems.*\. AWS reports 1 high alert\. 3 high problems can wait until this week\.$/,
    );
    expect(fixesOf(body)).toBe(0);
    expect(body).not.toContain('id="fix-first"');
    expect(body).toContain("All 4 findings");
  });

  it("the first scan is named as the first, and only until the second", async () => {
    const make = (row: Row) => [{ ...row, state: "BASELINE" as const }];
    expect(titleOf((await (await board(make, true)).get(ALICE, "/")).body)).toBe(
      "Your first scan found 1 critical problem.",
    );
    expect(titleOf((await (await board(make)).get(ALICE, "/")).body)).toBe("1 critical problem is open.");
  });
});

describe("Not watching, /api/now and the refresh with scripts off", () => {
  it("says that nothing scans when the last full scan is two days old, once and below the account's problems", async () => {
    const h = await harness();
    const full = healthVerdict("full");
    const late = (c: (typeof full.checks)[number]) =>
      c.id === "cadence.full" ? { ...c, status: "fail" as const, value: 2 * 86_400 } : c;
    h.deps.health = async () => ({
      full: { ...full, verdict: "failing", headline: "failing", checks: full.checks.map(late) },
      integrity: healthVerdict("integrity"),
      reads: { ok: 900, wanted: 900, unwatched: 0 },
      defend_on: false,
    });
    const body = (await h.get(ALICE, "/")).body;
    expect(titleOf(body)).toBe("1 critical problem is open.");
    expect(body.match(/data-warden-state="not-watching"/g)).toHaveLength(1);
    expect(body.indexOf("data-warden-state=")).toBeGreaterThan(body.indexOf("<h1>"));
    expect(body).not.toContain("now-ember");
  });

  it("answers /api/now in closed words and counts only, from the same computation as the page", async () => {
    const off = await harness();
    off.clock.now = new Date("2026-09-10T07:04:10Z");
    const quiet = JSON.parse((await off.get(VIEWER, "/api/now")).body);
    expect(quiet).toMatchObject({ v: 1, state: "off", active: 0 });
    off.clock.now = new Date("2026-09-12T10:00:00Z");
    expect(JSON.parse((await off.get(VIEWER, "/api/now")).body)).toMatchObject({ state: "not_watching" });

    const { sc } = scenario("attack", 40);
    const h = await harness(sc);
    const res = await h.get(VIEWER, "/api/now");
    expect(res.status).toBe(200);
    expect(res.headers["content-type"]).toContain("application/json");
    const n = JSON.parse(res.body);
    expect(n).toMatchObject({ v: 1, state: "under_attack", active: 1, bands: 1 });
    expect(Object.keys(n).sort()).toEqual(
      ["active", "bands", "blind", "contained", "key", "since", "state", "suspected", "v"].sort(),
    );
    // No estate name crosses this poll.
    expect(res.body).not.toContain("ci-deploy-bot");
    expect(res.body).not.toContain("prod-customer");
    // The page carries the same key, so the client swaps only when the state moves.
    const page = (await h.get(VIEWER, "/")).body;
    expect(page).toContain(`data-now="${n.key}"`);
    expect((await h.post(ALICE, "/api/now", {})).status).toBe(405);
    const anon = await handleConsoleRequest(
      { method: "GET", url: "/api/now", headers: { host: "console.wardensec.example.com" }, body: "" },
      h.deps,
    );
    expect(anon.status).toBe(401);
  });

  it("keys the answer by state and counts, and says unread and off apart", () => {
    expect(nowJson(null).key).toBe("off.0.0.0.0.0");
    expect(nowJson(null, "unread").state).toBe("unread");
    const nw = notWatchingAlone({ at: 10 * HOUR, tickMs: HOUR, lastCompleteAt: null });
    expect(nowJson(nw).key).toBe("not_watching.0.0.0.0.0");
  });

  it("refreshes Now every 30 s with scripts off, and polls /api/now every 15 s with them on", async () => {
    const { sc } = scenario("attack", 40);
    const h = await harness(sc);
    const now = (await h.get(ALICE, "/")).body;
    const head = now.slice(0, now.indexOf("</head>"));
    expect(head).toContain('<noscript><meta http-equiv="refresh" content="30"></noscript>');
    expect((await h.get(ALICE, "/findings")).body).not.toContain('http-equiv="refresh"');
    expect(now).toContain("fetch('/api/now'");
    expect(now).toMatch(/\}, 15000\);/);
  });

  it("leaves the rail history empty when the board has fewer than seven runs", async () => {
    const h = await harness();
    const body = (await h.get(ALICE, "/runs")).body;
    expect(body).not.toContain('<ol class="watch-strip"');
  });
});

// scans that read and could not write their run record are the cause the line names, not "none read every account".
describe("Not watching names scans that ran but could not be recorded", () => {
  it("says so in place of the run count, and points at Health and Runs", () => {
    const nw = notWatchingAlone({
      at: 10 * HOUR,
      tickMs: HOUR,
      lastCompleteAt: null,
      runs: 4,
      unrecorded: 4,
    });
    // Only what the marker proves: the record was not written. A marker is written whatever state the run ended in.
    expect(sentenceText(nw?.cause ?? [])).toBe(
      "4 scans ran but could not write their run record, so none counts as a read.",
    );
    expect(sentenceText(nw?.cause ?? [])).not.toContain("read your accounts");
    expect(sentenceText(nw?.fix ?? [])).toContain("Health names the failed write");
  });

  it("names them when the last recorded read is overdue too", () => {
    const nw = notWatchingAlone({
      at: 10 * HOUR,
      tickMs: HOUR,
      lastCompleteAt: new Date(0).toISOString(),
      unrecorded: 1,
    });
    expect(sentenceText(nw?.cause ?? [])).toBe(
      "1 scan ran but could not write its run record, so it does not count as a read.",
    );
  });
});

it("never says a clean zero when most of the event history was not read, and links to the reads", async () => {
  const h = await consoleHarness();
  const read = await h.deps.store.dashboard();
  if (read === null) throw new Error("board required");
  const receipts = Array.from({ length: 17 }, (_, i) => ({
    collector: "cloudtrail-events",
    account: "111122223333",
    region: `us-east-${i + 1}`,
    status: i < 16 ? "FAILED" : "OK",
    ...(i < 16 ? { reason: "ReadFailed" } : {}),
  })) as DashboardInput["coverage"]["receipts"];
  h.deps.store.dashboard = async () => ({ ...read, findings: [], coverage: { ...read.coverage, receipts } });
  const { body } = await h.get(ALICE, "/");
  expect(titleOf(body)).toBe("No critical problems in what Warden could read.");
  expect(body).toContain('data-warden-state="gaps"');
  const line = /<p class="state-line"[\s\S]*?<\/p>/.exec(body)?.[0] ?? "";
  expect(line).toContain(`href="/runs/${read.run.run_id}"`);
  // It says how many, it does not list sixteen Regions, and it never calls the scan's reads by their number.
  expect(line).not.toContain("us-east-16");
  expect(line).not.toMatch(/\d+ of \d+/);
});

it("says that it cannot tell when the Region records cannot be read, never that all is well", async () => {
  const h = await consoleHarness();
  h.deps.regionalAudit = () => Promise.reject(new Error("denied"));
  const { body } = await h.get(ALICE, "/");
  expect(body).toContain('data-warden-state="unknown"');
  expect(body).not.toContain('data-warden-state="working"');
});

describe("readRouteGaps", () => {
  const row = (region: string, at: string, state: "submitted" | "deployed" | "failed") => ({
    region,
    at,
    state,
    stack_id: state === "deployed" ? "arn:aws:cloudformation:eu-west-1:111122223333:stack/x/1" : null,
    cause: state === "failed" ? "CREATE_FAILED" : null,
    next_step: state === "failed" ? ("inspect_stack_events" as const) : ("wait_for_event" as const),
  });
  const now = Date.parse("2026-09-10T06:00:00Z");

  it("is not available where no reader is wired", async () => {
    expect(await readRouteGaps(undefined, now)).toEqual({ kind: "not_available" });
  });

  it("is unread when the read throws", async () => {
    expect(await readRouteGaps(() => Promise.reject(new Error("denied")), now)).toEqual({ kind: "unread" });
  });

  it("takes each Region's newest record at or before now", async () => {
    const got = await readRouteGaps(
      () =>
        Promise.resolve([
          row("eu-west-1", "2026-09-10T04:00:00Z", "failed"),
          row("eu-west-1", "2026-09-10T05:00:00Z", "deployed"),
          row("us-west-2", "2026-09-10T05:30:00Z", "failed"),
          row("ap-south-1", "2026-09-10T05:40:00Z", "deployed"),
          row("ap-south-1", "2026-09-10T07:00:00Z", "failed"),
        ]),
      now,
    );
    expect(got).toEqual({
      kind: "read",
      failed: ["us-west-2"],
      since: "2026-09-10T05:30:00Z",
      deployed: ["ap-south-1", "eu-west-1"],
    });
  });
});

it("does not call a change check incomplete when all twenty reads finished", () => {
  const change = emptyDashboardInput();
  change.coverage.receipts = Array.from({ length: 20 }, () => ({
    collector: "cloudtrail-events",
    account: "111122223333",
    status: "OK" as const,
  }));
  const page = liveSections({
    page: "posture",
    snapshot: null,
    board: null,
    changeBoard: change,
    boardNotice: "",
    now: new Date(change.run.finished),
  });
  expect(page).toContain("20 of 20 reads completed");
  expect(page).not.toMatch(/0 of 20 reads did not complete|The result is incomplete/);
});

it("dates a partly read change check separately from the full scan on Risks", () => {
  const full = dashboardInput();
  const change = emptyDashboardInput();
  change.run = { ...full.run, started: "2026-09-10T06:42:00Z", finished: "2026-09-10T06:46:29Z" };
  change.coverage.receipts = Array.from({ length: 79 }, (_, i) => ({
    collector: "cloudtrail-events",
    account: "111122223333",
    status: i < 10 ? "FAILED" : "OK",
    ...(i < 10 ? { reason: "ReadFailed" } : {}),
  })) as typeof change.coverage.receipts;
  const page = liveSections({
    page: "posture",
    snapshot: null,
    board: full,
    changeBoard: change,
    boardNotice: "",
    now: new Date(change.run.finished),
  });
  expect(page).toContain("Change check started 10 Sep 2026, 06:42 UTC, ended 10 Sep 2026, 06:46 UTC.");
  expect(page).toContain("10 of 79 reads did not complete");
  expect(page).toMatch(/open from the full scan of [^<]*06:00 UTC/);
});

it("keeps the model preview wording off an unlabelled Agents page", async () => {
  const { s } = await attackSnap(200);
  const html = agentsSection({ ...s, label: null, activity: [] }, Date.parse(s.at));
  expect(html).toContain("AI agents: on");
  expect(html).not.toContain("not in this release");
});

it.each(["ready", "secure_ready"] as const)(
  "describes a %s case with no current draft without claiming a failed lookup",
  async (state) => {
    const { s, c } = await attackSnap();
    const { casesSection } = await import("./now.js");
    const cases = [{ ...c, response: { ...c.response, state } }];
    const html = casesSection({ ...s, cases, plans: [] }, Date.parse(s.at));
    expect(html).toContain("This case has no response draft ready for approval.");
    expect(html).not.toContain("The plan lookup failed");
  },
);

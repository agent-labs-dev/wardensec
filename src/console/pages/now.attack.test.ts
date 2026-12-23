import { describe, expect, it } from "vitest";
import { alertDelivery } from "../../notify/alert-delivery.js";
import { unchip } from "../__fixtures__/names.js";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { CONSOLE_CSS } from "../css.js";
import { NOW_CSS } from "../css-now.js";
import { type Case, estate, type LiveSnapshot, say } from "../model/cases.js";
import { NOW_ATTACK_WORDS, originKeyEnd } from "../words/contain.js";
import { caseContained, containedOfWords } from "./case-words.js";
import { liveSections } from "./now.js";
import { planSignPath } from "./plan.js";

// Now while an attack runs: one banner with one action, the counts in the plan's own unit, and the page below it in
// the order a person under attack needs it.

const START = Date.parse("2026-10-19T14:00:00Z");

async function at(seconds: number) {
  let wall = START;
  const sc = new DemoScenario("attack", { wall: () => wall });
  wall = sc.clock.start + seconds * 1000;
  const h = await consoleHarness();
  h.deps.live = sc;
  const s = await sc.snapshot();
  const body = (await h.get(ALICE, "/")).body;
  const c = s.cases.find((x) => x.status === "active_attack");
  if (c === undefined) throw new Error("no active case");
  return { s, c, body, h };
}

const banner = (body: string) => {
  const start = body.indexOf('class="now-ember attack"');
  return start < 0 ? "" : body.slice(start, body.indexOf("</section>", start));
};
const text = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
const lineageOf = (c: Case) => c.actors.filter((a) => a.role_in_case !== "infrastructure");
const containPlan = (s: LiveSnapshot, c: Case) => s.plans.find((p) => p.plan_id === c.response.contain_plan_id);

describe("Now's banner under attack", () => {
  it("leads with the eyebrow, a short headline, the duration chip, and the case's sentence under it", async () => {
    const { c, body } = await at(40);
    const b = banner(body);
    expect(b).toMatch(
      /<p class="band-eyebrow"><span class="band-word">Attack in progress<\/span><span class="chip-live">since \d\d:\d\d UTC, for <b class="tick" data-for="[^"]+">/,
    );
    const h1 = /<h1>([^<]*)<\/h1>/.exec(b)?.[1] ?? "";
    // Which key: its last four characters, as Needs you and the case name it.
    expect(h1).toBe("A leaked key ending V2KD is breaking in.");
    expect(h1.split(/\s+/).length).toBeLessThanOrEqual(10);
    // Opened as an attack: no earlier opening to name.
    expect(b).not.toContain("as suspected");
    expect(b).toContain('<span class="segs-n" aria-hidden="true">0 of 7</span>');
    expect(b).not.toContain("created");
    expect(b).toMatch(/<summary>[^\n]*prod-customer-exports[^\n]*?<\/summary>/);
    expect(unchip(b)).not.toContain("is being used to break in; it has created");
    expect(b).not.toContain('class="band-head"');
    expect(c.status).toBe("active_attack");
  });

  it("offers exactly one primary action once the plan exists, straight to the plan's sign hand-off", async () => {
    const { s, c, body } = await at(40);
    const plan = containPlan(s, c);
    if (plan === undefined) throw new Error("no plan");
    const primaries = [...body.matchAll(/<a [^>]*data-primary[^>]*>([^<]*)<\/a>/g)];
    expect(primaries).toHaveLength(1);
    expect(primaries[0]?.[0]).toContain(`href="${planSignPath(plan.plan_id)}"`);
    expect(primaries[0]?.[1]).toBe("Review and sign");
    // The action sits in the banner, above its three columns.
    const b = banner(body);
    expect(b.indexOf("data-primary")).toBeGreaterThan(-1);
    expect(b.indexOf("data-primary")).toBeLessThan(b.indexOf('<dl class="band-grid">'));
    const grid = b.slice(b.indexOf('<dl class="band-grid">'), b.indexOf("</dl>", b.indexOf('<dl class="band-grid">')));
    expect(grid.match(/<div><dt>/g)).toHaveLength(3);
    expect(grid).toContain('<dt>Response</dt><dd><span class="sev sev-critical">Critical</span>');
    // No other control on the banner looks like a primary.
    expect(b.match(/class="button sign"/g)).toHaveLength(1);
  });

  it("names the key only when the origin is an access key with an access key id's form", async () => {
    const { c } = await at(40);
    expect(originKeyEnd(c.actors)).toBe("V2KD");
    const odd = c.actors.map((a) =>
      a.role_in_case === "origin" ? { ...a, value: { estate: "<b>not-a-key</b>" } } : a,
    );
    expect(originKeyEnd(odd)).toBeNull();
    expect(NOW_ATTACK_WORDS.headline("access_key", originKeyEnd(odd))).toBe("A leaked key is breaking in.");
    const session = c.actors.map((a) => (a.role_in_case === "origin" ? { ...a, kind: "session" as const } : a));
    expect(originKeyEnd(session)).toBeNull();
  });

  it("tracks as many as its parts count, with an actor linked otherwise left out of both", async () => {
    const { s } = await at(40);
    const snap = structuredClone(s);
    const c = snap.cases.find((x) => x.status === "active_attack") as Case;
    const child = c.actors.find((a) => a.role_in_case === "child") as Case["actors"][number];
    c.actors.push({ ...child, actor_id: "a/linked", entry: "linked" });
    const html = liveSections({ page: "now", snapshot: snap, board: null, boardNotice: "", now: new Date(snap.at) });
    expect(html).toContain('<span class="segs-n" aria-hidden="true">0 of 7</span>');
    expect(html).toContain(`aria-label="0 of 7 contained: ${containedOfWords(caseContained(c, []))}"`);
  });

  it("counts in the plan's unit: the meter and the action name the same numbers", async () => {
    const { s, c, body } = await at(40);
    const plan = containPlan(s, c);
    if (plan === undefined) throw new Error("no plan");
    const things = lineageOf(c).length;
    const steps = plan.plan.steps.length;
    const b = banner(body);
    expect(b).toContain(`<span class="segs" role="img" aria-label="0 of ${things} contained: `);
    expect(b).not.toContain('class="of"');
    expect(text(b).match(new RegExp(`\\b0 of ${things}\\b`, "g"))).toHaveLength(1);
    expect(text(b)).toContain(`${steps} steps`);
    for (const m of text(b).matchAll(/(\d+)(?:-step| steps?)\b/g)) expect(Number(m[1])).toBe(steps);
  });

  it("while drafting: a progress line and no action, and Needs you never counts a wait beside a ready-soon line", async () => {
    const { body } = await at(5);
    const b = banner(body);
    expect(b).not.toContain("data-primary");
    expect(b).toContain(`<p class="band-progress" role="status">${NOW_ATTACK_WORDS.drafting}</p>`);
    const needs = body.slice(
      body.indexOf('data-sect="needs"'),
      body.indexOf("</section>", body.indexOf('data-sect="needs"')),
    );
    // Drafting has no waiting timer, while manual steps outside AWS remain available and keep their timer.
    const rows = needs.match(/<li class="item need[\s\S]*?<\/li>/g) ?? [];
    const look = rows.filter((r) => r.includes(">Investigate case</a>"));
    const own = (b.match(/<li class="item need[\s\S]*?<\/li>/g) ?? []).filter((r) =>
      r.includes(">Open manual steps</a>"),
    );
    expect(look).toHaveLength(0);
    expect(own.length).toBeGreaterThan(0);
    for (const row of own) expect(row).not.toContain(NOW_ATTACK_WORDS.need_drafting);
    for (const r of look) {
      expect(r).toContain(NOW_ATTACK_WORDS.need_drafting);
      expect(r).not.toContain("Waiting");
    }
  });

  it("keeps one primary signing action and lists its destination on Home and Needs", async () => {
    const { s, c, body, h } = await at(40);
    const plan = containPlan(s, c);
    if (plan === undefined) throw new Error("no plan");
    const needs = body.slice(
      body.indexOf('data-sect="needs"'),
      body.indexOf("</section>", body.indexOf('data-sect="needs"')),
    );
    const href = `href="${planSignPath(plan.plan_id)}"`;
    expect(needs).toContain(href);
    expect(body.match(/>Review and sign</g)).toHaveLength(1);
    const all = (await h.get(ALICE, "/needs")).body;
    const count = (s: string) => /data-count="needs_you">(\d+)/.exec(s)?.[1];
    expect(count(needs)).toEqual(count(all));
    expect(banner(body).split(href)).toHaveLength(2);
    expect((await h.get(ALICE, "/needs")).body).toContain(`<a class="act" ${href}>Review and sign</a>`);
  });

  it("keep two attack actions and their manual work above the rest after a stopped read", async () => {
    const { s, c } = await at(40);
    const plan = containPlan(s, c);
    if (plan === undefined) throw new Error("no plan");
    const other: Case = {
      ...c,
      case_id: "e".repeat(64),
      actors: c.actors.map((a) => ({ ...a, value: estate(`second-${a.value.estate}`) })),
      response: { ...c.response, contain_plan_id: "b".repeat(64) },
    };
    const tasks = [c, other].map((item, i) => ({
      id: `n/manual-${i}`,
      kind: "keeper_task" as const,
      urgency: "now" as const,
      since: s.at,
      case_id: item.case_id,
      sentence: say`Rotate the copied key for case ${i + 1}.`,
      why: say`The key was copied outside AWS.`,
      href: `/c/${item.case_id}#exposed`,
    }));
    const snapshot = {
      ...s,
      cases: [c, other],
      plans: [plan, { ...plan, plan_id: "b".repeat(64), case_id: other.case_id }],
      needs_you: tasks,
    };
    const end = Date.parse(s.at);
    const html = liveSections({
      page: "now",
      snapshot,
      board: null,
      boardNotice: "",
      now: new Date(end),
      watch: { at: end, tickMs: 60 * 60_000, lastCompleteAt: new Date(end - 3 * 60 * 60_000).toISOString() },
    });
    const lead = banner(html);
    expect(lead.indexOf("Attack in progress")).toBeLessThan(lead.indexOf("Not watching"));
    expect(lead.match(/Last read at/g)).toHaveLength(1);
    expect(lead).not.toContain("Nothing has read changes");
    const cards = lead.match(/<article class="band"[\s\S]*?<\/article>/g) ?? [];
    expect(cards).toHaveLength(2);
    for (const [i, item] of [c, other].entries()) {
      const card = cards.find((b) => b.includes(`data-key="${item.case_id}"`)) ?? "";
      expect(card.match(/class="button sign"/g)).toHaveLength(1);
      expect(card).toContain(`<p>Rotate the copied key for case ${i + 1}.</p>`);
      expect(card).toContain("Just added");
      expect(card).not.toContain("Waiting 0 s");
    }
  });

  it("puts the attack and the case link ahead of an unconfirmed Pager when Defend is absent", async () => {
    const { s, c } = await at(40);
    const delivery = alertDelivery({ scan: { pager: "pending", at: s.at }, defendWaiting: true });
    const snapshot: LiveSnapshot = {
      ...s,
      plans: [],
      cases: [
        {
          ...c,
          response: {
            ...c.response,
            state: "nothing_to_suggest",
            contain_plan_id: null,
            not_suggested: say`Defend has not been deployed.`,
          },
        },
      ],
      needs_you: s.needs_you.filter((row) => row.kind !== "sign_plan"),
    };
    const nextScan = "11 Sep 2026, 06:00 UTC";
    const home = liveSections({
      page: "now",
      snapshot,
      board: null,
      boardNotice: "",
      now: new Date(s.at),
      delivery: { ...delivery, nextScan },
    });
    const lead = banner(home);
    expect(lead).toContain("Attack in progress");
    expect(lead).toContain(`data-primary href="/c/${c.case_id}">Open the case</a>`);
    expect(lead).not.toContain("Review and sign");
    const card = lead.split('<article class="band"')[1]?.split("</summary>")[0] ?? "";
    const visible = card
      .slice(card.indexOf(">") + 1)
      .replace(/<[^>]+>/g, " ")
      .trim();
    expect(visible).toContain("No case-wide response available.");
    expect(visible).toContain("Confirmed reach");
    expect(visible.split(/\s+/).length).toBeLessThanOrEqual(25);
    expect(home.indexOf("Attack in progress")).toBeLessThan(home.indexOf("Confirmation pending"));
    expect(home).toContain(`Pager reading from the last full scan: <time datetime="${s.at}">`);
    expect(home).toContain(`Next scheduled scan starts ${nextScan}.`);
  });

  it("draws a hidden coach line beside the action, for the client to show after a quiet spell", async () => {
    const { body } = await at(40);
    expect(banner(body)).toContain(`<p class="coach" data-coach hidden>${NOW_ATTACK_WORDS.coach}</p>`);
    const { body: early } = await at(5);
    expect(banner(early)).not.toContain("data-coach");
  });

  it("says reads are not visible when data events are off, never 'no read seen'", async () => {
    const { s, c } = await at(40);
    expect(c.blast_radius.jewels.some((j) => j.class === "data" && j.certainty === "allowed")).toBe(true);
    const off = structuredClone(s);
    for (const x of off.cases) x.object_reads_checked = false;
    const html = liveSections({ page: "now", snapshot: off, board: null, boardNotice: "", now: new Date(START) });
    expect(html).toContain(NOW_ATTACK_WORDS.reach_unseen);
    expect(html).not.toContain("no read seen");
    const checked = structuredClone(s);
    for (const x of checked.cases) x.object_reads_checked = true;
    const on = liveSections({ page: "now", snapshot: checked, board: null, boardNotice: "", now: new Date(START) });
    expect(on).not.toContain(NOW_ATTACK_WORDS.reach_unseen);
    expect(on).toContain("Can read; no read seen yet.");
  });
});

describe("Now's page under attack", () => {
  it("puts Needs you and top risks after the attack lead", async () => {
    const { body } = await at(40);
    expect(
      [...(body.split("</main>")[0]?.matchAll(/<section[^>]*data-sect="([^"]+)"/g) ?? [])].map((m) => m[1]),
    ).toEqual(["state", "needs", "proactive"]);
    expect(body).not.toMatch(/What Warden costs|Make Warden better|class="chat chat-dock/);
  });

  it("uses the same Needs you and top risk order on quiet Home", async () => {
    let wall = START;
    const sc = new DemoScenario("quiet", { wall: () => wall });
    wall = sc.clock.start + 30_000;
    const h = await consoleHarness();
    h.deps.live = sc;
    const body = (await h.get(ALICE, "/")).body;
    expect(body.indexOf('data-sect="needs"')).toBeLessThan(body.indexOf('data-sect="proactive"'));
  });
});

describe("the banner's styles", () => {
  const rule = (css: string, sel: string) =>
    [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)]
      .filter((m) =>
        (m[1] ?? "")
          .replace(/\/\*[\s\S]*?\*\//g, "")
          .split(",")
          .some((x) => x.trim() === sel),
      )
      .map((m) => m[2] ?? "")
      .join(";");

  it("lives in its own sheet, inside the console's", () => {
    expect(CONSOLE_CSS).toContain(NOW_CSS);
    expect(NOW_CSS).toContain(".attack-strip{");
    expect(NOW_CSS).toContain(".now-ember{");
  });

  it("is a dark red-tinted card with a thick red rule on its left, not a solid red ground", () => {
    const body = rule(NOW_CSS, ".now-ember");
    expect(body).toContain("background:var(--attack-fill)");
    expect(body).toMatch(/border-left:\d+px solid var\(--attack-line\)/);
    expect(body).not.toContain("background:var(--wd-attack)");
    expect(rule(NOW_CSS, ".now-ember .band-grid")).toContain("repeat(3,minmax(0,1fr))");
  });

  it("moves the coach only when motion is welcome", () => {
    expect(NOW_CSS).toMatch(/@media \(prefers-reduced-motion:no-preference\)\{[^}]*\.coach/);
  });
});

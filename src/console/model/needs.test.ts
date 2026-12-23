import { describe, expect, it } from "vitest";
import { DemoScenario, type ScenarioName } from "../__fixtures__/scenarios.js";
import { liveSections } from "../pages/now.js";
import { type Case, type LiveSnapshot, sentenceText } from "./cases.js";
import { needsShown } from "./needs.js";

// Needs you's own rows: what comes first, how it is labelled, and from when each row's wait counts.

const START = Date.parse("2026-10-19T14:00:00Z");

async function snap(name: ScenarioName, seconds: number): Promise<LiveSnapshot> {
  let wall = START;
  const sc = new DemoScenario(name, { wall: () => wall });
  wall = sc.clock.start + seconds * 1000;
  return structuredClone(await sc.snapshot());
}

const text = (html: string) =>
  html
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/\s+/g, " ");

/** Now's Needs you section as text. */
function needsText(s: LiveSnapshot): string {
  const page = liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
  const at = page.indexOf('data-sect="needs"');
  return text(page.slice(at, page.indexOf("</section>", at)));
}

describe("a plan waiting for a signature", () => {
  it("waits from its drafting, not from the snapshot that lists it", async () => {
    const s = await snap("suspected", 40);
    const plan = s.plans.find((p) => p.execution.state === "drafted");
    expect(plan).toBeDefined();
    const row = needsShown(s).find((n) => n.kind === "sign_plan");
    expect(row?.since).toBe(plan?.plan.created);
    expect(row?.since).not.toBe(s.at);
    expect(needsText(s)).not.toMatch(/Waiting 0 s/);
  });

  it("on a suspected case, comes after the case's own row, as urgent as the case and never before it", async () => {
    const s = await snap("suspected", 40);
    const rows = needsShown(s);
    const look = rows.findIndex((n) => n.kind === "look_at_case");
    const sign = rows.findIndex((n) => n.kind === "sign_plan");
    expect(look).toBeGreaterThanOrEqual(0);
    expect(sign).toBeGreaterThan(look);
    expect(rows[sign]?.urgency).toBe(rows[look]?.urgency);
    const shown = needsText(s);
    expect(shown.indexOf("Look at")).toBeLessThan(shown.indexOf("response plan"));
    expect(shown).not.toMatch(/Now A response plan/);
  });

  it("takes the urgency of its case's own row: Now when the case asks to be looked at now", async () => {
    const s = await snap("suspected", 40);
    for (const n of s.needs_you) if (n.kind === "look_at_case") n.urgency = "now";
    expect(needsShown(s).find((n) => n.kind === "sign_plan")?.urgency).toBe("now");
  });

  it("names its case and how many steps it holds", async () => {
    const s = await snap("suspected", 40);
    const c = s.cases[0] as Case;
    const plan = s.plans.find((p) => p.case_id === c.case_id);
    const row = needsShown(s).find((n) => n.kind === "sign_plan");
    const words = sentenceText(row?.sentence ?? [""]);
    expect(words).toContain(`${plan?.plan.steps.length} steps`);
    expect(words).toContain(sentenceText(c.headline).replace(/\.$/, ""));
  });

  it("on a case under attack, is asked now", async () => {
    const s = await snap("suspected", 40);
    (s.cases[0] as Case).status = "active_attack";
    expect(needsShown(s).find((n) => n.kind === "sign_plan")?.urgency).toBe("now");
  });
});

describe("a step outside AWS that containment does not take", () => {
  it("during an attack, is asked now and waits from the case's opening", async () => {
    const s = await snap("attack", 0);
    const c = s.cases[0] as Case;
    const row = needsShown(s).find((n) => n.id.startsWith("n/exposed-"));
    expect(row?.urgency).toBe("now");
    expect(row?.since).toBe(c.opened_at);
    const home = liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
    const card = /<article class="band".*?<\/article>/s.exec(home)?.[0] ?? "";
    expect(text(card)).toMatch(/Now Access key ending V2KD still works/);
    expect(needsText(s)).not.toContain("Access key ending V2KD still works");
  });

  it("comes after the signature that stops the attack inside AWS", async () => {
    const s = await snap("attack", 30);
    const home = liveSections({ page: "now", snapshot: s, board: null, boardNotice: "", now: new Date(s.at) });
    const card = /<article class="band".*?<\/article>/s.exec(home)?.[0] ?? "";
    const sign = card.indexOf(">Review and sign</a>");
    expect(sign).toBeGreaterThan(0);
    const rotation = card.indexOf("Rotate it in your CI secret store");
    expect(rotation).toBeGreaterThan(sign);
  });

  it("on a case not under attack that asks for nothing sooner, is asked today", async () => {
    const s = await snap("attack", 0);
    (s.cases[0] as Case).status = "suspected";
    s.needs_you = [];
    expect(needsShown(s).find((n) => n.id.startsWith("n/exposed-"))?.urgency).toBe("today");
  });
});

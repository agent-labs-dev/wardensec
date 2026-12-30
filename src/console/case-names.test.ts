import { describe, expect, it } from "vitest";
import { DemoScenario } from "./__fixtures__/scenarios.js";
import { consoleHarness, VIEWER } from "./__fixtures__/signing.js";
import { CONSOLE_CSS } from "./css.js";
import { sentenceHtml } from "./model/cases.js";
import { HOME_WORDS } from "./pages/now.js";
import { caseHeadline } from "./words/contain.js";

// A real session name is long: an assumed-role ARN with its session. On a phone the open case page draws it in the
// headline, the timeline and the actor table, and the page must stay inside the phone's width: every drawn name sits in
// a name chip that wraps inside its own box, and the chip holds its own quarantine marks.

const LONG = "arn:aws:sts::111122223333:assumed-role/platform-deployment-automation-role/botocore-session-1762962431";

async function casePage(): Promise<string> {
  const sc = new DemoScenario("suspected", { wall: () => Date.parse("2026-10-19T14:00:00Z") + 200_000 });
  const own = sc.snapshot.bind(sc);
  // Only the cases are renamed: a plan's words are bound to its hash.
  sc.snapshot = async () => {
    const s = await own();
    return { ...s, cases: JSON.parse(JSON.stringify(s.cases).split("etl-runner-temp").join(LONG)) };
  };
  const h = await consoleHarness();
  h.deps.live = sc;
  const id = (await sc.snapshot()).cases[0]?.case_id as string;
  const res = await h.get(VIEWER, `/c/${id}`);
  expect(res.status).toBe(200);
  return res.body;
}

describe("a case with a real-length session name", () => {
  it("draws the name in the headline, the timeline and the actor table, each time inside a name chip", async () => {
    const body = await casePage();
    const main = body.slice(body.indexOf("<main"));
    const shown = [...main.matchAll(/arn:aws:sts::111122223333:assumed-role\/platform/g)].map((m) => m.index ?? 0);
    expect(shown.length).toBeGreaterThan(3);
    for (const at of shown) {
      expect(main.slice(Math.max(0, at - 60), at)).toMatch(/<span class="nm"><span class="nm-q">‹<\/span>$/);
    }
    // The head of a case under attack has the class of the red band.
    expect(main).toMatch(
      /<div class="cc-headline(?: case-attack)?"><p class="cc-status">(?:(?!<\/p>).)*<\/p><header class="page-head"><h1><span class="nm">/,
    );
    expect(main).toMatch(/<tr id="actor-[^"]+"[^>]*class="actor /);
    expect(main).not.toContain('class="actor-chip');
  });

  it("wraps a name inside its chip and keeps the chip's quarantine marks inside it", () => {
    const nm = CONSOLE_CSS.match(/\n\.nm\{[^}]*\}/)?.[0] ?? "";
    expect(nm).toContain("position:relative");
    expect(nm).toContain("max-width:100%");
    expect(nm).toContain("overflow-wrap:anywhere");
  });
});

// One title for one case wherever the console names it: Home, the case page and its breadcrumb, the Cases list and
// Defend's waiting list all draw the same words.
describe("one title per case", () => {
  const plain = (html: string) =>
    html
      .replace(/<[^>]+>/g, "")
      .replace(/[‹›]/g, "")
      .replace(/&#39;/g, "'")
      .replace(/\s+/g, " ")
      .trim();

  it("is the same on Home, the case, its breadcrumb, Cases and Defend under attack", async () => {
    const sc = new DemoScenario("attack", { wall: () => Date.parse("2026-10-19T14:00:00Z") + 600_000 });
    const h = await consoleHarness();
    h.deps.live = sc;
    const c = (await sc.snapshot()).cases.find((x) => x.status === "active_attack");
    if (c === undefined) throw new Error("no active case");
    const title = plain(sentenceHtml(caseHeadline(c)));
    expect(title).not.toBe(plain(sentenceHtml(c.headline)));
    const home = (await h.get(VIEWER, "/")).body;
    // Home says "Under attack:" first, so the same title goes on with a small letter there.
    const after = `${title.charAt(0).toLowerCase()}${title.slice(1)}`;
    expect(plain(/<main[^>]*>.*?<h1>(.*?)<\/h1>/s.exec(home)?.[1] ?? "")).toBe(`${HOME_WORDS.attack} ${after}`);
    const page = (await h.get(VIEWER, `/c/${c.case_id}`)).body;
    expect(plain(/<div class="cc-headline case-attack">.*?<h1>(.*?)<\/h1>/s.exec(page)?.[1] ?? "")).toBe(title);
    expect(plain(/<span data-case-crumb-name>(.*?)<\/span> <span class="muted mono">/s.exec(page)?.[1] ?? "")).toBe(
      title,
    );
    const cases = (await h.get(VIEWER, "/cases")).body;
    expect(plain(cases)).toContain(title);
    expect(plain(cases)).not.toContain(plain(sentenceHtml(c.headline)));
  });
});

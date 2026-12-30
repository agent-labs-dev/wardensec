import { describe, expect, it } from "vitest";
import { PW, type PwBrowser } from "../../console/__fixtures__/playwright.js";
import { CONSOLE_CSS } from "../../console/css.js";
import { CONSOLE, type EstateOptions, estate, OPERATOR } from "../__fixtures__/estate.js";
import { runChecklist } from "../checks/index.js";
import { readEstate } from "../estate.js";
import { renderChecklist } from "./checklist.js";
import { DARK, LIGHT, messagePage, pageHeaders } from "./layout.js";

const NONCE = "bm9uY2Vub25jZW5vbmNlMTIzNA==";

async function checklist(opts: EstateOptions = {}): Promise<string> {
  const mode = { onlyFinish: false, openDays: 3 };
  const e = estate(opts);
  const results = await runChecklist(e.deps, e.ctx, mode);
  const found = await readEstate(e.ctx, e.deps.settings);
  return renderChecklist({ settings: e.deps.settings, viewerEmail: OPERATOR, results, estate: found, ...mode }, NONCE)
    .html;
}

function luminance(hex: string): number {
  const [r = 0, g = 0, b = 0] = [1, 3, 5].map((at) => {
    const c = Number.parseInt(hex.slice(at, at + 2), 16) / 255;
    return c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
function contrast(a: string, b: string): number {
  const [hi = 0, lo = 0] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

describe("the setup page's shell", () => {
  it("wears the console's own colours", () => {
    const token = (name: string) => new RegExp(`--wd-${name}:(#[0-9A-Fa-f]{6})`).exec(CONSOLE_CSS)?.[1];
    expect(DARK).toEqual({
      bg: token("bg"),
      card: token("surface"),
      raised: token("raised"),
      line: token("line"),
      edge: token("line-strong"),
      ink: token("text"),
      muted: token("text-muted"),
      caution: token("caution"),
    });
  });

  it("keeps every text colour readable on every ground, dark and light", () => {
    for (const set of [DARK, LIGHT]) {
      for (const ground of [set.bg, set.card, set.raised]) {
        for (const text of [set.ink, set.muted, set.caution]) {
          expect(contrast(text, ground), `${text} on ${ground}`).toBeGreaterThanOrEqual(4.5);
        }
      }
    }
  });

  it("carries the mark and the name on every page", async () => {
    for (const html of [
      await checklist(),
      messagePage({ nonce: NONCE, heading: "Set up Warden", sentence: "Gone." }),
    ]) {
      expect(html).toMatch(/<div class="top">.*<svg[^>]*>.*<\/svg>.*Warden/s);
    }
  });
});

// The defect this holds shut: a value cell that took the grid's auto column and rendered a few pixels wide, one letter
// to a line. Every fold is opened first, because that is where the longest values are.
describe.skipIf(PW === null && process.env.WD_BROWSER_REQUIRED !== "1")(
  "the setup page as a browser lays it out",
  () => {
    it.each([
      [1280, 800, 200],
      [390, 844, 200],
    ])("gives every value a readable column at %ipx", async (width, height, floor) => {
      if (PW === null) throw new Error("Playwright is required");
      const html = await checklist();
      const browser: PwBrowser = await PW.chromium.launch();
      try {
        const context = await browser.newContext({ viewport: { width, height } });
        const page = await context.newPage();
        await page.route("**/*", (route) => route.fulfill({ status: 200, headers: pageHeaders(NONCE), body: html }));
        await page.goto(`https://${CONSOLE}/install`, { waitUntil: "load" });
        await page.evaluate("document.querySelectorAll('details').forEach((d) => { d.open = true; })");
        const cells = await page.evaluate<{ text: string; width: number; cost: boolean }[]>(
          `Array.from(document.querySelectorAll(".estate dd"), (dd) => ({
          text: dd.textContent.slice(0, 60),
          width: dd.getBoundingClientRect().width,
          cost: dd.closest("dl").classList.contains("cost"),
        }))`,
        );
        expect(cells.length).toBeGreaterThan(8);
        // A price is a few characters in a column of its own; every other value is a sentence.
        const narrow = cells.filter((cell) => cell.width < (cell.cost ? 60 : floor));
        expect(narrow).toEqual([]);
        expect(await page.evaluate("document.documentElement.scrollWidth - window.innerWidth")).toBeLessThanOrEqual(0);
      } finally {
        await browser.close();
      }
    });
  },
);

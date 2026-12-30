import { createRequire } from "node:module";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { localConsole } from "../../../tools/console-local.js";
import { PLAN_READY_S } from "../__fixtures__/scenarios.js";
import { NOW } from "../__fixtures__/signing.js";
import { CONSOLE_CSS_PATH, CONSOLE_STYLESHEET } from "../html.js";
import {
  DEMO_BANNER_COMPACT_MAX_PX,
  DEMO_BANNER_CSS,
  DEMO_BANNER_WORDS,
  DEMO_PREVIEW_WORDS,
  decoratePage,
  visibleText,
} from "./banner.js";
import { demoRuntimeJs } from "./runtime.js";
import { demoTourJs } from "./tour.js";

// The demo banner in a real browser: at every width a visitor can reach (a phone, a tablet, a desktop window zoomed
// to 200%, a wide screen), every control of the bar is inside the screen and reachable from the keyboard, either in
// the row itself or under the Demo menu.

describe("the demo banner's compact menu breakpoint", () => {
  it("says once that the page is recorded, in one line that opens to the rest, with no strip under the bar", () => {
    const page = decoratePage('<html lang="en"><head></head><body><main>Findings</main></body></html>', "/findings");
    expect(page.match(/class="demo-preview"/g)).toHaveLength(1);
    expect(page).toMatch(
      /<main><details class="demo-preview" data-demo-preview><summary>Recorded example\. [^<]+<\/summary>/,
    );
    expect(visibleText(page)).toContain(DEMO_PREVIEW_WORDS);
    // What the strip said is the bar's own line on a wide screen and the open Demo menu's first line on a narrow one.
    expect(page.split(DEMO_BANNER_WORDS.safety)).toHaveLength(3);
  });

  it("folds the links under the Demo menu up to the width the full row needs, and never cuts a link's own width", () => {
    const compact = new RegExp(`@media \\(max-width:${DEMO_BANNER_COMPACT_MAX_PX}px\\)\\{`);
    expect(DEMO_BANNER_CSS).toMatch(compact);
    // A 1,440 px window zoomed to 200% is 720 CSS px wide: the full row does not fit there.
    expect(DEMO_BANNER_COMPACT_MAX_PX).toBeGreaterThanOrEqual(720);
    expect(DEMO_BANNER_CSS).toMatch(/\.demo-banner \.demo-links\{[^}]*flex-shrink:0/);
  });
});

interface PwPage {
  keyboard: { press(key: string): Promise<void> };
  goto(url: string, o: { waitUntil: "load" }): Promise<unknown>;
  evaluate<T>(script: string): Promise<T>;
  waitForFunction(fn: string): Promise<unknown>;
  route(
    url: string,
    h: (r: {
      request(): { url(): string };
      fulfill(o: { status: number; headers: Record<string, string>; body: string }): Promise<void>;
    }) => Promise<void>,
  ): Promise<void>;
}
interface PwBrowser {
  newContext(o: { viewport: { width: number; height: number }; deviceScaleFactor?: number }): Promise<{
    newPage(): Promise<PwPage>;
    close(): Promise<void>;
  }>;
  close(): Promise<void>;
}
interface PwModule {
  chromium: { launch(o?: { args?: string[] }): Promise<PwBrowser> };
}

function loadPlaywright(): PwModule | null {
  const require = createRequire(import.meta.url);
  try {
    return require("playwright-core") as PwModule;
  } catch {
    // try the next place
  }
  try {
    return require("playwright") as PwModule;
  } catch {
    // try the next place
  }
  try {
    return require("/opt/node-tools/node_modules/playwright") as PwModule;
  } catch {
    return null;
  }
}

const PW = loadPlaywright();

interface Box {
  left: number;
  right: number;
  width: number;
}
interface BarRead {
  height: number;
  info: Box & { oneLine: boolean };
  clocks: number;
  innerWidth: number;
  rootScroll: number;
  barScroll: number;
  barClient: number;
  compact: boolean;
  menu: Box;
  linksScroll: number;
  linksClient: number;
  controls: { name: string; box: Box }[];
}

// Every control of the bar, read where it is drawn.
const READ_BAR = `(() => {
  const box = (el) => { const r = el.getBoundingClientRect(); return { left: r.left, right: r.right, width: r.width }; };
  const bar = document.querySelector('.demo-banner');
  const links = bar.querySelector('.demo-links');
  const menu = bar.querySelector('.demo-menu');
  const compact = getComputedStyle(menu).display !== 'none';
  const info = bar.querySelector('.demo-info');
  // What the demo covers is said in the bar when it is wide and in the Demo menu when it is not.
  const elsewhere = compact ? '.demo-scope' : '.demo-scope-menu';
  const controls = [...bar.querySelectorAll('a, button')]
    .filter((el) => !el.classList.contains('demo-menu') && !el.closest(elsewhere))
    .map((el) => ({ name: (el.textContent || '').trim(), box: box(el) }));
  return {
    height: bar.getBoundingClientRect().height,
    info: { ...box(info), oneLine: info.getBoundingClientRect().height < 24 },
    clocks: [...document.querySelectorAll('.demo-banner .demo-clock, .pagehead .livehead .clock')]
      .filter((el) => el.getBoundingClientRect().width > 0).length,
    innerWidth: window.innerWidth,
    rootScroll: document.documentElement.scrollWidth,
    barScroll: bar.scrollWidth,
    barClient: bar.clientWidth,
    compact,
    menu: box(menu),
    linksScroll: links.scrollWidth,
    linksClient: links.clientWidth,
    controls,
  };
})()`;

describe.skipIf(PW === null)("the demo banner in Chromium at every width", () => {
  let browser: PwBrowser;
  let homeHtml: string;

  beforeAll(async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
      wall: () => NOW.getTime() + PLAN_READY_S * 1000,
      board: { total: 120, critical: 10 },
    });
    const r = await c.serve({ method: "GET", url: "/", headers: { cookie: "wardensec_local_as=alice" }, body: "" });
    const page = typeof r.body === "string" ? r.body : Buffer.from(r.body).toString("utf8");
    homeHtml = decoratePage(page, "/").replace(/<script nonce="[^"]*">[\s\S]*?<\/script>/g, "");
    browser = await (PW as PwModule).chromium.launch({ args: ["--no-sandbox"] });
  }, 60_000);

  afterAll(async () => {
    await browser?.close();
  });

  const manifestJs = `window.WD_DEMO = ${JSON.stringify({
    v: "t1",
    epoch: NOW.getTime(),
    entry_s: PLAN_READY_S,
    plans: { P1: PLAN_READY_S },
    warrants: {},
    tour: { case: "/cases", case_from_s: -46, cost: "/install" },
    tracks: { main: { from: -85, end: 300, keys: [-85], frames: [[]] } },
    live: {},
    fixed: {},
    pages: [],
    chat: { main: { keys: [-85], frames: [{}] } },
  })};`;

  // The website's wrapper adds a link of its own to the bar's links; the bar must hold it too.
  const WRAPPER_LINK = `document.querySelector('.demo-links .demo-cta').insertAdjacentHTML('beforebegin', '<a href="/early">Get early access</a> · ')`;

  const open = async (width: number, height: number, dpr: number, wrapper: boolean) => {
    const ctx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: dpr });
    const p = await ctx.newPage();
    await p.route("http://demo.test/**", async (route) => {
      const u = new URL(route.request().url());
      const js = (body: string) =>
        route.fulfill({ status: 200, headers: { "content-type": "application/javascript" }, body });
      if (u.pathname === CONSOLE_CSS_PATH) {
        await route.fulfill({ status: 200, headers: { "content-type": "text/css" }, body: CONSOLE_STYLESHEET });
      } else if (u.pathname === "/_demo/manifest.js") await js(manifestJs);
      else if (u.pathname === "/_demo/runtime.js") await js(demoRuntimeJs("llm.enabled"));
      else if (u.pathname === "/_demo/tour.js") await js(demoTourJs());
      else
        await route.fulfill({ status: 200, headers: { "content-type": "text/html; charset=utf-8" }, body: homeHtml });
    });
    await p.goto("http://demo.test/", { waitUntil: "load" });
    await p.waitForFunction("!!document.querySelector('.demo-banner [data-demo-slot] button')");
    if (wrapper) await p.evaluate(WRAPPER_LINK);
    return { ctx, p };
  };

  // The control the keyboard has reached after pressing Tab until it lands on a control named `name`.
  const tabTo = async (p: PwPage, name: string): Promise<string> => {
    await p.evaluate("document.activeElement && document.activeElement.blur && document.activeElement.blur()");
    for (let i = 0; i < 20; i++) {
      await p.keyboard.press("Tab");
      const at = await p.evaluate<string>(
        "(document.activeElement && document.activeElement.textContent || '').trim()",
      );
      if (at === name) return at;
    }
    return "";
  };

  const WIDTHS: { width: number; height: number; dpr: number; why: string }[] = [
    { width: 390, height: 844, dpr: 3, why: "a phone" },
    { width: 600, height: 800, dpr: 1, why: "a small tablet" },
    { width: 720, height: 406, dpr: 2, why: "a 1,440 px window zoomed to 200%" },
    { width: 823, height: 465, dpr: 1.75, why: "a 1,440 px window zoomed to 175%" },
    { width: 900, height: 700, dpr: 1, why: "the full row's narrowest miss" },
    { width: DEMO_BANNER_COMPACT_MAX_PX, height: 700, dpr: 1, why: "the last compact width" },
    { width: DEMO_BANNER_COMPACT_MAX_PX + 1, height: 542, dpr: 1.5, why: "a 1,440 px window zoomed to 150%" },
    { width: 1024, height: 768, dpr: 1, why: "a tablet held wide" },
    { width: 1100, height: 800, dpr: 1, why: "the label's two-line width" },
    { width: 1101, height: 800, dpr: 1, why: "the label's one-line width" },
    { width: 1440, height: 900, dpr: 1, why: "a desktop" },
  ];

  // The width of the console's phone layout (css.ts): each target of the bar is a thumb high up to there.
  it.each([
    [320, 640],
    [360, 640],
    [390, 844],
    [641, 900],
    [700, 900],
    [720, 900],
  ])(
    "makes the scope link, Tour and the menu 44 px high at %i px, in a bar no taller than its words need",
    async (width, height) => {
      const { ctx, p } = await open(width, height, 1, false);
      try {
        // A narrow bar says what the demo covers in its menu, so the scope link stands there.
        await p.evaluate("document.querySelector('.demo-menu').click()");
        const read = await p.evaluate<{
          bar: number;
          words: number;
          targets: { name: string; height: number; hit: number }[];
        }>(`(() => {
        const bar = document.querySelector('.demo-banner');
        const targets = ['.demo-scope-menu a', '.demo-tour-dock', '.demo-menu'].map((name) => {
          const el = bar.querySelector(name);
          const r = el.getBoundingClientRect();
          // What a tap in its middle column reaches, row by row.
          let hit = 0;
          for (let y = Math.max(0, r.top) + 0.5; y < r.bottom; y += 1) {
            if (document.elementFromPoint(r.left + r.width / 2, y) === el) hit += 1;
          }
          return { name, height: r.height, hit };
        });
        return { bar: bar.getBoundingClientRect().height, words: bar.querySelector('.demo-info').getBoundingClientRect().height, targets };
      })()`);
        for (const t of read.targets) {
          expect(t.height, t.name).toBeGreaterThanOrEqual(44);
          expect(t.hit, t.name).toBeGreaterThanOrEqual(43);
        }
        expect(read.bar).toBeLessThanOrEqual(Math.max(44, read.words) + 1);
      } finally {
        await ctx.close();
      }
    },
  );

  it("keeps Replay, the call to action and every link inside the screen and reachable by Tab, at every width, with and without the website's own link", async () => {
    const cta = DEMO_BANNER_WORDS.cta;
    const replay = DEMO_BANNER_WORDS.replay;
    for (const vp of WIDTHS) {
      for (const wrapper of [false, true]) {
        const label = `${vp.width}px (${vp.why})${wrapper ? " with the website's link" : ""}`;
        const { ctx, p } = await open(vp.width, vp.height, vp.dpr, wrapper);
        try {
          const before = await p.evaluate<BarRead>(READ_BAR);
          // Nothing of the bar runs past the screen, whatever the page's own overflow rule would hide.
          expect(before.info.right, label).toBeLessThanOrEqual(before.innerWidth);
          // The time in the recording is drawn once at most, never again in the page's own header.
          expect(before.clocks, label).toBeLessThanOrEqual(1);
          expect(before.rootScroll, label).toBeLessThanOrEqual(before.innerWidth);
          expect(before.barScroll, label).toBeLessThanOrEqual(before.barClient);
          expect(before.compact, label).toBe(vp.width <= DEMO_BANNER_COMPACT_MAX_PX);
          if (before.compact) {
            // One row that a phone gives up 44px to, with its label on one line.
            expect(before.height, label).toBeGreaterThanOrEqual(40);
            expect(before.height, label).toBeLessThanOrEqual(44);
            expect(before.info.oneLine, label).toBe(true);
            expect(before.menu.width, label).toBeGreaterThan(0);
            expect(before.menu.left, label).toBeGreaterThanOrEqual(0);
            expect(before.menu.right, label).toBeLessThanOrEqual(before.innerWidth);
            // The Demo menu opens from the keyboard and holds every link, Replay and the call to action included.
            expect(await tabTo(p, DEMO_BANNER_WORDS.menu), label).toBe(DEMO_BANNER_WORDS.menu);
            await p.keyboard.press("Enter");
          }
          const shown = await p.evaluate<BarRead>(READ_BAR);
          expect(shown.linksScroll, label).toBeLessThanOrEqual(shown.linksClient + 1);
          const names = shown.controls.map((c) => c.name);
          expect(names, label).toEqual(
            expect.arrayContaining([replay, cta, DEMO_BANNER_WORDS.site, DEMO_BANNER_WORDS.scope]),
          );
          for (const c of shown.controls) {
            expect(c.box.width, `${label}: ${c.name}`).toBeGreaterThan(0);
            expect(c.box.left, `${label}: ${c.name}`).toBeGreaterThanOrEqual(0);
            expect(c.box.right, `${label}: ${c.name}`).toBeLessThanOrEqual(shown.innerWidth);
          }
          // In the order the bar draws them: the call to action, then Replay.
          expect(await tabTo(p, cta), label).toBe(cta);
          expect(await tabTo(p, replay), label).toBe(replay);
        } finally {
          await ctx.close();
        }
      }
    }
  }, 240_000);
});

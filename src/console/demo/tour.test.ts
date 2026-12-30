// biome-ignore lint/style/noRestrictedImports: test only. Runs the demo tour script in an isolated VM context.
import { runInNewContext } from "node:vm";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { localConsole } from "../../../tools/console-local.js";
import { PW, type PwBrowser, type PwModule, type PwPage } from "../__fixtures__/playwright.js";
import { PLAN_READY_S } from "../__fixtures__/scenarios.js";
import { NOW } from "../__fixtures__/signing.js";
import { CONSOLE_CSS_PATH, CONSOLE_STYLESHEET } from "../html.js";
import { decoratePage } from "./banner.js";
import { demoRuntimeJs } from "./runtime.js";
import { DEMO_TOUR_KEY, demoTourJs, TOUR_STOPS } from "./tour.js";

interface Rect {
  top: number;
  left: number;
  width: number;
  height: number;
  bottom: number;
  right: number;
}

const makeRect = (top: number, height: number, width = 360, left = 0): Rect => ({
  top,
  left,
  width,
  height,
  bottom: top + height,
  right: left + width,
});

class MockEl {
  attrs = new Map<string, string>();
  classes = new Set<string>();
  classList = {
    add: (c: string) => this.classes.add(c),
    remove: (c: string) => this.classes.delete(c),
    toggle: (c: string, force?: boolean) => {
      const on = force === undefined ? !this.classes.has(c) : force;
      if (on) this.classes.add(c);
      else this.classes.delete(c);
      return on;
    },
    contains: (c: string) => this.classes.has(c),
  };
  children: MockEl[] = [];
  parentElement: MockEl | null = null;
  parentNode: MockEl | null = null;
  nodeType = 1;
  isConnected = true;
  hidden = false;
  disabled = false;
  open = false;
  textContent = "";
  className = "";
  id = "";
  href = "";
  type = "";
  listeners = new Map<string, ((e: Record<string, unknown>) => void)[]>();
  styleProps = new Map<string, string>();
  style = {
    setProperty: (k: string, v: string) => this.styleProps.set(k, v),
    getPropertyValue: (k: string) => this.styleProps.get(k) ?? "",
  };
  rect: () => Rect;
  computed: { display: string; visibility: string; position: string };

  constructor(
    readonly tagName: string,
    opts: { rect?: () => Rect; display?: string; visibility?: string; position?: string } = {},
  ) {
    this.rect = opts.rect ?? (() => makeRect(0, 40));
    this.computed = {
      display: opts.display ?? "block",
      visibility: opts.visibility ?? "visible",
      position: opts.position ?? "static",
    };
  }
  getAttribute(n: string) {
    return this.attrs.get(n) ?? null;
  }
  setAttribute(n: string, v: string) {
    this.attrs.set(n, v);
  }
  removeAttribute(n: string) {
    this.attrs.delete(n);
  }
  appendChild(c: MockEl) {
    c.parentNode = this;
    c.parentElement = this;
    this.children.push(c);
    return c;
  }
  insertBefore(c: MockEl, ref: MockEl | null) {
    c.parentNode = this;
    c.parentElement = this;
    const i = ref === null ? -1 : this.children.indexOf(ref);
    if (i < 0) this.children.push(c);
    else this.children.splice(i, 0, c);
    return c;
  }
  removeChild(c: MockEl) {
    this.children = this.children.filter((x) => x !== c);
    c.parentNode = null;
    c.parentElement = null;
  }
  addEventListener(ev: string, fn: (e: Record<string, unknown>) => void) {
    this.listeners.set(ev, [...(this.listeners.get(ev) ?? []), fn]);
  }
  click() {
    for (const fn of this.listeners.get("click") ?? []) fn({ target: this, preventDefault: () => undefined });
  }
  focus() {
    // noop in mock realm
  }
  querySelector() {
    return null;
  }
  getBoundingClientRect() {
    return this.rect();
  }
}

interface TourHarness {
  elements: MockEl[];
  tick: () => void;
  scrolls: number[];
  getScrollY: () => number;
  showBtn: MockEl;
  panel: MockEl;
  setPanelHeight: (h: number) => void;
  setListHeight: (h: number) => void;
  triggerResize: () => void;
  /** Moves the page's clock on and runs every timer that falls due (only with `timers`). */
  advance: (ms: number) => void;
}

function runTourInMockDom(opts: {
  width: number;
  height: number;
  wrapVisible: boolean;
  listVisible: boolean;
  caseStatus?: MockEl;
  wrapTop?: number;
  listTop?: number;
  listHeight?: number;
  panelHeight?: number;
  /** Runs the page's timers on a clock the test moves; without it a timer never fires. */
  timers?: boolean;
}): TourHarness {
  const caseUrl = `/c/${"a".repeat(64)}`;
  let scrollY = 0;
  let panelHeight = opts.panelHeight ?? 119;
  let listHeight = opts.listHeight ?? 900;
  let clock = 1_000_000;
  const due: { at: number; fn: () => void }[] = [];
  class PageDate extends Date {
    static override now() {
      return clock;
    }
  }
  const scrolls: number[] = [];

  const root = new MockEl("HTML");
  root.style.setProperty("--banner-h", opts.width < 600 ? "40px" : "33px");
  const body = new MockEl("BODY");
  const banner = new MockEl("DIV", {
    rect: () => makeRect(0, opts.width < 600 ? 40 : 33, opts.width),
    position: "sticky",
  });
  const lineage = new MockEl("SECTION", {
    rect: () =>
      makeRect((opts.wrapVisible ? (opts.wrapTop ?? 1020) : (opts.listTop ?? 3200)) - scrollY, 1200, opts.width),
  });
  const wrap = new MockEl("DIV", {
    display: opts.wrapVisible ? "block" : "none",
    rect: () =>
      opts.wrapVisible
        ? makeRect((opts.wrapTop ?? 1100) - scrollY, 393, Math.min(1000, opts.width))
        : makeRect(0, 0, 0),
  });
  const list = new MockEl("OL", {
    display: opts.listVisible ? "block" : "none",
    rect: () =>
      opts.listVisible ? makeRect((opts.listTop ?? 3266) - scrollY, listHeight, opts.width - 32) : makeRect(0, 0, 0),
  });
  lineage.appendChild(wrap);
  lineage.appendChild(list);

  const selectors: Record<string, MockEl[]> = {
    ".cc-headline .cc-status": opts.caseStatus ? [opts.caseStatus] : [],
    ".demo-banner": [banner],
    "#lineage": [lineage],
    "#lineage .lineage-wrap": [wrap],
    "#lineage ol.lineage-list": [list],
    "#lineage .lineage-list": [list],
  };

  const created: MockEl[] = [];
  const observers: (() => void)[] = [];
  class MockResizeObserver {
    constructor(cb: () => void) {
      observers.push(cb);
    }
    observe() {
      // recorded
    }
    disconnect() {
      // noop
    }
  }

  let tick: () => void = () => undefined;
  const stop = opts.caseStatus ? 5 : 1;
  const store = new Map<string, string>([[DEMO_TOUR_KEY, JSON.stringify({ open: true, stop, pending: null })]]);
  const win: Record<string, unknown> = {
    innerHeight: opts.height,
    get scrollY() {
      return scrollY;
    },
    scrollTo: (a: number | { top: number }, b?: number) => {
      scrollY = typeof a === "number" ? (b ?? a) : a.top;
      scrolls.push(scrollY);
    },
    matchMedia: (q: string) => ({
      matches:
        q.includes("prefers-reduced-motion") ||
        (q.includes("max-width: 599px") && opts.width <= 599) ||
        (q.includes("min-width: 1832px") && opts.width >= 1832),
    }),
    addEventListener: () => undefined,
    WD_DEMO: {
      tour: { case: caseUrl, case_from_s: -46, cost: "/install" },
      plans: { P1: 15 },
      tracks: { main: { from: -85, end: 300, keys: [-85], frames: [[]] }, "p:P1": { from: 15, result_s: 49 } },
    },
    WD_DEMO_RUNTIME: { where: () => (opts.caseStatus ? { track: "p:P1", t: 49 } : { track: "main", t: 15 }) },
  };
  const doc = {
    documentElement: root,
    body,
    createElement: (tag: string) => {
      const el = new MockEl(tag.toUpperCase(), {
        rect: () =>
          tag === "aside" ? makeRect(opts.height - panelHeight, panelHeight, opts.width) : makeRect(0, 36, 100),
      });
      created.push(el);
      return el;
    },
    querySelector: (sel: string) => {
      if (sel === ".demo-tour") return created.find((e) => e.className === "demo-tour") ?? null;
      return (selectors[sel] ?? [])[0] ?? null;
    },
    querySelectorAll: (sel: string) => sel.split(/\s*,\s*/).flatMap((s) => selectors[s] ?? []),
    addEventListener: () => undefined,
  };

  runInNewContext(demoTourJs(), {
    window: win,
    document: doc,
    location: { pathname: caseUrl, href: `http://demo.test${caseUrl}`, hash: "" },
    sessionStorage: {
      getItem: (k: string) => store.get(k) ?? null,
      setItem: (k: string, v: string) => store.set(k, v),
    },
    getComputedStyle: (el: MockEl) => ({
      ...el.computed,
      getPropertyValue: (k: string) => el.style.getPropertyValue(k),
    }),
    ResizeObserver: MockResizeObserver,
    MutationObserver: class {
      observe() {
        // noop
      }
      disconnect() {
        // noop
      }
    },
    setTimeout: opts.timers
      ? (fn: () => void, ms?: number) => {
          due.push({ at: clock + (ms ?? 0), fn });
          return due.length;
        }
      : () => 0,
    setInterval: (fn: () => void) => {
      tick = fn;
      return 1;
    },
    clearInterval: () => undefined,
    Date: opts.timers ? PageDate : Date,
    Math,
    JSON,
    Object,
    Array,
    Number,
    String,
    parseFloat,
  });

  const panel = created.find((e) => e.className === "demo-tour");
  const showBtn = created.find((e) => e.tagName === "BUTTON" && e.textContent === "Show me");
  if (!panel || !showBtn) throw new Error("expected tour panel and Show me button");
  return {
    elements: created,
    tick,
    scrolls,
    getScrollY: () => scrollY,
    showBtn,
    panel,
    setPanelHeight: (h: number) => {
      panelHeight = h;
    },
    setListHeight: (h: number) => {
      listHeight = h;
    },
    advance: (ms: number) => {
      const end = clock + ms;
      for (;;) {
        due.sort((a, b) => a.at - b.at);
        const next = due[0];
        if (next === undefined || next.at > end) break;
        due.shift();
        clock = next.at;
        next.fn();
      }
      clock = end;
    },
    triggerResize: () => {
      for (const cb of observers) cb();
    },
  };
}

it("holds the containment claim and Next until the case header confirms it", () => {
  const caseStatus = new MockEl("P");
  caseStatus.textContent = "Attack in progress · 6 of 7 contained";
  const h = runTourInMockDom({ width: 1024, height: 768, wrapVisible: true, listVisible: false, caseStatus });
  const next = h.elements.find((el) => el.getAttribute("data-tour-next") !== null);
  const line = h.elements.find((el) => el.className === "demo-tour-wait");
  const title = h.elements.find((el) => el.tagName === "H3");
  for (const status of [caseStatus.textContent, "", "Blinded · Updated just now"]) {
    caseStatus.textContent = status;
    h.tick();
    expect(next?.disabled).toBe(true);
    expect(title?.textContent).not.toContain("Contained");
    expect(line?.textContent).not.toContain("Contained in");
  }
  caseStatus.textContent = "Contained · Updated just now";
  h.tick();
  expect(next?.disabled).toBe(false);
  expect(line?.textContent).toBe("Contained in 34 s after your signature.");
});

describe("demo tour Stop 2 target resolution and clearance (M2)", () => {
  it("selects the visible mobile lineage list on 390x844 instead of the hidden SVG wrapper, clearing Review and sign", () => {
    const h = runTourInMockDom({ width: 390, height: 844, wrapVisible: false, listVisible: true, listTop: 3266 });
    h.showBtn.click();
    // Must scroll to the visible mobile list (~y=3266 - clearTop), NOT stay at scrollY=0.
    expect(h.getScrollY()).toBeGreaterThan(3000);
    // Review and sign sits at doc y=830..874; after scrolling, it is scrolled off the top and never under the tour bar.
    const reviewBottomInViewport = 874 - h.getScrollY();
    const tourTopInViewport = 844 - 119;
    expect(reviewBottomInViewport).toBeLessThan(tourTopInViewport);
    expect(reviewBottomInViewport).toBeLessThan(0);
  });

  it("still targets the visible SVG diagram on 1440x900 when the mobile list is hidden", () => {
    const h = runTourInMockDom({ width: 1440, height: 900, wrapVisible: true, listVisible: false, wrapTop: 1100 });
    h.showBtn.click();
    // Diagram height 393 fits inside available height; centered between header and foot bar.
    const y = h.getScrollY();
    expect(y).toBeGreaterThan(600);
    expect(y).toBeLessThan(1100);
    const wrapTopInViewport = 1100 - y;
    const wrapBottomInViewport = wrapTopInViewport + 393;
    expect(wrapTopInViewport).toBeGreaterThanOrEqual(45);
    expect(wrapBottomInViewport).toBeLessThanOrEqual(900 - 119);
  });

  it("remeasures clearance when the tour bar height changes after placing a stop", () => {
    const h = runTourInMockDom({
      width: 1440,
      height: 900,
      wrapVisible: true,
      listVisible: false,
      wrapTop: 1100,
      panelHeight: 80,
    });
    h.showBtn.click();
    const before = h.getScrollY();
    h.setPanelHeight(180);
    h.triggerResize();
    const after = h.getScrollY();
    expect(after).toBeGreaterThan(before);
  });

  it("checks the phone list again once the scroll settles and places it again when it has grown past the rail", () => {
    // 390x844: the banner takes 40 px, the rail 119 px; the band between them, less 12 px of air each side, is 661 px.
    const h = runTourInMockDom({
      width: 390,
      height: 844,
      wrapVisible: false,
      listVisible: true,
      listTop: 3266,
      listHeight: 250,
      timers: true,
    });
    h.showBtn.click();
    const first = h.getScrollY();
    // The recording draws the rest of the list while the page scrolls; no resize reaches the rail.
    h.setListHeight(600);
    expect(3266 - first + 600).toBeGreaterThan(844 - 119);
    h.advance(200);
    const y = h.getScrollY();
    expect(y).toBeGreaterThan(first);
    expect(3266 - y).toBeGreaterThanOrEqual(40 + 12);
    expect(3266 - y + 600).toBeLessThanOrEqual(844 - 119 - 12);
    // Once clear, it stays put: no further scroll while nothing moves.
    const scrolled = h.scrolls.length;
    h.advance(2000);
    expect(h.scrolls.length).toBe(scrolled);
  });

  it("defines a visible mobile fallback selector on Stop 2", () => {
    const spread = TOUR_STOPS.find((s) => s.id === "spread");
    expect(spread?.to).toBe("#lineage .lineage-wrap");
    expect(spread?.toAlt).toEqual(["#lineage ol.lineage-list"]);
  });
});

describe.skipIf(PW === null)("demo tour and body-swap Chromium checks (M2 & M4)", () => {
  let browser: PwBrowser;
  let caseHtml: string;
  let caseUrl: string;
  let homeHtml: string;

  beforeAll(async () => {
    const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
      wall: () => NOW.getTime() + PLAN_READY_S * 1000,
      board: { total: 120, critical: 10 },
    });
    const snap = await c.scenario?.snapshot();
    const k = snap?.cases[0];
    if (!k) throw new Error("expected demo case");
    caseUrl = `/c/${k.case_id}`;
    const getHtml = async (u: string) => {
      const r = await c.serve({ method: "GET", url: u, headers: { cookie: "wardensec_local_as=alice" }, body: "" });
      return typeof r.body === "string" ? r.body : Buffer.from(r.body).toString("utf8");
    };
    caseHtml = decoratePage(await getHtml(caseUrl), caseUrl).replace(/<script nonce="[^"]*">[\s\S]*?<\/script>/g, "");
    homeHtml = decoratePage(await getHtml("/"), "/").replace(/<script nonce="[^"]*">[\s\S]*?<\/script>/g, "");
    browser = await (PW as PwModule).chromium.launch({ args: ["--no-sandbox"] });
  }, 60_000);

  afterAll(async () => {
    await browser?.close();
  });

  const manifestJs = (url: string, swapBodyId?: string) =>
    `window.WD_DEMO = ${JSON.stringify({
      v: "t1",
      epoch: NOW.getTime(),
      entry_s: PLAN_READY_S,
      plans: { P1: PLAN_READY_S },
      warrants: {},
      tour: { case: url, case_from_s: -46, cost: "/install" },
      tracks: {
        main: {
          from: -85,
          end: 300,
          keys: [-85],
          frames: [swapBodyId ? [[200, swapBodyId, null]] : []],
        },
        "p:P1": {
          from: PLAN_READY_S,
          end: 300,
          keys: [PLAN_READY_S],
          frames: [swapBodyId ? [[200, swapBodyId, null]] : []],
          result_s: PLAN_READY_S + 34,
        },
      },
      live: swapBodyId ? { "@page:/": 0 } : {},
      fixed: {},
      pages: [],
      chat: { main: { keys: [-85], frames: [{}] } },
    })};`;

  it("leaves Rules and Under attack clickable beside the open tour at 1024px", async () => {
    const ctx = await browser.newContext({ viewport: { width: 1024, height: 768 } });
    try {
      const p = await ctx.newPage();
      const assets = new Map([
        ["/", homeHtml],
        [CONSOLE_CSS_PATH, CONSOLE_STYLESHEET],
        ["/_demo/manifest.js", manifestJs(caseUrl)],
        ["/_demo/runtime.js", demoRuntimeJs("llm.enabled")],
        ["/_demo/tour.js", demoTourJs()],
      ]);
      await p.route("**/*", async (route) => {
        const path = new URL(route.request().url()).pathname;
        const type = path === "/" ? "text/html" : path === CONSOLE_CSS_PATH ? "text/css" : "application/javascript";
        await route.fulfill({ status: 200, headers: { "content-type": type }, body: assets.get(path) ?? "" });
      });
      await p.goto("http://demo.test/", { waitUntil: "load" });
      await p.waitForFunction("document.querySelector('.demo-tour')?.offsetHeight > 0");
      expect(
        await p.evaluate(`(() => {
        const dock = document.querySelector('.rail-dock');
        const tour = document.querySelector('.demo-tour').getBoundingClientRect();
        return [tour.left >= dock.getBoundingClientRect().right, ...['a[href="/rules"]', '[data-rail-attack]'].map(sel => {
          const a = dock.querySelector(sel);
          const r = a.getBoundingClientRect();
          return a.contains(document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2));
        })];
      })()`),
      ).toEqual([true, true, true]);
      await p.focus("[data-rail-attack]");
      await p.keyboard.press("Escape");
      expect(await p.evaluate("document.querySelector('.demo-tour').hidden")).toBe(true);
    } finally {
      await ctx.close();
    }
  });

  it("M2: Stop 2 on 390x844 scrolls to the visible lineage list without overlapping Review and sign, and targets the SVG on 1440x900", async () => {
    for (const vp of [
      { width: 390, height: 844, phone: true },
      { width: 1440, height: 900, phone: false },
    ]) {
      const ctx = await browser.newContext({
        viewport: { width: vp.width, height: vp.height },
        reducedMotion: "reduce",
      });
      try {
        const p = await ctx.newPage();
        await p.route("http://demo.test/**", async (route) => {
          const u = new URL(route.request().url());
          if (u.pathname === CONSOLE_CSS_PATH) {
            await route.fulfill({ status: 200, headers: { "content-type": "text/css" }, body: CONSOLE_STYLESHEET });
            return;
          }
          if (u.pathname === "/_demo/manifest.js") {
            await route.fulfill({
              status: 200,
              headers: { "content-type": "application/javascript" },
              body: manifestJs(caseUrl),
            });
            return;
          }
          if (u.pathname === "/_demo/runtime.js") {
            await route.fulfill({
              status: 200,
              headers: { "content-type": "application/javascript" },
              body: demoRuntimeJs("llm.enabled"),
            });
            return;
          }
          if (u.pathname === "/_demo/tour.js") {
            await route.fulfill({
              status: 200,
              headers: { "content-type": "application/javascript" },
              body: demoTourJs(),
            });
            return;
          }
          await route.fulfill({ status: 200, headers: { "content-type": "text/html; charset=utf-8" }, body: caseHtml });
        });
        await p.goto(`http://demo.test${caseUrl}`, { waitUntil: "load" });
        await p.waitForFunction("!!document.querySelector('.demo-tour')");
        await p.evaluate(
          `sessionStorage.setItem(${JSON.stringify(DEMO_TOUR_KEY)}, JSON.stringify({ open: true, stop: 1, pending: null }))`,
        );
        await p.goto(`http://demo.test${caseUrl}`, { waitUntil: "load" });
        await p.waitForFunction("!!document.querySelector('.demo-tour:not([hidden])')");
        await p.click(".demo-tour button.primary");

        const m = await p.evaluate<{
          scrollY: number;
          marked: boolean;
          wrapH: number;
          wrapTop: number;
          wrapBottom: number;
          listH: number;
          listTop: number;
          tourTop: number;
          tourBottom: number;
          bannerBottom: number;
          reviewOverlap: boolean;
        }>(`(() => {
          const r = (sel) => {
            const el = document.querySelector(sel);
            return el ? el.getBoundingClientRect() : { top: 0, bottom: 0, height: 0, left: 0, right: 0 };
          };
          const wrap = r('#lineage .lineage-wrap');
          const list = r('#lineage ol.lineage-list');
          const tour = r('.demo-tour');
          const banner = r('.demo-banner');
          const review = r('a.button.primary');
          const overlap = review.height > 0 && tour.height > 0 && review.bottom > tour.top && review.top < tour.bottom;
          return {
            scrollY: window.scrollY,
            marked: document.querySelector('#lineage.demo-tour-hl') !== null,
            wrapH: wrap.height,
            wrapTop: wrap.top,
            wrapBottom: wrap.bottom,
            listH: list.height,
            listTop: list.top,
            tourTop: tour.top,
            tourBottom: tour.bottom,
            bannerBottom: banner.bottom,
            reviewOverlap: overlap,
          };
        })()`);

        if (vp.phone) {
          expect(m.wrapH).toBe(0);
          expect(m.listH).toBeGreaterThan(0);
          expect(m.marked).toBe(true);
          expect(m.scrollY).toBeGreaterThan(0);
          expect(m.listTop).toBeGreaterThanOrEqual(m.bannerBottom - 1);
          expect(m.listTop).toBeLessThan(m.tourTop);
          expect(m.reviewOverlap).toBe(false);
        } else {
          expect(m.wrapH).toBeGreaterThan(0);
          expect(m.listH).toBe(0);
          expect(m.wrapTop).toBeGreaterThanOrEqual(m.bannerBottom - 1);
          expect(m.wrapBottom).toBeLessThanOrEqual(m.tourTop + 1);
          expect(m.reviewOverlap).toBe(false);
        }
      } finally {
        await ctx.close();
      }
    }
  }, 60_000);

  it("Stop 2 on 390x844 keeps the whole phone list between the banner and the rail once the scroll settles, when the list grows or is drawn again after placing it, on Show me and on Next", async () => {
    // The page's live script draws the list a little at a time: the page opens with a third of it, and the test draws
    // the rest once the stop has been placed (in place, or as a new list in place of the old one).
    const TRIM = `document.addEventListener('DOMContentLoaded', () => {
      const ol = document.querySelector('#lineage ol.lineage-list');
      if (!ol) return;
      window.__fullList = ol.outerHTML;
      const items = [...ol.children];
      window.__cut = items.slice(Math.max(1, Math.floor(items.length / 3)));
      window.__cut.forEach((li) => li.remove());
    });`;
    const GROW =
      "(() => { const ol = document.querySelector('#lineage ol.lineage-list'); window.__cut.forEach((li) => ol.appendChild(li)); })()";
    const REDRAW = "(() => { document.querySelector('#lineage ol.lineage-list').outerHTML = window.__fullList; })()";
    const READ = `(() => {
      const r = (sel) => document.querySelector(sel).getBoundingClientRect();
      const list = r('#lineage ol.lineage-list');
      return { scrollY: window.scrollY, listTop: list.top, listBottom: list.bottom, listH: list.height,
        bannerBottom: r('.demo-banner').bottom, tourTop: r('.demo-tour').top };
    })()`;
    interface Read {
      scrollY: number;
      listTop: number;
      listBottom: number;
      listH: number;
      bannerBottom: number;
      tourTop: number;
    }
    const still = async (p: PwPage) => {
      let last = -1;
      for (let i = 0; i < 40; i++) {
        await p.waitForTimeout(250);
        const y = await p.evaluate<number>("window.scrollY");
        if (y === last) return;
        last = y;
      }
    };
    const cases: {
      via: "show" | "next";
      draw: "grow" | "redraw";
      motion: "reduce" | "no-preference";
      early: boolean;
    }[] = [
      { via: "show", draw: "grow", motion: "reduce", early: false },
      { via: "show", draw: "redraw", motion: "reduce", early: false },
      { via: "next", draw: "grow", motion: "reduce", early: false },
      { via: "next", draw: "redraw", motion: "reduce", early: false },
      // drawn while the page is still scrolling smoothly to the short list
      { via: "show", draw: "grow", motion: "no-preference", early: true },
    ];
    for (const k of cases) {
      const label = `${k.via} ${k.draw} ${k.motion}`;
      const ctx = await browser.newContext({ viewport: { width: 390, height: 844 }, reducedMotion: k.motion });
      try {
        const p = await ctx.newPage();
        await p.addInitScript(TRIM);
        await p.route("http://demo.test/**", async (route) => {
          const u = new URL(route.request().url());
          const js = (body: string) =>
            route.fulfill({ status: 200, headers: { "content-type": "application/javascript" }, body });
          if (u.pathname === CONSOLE_CSS_PATH) {
            await route.fulfill({ status: 200, headers: { "content-type": "text/css" }, body: CONSOLE_STYLESHEET });
          } else if (u.pathname === "/_demo/manifest.js") await js(manifestJs(caseUrl));
          else if (u.pathname === "/_demo/runtime.js") await js(demoRuntimeJs("llm.enabled"));
          else if (u.pathname === "/_demo/tour.js") await js(demoTourJs());
          else {
            const body = u.pathname === "/" ? homeHtml : caseHtml;
            await route.fulfill({ status: 200, headers: { "content-type": "text/html; charset=utf-8" }, body });
          }
        });
        const start = k.via === "show" ? caseUrl : "/";
        await p.goto(`http://demo.test${start}`, { waitUntil: "load" });
        await p.waitForFunction("!!document.querySelector('.demo-tour')");
        await p.evaluate(
          `sessionStorage.setItem(${JSON.stringify(DEMO_TOUR_KEY)}, JSON.stringify({ open: true, stop: ${k.via === "show" ? 1 : 0}, pending: null }))`,
        );
        await p.goto(`http://demo.test${start}`, { waitUntil: "load" });
        await p.waitForFunction("!!document.querySelector('.demo-tour:not([hidden])')");
        if (k.via === "show") await p.click(".demo-tour button.primary");
        else {
          await p.click(".demo-tour [data-tour-next]");
          // Polled from the test: the page's policy refuses a predicate compiled in the page.
          const there = `location.pathname === ${JSON.stringify(caseUrl)} && document.querySelector('#lineage.demo-tour-hl') !== null && window.scrollY > 0`;
          let arrived = false;
          for (let i = 0; i < 100 && !arrived; i++) {
            arrived = await p.evaluate<boolean>(there).catch(() => false);
            if (!arrived) await p.waitForTimeout(100);
          }
          expect(arrived, label).toBe(true);
        }
        if (!k.early) await still(p);
        const short = await p.evaluate<Read>(READ);
        await p.evaluate(k.draw === "grow" ? GROW : REDRAW);
        await still(p);
        const m = await p.evaluate<Read>(READ);
        // The whole list now fits the band between the banner and the rail, and is drawn there.
        expect(m.listH, label).toBeGreaterThan(short.listH + 100);
        expect(m.listH, label).toBeLessThanOrEqual(m.tourTop - m.bannerBottom);
        expect(m.listTop, label).toBeGreaterThanOrEqual(m.bannerBottom);
        expect(m.listBottom, label).toBeLessThanOrEqual(m.tourTop);
      } finally {
        await ctx.close();
      }
    }
  }, 120_000);

  it("M4: first Tab hits a.skip[href='#main'] before any banner link after a demo body swap", async () => {
    const open = /<body[^>]*>/.exec(homeHtml);
    const close = homeHtml.lastIndexOf("</body>");
    if (open === null || close < 0) throw new Error("expected body in homeHtml");
    const frameBody = homeHtml
      .slice(open.index + open[0].length, close)
      .replace(/^(<a class="skip"[^>]*>[^<]*<\/a>)?<div class="demo-banner"[\s\S]*?<\/div>/, "$1");
    const swappedPage = homeHtml.replace(
      /<html lang="en" data-demo-url="\/">/,
      '<html lang="en" data-demo-url="/" data-demo-page="@page:/" data-demo-body="stale000000000000">',
    );

    for (const vp of [
      { width: 1440, height: 900 },
      { width: 390, height: 844 },
    ]) {
      const ctx = await browser.newContext({ viewport: vp, reducedMotion: "reduce" });
      try {
        const p = await ctx.newPage();
        await p.route("http://demo.test/**", async (route) => {
          const u = new URL(route.request().url());
          if (u.pathname === CONSOLE_CSS_PATH) {
            await route.fulfill({ status: 200, headers: { "content-type": "text/css" }, body: CONSOLE_STYLESHEET });
            return;
          }
          if (u.pathname === "/_demo/manifest.js") {
            await route.fulfill({
              status: 200,
              headers: { "content-type": "application/javascript" },
              body: manifestJs(caseUrl, "fresh00000000001"),
            });
            return;
          }
          if (u.pathname === "/_demo/b/fresh00000000001.gz") {
            await route.fulfill({
              status: 200,
              headers: { "content-type": "text/html; charset=utf-8" },
              body: frameBody,
            });
            return;
          }
          if (u.pathname === "/_demo/runtime.js") {
            await route.fulfill({
              status: 200,
              headers: { "content-type": "application/javascript" },
              body: demoRuntimeJs("llm.enabled"),
            });
            return;
          }
          if (u.pathname === "/_demo/tour.js") {
            await route.fulfill({
              status: 200,
              headers: { "content-type": "application/javascript" },
              body: demoTourJs(),
            });
            return;
          }
          await route.fulfill({
            status: 200,
            headers: { "content-type": "text/html; charset=utf-8" },
            body: swappedPage,
          });
        });

        await p.goto("http://demo.test/?t=contained", { waitUntil: "load" });
        await p.waitForFunction(
          "document.documentElement.getAttribute('data-demo-body') === 'fresh00000000001' && !document.documentElement.classList.contains('demo-swap')",
        );
        await p.keyboard.press("Tab");

        const focus = await p.evaluate<{
          className: string;
          href: string | null;
          firstFocusableClass: string;
        }>(`(() => {
          const a = document.activeElement;
          const first = document.querySelector('a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])');
          return {
            className: a ? a.className : '',
            href: a ? a.getAttribute('href') : null,
            firstFocusableClass: first ? first.className : '',
          };
        })()`);
        expect(focus.className).toBe("skip");
        expect(focus.href).toBe("#main");
        expect(focus.firstFocusableClass).toBe("skip");
      } finally {
        await ctx.close();
      }
    }

    // Swapped Chat-like frames carrying an autofocus input must not steal focus ahead of Skip (with or without skip in fragment).
    const chatFragmentWithSkip =
      '<a class="skip" href="#main">Skip to the content</a><main id="main" tabindex="-1"><form class="chat-form"><input name="q" autofocus><button type="submit">Ask</button></form></main>';
    const chatFragmentWithoutSkip =
      '<main id="main" tabindex="-1"><form class="chat-form"><input name="q" autofocus><button type="submit">Ask</button></form></main>';
    for (const [label, bodyHtml] of [
      ["with-skip", chatFragmentWithSkip],
      ["without-skip", chatFragmentWithoutSkip],
    ] as const) {
      for (const vp of [
        { width: 1440, height: 900 },
        { width: 390, height: 844 },
      ]) {
        const ctx = await browser.newContext({ viewport: vp, reducedMotion: "reduce" });
        try {
          const p = await ctx.newPage();
          await p.route("http://demo.test/**", async (route) => {
            const u = new URL(route.request().url());
            if (u.pathname === CONSOLE_CSS_PATH) {
              await route.fulfill({ status: 200, headers: { "content-type": "text/css" }, body: CONSOLE_STYLESHEET });
              return;
            }
            if (u.pathname === "/_demo/manifest.js") {
              await route.fulfill({
                status: 200,
                headers: { "content-type": "application/javascript" },
                body: manifestJs(caseUrl, "chat000000000001"),
              });
              return;
            }
            if (u.pathname === "/_demo/b/chat000000000001.gz") {
              await route.fulfill({
                status: 200,
                headers: { "content-type": "text/html; charset=utf-8" },
                body: bodyHtml,
              });
              return;
            }
            if (u.pathname === "/_demo/runtime.js") {
              await route.fulfill({
                status: 200,
                headers: { "content-type": "application/javascript" },
                body: demoRuntimeJs("llm.enabled"),
              });
              return;
            }
            if (u.pathname === "/_demo/tour.js") {
              await route.fulfill({
                status: 200,
                headers: { "content-type": "application/javascript" },
                body: demoTourJs(),
              });
              return;
            }
            await route.fulfill({
              status: 200,
              headers: { "content-type": "text/html; charset=utf-8" },
              body: swappedPage,
            });
          });

          await p.goto("http://demo.test/?t=contained", { waitUntil: "load" });
          await p.waitForFunction(
            "document.documentElement.getAttribute('data-demo-body') === 'chat000000000001' && !document.documentElement.classList.contains('demo-swap')",
          );
          const beforeTab = await p.evaluate<{ tag: string; skipCount: number; hasAutofocus: boolean }>(`(() => ({
            tag: document.activeElement ? document.activeElement.tagName : '',
            skipCount: document.querySelectorAll('a.skip[href="#main"]').length,
            hasAutofocus: document.querySelector('[autofocus]') !== null,
          }))()`);
          expect(beforeTab, `${label} ${vp.width}`).toEqual({ tag: "BODY", skipCount: 1, hasAutofocus: false });

          await p.keyboard.press("Tab");
          const afterTab = await p.evaluate<{ className: string; href: string | null }>(`(() => ({
            className: document.activeElement ? document.activeElement.className : '',
            href: document.activeElement ? document.activeElement.getAttribute('href') : null,
          }))()`);
          expect(afterTab, `${label} ${vp.width}`).toEqual({ className: "skip", href: "#main" });
        } finally {
          await ctx.close();
        }
      }
    }
  }, 60_000);
});

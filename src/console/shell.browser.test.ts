import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { localConsole } from "../../tools/console-local.js";
import { PW, type PwBrowser, type PwModule, type PwPage } from "./__fixtures__/playwright.js";
import { NOW } from "./__fixtures__/signing.js";
import { fontBytes, fontForPath } from "./fonts.js";
import { CONSOLE_CSS_PATH, CONSOLE_STYLESHEET } from "./html.js";

// The shell in a real browser: what the page says when its answers stop, and the parts of the frame that once overlapped.

type Net = "ok" | "drop" | "ended" | 401 | 403;
interface Route {
  request(): { url(): string };
  fulfill(o: { status: number; headers: Record<string, string>; body: string | Buffer }): Promise<void>;
  abort(): Promise<void>;
}

const ORIGIN = "https://wardensec.example.com";

describe.skipIf(!PW)("the console shell in Chromium", () => {
  let browser: PwBrowser;
  let local: Awaited<ReturnType<typeof localConsole>>;
  let home = "";
  let ctx: Awaited<ReturnType<PwBrowser["newContext"]>>;
  let page: PwPage;
  let net: Net = "ok";
  const errors: string[] = [];

  const get = (url: string, who = "alice") =>
    local.serve({ method: "GET", url, headers: { cookie: `wardensec_local_as=${who}` }, body: "" });

  beforeAll(async () => {
    const now = NOW.getTime();
    local = await localConsole(
      { WARDEN_LOCAL_SCENARIO: "quiet" },
      { wall: () => now, board: { total: 120, critical: 10 }, cacheAuthorityAtSameTime: true },
    );
    home = (await get("/")).body.toString();
    browser = await (PW as PwModule).chromium.launch({ args: ["--no-sandbox"] });
  }, 60_000);
  afterAll(async () => {
    await browser?.close();
  });

  beforeEach(() => {
    net = "ok";
    errors.length = 0;
  });
  afterEach(async () => {
    await ctx?.close();
    expect(errors).toEqual([]);
  });

  const open = async (viewport: { width: number; height: number }) => {
    ctx = await browser.newContext({ viewport, reducedMotion: "reduce" });
    page = await ctx.newPage();
    page.setDefaultTimeout(20_000);
    page.on("pageerror", (error) => errors.push(error.message));
    await page.route("**/*", async (given) => {
      const route = given as unknown as Route;
      const { pathname } = new URL(route.request().url());
      const font = fontForPath(pathname);
      if (font !== undefined) {
        const body = fontBytes(font) ?? "";
        return await route.fulfill({ status: 200, headers: { "content-type": "font/woff2" }, body });
      }
      if (pathname === CONSOLE_CSS_PATH)
        return await route.fulfill({ status: 200, headers: { "content-type": "text/css" }, body: CONSOLE_STYLESHEET });
      if (pathname === "/")
        return await route.fulfill({
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
          body: home,
        });
      if (net === "drop") return await route.abort();
      if (net === "ended")
        return await route.fulfill({ status: 302, headers: { location: "https://login.example.com/" }, body: "" });
      if (net !== "ok") return await route.fulfill({ status: net, headers: {}, body: "" });
      const res = await get(pathname);
      return await route.fulfill({
        status: res.status,
        headers: { "content-type": "application/json" },
        body: res.body.toString(),
      });
    });
    await page.goto(`${ORIGIN}/`, { waitUntil: "load" });
  };
  const strip = `document.querySelector('[data-connection]')`;
  const shown = (words: string) => page.waitForFunction(`${strip}.textContent.includes(${JSON.stringify(words)})`);
  const visible = (selector: string) =>
    page.evaluate<boolean>(
      `[...document.querySelectorAll(${JSON.stringify(selector)})].some((e) => e.getClientRects().length > 0)`,
    );
  const clock = () => page.evaluate<string>(`document.querySelector('[data-clock]').textContent`);

  it("says the connection is lost and stops the clock, then clears and resumes on the next good answer", async () => {
    await open({ width: 1280, height: 800 });
    await page.waitForTimeout(500);
    expect(await visible("[data-connection]")).toBe(false);
    expect(await visible(".rail-badge .pill")).toBe(true);
    net = "drop";
    await shown("Connection lost. Showing data from ");
    expect(await page.evaluate<string>(`${strip}.textContent`)).toMatch(
      /^Connection lost\. Showing data from \d\d:\d\d:\d\d UTC\. Retrying\.$/,
    );
    expect(await page.evaluate<string>(`${strip}.getAttribute('role')`)).toBe("status");
    expect(await visible(".rail-badge .pill")).toBe(false);
    expect(await visible(".head-health")).toBe(false);
    const stopped = await clock();
    // The clock shows minutes, the strip the second of the last answer.
    expect(await page.evaluate<string>(`${strip}.textContent`)).toContain(stopped.replace(" UTC", ":"));
    await page.waitForTimeout(1500);
    expect(await clock()).toBe(stopped);
    net = "ok";
    await page.waitForFunction(`${strip}.hidden`);
    expect(await visible(".rail-badge .pill")).toBe(true);
    // The clock shows minutes: a minute later it reads otherwise.
    await page.evaluate("(() => { const real = Date.now; Date.now = () => real() + 60000; })()");
    await page.waitForFunction(`document.querySelector('[data-clock]').textContent !== ${JSON.stringify(stopped)}`);
  }, 60_000);

  it.each([401, 403, "ended"] as const)(
    "asks the person to sign in again when the session answers %s",
    async (how) => {
      await open({ width: 1280, height: 800 });
      net = how;
      await shown("You are signed out. Sign in again.");
      expect(await page.evaluate<string>(`${strip}.querySelector('a').getAttribute('href')`)).toBe("/");
      net = "ok";
      await page.waitForFunction(`${strip}.hidden`);
    },
    60_000,
  );

  it.each([
    { width: 1440, height: 900 },
    { width: 1280, height: 800 },
    { width: 390, height: 844 },
  ])(
    "keeps the status, its menu button and the scan's age apart at $width px, open and closed",
    async (viewport) => {
      await open(viewport);
      const overlaps = `(() => {
      const box = (s) => { const e = [...document.querySelectorAll(s)].find((x) => x.checkVisibility() && x.getClientRects().length > 0); return e && e.getBoundingClientRect(); };
      const all = ['.rail-badge .pill', 'summary.rail-line', '.rail-more'].map(box).filter(Boolean);
      const hit = (a, b) => a.left < b.right - 0.5 && b.left < a.right - 0.5 && a.top < b.bottom - 0.5 && b.top < a.bottom - 0.5;
      return all.some((a, i) => all.slice(i + 1).some((b) => hit(a, b)));
    })()`;
      expect(await page.evaluate<boolean>(overlaps)).toBe(false);
      await page.click("summary.rail-line");
      expect(await visible(".rail-scan")).toBe(true);
      expect(await page.evaluate<boolean>(overlaps)).toBe(false);
      if (viewport.width > 720) return;
      const small = await page.evaluate<string[]>(
        `[...document.querySelectorAll('.sidebar .nav a, .rail-badge .pill, .signout button, .head-right a, .quiet-link, summary.rail-line, main .button, main .act')]
        .filter((e) => e.getClientRects().length > 0 && e.getBoundingClientRect().height < 43.5)
        .map((e) => e.textContent.trim())`,
      );
      expect(small).toEqual([]);
      expect(await visible(".livehead")).toBe(false);
    },
    60_000,
  );
});

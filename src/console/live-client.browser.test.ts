import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { localConsole } from "../../tools/console-local.js";
import { PW, type PwBrowser, type PwModule, type PwPage } from "./__fixtures__/playwright.js";
import { NOW } from "./__fixtures__/signing.js";
import { CONSOLE_JS } from "./client.js";
import { fontBytes, fontForPath } from "./fonts.js";
import { CONSOLE_CSS_PATH, CONSOLE_STYLESHEET } from "./html.js";
import { LIVE_POLL_JS } from "./live-poll.js";

// The console's live updates in a real browser, under the policy the console serves: what a reader keeps when a
// section is redrawn under them, and what an answer that is behind or missing leaves on the page.

interface Reply {
  status: number;
  headers: Record<string, string>;
  body: string | Buffer;
}
interface Route {
  request(): { url(): string; method(): string; headers(): Record<string, string>; postData(): string | null };
  fulfill(o: Reply): Promise<void>;
}

const ORIGIN = "https://wardensec.example.com";
const VIEW = { width: 1280, height: 800 };
const json = (body: unknown, status = 200): Reply => ({
  status,
  headers: { "content-type": "application/json" },
  body: JSON.stringify(body),
});
const markup = (body: string, status = 200): Reply => ({ status, headers: { "content-type": "text/html" }, body });

describe.skipIf(!PW)("live updates in Chromium", () => {
  let browser: PwBrowser;
  let local: Awaited<ReturnType<typeof localConsole>>;
  let ctx: Awaited<ReturnType<PwBrowser["newContext"]>>;
  let page: PwPage;
  // The attack's plan is ready 15 s after the console opens and stays the same plan while its actors grow.
  const t0 = NOW.getTime();
  let now = t0;
  let caseId = "";
  const answers = new Map<string, (served: () => Promise<Reply>) => Reply | Promise<Reply>>();
  const errors: string[] = [];

  const serve = async (
    url: string,
    method = "GET",
    headers: Record<string, string> = {},
    body = "",
  ): Promise<Reply> => {
    const cookie = "wardensec_local_as=alice";
    const res = await local.serve({ method, url, headers: { ...headers, cookie }, body });
    return { status: res.status, headers: res.headers as Record<string, string>, body: res.body };
  };

  beforeAll(async () => {
    local = await localConsole(
      { WARDEN_LOCAL_SCENARIO: "attack" },
      { wall: () => now, board: { total: 120, critical: 10 }, cacheAuthorityAtSameTime: true },
    );
    now = t0 + 20_000;
    const live = JSON.parse((await serve("/live.json")).body.toString()) as { cases: { case_id: string }[] };
    caseId = live.cases[0]?.case_id ?? "";
    browser = await (PW as PwModule).chromium.launch({ args: ["--no-sandbox"] });
  }, 60_000);
  afterAll(async () => {
    await browser?.close();
  });
  beforeEach(() => {
    now = t0 + 20_000;
    answers.clear();
    errors.length = 0;
  });
  afterEach(async () => {
    await ctx?.close();
    expect(errors).toEqual([]);
  });

  const open = async (path: string) => {
    ctx = await browser.newContext({ viewport: VIEW, reducedMotion: "reduce" });
    page = await ctx.newPage();
    page.setDefaultTimeout(20_000);
    page.on("pageerror", (error) => errors.push(error.message));
    await page.route("**/*", async (given) => {
      const route = given as unknown as Route;
      const request = route.request();
      const { pathname, search } = new URL(request.url());
      const font = fontForPath(pathname);
      if (font !== undefined)
        return await route.fulfill({
          status: 200,
          headers: { "content-type": "font/woff2" },
          body: fontBytes(font) ?? "",
        });
      if (pathname === CONSOLE_CSS_PATH)
        return await route.fulfill({ status: 200, headers: { "content-type": "text/css" }, body: CONSOLE_STYLESHEET });
      const served = () => serve(`${pathname}${search}`, request.method(), request.headers(), request.postData() ?? "");
      await route.fulfill(await (answers.get(pathname) ?? ((f) => f()))(served));
    });
    await page.goto(`${ORIGIN}${path}`, { waitUntil: "load" });
  };

  // Playwright's waitForFunction evaluates in the page, which the console's own policy refuses.
  const until = (check: string) => expect.poll(() => page.evaluate(check), { timeout: 40_000 }).toBeTruthy();

  it("keeps the focus on Sign and the reader's section open when an attack grows on Home", async () => {
    await open("/");
    const state = `document.querySelector('[data-sect="state"]')`;
    await page.evaluate(`window.before = ${state}`);
    expect(
      await page.evaluate<boolean>(`!!${state}.querySelector('details') && !!${state}.querySelector('a.sign')`),
    ).toBe(true);
    await page.evaluate(`[...${state}.querySelectorAll('details')].at(-1).open = true`);
    const open_ = `[...${state}.querySelectorAll('details')].map((d) => d.open)`;
    const opened = await page.evaluate<boolean[]>(open_);
    const onSign = `document.activeElement.matches('[data-sect="state"] a.sign')`;
    for (let i = 0; i < 80 && !(await page.evaluate<boolean>(onSign)); i++) await page.keyboard.press("Tab");
    expect(await page.evaluate<boolean>(onSign)).toBe(true);
    now = t0 + 80_000;
    await until("!window.before.isConnected");
    expect(await page.evaluate<boolean>(onSign)).toBe(true);
    expect(await page.evaluate<boolean[]>(open_)).toEqual(opened);
  }, 60_000);

  it("reopens and refocuses only the step the reader was in, and labels the rows an update brings", async () => {
    const fold = (step: number) =>
      `<li data-step="${step}"><details><summary>What this does</summary><p>Step ${step}</p></details></li>`;
    const part = (v: string, rows: string) =>
      `<div data-part="steps"><h2>${v}</h2><ol>${fold(1)}${fold(2)}</ol><table><thead><tr><th>Actor</th></tr></thead><tbody>${rows}</tbody></table></div>`;
    const row = (name: string) => `<tr><td>${name}</td></tr>`;
    let version = "v1";
    answers.set("/steps", () =>
      markup(
        `<!doctype html><title>t</title><body><main><div data-live-parts="/steps/parts" data-version="v1">${part("one", row("a"))}</div></main><script>${LIVE_POLL_JS}\n${CONSOLE_JS}</script></body>`,
      ),
    );
    answers.set("/live.json", () =>
      json({ v: 1, live: true, version, heartbeat: {}, counters: {}, cases: [], plans: [] }),
    );
    answers.set("/steps/parts", () => markup(part("two", row("a") + row("b"))));
    await open("/steps");
    await page.click("li[data-step='2'] summary");
    const places = `({
      open: [...document.querySelectorAll('details')].map((d) => d.open),
      focus: document.activeElement.closest('li')?.dataset.step,
      labels: [...document.querySelectorAll('td')].map((d) => d.dataset.label),
    })`;
    expect(await page.evaluate(places)).toEqual({ open: [false, true], focus: "2", labels: ["Actor"] });
    version = "v2";
    await until("document.querySelector('h2').textContent === 'two'");
    expect(await page.evaluate(places)).toEqual({ open: [false, true], focus: "2", labels: ["Actor", "Actor"] });
  }, 60_000);

  it("refreshes a case page from a record that is behind, and keeps it marked stale", async () => {
    answers.set("/live.json", async (served) => {
      const res = await served();
      if (res.status !== 200) return res;
      return json({ ...JSON.parse(res.body.toString()), live: false, stale: true, lane: { state: "stalled" } });
    });
    await open(`/c/${caseId}`);
    const root = "document.querySelector('[data-live-parts]')";
    await until(`${root}.classList.contains('stale')`);
    const drawn = await page.evaluate<string>(`${root}.getAttribute('data-version')`);
    now = t0 + 80_000;
    await until(`${root}.getAttribute('data-version') !== ${JSON.stringify(drawn)}`);
    expect(await page.evaluate<boolean>(`${root}.classList.contains('stale')`)).toBe(true);
  }, 60_000);

  it("tells a signed-out person to sign in again and keeps their question", async () => {
    answers.set("/chat", (served) => (asked ? markup("", refusal) : served()));
    let asked = false;
    let refusal = 401;
    await open("/chat");
    asked = true;
    const said = `[...document.querySelectorAll('.chat-status')].at(-1)?.textContent`;
    const ask = async () => {
      await page.fill("form.chat-form [name=q]", "Block them");
      await page.click("form.chat-form button[type=submit]");
      await until(
        `document.querySelector('.chat-error') && !document.querySelector('form.chat-form button[type=submit]').disabled`,
      );
      return await page.evaluate<string>(said);
    };
    expect(await ask()).toContain("Reload the page to sign in again.");
    expect(await page.evaluate<string>("document.querySelector('form.chat-form [name=q]').value")).toBe("Block them");
    refusal = 413;
    expect(await ask()).toBe("That was too long for the console. Ask it in fewer words.");
  }, 60_000);

  it("keeps asking for a replaced plan until it arrives", async () => {
    const next = "01M2AGYYWRYNK4HB1551MR1JZZ";
    let replaced = false;
    let tries = 0;
    answers.set("/live.json", async (served) => {
      const res = await served();
      if (!replaced || res.status !== 200) return res;
      const live = JSON.parse(res.body.toString()) as { cases: { response: { plan_id: string } }[] };
      for (const c of live.cases) c.response.plan_id = next;
      return { ...json(live), headers: { "content-type": "application/json", etag: '"replaced"' } };
    });
    await open("/chat");
    await page.fill("form.chat-form [name=q]", "Block them");
    await page.click("form.chat-form button[type=submit]");
    await until("document.querySelector('[data-plan]')");
    const old = await page.evaluate<string>("document.querySelector('[data-plan]').getAttribute('data-plan')");
    answers.set(`/chat/plan/${caseId}/contain`, async (served) => {
      tries += 1;
      // The page's other poll gives one more try for free: only a retry of its own makes a third.
      if (tries < 3) return markup("", 503);
      const res = await served();
      return { ...res, body: res.body.toString().replaceAll(old, next) };
    });
    replaced = true;
    await until(`document.querySelector('[data-plan]').getAttribute('data-plan') === '${next}'`);
    expect(tries).toBe(3);
  }, 60_000);
});

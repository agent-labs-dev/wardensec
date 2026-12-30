// Home draws a whole section again when the live record changes. An element that leaves the page drops the keyboard
// focus, so during an attack a person who reached "Review and sign" with the keyboard is sent back to the top of the
// page every few seconds. These tests open Home of the local console in a real browser, put the focus on a control and
// let the page's own poll bring the updates. The case page already keeps the focus (client-case.ts).
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { localConsole } from "../../tools/console-local.js";
import { PW, type PwBrowser, type PwModule } from "./__fixtures__/playwright.js";
import { NOW } from "./__fixtures__/signing.js";
import type { LiveSnapshot, LiveSource } from "./model/cases.js";

/** The attack's section as the server drew it, without its clocks: the page's script leaves them out too. */
const attackIn = (answer = "") =>
  (/<[a-z]+ [^>]*data-sect="state"[\s\S]*?(?=<[a-z]+ [^>]*data-sect=)/.exec(answer)?.[0] ?? "")
    .replace(/<[^>]* data-ago=[^>]*>[^<]*/g, "")
    .replace(/(<[^>]* data-(?:clock|for|left|until)=[^>]*>)[^<]*/g, "$1");

describe.skipIf(!PW)("the keyboard focus on Home during an attack, in Chromium", () => {
  let browser: PwBrowser;
  beforeAll(async () => {
    browser = await (PW as PwModule).chromium.launch({ args: ["--no-sandbox"] });
  }, 60_000);
  afterAll(() => browser?.close());

  /** Home 30 s after the demo attack starts: its first plan is ready to sign. */
  async function home() {
    let now = NOW.getTime();
    const local = await localConsole(
      { WARDEN_LOCAL_SCENARIO: "attack" },
      { wall: () => now, board: { total: 120, critical: 10 } },
    );
    now += 30_000;
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 }, reducedMotion: "reduce" });
    const page = await context.newPage();
    page.setDefaultTimeout(10_000);
    const answers: string[] = [];
    await page.route("**/*", async (route) => {
      const url = new URL(route.request().url());
      const res = await local.serve({
        method: route.request().method(),
        url: url.pathname + url.search,
        headers: { cookie: "wardensec_local_as=alice" },
        body: "",
      });
      const headers = Object.entries(res.headers).map(([k, v]) => [k, Array.isArray(v) ? v.join(", ") : String(v)]);
      // The browser gets the clock of the server, as in production: the times that the page's script writes then agree.
      const nonce = /'nonce-([^']+)'/.exec(String(res.headers["content-security-policy"]))?.[1];
      const clock = `<script nonce="${nonce}">window.wall = ${now}; Date.now = () => window.wall;</script>`;
      const body = url.pathname === "/" ? String(res.body).replace("<head>", () => `<head>${clock}`) : res.body;
      await route.fulfill({ status: res.status, headers: Object.fromEntries(headers), body });
      if (url.pathname === "/now/live") answers.push(String(res.body));
    });
    await page.goto("https://wardensec.example.com/", { waitUntil: "load" });
    /** Lets time pass on the server and in the browser, and makes the page ask for news. */
    const pass = async (seconds: number) => {
      now += seconds * 1000;
      await page.evaluate(`window.wall = ${now}; document.dispatchEvent(new Event('visibilitychange'))`);
      await page.waitForTimeout(200);
    };
    return {
      local,
      page,
      close: () => context.close(),
      /** Lets time pass until the page's own poll has drawn the section again. */
      update: async (section = "state", seconds = 7) => {
        await page.evaluate(`window.before = document.querySelector('[data-sect="${section}"]')`);
        for (let i = 0; i < 30; i++) {
          await pass(seconds);
          if (await page.evaluate(`document.querySelector('[data-sect="${section}"]') !== window.before`)) return;
        }
        throw new Error(`The page never drew ${section} again.`);
      },
      /** Lets time pass until the page has read its sections again, and says what the server drew for the attack. */
      read: async (seconds: number) => {
        const before = answers.length;
        await pass(seconds);
        for (let i = 0; i < 50 && answers.length === before; i++) await pass(0);
        expect(answers.length).toBeGreaterThan(before);
        await page.waitForTimeout(150);
        return attackIn(answers.at(-1));
      },
      /** The time of the last event, as the server said it last. */
      lastEvent: () => /data-hb="event" data-ago="([^"]+)"/.exec(answers.at(-1) ?? "")?.[1],
      /** Something that is no part of the attack now waits for a person: Home shows one more section. */
      addSection: () => {
        const live = local.harness.deps.live as LiveSource;
        local.harness.deps.live = {
          version: () => live.version(),
          snapshot: async () => {
            const s = structuredClone(await live.snapshot()) as LiveSnapshot;
            const row = s.needs_you[0] as LiveSnapshot["needs_you"][number];
            const more = { ...row, id: "n/no-attack", kind: "keeper_task" as const, case_id: null };
            return { ...s, needs_you: [...s.needs_you, more] };
          },
        };
      },
      /** What has the focus: its item, its address and its words. */
      focused: () =>
        page.evaluate<string>(`(() => {
          const e = document.activeElement;
          const item = e.closest('[data-key], [data-manual]');
          return [e.tagName, item ? item.getAttribute('data-manual') || item.getAttribute('data-key') : '-', e.getAttribute('href'), e.textContent.trim().slice(0, 80)].join(' | ');
        })()`),
    };
  }

  it("stays on Review and sign through three updates", async () => {
    const { page, update, focused, close } = await home();
    await page.focus("[data-live-root] a.sign");
    const link = await focused();
    expect(link).toMatch(/^A \| .+ \| \/defend\/plans\/.+\/sign \| Review and sign$/);
    for (let i = 0; i < 3; i++) {
      await update();
      expect(await focused()).toBe(link);
    }
    await close();
  }, 60_000);

  it("stays on every other control of a section that is drawn again", async () => {
    const { page, update, focused, close } = await home();
    const controls = "[data-sect=state] a[href], [data-sect=state] summary";
    const n = Number(await page.evaluate(`document.querySelectorAll('${controls}').length`));
    expect(n).toBeGreaterThan(3);
    for (let i = 0; i < n; i++) {
      await page.evaluate(`document.querySelectorAll('${controls}')[${i}].focus()`);
      const control = await focused();
      await update();
      expect(await focused()).toBe(control);
    }
    await close();
  }, 90_000);

  it("stays on the link when a new section appears and the whole page is drawn again", async () => {
    const { page, update, addSection, focused, close } = await home();
    await page.focus("[data-live-root] a.sign");
    const link = await focused();
    addSection();
    expect(await page.evaluate("document.querySelector('[data-sect=needs]') === null")).toBe(true);
    await update();
    expect(await page.evaluate("document.querySelector('[data-sect=needs]') !== null")).toBe(true);
    expect(await focused()).toBe(link);
    await close();
  }, 60_000);

  it("stays on the second manual step of the attack, though the first leads to the same place in the same words", async () => {
    const { page, read, update, focused, close } = await home();
    await read(120);
    const manual = "[...document.querySelectorAll('[data-sect=state] [data-manual] a.act')]";
    expect(await page.evaluate(`${manual}.map((a) => a.textContent.trim())`)).toEqual([
      "Open manual steps",
      "Open manual steps",
    ]);
    expect(await page.evaluate(`new Set(${manual}.map((a) => a.href)).size`)).toBe(1);
    await page.evaluate(`${manual}[1].focus()`);
    const second = await focused();
    expect(second).toMatch(/^A \| n\/exposed-.+-1 \| /);
    for (let i = 0; i < 2; i++) {
      await update();
      expect(await focused()).toBe(second);
    }
    await close();
  }, 60_000);

  it("does not move to another item's link that has the same words", async () => {
    const { local, page, update, addSection, focused, close } = await home();
    const plan = (await local.scenario?.snapshot())?.plans[0];
    if (plan === undefined) throw new Error("The demo attack has no plan");
    await local.scenario?.planFiled(plan.plan_id, plan.plan_sha256, "Bob");
    await update("needs", 60);
    const manual =
      "[...document.querySelectorAll('[data-sect=needs] a.act')].filter((a) => a.textContent.trim() === 'Open manual steps')";
    expect(await page.evaluate(`${manual}.length`)).toBe(2);
    await page.evaluate(`${manual}[1].focus()`);
    const second = await focused();
    // One more item, so the section is drawn again: time alone only moves its clocks.
    addSection();
    await update("needs", 60);
    expect(await focused()).toBe(second);
    await close();
  }, 60_000);

  it("goes to the section's heading when the link is gone, and reads the same heading only once", async () => {
    const { local, page, update, read, lastEvent, focused, close } = await home();
    await page.focus("[data-live-root] a.sign");
    const plan = (await local.scenario?.snapshot())?.plans[0];
    if (plan === undefined) throw new Error("The demo attack has no plan");
    // Another approver signs first: the link to this plan's signing page leaves Home.
    await local.scenario?.planFiled(plan.plan_id, plan.plan_sha256, "Bob");
    await update();
    expect(await page.evaluate("document.querySelector('[data-sect=state]').contains(document.activeElement)")).toBe(
      true,
    );
    expect(await focused()).toMatch(/^H1 /);
    await update();
    expect(await focused()).toMatch(/^H1 /);
    // Minutes later many updates bring the same section. It stays in the page, and the focus with it.
    let same = 0;
    let drawn = await read(240);
    for (let i = 0; i < 12 && same < 3; i++) {
      await page.evaluate("window.heading = document.activeElement");
      const next = await read(7);
      if (next !== "" && next === drawn) {
        same++;
        expect(await page.evaluate("document.activeElement === window.heading")).toBe(true);
        // Its clock counts from the newest event all the same.
        expect(await page.evaluate("document.querySelector('[data-sect=state] [data-hb=event]').dateTime")).toBe(
          lastEvent(),
        );
      }
      drawn = next;
      expect(await focused()).toMatch(/^H1 /);
    }
    expect(same).toBeGreaterThan(0);
    await close();
  }, 90_000);
});

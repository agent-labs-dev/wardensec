// Home draws a section again when the live record changes, and each folded part of the new section comes closed. During
// an attack a person opens "Details" to read what the attacker can reach, and the text is gone at the next update a few
// seconds later. The case page keeps such parts open (client-case.ts).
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

describe.skipIf(!PW)("the folded parts of Home during an attack, in Chromium", () => {
  let browser: PwBrowser;
  beforeAll(async () => {
    browser = await (PW as PwModule).chromium.launch({ args: ["--no-sandbox"] });
  }, 60_000);
  afterAll(() => browser?.close());

  /** Home 30 s after the demo attack starts. */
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
      page,
      /** Lets time pass until the page has read its sections again, and says what the server drew for the attack. */
      read: async (seconds = 7) => {
        const before = answers.length;
        await pass(seconds);
        for (let i = 0; i < 50 && answers.length === before; i++) await pass(0);
        expect(answers.length).toBeGreaterThan(before);
        // A busy machine takes the answer late: wait until the page shows its last event and its plan.
        const answer = answers.at(-1) ?? "";
        const event = /data-hb="event" data-ago="([^"]+)"/.exec(answer)?.[1] ?? null;
        const plan = /<a class="button sign"[^>]* href="([^"]+)"/.exec(answer)?.[1] ?? null;
        const shows = `(() => {
          const of = (q, a) => document.querySelector('[data-live-root] ' + q)?.getAttribute(a) ?? null;
          return of('[data-hb=event]', 'data-ago') === ${JSON.stringify(event)} && of('a.button.sign', 'href') === ${JSON.stringify(plan)};
        })()`;
        for (let i = 0; i < 100 && !(await page.evaluate<boolean>(shows)); i++) await page.waitForTimeout(50);
        expect(await page.evaluate<boolean>(shows)).toBe(true);
        return attackIn(answer);
      },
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
      close: () => context.close(),
      /** Lets time pass until the page's own poll has drawn the attack again. */
      update: async () => {
        await page.evaluate("window.before = document.querySelector('[data-sect=state]')");
        for (let i = 0; i < 30; i++) {
          await pass(7);
          if (await page.evaluate("document.querySelector('[data-sect=state]') !== window.before")) return;
        }
        throw new Error("The page never drew the attack again.");
      },
      /** Opens the folded parts of the attack, all of them or one, as a person does. */
      open: (one?: number) =>
        page.evaluate(
          `document.querySelectorAll('[data-sect=state] summary').forEach((s, i) => { if (${one ?? "i"} === i) s.click(); })`,
        ),
      /** The folded parts of the attack in their order: open or not. */
      parts: () =>
        page.evaluate<boolean[]>("[...document.querySelectorAll('[data-sect=state] details')].map((d) => d.open)"),
    };
  }

  it("keeps the parts open that the person opened", async () => {
    const { open, parts, update, close } = await home();
    const closed = await parts();
    expect(closed.length).toBeGreaterThan(1);
    expect(closed).not.toContain(true);
    await open();
    for (let i = 0; i < 3; i++) {
      expect(await parts()).toEqual(closed.map(() => true));
      await update();
    }
    expect(await parts()).toEqual(closed.map(() => true));
    await close();
  }, 60_000);

  it("opens no other part", async () => {
    const { open, parts, update, close } = await home();
    const last = (await parts()).length - 1;
    await open(last);
    const before = await parts();
    expect(before.filter(Boolean).length).toBe(1);
    await update();
    expect(await parts()).toEqual(before);
    await close();
  }, 60_000);

  it("leaves a section in the page when only its open part is different", async () => {
    const { page, open, read, close } = await home();
    const state = "document.querySelector('[data-sect=state]')";
    await open(0);
    // Minutes later the attacker does nothing for a while, and an update brings the same section again.
    let same = 0;
    let drawn = await read(240);
    for (let i = 0; i < 20 && same < 3; i++) {
      await page.evaluate(`window.before = ${state}`);
      const next = await read();
      expect(await page.evaluate(`${state}.querySelector('details').open`)).toBe(true);
      if (next !== "" && next === drawn) {
        same++;
        expect(await page.evaluate(`${state} === window.before`)).toBe(true);
      }
      drawn = next;
    }
    expect(same).toBeGreaterThan(0);
    await close();
  }, 60_000);

  it("keeps them open when a new section appears and the whole page is drawn again", async () => {
    const { page, open, parts, update, addSection, close } = await home();
    await open();
    const before = await parts();
    expect(before).not.toContain(false);
    addSection();
    expect(await page.evaluate("document.querySelector('[data-sect=needs]') === null")).toBe(true);
    await update();
    expect(await page.evaluate("document.querySelector('[data-sect=needs]') !== null")).toBe(true);
    expect(await parts()).toEqual(before);
    await close();
  }, 60_000);
});

import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { localConsole } from "../../tools/console-local.js";
import { seal } from "../authority/kernel/seal.js";
import { signerPage } from "../signer/page.js";
import { PW, type PwBrowser, type PwModule, type PwPage } from "./__fixtures__/playwright.js";
import { NOW } from "./__fixtures__/signing.js";
import { fontBytes, fontForPath } from "./fonts.js";
import { CONSOLE_CSS_PATH, CONSOLE_STYLESHEET } from "./html.js";

const sizes = [
  { width: 1440, height: 900 },
  { width: 1024, height: 768 },
  { width: 390, height: 844 },
];

function luminance(rgb: string) {
  return (rgb.match(/\d+/g) ?? []).reduce((sum, s, i) => {
    const c = Number(s) / 255;
    return sum + ([0.2126, 0.7152, 0.0722][i] ?? 0) * (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4);
  }, 0);
}

describe.skipIf(!PW)("Console and Signer in Chromium", () => {
  let browser: PwBrowser;
  const pages = new Map<string, string>();
  let warrant: string;
  let handedOff: number;
  let words: string;
  beforeAll(async () => {
    let now = NOW.getTime();
    const local = await localConsole(
      { WARDEN_LOCAL_SCENARIO: "attack" },
      {
        wall: () => now,
        board: { total: 120, critical: 10 },
        cacheAuthorityAtSameTime: true,
      },
    );
    const get = async (url: string) => {
      const res = await local.serve({ method: "GET", url, headers: { cookie: "wardensec_local_as=alice" }, body: "" });
      expect(res.status, url).toBe(200);
      return res.body.toString();
    };
    now += 30_000;
    const plan = (await local.scenario?.snapshot())?.plans[0];
    if (!plan || !local.scenario) throw new Error("Missing demo plan");
    const planUrl = `/defend/plans/${plan.plan_id}`;
    const caseUrl = `/c/${plan.case_id}`;
    for (const path of [
      "/",
      "/cases",
      "/findings",
      "/chat",
      "/findings?sev=critical",
      "/findings?q=missingxyz",
      "/settings",
      "/settings?tab=alerts",
      "/settings?tab=watching",
      "/settings?tab=exceptions",
      "/defend/orders",
      "/harden",
    ]) {
      pages.set(path, await get(path));
    }
    pages.set("/plan", await get(planUrl));
    pages.set("/active", await get(caseUrl));
    handedOff = now;
    const fragment = /\/warrant#([\w-]+)/.exec(await get(`${planUrl}/sign`))?.[1];
    if (!fragment) throw new Error("Missing plan handoff");
    const host = "sign.wardensec.example.com";
    warrant = `https://${host}/warrant#${fragment}`;
    words = seal(plan.plan_sha256)?.words.slice(0, 2).join(" ") ?? "";
    pages.set(
      "/warrant",
      signerPage({
        page: "warrant",
        nonce: "bm9uY2U=",
        consoleOrigin: "https://wardensec.example.com",
        instanceId: plan.plan.instance_id,
        signingHostname: host,
      }),
    );
    expect(await local.scenario.planFiled(plan.plan_id, plan.plan_sha256, "Alice")).toMatchObject({ ok: true });
    now += 90_000;
    expect((await local.scenario.snapshot()).cases[0]?.status).toBe("contained");
    pages.set("/contained", await get(caseUrl));
    browser = await (PW as PwModule).chromium.launch({ args: ["--no-sandbox"] });
  }, 60_000);
  afterAll(async () => {
    await browser?.close();
  });

  for (const viewport of sizes)
    for (const colorScheme of ["light", "dark"] as const) {
      describe(`${viewport.width}×${viewport.height} ${colorScheme}`, () => {
        let ctx: Awaited<ReturnType<PwBrowser["newContext"]>>;
        let page: PwPage;
        let errors: string[];
        beforeEach(async () => {
          ctx = await browser.newContext({ viewport, colorScheme, reducedMotion: "reduce" });
          page = await ctx.newPage();
          page.setDefaultTimeout(3000);
          errors = [];
          page.on("pageerror", (error) => errors.push(error.message));
          await page.route("**/*", async (route) => {
            const { pathname, search } = new URL(route.request().url());
            const css = pathname === CONSOLE_CSS_PATH;
            const font = fontForPath(pathname);
            const body = font ? fontBytes(font) : css ? CONSOLE_STYLESHEET : pages.get(pathname + search);
            await route.fulfill({
              status: body == null ? 404 : 200,
              headers: { "content-type": font ? "font/woff2" : css ? "text/css" : "text/html; charset=utf-8" },
              body: body ?? "",
            });
          });
        });
        afterEach(async () => {
          await ctx?.close();
          expect(errors).toEqual([]);
        });
        const go = async (path: string) => {
          await page.goto(path === "/warrant" ? warrant : `https://wardensec.example.com${path}`, {
            waitUntil: "load",
          });
          await page.evaluate(
            "document.fonts.ready.then(() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true)))))",
          );
        };
        const press = async (...keys: string[]) => {
          for (const key of keys) await page.keyboard.press(key);
        };
        const focused = async (selector: string) => {
          expect(
            await page.evaluate(
              `document.activeElement.matches('${selector}') && document.activeElement.offsetWidth > 0`,
            ),
            selector,
          ).toBe(true);
        };
        const cursor = '.withpanel .row[tabindex="0"]';

        it("keeps live status clear of the breadcrumb and demo label and measures the sticky header", async () => {
          for (const path of ["/", "/cases", "/active", "/contained"]) {
            await go(path);
            expect(
              await page.evaluate(`(() => {
            const header = document.querySelector('.pagehead');
            const bar = header.querySelector('.livehead').getBoundingClientRect();
            const labels = [...header.querySelectorAll('.crumb,.demo-tag')].map(e => e.getBoundingClientRect());
            const offset = parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--sticky-header'));
            return labels.length === 2 && labels.every(r => !r.width || r.right <= bar.left || r.bottom <= bar.top || r.top >= bar.bottom)
              && bar.right <= innerWidth && header.scrollWidth <= header.clientWidth
              && (innerWidth < 861 || header.querySelector('.crumb').scrollWidth <= header.querySelector('.crumb').clientWidth)
              && Math.abs(offset - (getComputedStyle(header).position === 'sticky' ? header.getBoundingClientRect().height : 0)) < 1;
          })()`),
              path,
            ).toBe(true);
          }
        });

        it("stacks the account above the full disclosure on phones", async () => {
          for (const path of ["/active", "/contained"]) {
            await go(path);
            const boxes = await page.evaluate<
              boolean[]
            >(`[...document.querySelectorAll('.case-plan-account')].map(el => {
            const account = el.getBoundingClientRect();
            const summary = el.nextElementSibling.querySelector('summary').getBoundingClientRect();
            return account.width > 0 && summary.width > 0 && (innerWidth > 640 || account.bottom <= summary.top);
          })`);
            expect(boxes).toEqual(path === "/active" ? [true] : [true, true]);
          }
        });

        it("cycles both ways, suppresses list keys and returns from a single modal to its first opener", async () => {
          await go("/findings");
          await page.focus(cursor);
          await page.evaluate("window.triggerRow = document.activeElement");
          await press("?", "j", "ArrowDown", "Tab");
          await focused(".sheet .dialog-close");
          await press("Shift+Tab");
          await focused(".sheet .dialog-close");
          expect(await page.evaluate("document.querySelector('.app').inert && window.triggerRow.tabIndex === 0")).toBe(
            true,
          );
          await press("Control+k", "Control+k");
          await focused(".cmdk-input");
          expect(
            await page.evaluate(
              "[...document.querySelectorAll('[role=dialog][aria-modal=true]')].filter(d => d.offsetWidth).length === 1",
            ),
          ).toBe(true);
          await press("Shift+Tab");
          await focused(".cmdk .dialog-close");
          await press("Shift+Tab");
          await focused(".cmdk-input");
          await press("Tab", "Tab");
          await focused(".cmdk-input");
          await press("Tab", "?");
          await focused(".sheet .dialog-close");
          expect(await page.evaluate("document.querySelector('.cmdk').hidden")).toBe(true);
          await press("Escape");
          expect(
            await page.evaluate(
              "document.activeElement === window.triggerRow && !document.querySelector('.app').inert",
            ),
          ).toBe(true);
        });

        it("types a question mark into the command menu without opening the shortcuts sheet", async () => {
          await go("/findings");
          await press("Control+k", "?");
          await focused(".cmdk-input");
          expect(await page.evaluate("document.querySelector('.cmdk-input').value")).toBe("?");
        });

        it("keeps a chat draft and re-enables suggestions after an unsuccessful request", async () => {
          await go("/chat");
          await page.evaluate(
            `window.fetch = () => new Promise(resolve => { window.failChat = () => resolve(new Response('',{status:403})); })`,
          );
          await page.fill('.chat-form [name="q"]', "What changed?");
          await page.click(".chat-form button");
          expect(await page.evaluate("document.querySelector('[data-ask]').disabled")).toBe(true);
          await page.evaluate("window.failChat()");
          await page.waitForFunction("!document.querySelector('[data-ask]').disabled");
          expect(await page.evaluate("document.querySelector('.chat-form [name=q]').value")).toBe("What changed?");
        });

        it("restores the original label after repeated copy clicks, including clicks on a child", async () => {
          await go("/findings");
          await page.evaluate(`(() => {
            const field = document.createElement('code'), button = document.createElement('button'), inner = document.createElement('span');
            field.textContent = 'example'; inner.textContent = 'Copy as ticket'; button.append(inner);
            button.setAttribute('data-copy',''); document.body.append(field,button);
            Object.defineProperty(navigator, 'clipboard', {value: {writeText: async () => {}}});
            inner.click();
          })()`);
          await page.waitForFunction("document.body.lastElementChild.textContent === 'Copied'");
          await page.evaluate("document.body.lastElementChild.click()");
          await page.waitForFunction("document.body.lastElementChild.textContent === 'Copy as ticket'");
        });

        it("keeps the keyboard sheet inside the viewport", async () => {
          await go("/findings");
          await press("?");
          expect(await page.evaluate("document.querySelector('.sheet').scrollWidth")).toBeLessThanOrEqual(
            viewport.width,
          );
        });

        it("lets Enter activate Close without navigating", async () => {
          await go("/findings");
          await page.focus(cursor);
          await press("Control+k", "Tab");
          await focused(".dialog-close");
          await press("Enter");
          await focused(cursor);
          expect(
            await page.evaluate("location.pathname === '/findings' && document.querySelector('.cmdk').hidden"),
          ).toBe(true);
        });

        it("exposes a stable active option and reports empty results outside the listbox", async () => {
          await go("/findings");
          await press("Control+k");
          const active = () =>
            page.evaluate<string | null>(`(() => {
          const input = document.querySelector('[role=combobox][aria-expanded=true]');
          const list = document.getElementById(input.getAttribute('aria-controls'));
          const item = document.getElementById(input.getAttribute('aria-activedescendant'));
          return list.matches('[role=listbox]') && item === list.querySelector('[role=option][aria-selected=true]') ? item?.id : null;
        })()`);
          const first = await active();
          expect(first).toBeTruthy();
          await press("ArrowDown");
          const second = await active();
          expect(second).toBeTruthy();
          expect(second).not.toBe(first);
          await press("ArrowUp");
          expect(await active()).toBe(first);
          await page.fill(".cmdk-input", "Needs you");
          expect(await active()).toBe(second);
          await page.fill(".cmdk-input", "missingxyz");
          expect(
            await page.evaluate(`!document.querySelector('.cmdk-input').hasAttribute('aria-activedescendant')
          && !document.querySelector('.cmdk-list').children.length && document.querySelector('.cmdk-list + [role=status]').textContent.includes("missingxyz")`),
          ).toBe(true);
          await page.fill(".cmdk-input", "Search these findings");
          await press("Enter");
          await focused('input[name="q"]');
          expect(await page.evaluate("document.querySelector('.cmdk-input').getAttribute('aria-expanded')")).toBe(
            "false",
          );
        });

        it("moves the cursor off collapsed groups immediately, including the final group", async () => {
          for (const path of ["/findings", "/findings?sev=critical"]) {
            await go(path);
            await page.focus(".withpanel .group");
            await press("Enter");
            expect(
              await page.evaluate(`[...document.querySelectorAll('${cursor}')].map(r => r.offsetWidth > 0)`),
            ).toEqual([true]);
            await press("ArrowDown");
            await focused(cursor);
            if (path !== "/findings") {
              await focused('.group[data-group="fixed-critical"] + .rows .row');
              await page.focus('.withpanel .group[data-group="fixed-critical"]');
              await press("Enter", "ArrowDown");
              expect(await page.evaluate(`document.querySelectorAll('${cursor}').length`)).toBe(0);
              await focused('.group[data-group="fixed-critical"]');
              await press("/", "Escape");
              await focused('.withpanel [role="grid"]');
            }
          }
        });

        it("opens a grouped finding from Preview with its resource and severity, then closes on the backdrop", async () => {
          await go("/findings");
          const preview = ".finding-entry:has(.row[data-titled]) .finding-preview";
          const resource = await page.evaluate(
            `document.querySelector('${preview}').parentElement.querySelector('[data-resource]').textContent.trim()`,
          );
          await page.click(preview);
          const fields = await page.evaluate<Record<string, string>>(
            "Object.fromEntries([...document.querySelectorAll('#panel dt')].map(dt => [dt.textContent,dt.nextElementSibling.textContent]))",
          );
          expect(fields.Resource).toBe(resource);
          expect(fields.Severity).toMatch(/^[A-Z]/);
          expect(
            await page.evaluate(
              "document.querySelector('#panel .button-row').getBoundingClientRect().bottom <= innerHeight && [...document.querySelectorAll('#panel dt')].find(d => d.textContent === 'Resource').getBoundingClientRect().bottom <= innerHeight",
            ),
          ).toBe(true);
          if (viewport.width === 390) {
            expect(await page.evaluate("getComputedStyle(document.querySelector('#panel .panel-hint')).display")).toBe(
              "none",
            );
            await page.evaluate("document.elementFromPoint(10,innerHeight-10).click()");
            expect(await page.evaluate("document.querySelector('#panel').hidden")).toBe(true);
          }
        });

        it("contains focus only while details cover the list and returns to the same row", async () => {
          await go("/findings");
          await press("j");
          await focused(cursor);
          await page.evaluate("window.triggerRow = document.activeElement");
          await press("ArrowRight");
          expect(await page.evaluate("!document.querySelector('#panel').hidden")).toBe(true);
          if (viewport.width === 1440) {
            await focused(cursor);
            expect(await page.evaluate("document.querySelector('#panel').hasAttribute('aria-modal')")).toBe(false);
            await page.setViewportSize({ width: 1024, height: 768 });
            await page.waitForFunction("document.activeElement.matches('.panel-close')");
          }
          await focused(".panel-close");
          await press("Shift+Tab");
          await focused("#panel a:last-child");
          await press("Tab", "j", "ArrowDown");
          await focused(".panel-close");
          await press("Escape");
          expect(await page.evaluate("document.activeElement === window.triggerRow")).toBe(true);
          await press("ArrowRight", "Control+k");
          await focused(".cmdk-input");
          expect(await page.evaluate("document.querySelector('#panel').hidden")).toBe(true);
          await press("Escape");
          await focused(cursor);
          await press("ArrowRight", "Enter");
          await focused(cursor);
          expect(await page.evaluate("document.querySelector('#panel').hidden")).toBe(true);
        });

        it("returns search focus to the current result or an empty results region", async () => {
          await go("/findings");
          await press("j", "/");
          await focused('input[name="q"]');
          await press("Escape");
          await focused(cursor);
          await go("/findings?q=missingxyz");
          await press("/");
          await focused('input[name="q"]');
          await press("Escape");
          await focused(".withpanel");
        });

        it("keeps focus on Copy and makes manual instructions visible when the clipboard fails", async () => {
          await go("/settings?tab=alerts");
          await page.click("#s-email-confirm details > summary");
          const button = '[data-copy-from="s-email-confirm-steps"]';
          await page.focus(button);
          await page.evaluate(`window.selections = 0;
          document.querySelector('#s-email-confirm-steps').addEventListener('select', () => window.selections++);
          Object.defineProperty(navigator, 'clipboard', { configurable: true, value: {writeText: async value => { window.copied = value; }} });`);
          await press("Enter");
          await focused(button);
          expect(
            await page.evaluate(`window.selections === 0 && window.copied === document.querySelector('#s-email-confirm-steps').value
          && document.querySelector('#s-email-confirm-steps-status[role=status]').textContent === 'Copied'`),
          ).toBe(true);
          await page.evaluate("navigator.clipboard.writeText = async () => { throw new Error('Denied'); }");
          await press("Enter");
          await focused(button);
          expect(await page.evaluate("document.querySelector('#s-email-confirm-steps-status').textContent")).toContain(
            "copy the text below",
          );
          await press("Tab");
          await focused("#s-email-confirm-steps");
          await page.focus(button);
          await page.evaluate("navigator.clipboard.writeText = null; document.execCommand = () => false");
          await press("Enter");
          await focused(button);
        });

        it("links Settings labels to controls and names object groups", async () => {
          for (const [tab, id] of [
            ["watching", "s-assets-classes-v-0"],
            ["watching", "s-rules-custom-v"],
            ["exceptions", "s-cognito-pools-v"],
          ] as const) {
            await go(`/settings?tab=${tab}`);
            expect(
              await page.evaluate(
                "[...document.querySelectorAll('label[for]')].filter(l => !l.control).map(l => l.htmlFor)",
              ),
              tab,
            ).toEqual([]);
            expect(
              await page.evaluate(
                `document.querySelector('[id^="${id}-"]').closest('fieldset').querySelector(':scope > legend').textContent`,
              ),
            ).toBe(id.includes("classes") ? "Matches" : "Value");
          }
        });

        it("starts standalone sections at level two without skipping nested levels", async () => {
          for (const path of ["/plan", "/defend/orders", "/harden"]) {
            await go(path);
            const levels = await page.evaluate<number[]>(
              "[...document.querySelectorAll('main :is(h1,h2,h3,h4)')].map(h => Number(h.tagName[1]))",
            );
            expect(levels.slice(0, 2), path).toEqual([1, 2]);
            expect(
              levels.every((n, i) => n <= (levels[i - 1] ?? 0) + 1),
              path,
            ).toBe(true);
          }
        });

        it("keeps the disabled Signer label legible before and after a mismatch", async () => {
          // The Signer closes its gate at the plan's deadline, so the page opens at the hand-off's own time.
          await page.addInitScript(`Date.now = () => ${handedOff};`);
          await go("/warrant");
          await page.waitForFunction("document.querySelector('.sign-bar button.primary')");
          for (const value of ["", "wrong words", words, ""]) {
            await page.fill("#sign-gate-input", value);
            const style = await page.evaluate<{
              ink: string;
              fill: string;
              border: string;
              disabled: boolean;
            }>(`(() => {
            const button = document.querySelector('.sign-bar button.primary');
            const css = getComputedStyle(button);
            return {ink:css.color, fill:css.backgroundColor, border:css.borderTopStyle, disabled:button.disabled};
          })()`);
            expect(style.disabled).toBe(value !== words);
            expect(style.border).toBe(style.disabled ? "dashed" : "solid");
            const pair = [luminance(style.ink), luminance(style.fill)];
            expect((Math.max(...pair) + 0.05) / (Math.min(...pair) + 0.05)).toBeGreaterThanOrEqual(4.5);
          }
        });
      });
    }
});

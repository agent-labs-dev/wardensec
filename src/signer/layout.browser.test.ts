import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type Browser, launch, PLAYWRIGHT, type Tab } from "./__fixtures__/chromium.js";
import {
  attempt,
  attempts,
  button,
  CANCELED,
  fragment,
  OPEN_MS,
  REFUSED,
  type Scene,
  SETUP_CHOICES,
  SIGNING,
  show,
  timed,
  until,
  VIEWPORTS,
} from "./__fixtures__/scenes.js";

// Where the signer's boxes land on a real screen: nothing covers a field of the record being signed, at any scroll, and
// the six check words are always two rows of three.

const REQUIRED = process.env.WD_BROWSER_REQUIRED === "1";
// A directory for a picture of each page at each size, for a person to look at.
const SHOTS = process.env.WD_SIGNER_SHOTS ?? "";

const ATTEMPTS = await attempts();
const TIMED = await timed();

const FIELDS =
  "section.warrant dt, section.warrant dd, section.decision dt, section.decision dd, ol.sign-steps > li, section.approving";

// Run in the page. A field is covered when its box meets the bar's, or when what is painted at its middle is the bar.
const OVERLAP = `(() => {
  const bar = document.querySelector("div.sign-bar");
  if (bar === null) return { position: "missing", hits: [], overflow: 0 };
  const b = bar.getBoundingClientRect();
  const hits = [...document.querySelectorAll(${JSON.stringify(FIELDS)})].filter((el) => {
    if (!el.checkVisibility({ contentVisibilityAuto: true }) || bar.contains(el)) return false;
    const r = el.getBoundingClientRect();
    if (r.left < b.right - 0.5 && b.left < r.right - 0.5 && r.top < b.bottom - 0.5 && b.top < r.bottom - 0.5) return true;
    const at = document.elementFromPoint((r.left + r.right) / 2, (r.top + r.bottom) / 2);
    return at !== null && bar.contains(at);
  }).map((el) => el.textContent.trim().slice(0, 60));
  return {
    position: getComputedStyle(bar).position,
    hits,
    overflow: document.documentElement.scrollWidth - window.innerWidth,
  };
})()`;

const GRIDS = `[...document.querySelectorAll("ol.check-words, ol.seal-chips")]
  .filter((ol) => ol.getClientRects().length > 0)
  .map((ol) => {
    const items = [...ol.querySelectorAll(":scope > li")];
    const boxes = items.map((li) => li.getBoundingClientRect());
    const rows = new Map();
    for (const r of boxes) rows.set(Math.round(r.top / 4), (rows.get(Math.round(r.top / 4)) ?? 0) + 1);
    const widths = boxes.map((r) => r.width);
    return {
      count: items.length,
      rows: [...rows.values()],
      spread: Math.max(...widths) - Math.min(...widths),
      clipped: items.filter((li) => li.scrollWidth > li.clientWidth + 1 || li.scrollHeight > li.clientHeight + 1)
        .map((li) => li.textContent),
      cut: items.map((li) => getComputedStyle(li))
        .filter((s) => s.textOverflow === "ellipsis" || s.overflowX !== "visible" || s.whiteSpace !== "normal").length,
    };
  })`;

// Every chip given a word no list holds: it wraps inside its own box, whole.
const LONG_WORDS = `document.querySelectorAll("ol.check-words > li, ol.seal-chips > li")
  .forEach((li) => { li.textContent = "incomprehensibilities"; })`;

// Every value set in the mono face keeps inside its own cell, and a setting's cells stack on a phone.
const VALUES = `(() => {
  const shown = (q) => [...document.querySelectorAll(q)].filter((el) => el.getClientRects().length > 0);
  return {
    spilled: shown(".hash-pair > span, p.arn, p.arn > span, section.warrant dd, section.decision dd")
      .filter((el) => {
        const cell = el.closest("dd, section").getBoundingClientRect();
        const r = el.getBoundingClientRect();
        return el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).display !== "inline" ||
          r.right > cell.right + 0.5;
      }).map((el) => el.textContent.slice(0, 60)),
    settings: shown("dl.setting").length,
    settingColumns: [...new Set(shown("dl.setting").map((dl) => getComputedStyle(dl).gridTemplateColumns.split(" ").length))],
    arnSizes: [...new Set(shown("p.arn").map((p) => getComputedStyle(p).fontSize))],
  };
})()`;

interface Values {
  spilled: string[];
  settings: number;
  settingColumns: number[];
  arnSizes: string[];
}

interface Grid {
  count: number;
  rows: number[];
  spread: number;
  clipped: string[];
  cut: number;
}

async function withTab(
  browser: Browser,
  scene: Scene,
  size: (typeof VIEWPORTS)[number],
  use: (tab: Tab) => Promise<void>,
  reach: (tab: Tab) => Promise<void> = (tab) => show(tab, scene),
) {
  const tab = await browser.newPage({ colorScheme: "dark", reducedMotion: "reduce" });
  const errors: string[] = [];
  tab.on("pageerror", (e) => errors.push(e.message));
  try {
    await tab.setViewportSize(size);
    await reach(tab);
    if (SHOTS !== "") {
      await tab.screenshot({ path: join(SHOTS, `${scene.name}-${size.width}x${size.height}.png`), fullPage: true });
    }
    await use(tab);
    expect(errors).toEqual([]);
  } finally {
    await tab.close();
  }
}

describe.skipIf(PLAYWRIGHT === null && !REQUIRED)("the signer in a real browser", () => {
  let browser: Browser;
  beforeAll(async () => {
    if (PLAYWRIGHT === null) throw new Error("WD_BROWSER_REQUIRED=1 and no playwright resolves");
    browser = await launch(PLAYWRIGHT);
  }, 120_000);
  afterAll(() => browser?.close());

  for (const scene of SIGNING) {
    it(`${scene.name}: the sign bar covers nothing and the check words are three by two`, {
      timeout: 120_000,
    }, async () => {
      for (const size of VIEWPORTS) {
        await withTab(browser, scene, size, async (tab) => {
          const at = `${scene.name} at ${size.width}`;
          const bare = `[...document.querySelectorAll("main *:not(.nm-q)")].filter((el) => el.checkVisibility() &&
            [...el.childNodes].some((n) => n.nodeType === 3 && /[‹›]/.test(n.data))).map((el) => el.textContent)`;
          expect(await tab.evaluate<string[]>(bare), `${at}: names with bare quote marks`).toEqual([]);
          for (const folds of ["as drawn", "open"]) {
            if (folds === "open")
              await tab.evaluate("document.querySelectorAll('details').forEach((d) => { d.open = true; })");
            for (const part of [0, 0.5, 1]) {
              await tab.evaluate(
                `window.scrollTo(0, (document.documentElement.scrollHeight - window.innerHeight) * ${part})`,
              );
              const said = await tab.evaluate<{ position: string; hits: string[]; overflow: number }>(OVERLAP);
              const where = `${at}, folds ${folds}, scrolled ${part}`;
              expect(said, where).toEqual({ position: "static", hits: [], overflow: 0 });
            }
          }
          const values = await tab.evaluate<Values>(VALUES);
          const phone = size.width < 560;
          expect(values.spilled, at).toEqual([]);
          expect(values.settings > 0, `${at}: a setting's own list`).toBe(scene.name === "signer-enrol");
          if (values.settings > 0) expect(values.settingColumns, at).toEqual([phone ? 1 : 2]);
          expect(values.arnSizes, at).toEqual(scene.name === "signer-act" ? [phone ? "20px" : "28px"] : []);
          // The check picture is Paper on the canvas: brass marks the signed state and nothing here is signed yet.
          const [lit, paper] = await tab.evaluate<string[]>(`(() => {
            const cell = document.querySelector("svg.sigil-svg path, .sigil .cell.seal");
            const drawn = cell === null ? null : getComputedStyle(cell);
            return [cell?.tagName === "path" ? drawn?.fill : drawn?.backgroundColor, getComputedStyle(document.body).color];
          })()`);
          expect(lit, at).toBe(paper);
          const grids = await tab.evaluate<Grid[]>(GRIDS);
          // A plan's words wait for its gate; every other page shows them from the start.
          if (scene.name === "signer-plan") expect(grids, at).toEqual([]);
          else expect(grids.length, at).toBeGreaterThan(0);
          for (const g of grids) {
            expect({ count: g.count, rows: g.rows, clipped: g.clipped, cut: g.cut }, at).toEqual({
              count: 6,
              rows: [3, 3],
              clipped: [],
              cut: 0,
            });
            expect(g.spread, at).toBeLessThanOrEqual(2.5);
          }
          await tab.evaluate(LONG_WORDS);
          for (const g of await tab.evaluate<Grid[]>(GRIDS)) {
            expect({ rows: g.rows, clipped: g.clipped }, `${at}, long words`).toEqual({ rows: [3, 3], clipped: [] });
          }
          expect(
            await tab.evaluate<number>("document.documentElement.scrollWidth - window.innerWidth"),
            `${at}, long words`,
          ).toBe(0);
        });
      }
    });
  }

  // What a person sees while the passkey prompt is open, after it failed, and when the page will not ask for it.
  for (const a of ATTEMPTS) {
    it(`${a.name}: says where the attempt stands, in view, with only the buttons that still work`, {
      timeout: 120_000,
    }, async () => {
      for (const size of VIEWPORTS) {
        await withTab(
          browser,
          a,
          size,
          async (tab) => {
            const at = `${a.name} at ${size.width}`;
            const said = await tab.evaluate<Record<string, unknown>>(`(() => {
              const line = [...document.querySelectorAll("main [role=status], main [role=alert]")]
                .find((p) => p.textContent.includes(${JSON.stringify(a.says)}));
              const box = line?.getBoundingClientRect();
              return {
                // Pixels of the line above or below the screen; null when the page does not say it.
                offScreen: box === undefined || box.height === 0 ? null
                  : Math.max(0, Math.round(-box.top), Math.round(box.bottom - window.innerHeight)),
                enabled: [...document.querySelectorAll("main button")]
                  .filter((b) => b.checkVisibility() && !b.disabled).map((b) => b.textContent),
                overflow: document.documentElement.scrollWidth - window.innerWidth,
              };
            })()`);
            expect(said, at).toEqual({ offScreen: 0, enabled: a.enabled, overflow: 0 });
          },
          (tab) => attempt(tab, a),
        );
      }
    });
  }

  // The next try is the button, so what went wrong is said where the button is, wherever the person had scrolled it.
  for (const a of CANCELED) {
    it(`${a.name}: the message and the button to press again are on the screen together`, {
      timeout: 120_000,
    }, async () => {
      const label = a.press[0] ?? "";
      for (const size of VIEWPORTS) {
        for (const block of ["start", "end"]) {
          const tried = async (tab: Tab) => {
            await tab.addInitScript({ content: a.browser });
            await show(tab, a);
            await until(tab, `${button(label)} !== undefined`);
            await tab.evaluate(`${button(label)}.scrollIntoView({ block: ${JSON.stringify(block)} })`);
            await tab.evaluate(`${button(label)}.click()`);
            await until(tab, `document.querySelector("main").textContent.includes(${JSON.stringify(a.says)})`);
          };
          await withTab(
            browser,
            { ...a, name: `${a.name}-${block}` },
            size,
            async (tab) => {
              const said = await tab.evaluate<Record<string, unknown>>(`(() => {
                const line = [...document.querySelectorAll("main p[role=alert]")]
                  .find((p) => p.textContent.includes(${JSON.stringify(a.says)}));
                const whole = (el) => {
                  const b = el.getBoundingClientRect();
                  return b.height > 0 && b.top >= -0.5 && b.bottom <= window.innerHeight + 0.5 && b.left >= 0
                    && b.right <= window.innerWidth;
                };
                const title = document.querySelector("#signer-lede");
                return { line: whole(line), button: whole(${button(label)}), look: line.className, title: title.className };
              })()`);
              expect(said, `${a.name} at ${size.width}, button at the ${block}`).toEqual({
                line: true,
                button: true,
                look: "flash error",
                title: "lede",
              });
            },
            tried,
          );
        }
      }
    });
  }

  for (const scene of Object.values(SETUP_CHOICES)) {
    it(`${scene.name}: what setup chose is said in words at the top, and its exact text is in the fold`, {
      timeout: 120_000,
    }, async () => {
      for (const size of VIEWPORTS) {
        await withTab(browser, scene, size, async (tab) => {
          const at = `${scene.name} at ${size.width}`;
          const read = await tab.evaluate<Record<string, unknown>>(`(() => {
            const top = [...document.querySelectorAll("dl.glance dd.setup-summary")];
            const fold = [...document.querySelectorAll("details.rows-group")]
              .find((d) => d.querySelector("summary").textContent.startsWith("Settings chosen at setup"));
            const raw = [...fold.querySelectorAll("dd")].filter((d) => /^[[{]/.test(d.textContent));
            const seen = { summaries: top.length, json: /[{}\\[\\]"]/.test(top.map((d) => d.textContent).join("")),
              closed: !fold.open, hidden: raw.length === 2 && raw.every((d) => !d.checkVisibility()),
              tallest: Math.max(...top.map((d) => d.getBoundingClientRect().height)) <= window.innerHeight };
            fold.open = true;
            return { ...seen, exact: raw.every((d) => d.checkVisibility()),
              overflow: document.documentElement.scrollWidth - window.innerWidth };
          })()`);
          expect(read, at).toEqual({
            summaries: 2,
            json: false,
            closed: true,
            hidden: true,
            tallest: true,
            exact: true,
            overflow: 0,
          });
        });
      }
    });
  }

  // The deadline passing over an open page. Nothing here presses a button after it, so what turns the page off is the
  // page. The clock runs for the first case and is moved by the others, as a laptop that slept finds it.
  const SIGN = "Sign with your passkey";
  const MAKE = "Make a passkey";
  const APPROVE = "Approve with a passkey you already have";
  const press = async (tab: Tab, label: string) => {
    await until(tab, `${button(label)} !== undefined`);
    await tab.evaluate(`${button(label)}.click()`);
  };
  const crossing = (scene: Scene, use: (tab: Tab) => Promise<void>) =>
    withTab(browser, scene, VIEWPORTS[0], use, async (tab) => {
      await tab.addInitScript({ content: TIMED.browser });
      await show(tab, scene);
    });
  const late = (tab: Tab, says: string) =>
    until(tab, `document.querySelector("#signer-lede").textContent.includes(${JSON.stringify(says)})`);
  const answer = (tab: Tab) => tab.evaluate("window.seen.answer()");
  const over = `window.clock += ${16 * 60_000}`;
  // Set before the page's own clock is, so that one runs on from where show() puts it.
  const RUNNING = `Object.defineProperty(window, "clock", {
    set(at) { window.opened = at; window.from = performance.now(); },
    get() { return window.opened + performance.now() - window.from; },
  });`;
  const seen = (tab: Tab) =>
    tab.evaluate<Record<string, number>>(`(() => {
      const { create, get, sent } = window.seen;
      const on = [...document.querySelectorAll("main button, main input")].filter((b) => !b.disabled).length;
      return { create, get, sent, on };
    })()`);

  for (const [scene, label, says] of [
    [TIMED.sign, SIGN, "The time to sign this ended. Nothing was signed."],
    [TIMED.enrol, MAKE, "The time to make this passkey ended. No passkey was added to Warden."],
  ] as const) {
    it(`${scene.name}: an open page turns itself off as its deadline passes`, { timeout: 120_000 }, async () => {
      // The page opens with its last second and a half left and its clock running.
      const start = OPEN_MS - 1500;
      await withTab(
        browser,
        scene,
        VIEWPORTS[0],
        async (tab) => {
          expect((await seen(tab)).on, "before the deadline").toBeGreaterThan(0);
          await late(tab, says);
          expect(await seen(tab)).toEqual({ create: 0, get: 0, sent: 0, on: 0 });
          expect(await tab.evaluate<number>("Date.now() - window.opened")).toBeGreaterThan(1500);
        },
        async (tab) => {
          await tab.addInitScript({ content: TIMED.browser });
          await tab.addInitScript({ content: RUNNING });
          await show(tab, { ...scene, minutes: start / 60_000 });
        },
      );
    });

    it(`${scene.name}: a tab that slept past its deadline is off when it is looked at`, {
      timeout: 120_000,
    }, async () => {
      for (const wake of [
        "document.dispatchEvent(new Event('visibilitychange'))",
        "dispatchEvent(new Event('focus'))",
      ]) {
        await crossing(scene, async (tab) => {
          await until(tab, `${button(label)} !== undefined`);
          await tab.evaluate(over);
          await tab.evaluate(wake);
          await late(tab, says);
          expect(await seen(tab), wake).toEqual({ create: 0, get: 0, sent: 0, on: 0 });
        });
      }
    });
  }

  it("hands over a signature that came in time, and none that came after the deadline", {
    timeout: 120_000,
  }, async () => {
    for (const ended of [false, true]) {
      await crossing(TIMED.sign, async (tab) => {
        await press(tab, SIGN);
        await until(tab, "window.seen.get === 1");
        if (ended) await tab.evaluate(over);
        await answer(tab);
        if (ended) await late(tab, "The time to sign this ended. No signature was sent.");
        else await until(tab, "window.seen.sent === 1");
        expect(await seen(tab)).toEqual({ create: 0, get: 1, sent: ended ? 0 : 1, on: 0 });
      });
    }
  });

  it("adds a passkey in time, and stops at whichever step the deadline falls in", { timeout: 120_000 }, async () => {
    const LATE = "The time to make this passkey ended. No passkey was added to Warden.";
    for (const [falls, want] of [
      ["never", { create: 1, get: 1, sent: 1, on: 1 }],
      ["before any passkey", { create: 0, get: 0, sent: 0, on: 0 }],
      ["while the new passkey is made", { create: 1, get: 0, sent: 0, on: 0 }],
      ["before the approval", { create: 1, get: 0, sent: 0, on: 0 }],
      ["while the approval is asked for", { create: 1, get: 1, sent: 0, on: 0 }],
    ] as const) {
      await crossing(TIMED.enrol, async (tab) => {
        const steps: [string, () => Promise<unknown>][] = [
          ["before any passkey", () => press(tab, MAKE)],
          ["while the new passkey is made", () => until(tab, "window.seen.create === 1").then(() => answer(tab))],
          ["before the approval", () => press(tab, APPROVE)],
          ["while the approval is asked for", () => until(tab, "window.seen.get === 1").then(() => answer(tab))],
        ];
        for (const [step, act] of steps) {
          if (step !== falls) {
            await act();
            continue;
          }
          await until(
            tab,
            step.startsWith("while")
              ? "window.seen.answer !== null"
              : `${button(step === "before the approval" ? APPROVE : MAKE)} !== undefined`,
          );
          await tab.evaluate(over);
          await act();
          break;
        }
        if (falls === "never") await until(tab, "window.seen.sent === 1");
        else await late(tab, LATE);
        expect(await seen(tab), falls).toEqual(want);
      });
    }
  });

  // The last millisecond each page's reply is taken in, and one more: the clock moves while the page works out what the
  // passkey signs, between the press and the prompt.
  const HOLD = "window.seen.hold = true";
  const paused = (tab: Tab) => until(tab, "window.seen.held.length > 0");
  const release = (tab: Tab) => tab.evaluate("window.seen.release()");
  const wentOn = (tab: Tab) =>
    until(
      tab,
      `window.seen.create + window.seen.get > (window.asked ?? 0) ||
        document.querySelector("#signer-lede").textContent.startsWith("The time to ")`,
    );
  const REGISTER = "Create passkey";
  const CONFIRM = "Confirm and record";
  const HELD = "Sign with a passkey you already hold";
  const REMOVE = "Remove this passkey";
  const TEST_RUN = "Sign test run";
  const FRESH_MS = 15 * 60_000;
  const none = { create: 0, get: 0, sent: 0, on: 0 };

  for (const [name, scene, last, label, says] of [
    ["Sign", TIMED.sign, OPEN_MS, SIGN, "The time to sign this ended. Nothing was signed."],
    ["Make", TIMED.enrol, OPEN_MS, MAKE, "The time to make this passkey ended."],
    ["Sign test run", TIMED.testRun, 2 * FRESH_MS - 1, TEST_RUN, "The time to sign this test run ended."],
    ["Remove", TIMED.remove, FRESH_MS, REMOVE, "The time to remove this passkey ended. Nothing was removed."],
  ] as const) {
    it(`${name}: asks for no passkey when the deadline passes while the challenge is worked out`, async () => {
      for (const crossed of [false, true]) {
        await crossing({ ...scene, minutes: last / 60_000 }, async (tab) => {
          await until(tab, `${button(label)} !== undefined`);
          await tab.evaluate(HOLD);
          await press(tab, label);
          await paused(tab);
          if (crossed) await tab.evaluate("window.clock += 1");
          await release(tab);
          await wentOn(tab);
          if (!crossed) {
            expect(await tab.evaluate<number>("window.seen.create + window.seen.get")).toBe(1);
            return;
          }
          expect(await seen(tab)).toEqual(none);
          await late(tab, says);
        });
      }
    });
  }

  it("Approve: asks for no passkey when the deadline passes while its challenge is worked out", async () => {
    await crossing({ ...TIMED.enrol, minutes: OPEN_MS / 60_000 }, async (tab) => {
      await press(tab, MAKE);
      await until(tab, "window.seen.create === 1");
      await answer(tab);
      await until(tab, `${button(APPROVE)} !== undefined`);
      await tab.evaluate(HOLD);
      await press(tab, APPROVE);
      // The finished record is hashed and drawn first; the digest held after that is the challenge.
      await paused(tab);
      await release(tab);
      await until(tab, "document.querySelector('section.finished') !== null && window.seen.held.length > 0");
      await tab.evaluate("window.asked = 1; window.clock += 1");
      await release(tab);
      await wentOn(tab);
      expect(await seen(tab)).toEqual({ ...none, create: 1 });
      await late(tab, "The time to make this passkey ended. No passkey was added to Warden.");
    });
  });

  it("a decision never offers its button when the deadline passes while its challenge is worked out", async () => {
    await withTab(
      browser,
      TIMED.decision,
      VIEWPORTS[0],
      async (tab) => {
        await paused(tab);
        await tab.evaluate("window.clock += 1");
        await release(tab);
        await tab.evaluate("new Promise((r) => setTimeout(r, 50))");
        await tab.evaluate("document.querySelector('main button').click()");
        await late(tab, "The time to sign this ended. Nothing was signed.");
        expect(await seen(tab)).toEqual(none);
      },
      async (tab) => {
        await tab.addInitScript({ content: `${TIMED.browser} ${HOLD};` });
        await show(tab, { ...TIMED.decision, minutes: FRESH_MS / 60_000 });
      },
    );
  });

  for (const [scene, label, says] of [
    [TIMED.decision, "Sign with passkey", "The time to sign this ended. Nothing was signed."],
    [TIMED.testRun, TEST_RUN, "The time to sign this test run ended. No signature was sent."],
    [TIMED.register, REGISTER, "The time to register this passkey ended. No passkey was added to Warden."],
    [TIMED.remove, REMOVE, "The time to remove this passkey ended. Nothing was removed."],
  ] as const) {
    const gone = scene === TIMED.testRun ? 30 : 16;
    it(`${scene.name}: opened too late it is off, and an open tab goes off when it is looked at`, async () => {
      await crossing({ ...scene, minutes: gone }, async (tab) => {
        await late(tab, says);
        await tab.evaluate("[...document.querySelectorAll('main button')].forEach((b) => b.click())");
        expect(await seen(tab)).toEqual(none);
      });
      for (const wake of ["document.dispatchEvent(new Event('visibilitychange'))", "dispatchEvent(new Event('focus'))"])
        await crossing(scene, async (tab) => {
          await until(tab, `${button(label)} !== undefined`);
          await tab.evaluate(`window.clock += ${gone * 60_000}`);
          await tab.evaluate(wake);
          await late(tab, says);
          // A clock set back does not turn it on again.
          await tab.evaluate(`window.clock -= ${gone * 60_000}`);
          await tab.evaluate(wake);
          expect(await seen(tab), wake).toEqual(none);
        });
    });

    it(`${scene.name}: goes off by itself as its deadline passes`, async () => {
      await withTab(
        browser,
        scene,
        VIEWPORTS[0],
        async (tab) => {
          expect((await seen(tab)).on, "before the deadline").toBeGreaterThan(0);
          await late(tab, says);
          expect(await seen(tab)).toEqual(none);
        },
        async (tab) => {
          await tab.addInitScript({ content: `${TIMED.browser} ${RUNNING}` });
          await show(tab, { ...scene, minutes: (scene === TIMED.testRun ? 30 : 15) - 1 / 40 });
        },
      );
    });

    if (scene === TIMED.register) continue;
    it(`${scene.name}: hands over a signature that came in time, and none that came after`, async () => {
      const pass = `window.clock += ${gone * 60_000}`;
      for (const ended of ["never", "before the press", "while the passkey is asked for"])
        await crossing(scene, async (tab) => {
          await until(tab, `${button(label)} !== undefined`);
          if (ended === "before the press") await tab.evaluate(pass);
          await press(tab, label);
          if (ended !== "before the press") {
            await until(tab, "window.seen.get === 1");
            if (ended !== "never") await tab.evaluate(pass);
            await answer(tab);
          }
          if (ended === "never") await until(tab, "window.seen.sent === 1");
          else await late(tab, "The time to ");
          const get = ended === "before the press" ? 0 : 1;
          expect(await seen(tab), ended).toEqual({ ...none, get, sent: ended === "never" ? 1 : 0 });
        });
    });
  }

  for (const [falls, want] of [
    ["never", { create: 1, get: 2, sent: 1 }],
    ["before any passkey", { create: 0, get: 0, sent: 0 }],
    ["while the new passkey is made", { create: 1, get: 0, sent: 0 }],
    ["before the first signature", { create: 1, get: 0, sent: 0 }],
    ["while the first signature is asked for", { create: 1, get: 1, sent: 0 }],
    ["before the second signature", { create: 1, get: 1, sent: 0 }],
    ["while the second signature is asked for", { create: 1, get: 2, sent: 0 }],
  ] as const) {
    it(`registers a further passkey, and stops at whichever step the deadline falls in: ${falls}`, async () => {
      await crossing(TIMED.register, async (tab) => {
        const steps: [string, string, () => Promise<unknown>][] = [
          ["before any passkey", `${button(REGISTER)} !== undefined`, () => press(tab, REGISTER)],
          ["while the new passkey is made", "window.seen.create === 1", () => answer(tab)],
          ["before the first signature", `${button(CONFIRM)} !== undefined`, () => press(tab, CONFIRM)],
          ["while the first signature is asked for", "window.seen.get === 1", () => answer(tab)],
          ["before the second signature", `${button(HELD)} !== undefined`, () => press(tab, HELD)],
          ["while the second signature is asked for", "window.seen.get === 2", () => answer(tab)],
        ];
        for (const [step, reached, act] of steps) {
          await until(tab, reached);
          if (step === falls) await tab.evaluate(over);
          await act();
          if (step === falls) break;
        }
        if (falls === "never") await until(tab, "window.seen.sent === 1");
        else await late(tab, "The time to register this passkey ended. No passkey was added to Warden.");
        const { on, ...calls } = await seen(tab);
        expect(calls).toEqual(want);
        if (falls !== "never") expect(on).toBe(0);
      });
    });
  }

  it("opens a second link given to the same tab", { timeout: 120_000 }, async () => {
    const [first, second] = SIGNING.filter((s) => s.path === "/warrant" && s.instance === "acme-prod");
    if (first === undefined || second === undefined) throw new Error("needs two records of one install");
    await withTab(browser, first, VIEWPORTS[0], async (tab) => {
      const heading = `document.querySelector("section.decision h2")?.textContent ?? ""`;
      const before = await tab.evaluate<string>(heading);
      await tab.evaluate(`location.hash = ${JSON.stringify(fragment(second))}`);
      await until(tab, `![${JSON.stringify(before)}, ""].includes(${heading})`);
    });
  });

  for (const scene of REFUSED) {
    it(`${scene.name}: one framed card, its title inside, and no button that signs`, { timeout: 120_000 }, async () => {
      for (const size of VIEWPORTS) {
        await withTab(browser, scene, size, async (tab) => {
          const said = await tab.evaluate<Record<string, unknown>>(`(() => {
            const cards = document.querySelectorAll("section.refusal-card");
            return {
              cards: cards.length,
              framed: getComputedStyle(cards[0]).borderTopWidth !== "0px",
              titled: cards[0].querySelector("h1") !== null,
              primary: document.querySelectorAll("div.sign-bar").length,
              overflow: document.documentElement.scrollWidth - window.innerWidth,
            };
          })()`);
          expect(said, `${scene.name} at ${size.width}`).toEqual({
            cards: 1,
            framed: true,
            titled: true,
            primary: 0,
            overflow: 0,
          });
        });
      }
    });
  }
});

import { createRequire } from "node:module";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PLAN_READY_S } from "../src/console/__fixtures__/scenarios.js";
import { NOW } from "../src/console/__fixtures__/signing.js";
import { localConsole } from "./console-local.js";

// Real-browser proof for the handoff withdrawal (H1), the case plan swap (M1) and the live header row (L1):
// actual served HTML, the shipped stylesheet and the shipped polling scripts, measured in Chromium.
// Playwright is loaded with literal module names so the open-core scan can see every load.

const REQUIRED = process.env.WD_BROWSER_REQUIRED === "1";

interface PwPage {
  goto(url: string, o: { waitUntil: "load" }): Promise<unknown>;
  evaluate<T>(script: string): Promise<T>;
  waitForTimeout(ms: number): Promise<void>;
  keyboard: { press(key: string): Promise<void> };
  route(
    url: string,
    h: (r: {
      request(): { method(): string; url(): string; postData(): string | null };
      fulfill(o: { status: number; headers: Record<string, string>; body: Buffer }): Promise<void>;
    }) => Promise<void>,
  ): Promise<void>;
}
interface PwBrowser {
  newContext(o: {
    viewport: { width: number; height: number };
  }): Promise<{ newPage(): Promise<PwPage>; close(): Promise<void> }>;
  close(): Promise<void>;
}
interface PwModule {
  chromium: { launch(o?: { executablePath?: string; args?: string[] }): Promise<PwBrowser> };
}

function loadPlaywright(): PwModule | null {
  const require = createRequire(import.meta.url);
  try {
    return require("playwright-core") as PwModule;
  } catch {
    // next literal place
  }
  try {
    return require("playwright") as PwModule;
  } catch {
    // next literal place
  }
  try {
    return require("/opt/node-tools/node_modules/playwright") as PwModule;
  } catch {
    return null;
  }
}

const PW = loadPlaywright();
const CAN_RUN = PW !== null;

interface Source {
  serve(
    method: string,
    url: string,
    body: string | null,
  ): Promise<{ status: number; headers: Record<string, string | readonly string[]>; body: string | Uint8Array }>;
  snapshot(): Promise<{ plans: { plan_id: string; case_id: string; stage: string }[]; cases: { case_id: string }[] }>;
  setT(s: number): void;
}

async function attackSource(): Promise<Source> {
  let t = 0;
  const c = await localConsole({ WARDEN_LOCAL_SCENARIO: "attack" } as NodeJS.ProcessEnv, {
    wall: () => NOW.getTime() + t * 1000,
    board: { total: 120, critical: 10 },
  });
  const serve: Source["serve"] = async (method, url, body) => {
    const r = await c.serve({ method, url, headers: { cookie: "wardensec_local_as=alice" }, body: body ?? "" });
    return { status: r.status, headers: r.headers, body: r.body };
  };
  await serve("GET", "/live.json", null);
  t = PLAN_READY_S + 5;
  await serve("GET", "/live.json", null);
  return {
    serve,
    snapshot: async () => {
      if (c.scenario === undefined) throw new Error("no scenario");
      return (await c.scenario.snapshot()) as unknown as {
        plans: { plan_id: string; case_id: string; stage: string }[];
        cases: { case_id: string }[];
      };
    },
    setT: (s: number) => {
      t = s;
    },
  };
}

describe.skipIf(!CAN_RUN && !REQUIRED)("console polish in a real browser", () => {
  let browser: PwBrowser;

  beforeAll(async () => {
    if (PW === null) throw new Error("WD_BROWSER_REQUIRED=1 and no playwright module resolves");
    const exe = process.env.WD_CHROME;
    browser = await PW.chromium.launch({
      ...(exe === undefined || exe === "" ? {} : { executablePath: exe }),
      args: ["--no-sandbox", "--disable-dev-shm-usage", "--font-render-hinting=none"],
    });
  });

  afterAll(async () => {
    await browser?.close();
  });

  const openPage = async (source: Source, url: string, width = 1440, height = 900) => {
    const context = await browser.newContext({ viewport: { width, height } });
    const page = await context.newPage();
    await page.route("http://polish.test/**", async (route) => {
      const req = route.request();
      const u = new URL(req.url());
      const r = await source.serve(req.method(), u.pathname + u.search, req.postData());
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(r.headers)) headers[k] = Array.isArray(v) ? v.join(", ") : String(v);
      delete headers["content-length"];
      await route.fulfill({
        status: r.status,
        headers,
        body: typeof r.body === "string" ? Buffer.from(r.body, "utf8") : Buffer.from(r.body),
      });
    });
    await page.goto(`http://polish.test${url}`, { waitUntil: "load" });
    return { context, page };
  };

  it("H1: an open sign hand-off removes the stale sign action from the DOM and from Tab order when the plan is replaced", async () => {
    const source = await attackSource();
    const snap = await source.snapshot();
    const plan = snap.plans[0];
    if (plan === undefined) throw new Error("no drafted plan in the attack fixture");
    const { context, page } = await openPage(source, `/defend/plans/${plan.plan_id}/sign`);
    try {
      const before = await page.evaluate<{ present: boolean; height: number }>(`(() => {
        const a = document.querySelector('#signer-handoff');
        return { present: a !== null, height: a ? a.getBoundingClientRect().height : 0 };
      })()`);
      expect(before.present).toBe(true);
      expect(before.height).toBeGreaterThan(0);
      source.setT(205);
      await page.waitForTimeout(3500);
      const after = await page.evaluate<{
        present: boolean;
        goneVisible: boolean;
        href: string;
        tabbable: string[];
      }>(`(() => {
        const gone = document.querySelector('[data-plan-field="gone"]');
        const link = document.querySelector('[data-superseded-link]');
        const tabbable = Array.from(document.querySelectorAll('a[href], button, summary, [tabindex]'))
          .filter((e) => !e.hasAttribute('disabled') && e.getClientRects().length > 0)
          .map((e) => e.id || e.getAttribute('href') || e.textContent.trim().slice(0, 20));
        return {
          present: document.querySelector('#signer-handoff') !== null,
          goneVisible: gone !== null && gone.getClientRects().length > 0 && gone.getBoundingClientRect().height > 0,
          href: link ? link.getAttribute('href') : '',
          tabbable,
        };
      })()`);
      expect(after.present).toBe(false);
      expect(after.goneVisible).toBe(true);
      expect(after.href).toMatch(/^\/defend\/plans\/[0-9A-HJKMNP-TV-Z]{26}$/);
      expect(after.href).not.toBe(`/defend/plans/${plan.plan_id}`);
      expect(after.tabbable.join(" ")).not.toContain("signer-handoff");
      // Tab from the replacement link never lands on a stale sign action (it is gone from the DOM).
      await page.evaluate("document.querySelector('[data-superseded-link]').focus()");
      await page.keyboard.press("Tab");
      const focused = await page.evaluate<string>(
        "document.activeElement ? (document.activeElement.id || document.activeElement.getAttribute('href') || '') : ''",
      );
      expect(focused).not.toBe("signer-handoff");
    } finally {
      await context.close();
    }
  });

  it("M1 and L1: a case plan swap keeps the signed-text disclosure open and focused, and the live header stays on one row at 1440", async () => {
    const source = await attackSource();
    const snap = await source.snapshot();
    const plan = snap.plans[0];
    if (plan === undefined) throw new Error("no drafted plan in the attack fixture");
    const { context, page } = await openPage(source, `/c/${plan.case_id}`);
    try {
      const heads = await page.evaluate<{ ys: number[]; headerH: number }>(`(() => {
        const head = document.querySelector('.livehead');
        if (!head) return { ys: [], headerH: 0 };
        const ys = Array.from(head.children).filter((e) => !e.classList.contains('beat') && !e.classList.contains('sep')).map((e) => Math.round(e.getBoundingClientRect().top));
        return { ys, headerH: Math.round(head.getBoundingClientRect().height) };
      })()`);
      expect(heads.ys.length).toBeGreaterThan(2);
      expect(Math.max(...heads.ys) - Math.min(...heads.ys)).toBeLessThanOrEqual(2);
      const opened = await page.evaluate<boolean>(`(() => {
        const all = Array.from(document.querySelectorAll('details'));
        const d = all.find((x) => x.querySelector('summary') && x.querySelector('summary').textContent.trim() === 'Plan as signed (text)');
        if (!d) return false;
        d.open = true;
        const s = d.querySelector('summary');
        s.focus();
        return document.activeElement === s;
      })()`);
      expect(opened).toBe(true);
      source.setT(205);
      await page.waitForTimeout(4000);
      const after = await page.evaluate<{ open: boolean; focused: boolean; noticeNear: boolean }>(`(() => {
        const all = Array.from(document.querySelectorAll('details'));
        const d = all.find((x) => x.querySelector('summary') && x.querySelector('summary').textContent.trim() === 'Plan as signed (text)');
        if (!d) return { open: false, focused: false, noticeNear: false };
        const s = d.querySelector('summary');
        const note = document.querySelector('.plan-changed');
        const sr = s.getBoundingClientRect();
        const near = note !== null && Math.abs(note.getBoundingClientRect().top - sr.top) < 120;
        return { open: d.open === true, focused: document.activeElement === s, noticeNear: near };
      })()`);
      expect(after.open).toBe(true);
      expect(after.focused).toBe(true);
      expect(after.noticeNear).toBe(true);
    } finally {
      await context.close();
    }
  });
});

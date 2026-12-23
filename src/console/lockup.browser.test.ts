// biome-ignore lint/style/noRestrictedImports: test only. Drives a real headless Chrome over its DevTools pipe
import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, readFileSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import type { Readable, Writable } from "node:stream";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { brandingSettings, lockupSvg } from "../../tools/edge-branding.js";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { MARK } from "./brand-geometry.js";
import { CONSOLE_FONTS, fontBytes, fontForPath, fontPath } from "./fonts.js";
import { CONSOLE_CSS_PATH, CONSOLE_STYLESHEET, fillChrome, healthPill, shell } from "./html.js";

// Check the site's Inter lockup with the face loaded and refused, at both pixel densities.
const REQUIRED = process.env.WD_BROWSER_REQUIRED === "1";
const CHROME = [process.env.WD_CHROME, "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find(
  (p): p is string => p !== undefined && p !== "" && existsSync(p),
);

const SITE_MARK = `<svg viewBox="0 0 64 64"><path fill="currentColor" fill-rule="evenodd" d="${MARK.mono}"/></svg>`;
const KIT_PAPER = "#ECE8DF";
const INTER_SEMIBOLD = CONSOLE_FONTS.find((font) => font.family === "Inter" && font.weight === 600);
const KIT_ON_DARK = readFileSync(new URL("./__fixtures__/kit-lockup-horizontal-on-dark.svg", import.meta.url), "utf8");
const ON_DARK_BOX = /viewBox="([^"]+)"/.exec(KIT_ON_DARK)?.[1]?.split(" ").map(Number) ?? [];
const viewBoxOf = (svg: string) => /<svg\b[^>]*\sviewBox="([^"]+)"/.exec(svg)?.[1]?.split(" ").map(Number) ?? [];

type Msg = { id?: number; method?: string; sessionId?: string; result?: unknown; error?: unknown };

class Browser {
  private next = 0;
  private buf = Buffer.alloc(0);
  private readonly waiting = new Map<number, [(v: unknown) => void, (e: Error) => void]>();
  private readonly events: ((m: Msg) => void)[] = [];
  private constructor(
    private readonly proc: ChildProcess,
    private readonly dir: string,
  ) {
    (proc.stdio[4] as Readable).on("data", (d: Buffer) => this.read(d));
  }

  static launch(bin: string): Browser {
    const dir = makeTempDir("wd-lockup-");
    const args = ["--headless=new", "--remote-debugging-pipe", "--no-sandbox", "--disable-gpu", "--no-first-run"];
    const proc = spawn(bin, [...args, "--font-render-hinting=none", `--user-data-dir=${dir}`, "about:blank"], {
      stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"],
      detached: true,
    });
    return new Browser(proc, dir);
  }

  private read(d: Buffer): void {
    this.buf = Buffer.concat([this.buf, d]);
    for (let at = this.buf.indexOf(0); at >= 0; at = this.buf.indexOf(0)) {
      const m = JSON.parse(this.buf.subarray(0, at).toString("utf8")) as Msg;
      this.buf = this.buf.subarray(at + 1);
      const w = m.id === undefined ? undefined : this.waiting.get(m.id);
      if (m.id !== undefined && w !== undefined) {
        this.waiting.delete(m.id);
        if (m.error === undefined) w[0](m.result);
        else w[1](new Error(JSON.stringify(m.error)));
      } else for (const e of this.events) e(m);
    }
  }

  send<T>(method: string, params: object = {}, sessionId?: string): Promise<T> {
    const id = ++this.next;
    return new Promise<T>((ok, ko) => {
      this.waiting.set(id, [ok as (v: unknown) => void, ko]);
      const line = JSON.stringify({ id, method, params, ...(sessionId === undefined ? {} : { sessionId }) });
      (this.proc.stdio[3] as Writable).write(`${line}\0`);
    });
  }

  once(method: string, sessionId: string): Promise<void> {
    return new Promise((ok) => {
      const on = (m: Msg) => {
        if (m.method !== method || m.sessionId !== sessionId) return;
        this.events.splice(this.events.indexOf(on), 1);
        ok();
      };
      this.events.push(on);
    });
  }

  async close(): Promise<void> {
    const done = this.proc.exitCode !== null || this.proc.signalCode !== null;
    const gone = done ? Promise.resolve() : new Promise((ok) => this.proc.once("exit", ok));
    await this.send("Browser.close").catch(() => undefined);
    // Chrome's helpers can outlive the browser and keep writing the profile: end the whole group before removing it.
    try {
      if (this.proc.pid !== undefined) process.kill(-this.proc.pid, "SIGKILL");
    } catch {
      // the group is already gone
    }
    await gone;
    rmSync(this.dir, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
}

// Runs in the page. Returns the mark's box centre and the wordmark's cap band centre, in CSS px from the viewport top.
const MEASURE = `(async () => {
  await document.fonts.ready;
  const brand = document.querySelector('.sidebar-brand');
  const m = brand.querySelector('.mark').getBoundingClientRect();
  const out = { mark: m.top + m.height / 2, markH: m.height,
    inter: document.fonts.check('600 20px Inter') };
  const wm = brand.querySelector('.wordmark');
  if (wm === null || getComputedStyle(wm).display === 'none') return JSON.stringify({ ...out, shown: false });
  const range = document.createRange(); range.selectNodeContents(wm); const r = range.getBoundingClientRect();
  const cs = getComputedStyle(wm); const ctx = document.createElement('canvas').getContext('2d');
  ctx.font = cs.fontWeight + ' ' + cs.fontSize + ' ' + cs.fontFamily;
  const base = r.top + ctx.measureText(wm.textContent).fontBoundingBoxAscent;
  return JSON.stringify({ ...out, shown: true, face: cs.fontFamily, size: cs.fontSize, weight: cs.fontWeight, text: wm.textContent, gap: wm.getBoundingClientRect().left - m.right, caps: base - ctx.measureText('H').actualBoundingBoxAscent / 2 });
})()`;

// Where the site's 28 px mark belongs: the row's content box, never the mark's own box, so a moved mark is a different drawing.
const ANCHOR = `(async () => {
  await document.fonts.ready;
  const brand = document.querySelector('.sidebar-brand');
  const r = brand.getBoundingClientRect(); const cs = getComputedStyle(brand); const n = (k) => parseFloat(cs[k]);
  const top = r.top + n('borderTopWidth') + n('paddingTop');
  const height = r.bottom - n('borderBottomWidth') - n('paddingBottom') - top;
  const ground = getComputedStyle(document.querySelector('.sidebar')).backgroundColor;
  const h = brand.querySelector('.mark').getBoundingClientRect().height;
  const x = r.left + n('borderLeftWidth') + n('paddingLeft');
  const wordmark = brand.querySelector('.wordmark');
  const width = wordmark === null || getComputedStyle(wordmark).display === 'none' ? 28 : wordmark.getBoundingClientRect().right - x;
  return JSON.stringify({ x, y: top + (height - 28) / 2, h, width, ground });
})()`;

type Anchor = { x: number; y: number; h: number; width: number; ground: string };

// A pixel is off outside the other image's 3x3 range by more than 32 at an edge, 4 where that range is flat (a colour drift).
// Sub-pixel snapping passes; a 1 px move fails at 2x.
const diffOf = (a: string, b: string) => `(async () => {
  const load = (src) => new Promise((ok, ko) => { const i = new Image(); i.onload = () => ok(i); i.onerror = ko; i.src = src; });
  const [x, y] = await Promise.all([load(${JSON.stringify(a)}), load(${JSON.stringify(b)})]);
  const px = (i) => { const c = document.createElement('canvas'); c.width = i.naturalWidth; c.height = i.naturalHeight;
    const g = c.getContext('2d'); g.drawImage(i, 0, 0); return g.getImageData(0, 0, c.width, c.height).data; };
  if (x.naturalWidth !== y.naturalWidth || x.naturalHeight !== y.naturalHeight) return JSON.stringify({ same: false });
  const w = x.naturalWidth; const h = x.naturalHeight; const p = px(x); const q = px(y);
  const outside = (a, b, cx, cy) => {
    for (let c = 0; c < 3; c++) {
      let lo = 255; let hi = 0;
      for (let yy = Math.max(0, cy - 1); yy <= Math.min(h - 1, cy + 1); yy++)
        for (let xx = Math.max(0, cx - 1); xx <= Math.min(w - 1, cx + 1); xx++) {
          const v = b[(yy * w + xx) * 4 + c]; lo = Math.min(lo, v); hi = Math.max(hi, v);
        }
      const v = a[(cy * w + cx) * 4 + c];
      const tol = hi === lo ? 4 : 32; if (v < lo - tol || v > hi + tol) return true;
    }
    return false;
  };
  let over = 0; let ink = 0;
  for (let cy = 0; cy < h; cy++)
    for (let cx = 0; cx < w; cx++) {
      if (outside(p, q, cx, cy) || outside(q, p, cx, cy)) over++;
      const i = (cy * w + cx) * 4;
      if (Math.max(Math.abs(q[i] - q[0]), Math.abs(q[i + 1] - q[1]), Math.abs(q[i + 2] - q[2])) > 64) ink++;
    }
  return JSON.stringify({ same: true, pixels: w * h, over, ink });
})()`;

type Diff = { same: boolean; pixels?: number; over?: number; ink?: number };

type Measured = {
  mark: number;
  markH: number;
  inter: boolean;
  shown: boolean;
  face?: string;
  weight?: string;
  size?: string;
  text?: string;
  caps?: number;
  gap?: number;
};

const VIEWPORTS = [
  { width: 1440, height: 900, wordmark: true },
  { width: 600, height: 900, wordmark: true },
  { width: 480, height: 900, wordmark: false },
  { width: 390, height: 844, wordmark: false },
] as const;

describe.skipIf(CHROME === undefined && !REQUIRED)("the rail's lockup in Chrome", () => {
  let server: Server;
  let browser: Browser;
  let session = "";
  let fonts = true;
  let origin = "";

  beforeAll(async () => {
    server = createServer((req, res) => {
      const url = new URL(req.url ?? "/", "http://localhost");
      const font = fontForPath(url.pathname);
      if (url.pathname === CONSOLE_CSS_PATH) {
        res.writeHead(200, { "content-type": "text/css" }).end(CONSOLE_STYLESHEET);
      } else if (font !== undefined) {
        const bytes = fonts ? fontBytes(font) : null;
        if (bytes === null) res.writeHead(404).end();
        else res.writeHead(200, { "content-type": "font/woff2" }).end(bytes);
      } else if (url.pathname === "/kit") {
        const q = (k: string) => url.searchParams.get(k) ?? "";
        if (INTER_SEMIBOLD === undefined) throw new Error("missing Inter Semibold in the release");
        const style = `@font-face{font-family:Inter;src:url("${fontPath(INTER_SEMIBOLD)}");font-weight:600}
          html,body{margin:0;background:${q("ground")}}
          .lockup{position:absolute;left:${q("x")}px;top:${q("y")}px;height:28px;display:flex;align-items:center;gap:10px;color:${KIT_PAPER};font:600 20px/1 Inter,sans-serif;letter-spacing:-.03em}
          svg{height:28px;width:28px}`;
        const name = q("wordmark") === "yes" ? "<span>Warden</span>" : "";
        res
          .writeHead(200, { "content-type": "text/html" })
          .end(
            `<!doctype html><html><head><style>${style}</style></head><body><div class="lockup">${SITE_MARK}${name}</div></body></html>`,
          );
      } else if (url.pathname === "/sign-in-logo" || url.pathname === "/kit-on-dark") {
        const q = (k: string) => url.searchParams.get(k) ?? "";
        const logo = `<img src="data:image/svg+xml;base64,${Buffer.from(lockupSvg()).toString("base64")}">`;
        const drawn = url.pathname === "/sign-in-logo" ? logo : KIT_ON_DARK;
        const style = `html,body{margin:0;background:${q("ground")}}img,svg{position:absolute;display:block;left:${q("x")}px;top:${q("y")}px;width:${q("w")}px;height:${q("h")}px}`;
        res
          .writeHead(200, { "content-type": "text/html" })
          .end(`<!doctype html><html><head><style>${style}</style></head><body>${drawn}</body></html>`);
      } else if (url.pathname === "/") {
        const instance = url.searchParams.get("instance") ?? "acme";
        const health = url.searchParams.get("health");
        const drawn = shell({
          title: "Now",
          nonce: "bm9uY2U=",
          instance,
          role: "keeper",
          active: "now",
          body: "<h1>Now</h1>",
        });
        const page =
          health === "OK" || health === "Failing"
            ? fillChrome(drawn, {
                signOut: false,
                setupOpenSince: null,
                now: new Date(0),
                healthPill: healthPill(health),
              })
            : drawn;
        res.writeHead(200, { "content-type": "text/html" }).end(page);
      } else res.writeHead(404).end();
    });
    await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
    origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
    if (CHROME === undefined) throw new Error("WD_BROWSER_REQUIRED=1 and no Chrome found; set WD_CHROME");
    browser = Browser.launch(CHROME);
    const { targetId } = await browser.send<{ targetId: string }>("Target.createTarget", { url: "about:blank" });
    ({ sessionId: session } = await browser.send<{ sessionId: string }>("Target.attachToTarget", {
      targetId,
      flatten: true,
    }));
    await browser.send("Page.enable", {}, session);
    await browser.send("Network.enable", {}, session);
    await browser.send("Network.setCacheDisabled", { cacheDisabled: true }, session);
  }, 60_000);

  afterAll(async () => {
    await browser?.close();
    await new Promise((ok) => server?.close(ok));
  });

  const open = async (o: { width: number; height: number; dpr: number; scheme: string }, path: string) => {
    const metrics = { width: o.width, height: o.height, deviceScaleFactor: o.dpr, mobile: o.width < 721 };
    await browser.send("Emulation.setDeviceMetricsOverride", metrics, session);
    await browser.send(
      "Emulation.setEmulatedMedia",
      { features: [{ name: "prefers-color-scheme", value: o.scheme }] },
      session,
    );
    const loaded = browser.once("Page.loadEventFired", session);
    await browser.send("Page.navigate", { url: `${origin}${path}` }, session);
    await loaded;
  };
  const evaluate = async <T>(expression: string): Promise<T> => {
    const r = await browser.send<{ result: { value: string } }>(
      "Runtime.evaluate",
      { expression, awaitPromise: true, returnByValue: true },
      session,
    );
    return JSON.parse(r.result.value) as T;
  };
  const measure = async (o: { width: number; height: number; dpr: number; scheme: string; instance: string }) => {
    await open(o, `/?instance=${o.instance}`);
    return evaluate<Measured>(MEASURE);
  };
  const shot = async (clip: { x: number; y: number; width: number; height: number }) => {
    const r = await browser.send<{ data: string }>(
      "Page.captureScreenshot",
      { format: "png", clip: { ...clip, scale: 1 } },
      session,
    );
    return `data:image/png;base64,${r.data}`;
  };

  it("centers the wordmark's caps on the mark within a pixel, with the web font and without", async () => {
    const seen: string[] = [];
    for (const vp of VIEWPORTS) {
      for (const dpr of [1, 2]) {
        for (const withFont of [true, false]) {
          for (const scheme of ["dark", "light"]) {
            for (const instance of ["acme", "wardensec"]) {
              fonts = withFont;
              const at = `${vp.width}x${vp.height}@${dpr}x ${withFont ? "font" : "fallback"} ${scheme} ${instance}`;
              const m = await measure({ ...vp, dpr, scheme, instance });
              expect(m.markH, at).toBe(28);
              expect(m.shown, at).toBe(vp.wordmark);
              if (!vp.wordmark) continue;
              expect(m.inter, at).toBe(withFont);
              expect(m.text, at).toBe("Warden");
              expect(m.size, at).toBe("20px");
              expect(m.weight, at).toBe("600");
              expect(m.face, at).toMatch(/^Inter,/);
              expect(Math.abs((m.gap ?? Number.NaN) - 10), at).toBeLessThanOrEqual(0.5);
              const off = (m.caps ?? Number.NaN) - m.mark;
              seen.push(`${at}: ${off.toFixed(2)}`);
              expect(Math.abs(off), `${at}: caps ${m.caps} mark ${m.mark}`).toBeLessThanOrEqual(1);
            }
          }
        }
      }
    }
    expect(seen).toHaveLength(32);
  }, 120_000);

  it("draws the small lockup in the corner at every width and health state", async () => {
    fonts = true;
    const seen: string[] = [];
    for (const vp of VIEWPORTS) {
      for (const dpr of [1, 2]) {
        for (const health of ["OK", "Failing"]) {
          const at = `${vp.width}x${vp.height}@${dpr}x ${health}`;
          const o = { ...vp, dpr, scheme: "dark" };
          await open(o, `/?instance=acme&health=${encodeURIComponent(health)}`);
          const a = await evaluate<Anchor>(ANCHOR);
          expect(a.h, at).toBe(28);
          const clip = { x: a.x - 2, y: a.y - 2, width: Math.ceil(a.width) + 4, height: 32 };
          const drawn = await shot(clip);
          const kit = new URLSearchParams({
            x: String(a.x),
            y: String(a.y),
            wordmark: vp.wordmark ? "yes" : "no",
            ground: a.ground,
          });
          await open(o, `/kit?${kit}`);
          await evaluate<boolean>("document.fonts.ready.then(() => 'true')");
          const reference = await shot(clip);
          const d = await evaluate<Diff>(diffOf(drawn, reference));
          expect(d.same, `${at}: screenshot sizes differ`).toBe(true);
          const pixels = d.pixels ?? 0;
          seen.push(`${at}: ${d.over}/${pixels} off, ${d.ink} ink`);
          expect(d.ink ?? 0, `${at}: the reference drew nothing`).toBeGreaterThan(pixels / 10);
          expect
            .soft(d.over ?? pixels, `${at}: ${d.over} of ${pixels} pixels differ from the kit`)
            .toBeLessThanOrEqual(pixels * 0.002);
        }
      }
    }
    expect(seen).toHaveLength(16);
  }, 120_000);

  it("draws the kit's on-dark lockup as the sign-in page's logo, centred in the box Cognito sizes", async () => {
    const form = brandingSettings() as { components: { form: { darkMode: { backgroundColor: string } } } };
    const ground = `#${form.components.form.darkMode.backgroundColor.slice(0, 6)}`;
    const [, , lw, lh] = viewBoxOf(lockupSvg());
    const kitAspect = (ON_DARK_BOX[2] ?? Number.NaN) / (ON_DARK_BOX[3] ?? Number.NaN);
    const seen: string[] = [];
    for (const markPx of [32, 48, 64]) {
      for (const dpr of [1, 2]) {
        const at = `mark ${markPx}px @${dpr}x`;
        const w = markPx * kitAspect;
        const h = (w * (lh ?? Number.NaN)) / (lw ?? Number.NaN);
        const o = { width: Math.ceil(w) + 32, height: Math.ceil(h) + 32, dpr, scheme: "dark" };
        const box = { ground, x: "16", w: String(w) };
        await open(o, `/sign-in-logo?${new URLSearchParams({ ...box, y: "16", h: String(h) })}`);
        const clip = { x: 14, y: 14, width: w + 4, height: h + 4 };
        const drawn = await shot(clip);
        await open(
          o,
          `/kit-on-dark?${new URLSearchParams({ ...box, y: String(16 + (h - markPx) / 2), h: String(markPx) })}`,
        );
        const d = await evaluate<Diff>(diffOf(drawn, await shot(clip)));
        expect(d.same, `${at}: screenshot sizes differ`).toBe(true);
        const pixels = d.pixels ?? 0;
        seen.push(`${at}: ${d.over}/${pixels} off, ${d.ink} ink`);
        expect(d.ink ?? 0, `${at}: the reference drew nothing`).toBeGreaterThan(pixels / 20);
        expect
          .soft(d.over ?? pixels, `${at}: ${d.over} of ${pixels} pixels differ from the kit`)
          .toBeLessThanOrEqual(pixels * 0.002);
      }
    }
    expect(seen).toHaveLength(6);
  }, 120_000);
});

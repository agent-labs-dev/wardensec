import { createRequire } from "node:module";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PLAN_READY_S } from "../src/console/__fixtures__/scenarios.js";
import { ALICE, consoleHarness, HIGH, NOW } from "../src/console/__fixtures__/signing.js";
import { CONSOLE_STYLESHEET, RAIL } from "../src/console/html.js";
import { finding as sampleFinding } from "../src/model/__fixtures__/samples.js";
import { buildAgentPrompt } from "../src/render/agent-prompt.js";
import { copyFor } from "../src/render/templates.js";
import { projectEvidence } from "../src/rules/evidence-view.js";
import { freshConsole } from "./console-fresh.js";
import { FIRST_SCAN, localConsole } from "./console-local.js";
import { findRenderedPlaceholders } from "./render-placeholders.js";

const REQUIRED = process.env.WD_BROWSER_REQUIRED === "1";

interface PwPage {
  goto(url: string, o: { waitUntil: "load" }): Promise<unknown>;
  evaluate<T>(script: string): Promise<T>;
  waitForTimeout(ms: number): Promise<void>;
  route(
    url: string,
    h: (r: {
      request(): { method(): string; url(): string; postData(): string | null };
      fulfill(o: { status: number; headers: Record<string, string>; body: Buffer }): Promise<void>;
    }) => Promise<void>,
  ): Promise<void>;
}
interface PwBrowser {
  newContext(o: { viewport: { width: number; height: number } }): Promise<{
    newPage(): Promise<PwPage>;
    close(): Promise<void>;
  }>;
  close(): Promise<void>;
}
interface PwModule {
  chromium: { launch(o?: { executablePath?: string; args?: string[] }): Promise<PwBrowser> };
}

function loadPlaywright(): PwModule | null {
  const require = createRequire(import.meta.url);
  for (const id of [
    process.env.WD_PLAYWRIGHT,
    "playwright-core",
    "playwright",
    "/opt/node-tools/node_modules/playwright",
  ]) {
    if (!id) continue;
    try {
      return require(id) as PwModule;
    } catch {
      // try next candidate
    }
  }
  return null;
}

interface Reply {
  status: number;
  headers: Record<string, string | readonly string[]>;
  body: string | Uint8Array;
}
interface Source {
  readonly name: string;
  serve(method: string, url: string, body: string | null): Promise<Reply>;
}

const ROUTES = [
  ...new Set([
    "/",
    "/needs",
    "/pending",
    "/ledger",
    "/settings",
    "/install",
    "/install/pieces",
    "/install/reference/version",
    "/install/reference/parameters",
    "/install/reference/checks",
    "/install/reference/placement",
    "/install/reference/door",
    "/install/reference/footprint",
    "/install/reference/uninstall",
    "/assurance",
    "/defend",
    "/defend/orders",
    "/cases",
    "/findings",
    "/findings?view=rule",
    "/findings?view=all",
    "/passkeys",
    "/runs",
    "/coverage",
    "/chat",
    "/posture",
    "/harden",
    "/agents",
    "/decisions",
    "/clusters",
    "/vulnerabilities",
    `/f/${HIGH.finding_id}`,
    ...RAIL.map((r) => r.href),
  ]),
];

async function makeDemoSource(
  name: string,
  scenario: "attack" | "quiet" | typeof FIRST_SCAN,
  seconds: number,
): Promise<Source> {
  let t = 0;
  const own = scenario === FIRST_SCAN;
  const c = await localConsole({ WARDEN_LOCAL_SCENARIO: scenario } as NodeJS.ProcessEnv, {
    wall: () => NOW.getTime() + t * 1000,
    ...(own ? {} : { board: { total: 40, critical: 4 } }),
  });
  const serve: Source["serve"] = async (method, url, body) => {
    const r = await c.serve({ method, url, headers: { cookie: "wardensec_local_as=alice" }, body: body ?? "" });
    return { status: r.status, headers: r.headers, body: r.body };
  };
  await serve("GET", "/live.json", null);
  t = seconds;
  await serve("GET", "/live.json", null);
  return { name, serve };
}

async function makeFreshSource(name: string, defend: boolean): Promise<Source> {
  const c = await freshConsole({ defend, wall: () => NOW.getTime() });
  return {
    name,
    async serve(method, url, body) {
      const r = await c.serve({ method, url, headers: { cookie: "wardensec_local_as=alice" }, body: body ?? "" });
      return { status: r.status, headers: r.headers, body: r.body };
    },
  };
}

async function makeHarnessSource(name: string, mode: "stale" | "error"): Promise<Source> {
  const h = await consoleHarness();
  if (mode === "stale") {
    h.clock.now = new Date(NOW.getTime() + 14 * 24 * 3600_000);
  } else {
    h.deps.store.dashboard = () => Promise.reject(new Error("AccessDenied"));
    h.deps.health = () => Promise.reject(new Error("AccessDenied"));
    h.deps.advisoryStatus = () => Promise.reject(new Error("AccessDenied"));
  }
  return {
    name,
    async serve(_method, url) {
      const r = await h.get(ALICE, url);
      return { status: r.status, headers: r.headers, body: r.bytes ?? r.body };
    },
  };
}

function stripTags(html: string): string {
  return html
    .replace(/<[^>]+>/g, " ")
    .replaceAll("&nbsp;", " ")
    .replaceAll("&amp;", "&")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replace(/\s+/g, " ")
    .trim();
}

function colspanOf(attrs: string): number {
  const m = /\bcolspan="(\d+)"/i.exec(attrs);
  const n = m ? Number(m[1]) : 1;
  return Number.isFinite(n) && n > 0 ? n : 1;
}

function checkSemanticTables(html: string, ctx: string): string[] {
  const errors: string[] = [];
  const cleaned = html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, "");

  let tableIdx = 0;
  for (const tm of cleaned.matchAll(/<table\b[^>]*>([\s\S]*?)<\/table>/gi)) {
    tableIdx++;
    const body = tm[1] ?? "";
    const thead = /<thead\b[^>]*>([\s\S]*?)<\/thead>/i.exec(body)?.[1];
    if (thead === undefined) {
      errors.push(`${ctx} table#${tableIdx}: missing <thead>`);
      continue;
    }
    const headerRow = /<tr\b[^>]*>([\s\S]*?)<\/tr>/i.exec(thead)?.[1] ?? "";
    let headerCols = 0;
    let colIdx = 0;
    for (const hm of headerRow.matchAll(/<th\b([^>]*)>([\s\S]*?)<\/th>/gi)) {
      colIdx++;
      const attrs = hm[1] ?? "";
      const inner = hm[2] ?? "";
      headerCols += colspanOf(attrs);
      const name = stripTags(inner) || /\baria-label="([^"]+)"/i.exec(attrs)?.[1]?.trim() || "";
      if (name === "") {
        errors.push(`${ctx} table#${tableIdx} th#${colIdx}: unnamed column header`);
      }
    }
    const tbody = /<tbody\b[^>]*>([\s\S]*?)<\/tbody>/i.exec(body)?.[1] ?? "";
    let rowIdx = 0;
    for (const rm of tbody.matchAll(/<tr\b[^>]*>([\s\S]*?)<\/tr>/gi)) {
      rowIdx++;
      const rowHtml = rm[1] ?? "";
      let cellCols = 0;
      for (const cm of rowHtml.matchAll(/<(?:td|th)\b([^>]*)>[\s\S]*?<\/(?:td|th)>/gi)) {
        cellCols += colspanOf(cm[1] ?? "");
      }
      if (cellCols > 0 && cellCols !== headerCols) {
        errors.push(`${ctx} table#${tableIdx} row#${rowIdx}: ${headerCols} header cols vs ${cellCols} body cells`);
      }
    }
  }
  return errors;
}

function checkAriaGrids(html: string, ctx: string): string[] {
  const errors: string[] = [];
  const cleaned = html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, "");

  // Locate each Findings grid container (`class="list" role="grid"`).
  const gridStarts = [...cleaned.matchAll(/<div\b[^>]*\brole="grid"[^>]*>/gi)];
  for (let i = 0; i < gridStarts.length; i++) {
    const start = gridStarts[i]?.index ?? 0;
    const end = gridStarts[i + 1]?.index ?? cleaned.length;
    const slice = cleaned.slice(start, end);
    const headRow = /<div\b[^>]*class="list-head"[^>]*role="row"[^>]*>([\s\S]*?)<\/div>/i.exec(slice)?.[1];
    if (headRow === undefined) continue;

    const colHeaders = [...headRow.matchAll(/<span\b([^>]*)role="columnheader"([^>]*)>([\s\S]*?)<\/span>/gi)];
    for (const [idx, ch] of colHeaders.entries()) {
      const attrs = `${ch[1] ?? ""} ${ch[2] ?? ""}`;
      const text = stripTags(ch[3] ?? "") || /\baria-label="([^"]+)"/i.exec(attrs)?.[1]?.trim() || "";
      if (text === "") {
        errors.push(`${ctx} grid#${i + 1} columnheader#${idx + 1}: unnamed columnheader`);
      }
    }

    const rowMatches = [
      ...slice.matchAll(/<(?:a|div)\b[^>]*class="row\b[^>]*role="row"[^>]*>([\s\S]*?)<\/(?:a|div)>/gi),
    ];
    for (const [rIdx, rm] of rowMatches.entries()) {
      const cells = [...(rm[1] ?? "").matchAll(/role="gridcell"/gi)];
      if (cells.length !== colHeaders.length) {
        errors.push(
          `${ctx} grid#${i + 1} row#${rIdx + 1}: ${colHeaders.length} columnheaders vs ${cells.length} gridcells`,
        );
      }
    }
  }
  return errors;
}

function checkControlAccessibleNames(html: string, ctx: string): string[] {
  const errors: string[] = [];
  const cleaned = html
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, "")
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, "")
    .replace(/<template\b[^>]*>[\s\S]*?<\/template>/gi, "");

  const labelFors = new Set<string>();
  for (const lm of cleaned.matchAll(/<label\b[^>]*\bfor="([^"]+)"[^>]*>([\s\S]*?)<\/label>/gi)) {
    if (stripTags(lm[2] ?? "") !== "") labelFors.add(lm[1] ?? "");
  }

  for (const m of cleaned.matchAll(/<(button|a)\b([^>]*)>([\s\S]*?)<\/\1>/gi)) {
    const tag = m[1] ?? "";
    const attrs = m[2] ?? "";
    if (tag === "a" && !/\bhref="/i.test(attrs)) continue;
    if (/\baria-hidden="true"/i.test(attrs) || /\bhidden\b/i.test(attrs)) continue;
    const text = stripTags(m[3] ?? "");
    const aria = /\baria-label="([^"]+)"/i.exec(attrs)?.[1]?.trim() ?? "";
    const labelledBy = /\baria-labelledby="([^"]+)"/i.exec(attrs)?.[1]?.trim() ?? "";
    const title = /\btitle="([^"]+)"/i.exec(attrs)?.[1]?.trim() ?? "";
    if (text === "" && aria === "" && labelledBy === "" && title === "") {
      errors.push(`${ctx}: unnamed <${tag}> (${m[0].slice(0, 80)})`);
    }
  }

  // Strip labels wrapping inputs so wrapped controls are recognised as named.
  const withoutWrapped = cleaned.replace(/<label\b[^>]*>[\s\S]*?<\/label>/gi, "");
  for (const m of withoutWrapped.matchAll(/<(input|select)\b([^>]*)>/gi)) {
    const tag = m[1] ?? "";
    const attrs = m[2] ?? "";
    if (tag === "input" && /\btype="hidden"/i.test(attrs)) continue;
    if (/\baria-hidden="true"/i.test(attrs) || /\bhidden\b/i.test(attrs)) continue;
    const id = /\bid="([^"]+)"/i.exec(attrs)?.[1] ?? "";
    const aria = /\baria-label="([^"]+)"/i.exec(attrs)?.[1]?.trim() ?? "";
    const labelledBy = /\baria-labelledby="([^"]+)"/i.exec(attrs)?.[1]?.trim() ?? "";
    const title = /\btitle="([^"]+)"/i.exec(attrs)?.[1]?.trim() ?? "";
    const placeholder = /\bplaceholder="([^"]+)"/i.exec(attrs)?.[1]?.trim() ?? "";
    if (!labelFors.has(id) && aria === "" && labelledBy === "" && title === "" && placeholder === "") {
      errors.push(`${ctx}: unnamed <${tag}> (${m[0].slice(0, 80)})`);
    }
  }
  return errors;
}

describe("console render checks: structural DOM integrity across routes and states", () => {
  it("enforces zero rendered undefined/NaN/slots, 1:1 table/grid columns, named controls, and structural layout DOM across all states", async () => {
    const sources: readonly Source[] = [
      await makeFreshSource("empty", false),
      await makeDemoSource("first-scan", FIRST_SCAN, 0),
      await makeDemoSource("healthy", "quiet", 60),
      await makeHarnessSource("stale", "stale"),
      await makeHarnessSource("error", "error"),
      await makeDemoSource("attack", "attack", PLAN_READY_S + 5),
      await makeFreshSource("under-defend", true),
    ];

    const placeholderFailures: string[] = [];
    const tableFailures: string[] = [];
    const gridFailures: string[] = [];
    const controlFailures: string[] = [];
    let pagesChecked = 0;

    for (const source of sources) {
      for (const route of ROUTES) {
        const res = await source.serve("GET", route, null);
        if (res.status >= 300 && res.status < 400) continue;
        const type = String(res.headers["content-type"] ?? "");
        if (!type.includes("text/html")) continue;
        const html = typeof res.body === "string" ? res.body : Buffer.from(res.body).toString("utf8");
        const ctx = `[${source.name}] ${route}`;
        pagesChecked++;

        for (const hit of findRenderedPlaceholders(html)) {
          placeholderFailures.push(`${ctx}: ${hit.kind} -> "${hit.snippet}"`);
        }
        tableFailures.push(...checkSemanticTables(html, ctx));
        gridFailures.push(...checkAriaGrids(html, ctx));
        controlFailures.push(...checkControlAccessibleNames(html, ctx));

        if (route === "/install/reference/version" && html.includes('data-copy="release"')) {
          expect(html, `${ctx}: Version fingerprint Copy must use inline copy-inline control`).toContain(
            'class="copy-inline"',
          );
          expect(html, `${ctx}: Version fingerprint Copy must use compact copy-inline-btn`).toContain(
            'class="copy-inline-btn" data-copy="release"',
          );
        }
        if (route === "/install" && html.includes('class="fold install-reference-links"')) {
          const fold = /<details class="fold install-reference-links">([\s\S]*?)<\/details>/.exec(html)?.[1] ?? "";
          expect(fold, `${ctx}: reference fold uses install-reference-list`).toContain(
            'class="install-reference-list"',
          );
          expect(fold, `${ctx}: reference fold uses non-heading links`).not.toMatch(/<h2\b[^>]*><a\b/);
        }
        if (route === "/install/pieces" && html.includes('class="cell-more"')) {
          expect(html, `${ctx}: clamped cells wrap full text in .cell-full`).toContain('class="cell-full"');
        }
      }
    }

    expect(pagesChecked).toBeGreaterThan(100);
    expect(placeholderFailures, placeholderFailures.join("\n")).toEqual([]);
    expect(tableFailures, tableFailures.join("\n")).toEqual([]);
    expect(gridFailures, gridFailures.join("\n")).toEqual([]);
    expect(controlFailures, controlFailures.join("\n")).toEqual([]);
  }, 120_000);

  it("enforces CSS structural invariants for tile grid, closing fold, inline copy buttons, Show less placement, and Held header", () => {
    expect(CONSOLE_STYLESHEET).toContain(".tile-row{display:grid;align-items:start");
    expect(CONSOLE_STYLESHEET).toContain("grid-template-columns:repeat(3,minmax(0,1fr))");
    expect(CONSOLE_STYLESHEET).toContain(".tile-note{display:block");
    expect(CONSOLE_STYLESHEET).toContain(".tile-note code,.tile-note .rule-id{white-space:nowrap}");
    expect(CONSOLE_STYLESHEET).toContain(".install-reference-links{display:block;width:100%}");
    expect(CONSOLE_STYLESHEET).toContain(".copy-inline{display:inline-flex;align-items:center");
    expect(CONSOLE_STYLESHEET).toContain("details.cell-more[open]{display:flex;flex-direction:column}");
    expect(CONSOLE_STYLESHEET).toContain("details.cell-more[open]>summary{order:2");
    expect(CONSOLE_STYLESHEET).not.toContain(".list-head>.c-held{clip-path:inset(50%)}");
  });

  it("catches raw template slots, cut markers, and empty false-positive slots in rendered agent briefs", () => {
    const saved = sampleFinding();
    const prompt = buildAgentPrompt({
      finding: saved,
      copy: copyFor(saved),
      evidence: projectEvidence(saved, { records: [] }),
      resources: [{ type: "AWS::IAM::Role", name: "example-role-".repeat(20) }],
      resources_total: 1,
      standing_rules: [],
    });
    expect(findRenderedPlaceholders(prompt)).toEqual([]);
    expect(findRenderedPlaceholders("hello {{missing_slot}} world").length).toBeGreaterThan(0);
    expect(findRenderedPlaceholders("value [cut at 160 characters]").length).toBeGreaterThan(0);
    expect(findRenderedPlaceholders("so the next run says so: nothing: fix it").length).toBeGreaterThan(0);
  });
});

const PW = loadPlaywright();

describe.skipIf(PW === null && !REQUIRED)("console render checks: browser geometry at 1440, 1280 and 390 px", () => {
  let browser: PwBrowser;
  const sources: Source[] = [];

  beforeAll(async () => {
    if (PW === null) throw new Error("WD_BROWSER_REQUIRED=1 and no playwright-core resolves");
    const exe = process.env.WD_CHROME;
    browser = await PW.chromium.launch({
      ...(exe === undefined || exe === "" ? {} : { executablePath: exe }),
      args: ["--no-sandbox", "--disable-dev-shm-usage", "--font-render-hinting=none"],
    });
    sources.push(
      await makeFreshSource("empty", false),
      await makeDemoSource("first-scan", FIRST_SCAN, 0),
      await makeHarnessSource("stale", "stale"),
      await makeHarnessSource("error", "error"),
      await makeDemoSource("attack", "attack", PLAN_READY_S + 5),
    );
  }, 120_000);

  afterAll(async () => {
    await browser?.close();
  });

  async function measure<T>(source: Source, url: string, width: number, height: number, script: string): Promise<T> {
    const context = await browser.newContext({ viewport: { width, height } });
    try {
      const page = await context.newPage();
      await page.route("http://render.test/**", async (route) => {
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
      await page.goto(`http://render.test${url}`, { waitUntil: "load" });
      await page.waitForTimeout(100);
      return await page.evaluate<T>(script);
    } finally {
      await context.close();
    }
  }

  it.each([
    [1440, 900],
    [1280, 800],
    [390, 844],
  ] as const)(
    "keeps zero horizontal overflow across key routes and states at %i px",
    async (width, height) => {
      const keyRoutes = ["/", "/findings", "/findings?view=all", "/install", "/install/reference/version", "/settings"];
      const overflowHits: string[] = [];
      const context = await browser.newContext({ viewport: { width, height } });
      try {
        let currentSource: Source = sources[0] as Source;
        const page = await context.newPage();
        await page.route("http://render.test/**", async (route) => {
          const req = route.request();
          const u = new URL(req.url());
          const r = await currentSource.serve(req.method(), u.pathname + u.search, req.postData());
          const headers: Record<string, string> = {};
          for (const [k, v] of Object.entries(r.headers)) headers[k] = Array.isArray(v) ? v.join(", ") : String(v);
          delete headers["content-length"];
          await route.fulfill({
            status: r.status,
            headers,
            body: typeof r.body === "string" ? Buffer.from(r.body, "utf8") : Buffer.from(r.body),
          });
        });
        for (const source of sources) {
          currentSource = source;
          for (const route of keyRoutes) {
            const res = await source.serve("GET", route, null);
            if (res.status !== 200 || !String(res.headers["content-type"] ?? "").includes("text/html")) continue;
            await page.goto(`http://render.test${route}`, { waitUntil: "load" });
            await page.waitForTimeout(50);
            const m = await page.evaluate<{ sw: number; cw: number; wrappedCodes: number }>(
              `(() => {
              var wrapped = 0;
              document.querySelectorAll('.rule-id').forEach(function (el) {
                if (el.getClientRects().length > 1) wrapped++;
              });
              return { sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth, wrappedCodes: wrapped };
            })()`,
            );
            if (m.sw > m.cw + 1)
              overflowHits.push(`[${source.name}] ${route} @${width}px: scrollWidth ${m.sw} > ${m.cw}`);
            if (m.wrappedCodes > 0)
              overflowHits.push(`[${source.name}] ${route} @${width}px: ${m.wrappedCodes} wrapped .rule-id`);
          }
        }
      } finally {
        await context.close();
      }
      expect(overflowHits, overflowHits.join("\n")).toEqual([]);
    },
    180_000,
  );

  it("lays out Install tiles in balanced 3-col grid, opens reference fold full-width, and keeps Version inline Copy compact at 1440 and 1280 px", async () => {
    const attack = sources.find((s) => s.name === "attack") as Source;
    for (const [width, height] of [
      [1440, 900],
      [1280, 800],
    ] as const) {
      const install = await measure<{
        tileCols: number;
        tileCount: number;
        lastRowCount: number;
        foldWidthRatio: number;
      }>(
        attack,
        "/install",
        width,
        height,
        `(() => {
          var row = document.querySelector('.tile-row');
          var tiles = row ? Array.prototype.slice.call(row.querySelectorAll(':scope > .tile')) : [];
          var tops = {};
          tiles.forEach(function (t) {
            var y = Math.round(t.getBoundingClientRect().top);
            tops[y] = (tops[y] || 0) + 1;
          });
          var ys = Object.keys(tops).map(Number).sort(function (a, b) { return a - b; });
          var cols = row ? getComputedStyle(row).gridTemplateColumns.split(' ').length : 0;
          var fold = document.querySelector('details.install-reference-links');
          var mainW = (document.querySelector('main') || document.body).getBoundingClientRect().width;
          var foldRatio = 1;
          if (fold) {
            fold.open = true;
            var list = fold.querySelector('.install-reference-list');
            if (list && mainW > 0) foldRatio = list.getBoundingClientRect().width / mainW;
          }
          return {
            tileCols: cols,
            tileCount: tiles.length,
            lastRowCount: ys.length ? tops[ys[ys.length - 1]] : 0,
            foldWidthRatio: foldRatio,
          };
        })()`,
      );
      expect(install.tileCols, `Install tile columns @${width}px`).toBe(3);
      if (install.tileCount === 9) {
        expect(install.lastRowCount, `No orphan tile on last row @${width}px`).toBe(3);
      }
      expect(install.foldWidthRatio, `Opened reference fold full width @${width}px`).toBeGreaterThan(0.75);

      const ver = await measure<{ inlineCount: number; maxCellHeight: number; stacked: number }>(
        attack,
        "/install/reference/version",
        width,
        height,
        `(() => {
          var inlines = Array.prototype.slice.call(document.querySelectorAll('table.release-now .copy-inline'));
          var maxH = 0;
          var stacked = 0;
          inlines.forEach(function (wrap) {
            var h = wrap.getBoundingClientRect().height;
            if (h > maxH) maxH = h;
            var code = wrap.querySelector('.mono, code');
            var btn = wrap.querySelector('button[data-copy]');
            if (code && btn) {
              var cr = code.getBoundingClientRect();
              var br = btn.getBoundingClientRect();
              if (br.top >= cr.bottom - 1) stacked++;
            }
          });
          return { inlineCount: inlines.length, maxCellHeight: Math.round(maxH), stacked: stacked };
        })()`,
      );
      expect(ver.inlineCount, `Version inline copy controls @${width}px`).toBeGreaterThan(0);
      expect(ver.stacked, `Copy button must stay inline beside fingerprint @${width}px`).toBe(0);
      expect(ver.maxCellHeight, `Compact inline copy cell height @${width}px`).toBeLessThanOrEqual(40);
    }
  }, 120_000);
});

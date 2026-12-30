import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { PLAN_READY_S } from "../src/console/__fixtures__/scenarios.js";
import { ALICE, consoleHarness, HIGH, NOW } from "../src/console/__fixtures__/signing.js";
import { SignOutcomes } from "../src/console/authority/decide.js";
import { authorityDraftForm } from "../src/console/authority/draft-form.js";
import { fontBytes, fontForPath } from "../src/console/fonts.js";
import { CONSOLE_CSS_PATH, CONSOLE_STYLESHEET, fillChrome, type PageChrome, RAIL, shell } from "../src/console/html.js";
import { WARDEN_STATES } from "../src/console/model/verdict.js";
import { K1, Ledger, run } from "../src/console/pages/__fixtures__/authority.js";
import { ONBOARDING_REVIEW_FORM } from "../src/console/pages/onboarding.js";
import { readFilters, vulnsBody } from "../src/console/pages/vulns.js";
import { INSTALL_PAGE } from "../src/console/words/install.js";
import { WATCHING_WORDS } from "../src/console/words/settings.js";
import { footWords } from "../src/console/words/verdict.js";
import { handleSignerRequest, SIGNER_ROUTES } from "../src/signer/server.js";
import { freshConsole } from "./console-fresh.js";
import { ECS, FIRST_SCAN, localConsole } from "./console-local.js";

// The layout gate: every console page, on the demo's data, at three widths, in a real browser. A page that overflows
// sideways, squeezes its content into a sliver, stacks two blocks on each other, clips its words or hides a control
// off the edge fails here, naming the page, the width and the two elements. Pages are served in-process (no socket),
// one browser, pages in series; a screenshot is kept only for a failing page (out/console-layout/).
//
// Playwright is not a dependency of the console. The test uses `playwright-core` (or `playwright`) when it resolves, from
// the working tree or from WD_PLAYWRIGHT; none found, it skips. CI's console-layout job installs a pinned playwright-core,
// points it at the runner's Chrome (WD_CHROME) and sets WD_BROWSER_REQUIRED=1, so a missing browser fails there.

const REQUIRED = process.env.WD_BROWSER_REQUIRED === "1";
const ONLY = process.env.WD_LAYOUT_ONLY ?? "";
const SHOTS = process.env.WD_LAYOUT_SHOTS ?? join(process.cwd(), "out", "console-layout");

interface PwPage {
  keyboard: { press(key: string): Promise<void> };
  goto(url: string, o: { waitUntil: "load" }): Promise<unknown>;
  evaluate<T>(script: string): Promise<T>;
  addInitScript(script: string): Promise<void>;
  click(selector: string): Promise<void>;
  reload(o: { waitUntil: "load" }): Promise<unknown>;
  emulateMedia(o: { media: "print" | "screen" }): Promise<void>;
  screenshot(o: { path: string; fullPage: boolean }): Promise<unknown>;
  waitForTimeout(ms: number): Promise<void>;
  waitForURL(url: RegExp, options: { waitUntil: "load" }): Promise<void>;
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
    colorScheme?: "light" | "dark";
    reducedMotion?: "reduce" | "no-preference";
  }): Promise<{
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
  const from = [process.env.WD_PLAYWRIGHT, "playwright-core", "playwright", "/opt/node-tools/node_modules/playwright"];
  for (const id of from) {
    if (id === undefined || id === "") continue;
    try {
      return require(id) as PwModule;
    } catch {
      // try the next place
    }
  }
  return null;
}

const PW = loadPlaywright();
const CAN_RUN = PW !== null;

// ---- the pages -------------------------------------------------------------------------------------------------

interface Reply {
  status: number;
  headers: Record<string, string | readonly string[]>;
  body: string | Uint8Array;
}
interface Source {
  name: string;
  serve(method: string, url: string, body: string | null): Promise<Reply>;
}
interface Target {
  source: Source;
  url: string;
}

const HTML = /text\/html/;
const ASSET = /\.(?:css|js|woff2?|svg|png|ico|json|csv|txt|map)(?:\?|$)/;
const SKIP = /^\/(?:signout|__local\/(?:as|scenario|reset))(?:[/?]|$)/;

// A route's key: its first four path segments, ids and setting keys folded, so `/settings/change/<key>` and `/f/<id>` are each one route.
// Query strings and fragments are the same page with other words; the first few found are kept.
function routeOf(url: string): string {
  const path = url.replace(/[?#].*$/, "");
  const segments = path.split("/").slice(0, 5);
  return segments.map((x) => (/[\d.]/.test(x) ? ":id" : x)).join("/");
}

const hrefs = (html: string): string[] =>
  [...html.matchAll(/\bhref="(\/[^"]*)"/g)]
    .map((m) => (m[1] ?? "").replaceAll("&amp;", "&"))
    .filter((h) => h !== "" && !h.startsWith("//") && !SKIP.test(h));

// Every HTML page reachable from the seeds, at most PER_PATTERN of each route.
async function crawl(
  source: Source,
  seeds: readonly string[],
  perRoute: number,
  follow: RegExp | boolean,
): Promise<string[]> {
  const queue = [...seeds];
  const seen = new Set<string>();
  const taken = new Map<string, number>();
  const out: string[] = [];
  while (queue.length > 0) {
    const url = queue.shift() as string;
    const bare = url.replace(/#.*$/, "");
    if (seen.has(url) || ASSET.test(bare)) continue;
    seen.add(url);
    const fragment = url.includes("#");
    const local = /^\/__local\/(?:sign|warrant)#/.test(url);
    const pattern = local ? url.replace(/#.*$/, "#") : routeOf(url);
    if (fragment && !local) continue;
    if ((taken.get(pattern) ?? 0) >= (local ? 2 : perRoute)) continue;
    const r = await source.serve("GET", bare, null);
    if (r.status >= 300 && r.status < 400) {
      const to = String(r.headers.location ?? "");
      if (to.startsWith("/") && !SKIP.test(to)) queue.push(to);
      continue;
    }
    const type = String(r.headers["content-type"] ?? "");
    const text = typeof r.body === "string" ? r.body : "";
    if (r.status !== 200 || !HTML.test(type) || !/^\s*<!doctype html/i.test(text)) continue;
    taken.set(pattern, (taken.get(pattern) ?? 0) + 1);
    out.push(url);
    if (!fragment && follow !== false) queue.push(...hrefs(text).filter((h) => follow === true || follow.test(h)));
    // A plan's own page carries the signer link; the page links only to its sign step.
    for (const m of text.matchAll(/\/defend\/plans\/([A-Z0-9]+)\/sign/g)) queue.push(`/defend/plans/${m[1]}`);
    for (const m of text.matchAll(/\bhref="(\/__local\/(?:sign|warrant)#[^"]*)"/g)) {
      queue.push((m[1] ?? "").replaceAll("&amp;", "&"));
    }
  }
  return out;
}

const PAGES = [
  "/",
  "/needs",
  "/pending",
  "/ledger",
  "/settings",
  "/genesis",
  "/recover",
  "/install",
  "/assurance",
  "/defend",
  "/defend/orders",
  "/cases",
  "/findings",
  "/passkeys",
  "/runs",
  "/coverage",
  "/chat",
  "/posture",
  "/harden",
  "/agents",
  "/health",
  "/footprint",
  "/decisions",
  "/clusters",
  "/overview",
  "/vulnerabilities",
  "/vulnerabilities/where",
  `/f/${HIGH.finding_id}`,
  ...RAIL.map((r) => r.href),
];

const DEMO_BOARD = { total: 120, critical: 10 } as const;

// The first-scan and ECS scenarios bring their own board: the busy demo board would hide their day-one counts.
async function demoSource(
  scenario: "attack" | "suspected" | "quiet" | typeof FIRST_SCAN | typeof ECS,
  seconds: number,
): Promise<Source> {
  let t = 0;
  const own = scenario === FIRST_SCAN || scenario === ECS;
  const c = await localConsole({ WARDEN_LOCAL_SCENARIO: scenario } as NodeJS.ProcessEnv, {
    wall: () => NOW.getTime() + t * 1000,
    ...(own ? {} : { board: DEMO_BOARD }),
  });
  const serve: Source["serve"] = async (method, url, body) => {
    const r = await c.serve({ method, url, headers: { cookie: "wardensec_local_as=alice" }, body: body ?? "" });
    return { status: r.status, headers: r.headers, body: r.body };
  };
  // The scenario's clock starts at its first request; a browser's polling then carries it forward to this moment.
  await serve("GET", "/live.json", null);
  t = seconds;
  await serve("GET", "/live.json", null);
  await serve("GET", "/live.json", null);
  return { name: `demo ${scenario} at ${seconds}s`, serve };
}

// An install right after its first signature: one approver, nothing has run, so no board, finding, plan or vulnerability.
// Every page a new customer opens first, Watch only and with Defend on.
async function freshSource(defend: boolean, who: string): Promise<Source> {
  const c = await freshConsole({ defend, wall: () => NOW.getTime() });
  return {
    name: `fresh ${defend ? "defend" : "watch"} ${who}`,
    async serve(method, url, body) {
      const r = await c.serve({ method, url, headers: { cookie: `wardensec_local_as=${who}` }, body: body ?? "" });
      return { status: r.status, headers: r.headers, body: r.body };
    },
  };
}

// An install before its first signature: the genesis screens, the review screen the form posts to, and every page a
// keeper opens with an empty ledger.
async function firstSignatureSource(): Promise<{ source: Source; extra: Map<string, string> }> {
  const L = new Ledger();
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(run(L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
    emailHmac: () => "a".repeat(64),
    genesis: {
      founderEmail: ALICE,
      hubAccountId: "111122223333",
      authorityBucket: "wardensec-authority-111122223333-prod-1-g01",
      generation: 1,
      release: {
        version: "1.0.0",
        release_sha256: "a".repeat(64),
        kernel_sha256: "b".repeat(64),
        seq: 1,
        fold_rules: [],
      },
      params: [],
      acceptedGaps: [],
    },
  };
  const review = await h.post(ALICE, "/genesis/review", { display: "AB" }, ONBOARDING_REVIEW_FORM);
  const extra = new Map([["/genesis/review", review.body]]);
  const source: Source = {
    name: "first signature",
    async serve(_method, url) {
      const path = url.replace(/[?#].*$/, "");
      const held = extra.get(path);
      if (held !== undefined)
        return { status: 200, headers: { "content-type": "text/html; charset=utf-8" }, body: held };
      const r = await h.get(ALICE, url);
      return { status: r.status, headers: r.headers, body: r.bytes ?? r.body };
    },
  };
  return { source, extra };
}

// The signer's four pages as the signing host serves them, before any link has filled them in.
function signerSource(): Source {
  const cfg = {
    consoleHostname: "console.layout.test",
    signingHostname: "sign.layout.test",
    instanceId: "layout",
    loginOrigin: null,
  };
  return {
    name: "signer",
    serve(method, url) {
      const r = handleSignerRequest({ method, url, headers: { host: cfg.signingHostname } }, cfg);
      return Promise.resolve({ status: r.status, headers: r.headers, body: r.body });
    },
  };
}

// The console's own shell around one renderer's body, for a state no demo source is in: an install whose id is not the
// product's (the rail names it beside the wordmark) and a refused advisory feed on Vulnerabilities.
const REFUSED_FEED =
  "Warden has tried to fetch the advisory list every 15 minutes since 09:10 UTC today; each time, what the vendor's feed served was refused: the vendor's signing authority failed a check, as it was not signed as the release requires. Warden keeps trying. Until a list is accepted, your software is not matched against known flaws, so no result here is a clean one.";

function shellSource(
  instance: string,
  chrome?: PageChrome,
  home = "<h1>Now</h1><p>The install's own page.</p>",
): Source {
  const pages = new Map([
    ["/", home],
    [
      "/notice",
      `<h1>Notice</h1><section class="card" id="fixes"><h2>Fix now</h2><p class="warn">${REFUSED_FEED}</p></section>`,
    ],
    [
      "/vulnerabilities",
      vulnsBody(
        { kind: "unread", sentence: REFUSED_FEED },
        { now_ms: NOW.getTime(), filters: readFilters(new URLSearchParams()), unit: null, keeper: true },
      ),
    ],
  ]);
  return {
    name: `shell ${instance}`,
    serve(_method, url) {
      const path = url.replace(/[?#].*$/, "");
      if (path === CONSOLE_CSS_PATH)
        return Promise.resolve({ status: 200, headers: { "content-type": "text/css" }, body: CONSOLE_STYLESHEET });
      const font = fontForPath(path);
      const bytes = font === undefined ? null : fontBytes(font);
      if (bytes !== null)
        return Promise.resolve({ status: 200, headers: { "content-type": "font/woff2" }, body: bytes });
      const body = pages.get(path);
      if (body === undefined) return Promise.resolve({ status: 404, headers: {}, body: "" });
      const page = shell({
        title: "Page",
        nonce: "bm9uY2U=",
        instance,
        role: "keeper",
        active: "now",
        body,
        ...(chrome ? { status: { lastRun: "now", nextRun: "14:00 UTC", running: "" } } : {}),
      });
      return Promise.resolve({
        status: 200,
        headers: { "content-type": "text/html; charset=utf-8" },
        body: chrome ? fillChrome(page, chrome) : page,
      });
    },
  };
}

// ---- the checks, run inside the page -----------------------------------------------------------------------------

// Returns [{ rule, a, b, detail }]. Tolerance is one pixel throughout (sub-pixel layout, borders).
const CHECKS = String.raw`(function (wide, desktop) {
  var out = [];
  var W = window.innerWidth, H = window.innerHeight, TOL = 1;
  function sel(el) {
    var parts = [];
    for (var e = el, i = 0; e && e.nodeType === 1 && e !== document.body && i < 4; e = e.parentElement, i++) {
      var s = e.localName;
      if (e.id) { parts.unshift(s + '#' + e.id); break; }
      var c = Array.prototype.slice.call(e.classList, 0, 2).join('.');
      if (c) s += '.' + c;
      var p = e.parentElement;
      if (p) {
        var same = Array.prototype.filter.call(p.children, function (x) { return x.localName === e.localName; });
        if (same.length > 1) s += ':nth-of-type(' + (same.indexOf(e) + 1) + ')';
      }
      parts.unshift(s);
    }
    return parts.join(' > ');
  }
  function add(rule, a, b, detail) { out.push({ rule: rule, a: a, b: b, detail: detail }); }
  var csm = new Map(), rm = new Map(), vm = new Map(), sm = new Map(), hm = new Map(), vh = new Map();
  function cs(e) { var v = csm.get(e); if (!v) { v = getComputedStyle(e); csm.set(e, v); } return v; }
  function rect(e) { var v = rm.get(e); if (!v) { v = e.getBoundingClientRect(); rm.set(e, v); } return v; }
  function memo(m, e, f) { if (!m.has(e)) m.set(e, f()); return m.get(e); }
  // false when the element, or an ancestor, draws nothing: display none, hidden, or a closed disclosure's content.
  function rendered(e) {
    return memo(vm, e, function () {
      var s = cs(e);
      if (s.display === 'none' || s.visibility === 'hidden' || s.visibility === 'collapse') return false;
      var p = e.parentElement;
      if (p && p.localName === 'details' && !p.open && e.localName !== 'summary') return false;
      return p && p !== document.documentElement ? rendered(p) : true;
    });
  }
  // the nearest ancestor that scrolls sideways and has something to scroll to
  function scrollerX(e) {
    var x = e.parentElement;
    if (!x || x === document.documentElement) return null;
    return memo(sm, x, function () {
      var o = cs(x).overflowX;
      return (o === 'auto' || o === 'scroll') && x.scrollWidth > x.clientWidth ? x : scrollerX(x);
    });
  }
  function hiddenAncestor(node) {
    var x = node.parentElement;
    if (!x || x === document.documentElement) return null;
    return memo(hm, x, function () {
      var s = cs(x);
      var clip = s.overflowX === 'hidden' || s.overflowX === 'clip' || s.overflowY === 'hidden' || s.overflowY === 'clip';
      return clip ? x : hiddenAncestor(x);
    });
  }
  // the screen-reader-only and skip-link patterns: present, on purpose not drawn
  function visuallyHidden(e) {
    return memo(vh, e, function () {
      var s = cs(e), r = rect(e);
      if (s.opacity === '0' || (s.clip && s.clip !== 'auto') || (s.clipPath && s.clipPath !== 'none')) return true;
      if (s.position === 'absolute' && (r.width <= 1 || r.height <= 1)) return true;
      if (e.classList && e.classList.contains('skip')) return true;
      return e.parentElement && e.parentElement !== document.documentElement ? visuallyHidden(e.parentElement) : false;
    });
  }

  var root = document.documentElement;

  // (a) no horizontal overflow
  if (root.scrollWidth > W) {
    var worst = null, right = W;
    Array.prototype.forEach.call(document.body.querySelectorAll('*'), function (e) {
      if (!rendered(e) || visuallyHidden(e) || scrollerX(e) || cs(e).position === 'fixed') return;
      var r = rect(e);
      if (r.width > 0 && r.right > right) { right = r.right; worst = e; }
    });
    add('overflow-x', worst ? sel(worst) : 'html', 'viewport', 'scrollWidth ' + root.scrollWidth + ' > ' + W);
  }

  // (b) the main column
  var main = document.querySelector('main#main, main, [role=main]');
  if (!main) add('main-width', 'body', 'viewport', 'no main element');
  // The signer's card keeps a 720 px reading measure on purpose; its width is not held to the column share.
  else if (main.id !== 'signer') {
    var mw = main.getBoundingClientRect().width;
    var need = wide ? 0.55 : 0.92;
    if (mw < need * W - TOL) add('main-width', sel(main), 'viewport', Math.round(mw) + ' px of ' + W + ' (' + Math.round(100 * mw / W) + '%, needs ' + Math.round(need * 100) + '%)');
  }

  // (c) siblings of a flex or grid container do not overlap
  var scope = main || document.body;
  var boxes = [scope].concat(Array.prototype.slice.call(scope.querySelectorAll('*')));
  boxes.forEach(function (box) {
    var d = cs(box).display;
    if (d !== 'flex' && d !== 'inline-flex' && d !== 'grid' && d !== 'inline-grid') return;
    if (!rendered(box)) return;
    var kids = Array.prototype.filter.call(box.children, function (k) {
      var s = cs(k);
      if (s.display === 'none' || s.display === 'contents' || s.position === 'absolute' || s.position === 'fixed') return false;
      if (s.visibility === 'hidden' || visuallyHidden(k)) return false;
      var r = rect(k);
      return r.width > 0 && r.height > 0;
    });
    for (var i = 0; i < kids.length; i++) {
      var p = rect(kids[i]);
      for (var j = i + 1; j < kids.length; j++) {
        var q = rect(kids[j]);
        var ow = Math.min(p.right, q.right) - Math.max(p.left, q.left);
        var oh = Math.min(p.bottom, q.bottom) - Math.max(p.top, q.top);
        if (ow > TOL && oh > TOL) add('overlap', sel(kids[i]), sel(kids[j]), Math.round(ow) + 'x' + Math.round(oh) + ' px shared');
      }
    }
  });

  // (d) no clipped text
  var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  var range = document.createRange();
  for (var n = walker.nextNode(); n; n = walker.nextNode()) {
    if (!/\S/.test(n.nodeValue)) continue;
    var host = n.parentElement;
    if (!host || host.closest('script,style,noscript,template,option,head,title,.skip')) continue;
    if (!rendered(host) || visuallyHidden(host)) continue;
    range.selectNodeContents(n);
    var rects = Array.prototype.filter.call(range.getClientRects(), function (r) { return r.width > 0.5 && r.height > 0.5; });
    if (!rects.length) continue;
    var scroller = scrollerX(host);
    var clipper = hiddenAncestor(n);
    var ellipsed = false;
    for (var y = host; y && y !== document.documentElement; y = y.parentElement) {
      var ys = cs(y);
      if (ys.textOverflow === 'ellipsis' || ys.webkitLineClamp !== 'none' && ys.webkitLineClamp !== undefined && ys.webkitLineClamp !== '') ellipsed = true;
    }
    if (ellipsed) {
      // Truncation with an ellipsis is the page's own choice; what must hold is that the box that truncates fits.
      var box = rect(clipper || host);
      if (!scroller && (box.left < -TOL || box.right > W + TOL)) add('text-clipped', sel(clipper || host), 'viewport', 'truncating box spans ' + Math.round(box.left) + '..' + Math.round(box.right) + ' of ' + W);
      continue;
    }
    // A clip outside a scroller is not what hides the scroller's text: the scroller holds it.
    if (scroller && clipper && clipper.contains(scroller)) clipper = null;
    for (var k = 0; k < rects.length; k++) {
      var t = rects[k];
      if (!scroller && (t.left < -TOL || t.right > W + TOL)) {
        add('text-clipped', sel(host), 'viewport', 'text spans ' + Math.round(t.left) + '..' + Math.round(t.right) + ' of ' + W + ': "' + n.nodeValue.trim().slice(0, 40) + '"');
        break;
      }
      if (clipper) {
        var c = rect(clipper);
        if (c.width > 2 && c.height > 2 && (t.left < c.left - TOL || t.right > c.right + TOL || t.top < c.top - TOL || t.bottom > c.bottom + TOL)) {
          add('text-clipped', sel(host), sel(clipper), 'text ' + Math.round(t.left) + ',' + Math.round(t.top) + '..' + Math.round(t.right) + ',' + Math.round(t.bottom) + ' outside box ' + Math.round(c.left) + ',' + Math.round(c.top) + '..' + Math.round(c.right) + ',' + Math.round(c.bottom) + ': "' + n.nodeValue.trim().slice(0, 40) + '"');
          break;
        }
      }
    }
  }

  // (e) controls: at least 24 px tall, inside the viewport's width
  Array.prototype.forEach.call(document.querySelectorAll('button, a[href], input, select'), function (e) {
    if (e.localName === 'input' && e.type === 'hidden') return;
    if (e.classList.contains('skip') || !rendered(e) || visuallyHidden(e)) return;
    var r = rect(e);
    if (r.width === 0 && r.height === 0) return;
    var label = (e.localName === 'input' && (e.type === 'checkbox' || e.type === 'radio'))
      ? (e.closest('label') || (e.id ? document.querySelector('label[for="' + e.id + '"]') : null)) : null;
    if (label) r = label.getBoundingClientRect();
    var par = e.parentElement;
    var sentence = e.localName === 'a' && (cs(e).display === 'inline' || (par && Array.prototype.some.call(par.childNodes, function (c) { return c.nodeType === 3 && /\S/.test(c.nodeValue); })));
    var inline = sentence;
    if (!inline && r.height < 24 - TOL) add('control-height', sel(e), 'viewport', Math.round(r.height * 10) / 10 + ' px tall, needs 24');
    if (!scrollerX(e) && (r.left < -TOL || r.right > W + TOL)) add('control-outside', sel(e), 'viewport', 'spans ' + Math.round(r.left) + '..' + Math.round(r.right) + ' of ' + W);
  });

  // (e2) at phone width a disclosure's summary, a tab or chip, and a link that is a list item's own are at least 24 px tall
  if (!wide) {
    Array.prototype.forEach.call(document.querySelectorAll('summary, [role=tab], .chip, .tab, main li > a, main li > p > a:only-child'), function (e) {
      if (!rendered(e) || visuallyHidden(e)) return;
      var r = rect(e);
      if (r.width === 0 && r.height === 0) return;
      if (r.height < 24 - TOL) add('target-height', sel(e), 'viewport', Math.round(r.height * 10) / 10 + ' px tall, needs 24');
    });
  }

  // (f) no runaway page at the desktop width: 8 screens; a page with an in-page index of sections, or a runbook's article
  // (a reference document), may run to 30
  var indexed = main && main.querySelectorAll('a[href^="#"]').length >= 4;
  var runbook = main && /^\/runbooks\/[^/]+$/.test(location.pathname) && main.querySelector(':scope > article.runbook');
  var screens = indexed || runbook ? 30 : 8;
  if (desktop && root.scrollHeight > screens * H) add('runaway-height', 'html', 'viewport', root.scrollHeight + ' px tall, over ' + screens + ' x ' + H);

  return out.slice(0, 40);
})`;

// ---- the run ---------------------------------------------------------------------------------------------------------

const VIEWPORTS = [
  { width: 1440, height: 900, wide: true, desktop: true },
  { width: 1024, height: 768, wide: true, desktop: false },
  { width: 390, height: 844, wide: false, desktop: false },
] as const;

const LIGHT_SIZES = [
  { name: "1440x900", width: 1440, height: 900 },
  { name: "1280x800", width: 1280, height: 800 },
  { name: "390x844", width: 390, height: 844 },
];

interface Found {
  rule: string;
  a: string;
  b: string;
  detail: string;
}

describe.skipIf(!CAN_RUN && !REQUIRED)("console layout gate: every page at 1440, 1024 and 390", () => {
  let browser: PwBrowser;
  const targets: Target[] = [];
  const held: { first?: Source; watch?: Source; defend?: Source; attack?: Source; quiet?: Source } = {};

  beforeAll(async () => {
    if (PW === null) throw new Error("WD_BROWSER_REQUIRED=1 and no playwright-core resolves");
    const exe = process.env.WD_CHROME;
    browser = await PW.chromium.launch({
      ...(exe === undefined || exe === "" ? {} : { executablePath: exe }),
      args: ["--no-sandbox", "--disable-dev-shm-usage", "--font-render-hinting=none"],
    });
    const first = await firstSignatureSource();
    // The state-bearing routes are held in every demo state; the rest of the console in the busiest one and in an
    // install before its first signature.
    const STATE = ["/", "/cases", "/defend", "/chat", "/findings", "/agents", "/needs"];
    const CASES = /^\/(?:c|defend\/plans)\//;
    const sources: [Source, string[], RegExp | boolean][] = [
      [await demoSource("attack", PLAN_READY_S + 5), PAGES, true],
      [await demoSource("attack", 0), STATE, CASES],
      [await demoSource("suspected", PLAN_READY_S + 5), STATE, CASES],
      [await demoSource("quiet", 0), STATE, CASES],
      [first.source, [...PAGES, "/genesis/review"], true],
      [await freshSource(false, "alice"), PAGES, true],
      [await freshSource(true, "alice"), STATE, CASES],
      [await freshSource(false, "viewer"), STATE, CASES],
      [signerSource(), [...SIGNER_ROUTES], false],
      [await demoSource(FIRST_SCAN, 0), STATE, CASES],
      [await demoSource(ECS, 0), STATE, CASES],
    ];
    for (const [source, seeds, follow] of sources) {
      for (const url of await crawl(source, seeds, 1, follow)) targets.push({ source, url });
    }
    held.first = first.source;
    held.watch = sources[5]?.[0] as Source;
    held.defend = sources[6]?.[0] as Source;
    held.attack = sources[0]?.[0] as Source;
    held.quiet = sources[3]?.[0] as Source;
    mkdirSync(SHOTS, { recursive: true });
    writeFileSync(join(SHOTS, "pages.txt"), `${targets.map((t) => `${t.source.name} ${t.url}`).join("\n")}\n`);
  }, 240_000);

  afterAll(async () => {
    await browser?.close();
  });

  it("crawls the pages a visitor can open", () => {
    expect(targets.length).toBeGreaterThan(60);
    const names = new Set(targets.map((t) => t.source.name));
    expect(names.size).toBe(11);
    const urls = targets.map((t) => t.url);
    for (const must of ["/defend", "/genesis", "/settings", "/sign", "/register", "/warrant", "/enrol"]) {
      expect(
        urls.some((u) => u === must || u.startsWith(`${must}?`)),
        must,
      ).toBe(true);
    }
    expect(urls.some((u) => /^\/__local\/(?:sign|warrant)#/.test(u))).toBe(true);
  });

  // The first pages a customer meets are held to what the design pass promised, not only to not breaking: measured in
  // the browser, on the same served pages the gate crawls.
  const looked = async <T>(
    source: Source,
    url: string,
    width: number,
    height: number,
    script: string,
    interact?: (page: PwPage) => Promise<void>,
  ): Promise<T> => {
    const context = await browser.newContext({ viewport: { width, height } });
    try {
      const page = await context.newPage();
      await page.route("http://layout.test/**", async (route) => {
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
      await page.goto(`http://layout.test${url}`, { waitUntil: "load" });
      await page.waitForTimeout(150);
      if (interact !== undefined) await interact(page);
      return await page.evaluate<T>(script);
    } finally {
      await context.close();
    }
  };

  it("offers only Set up Warden in the rail until the ledger has a first signature", async () => {
    const rail = `[...document.querySelectorAll('#main-nav .nav a')].map(function (a) { return a.textContent.trim(); })`;
    for (const url of ["/genesis", "/genesis/review", "/needs"]) {
      expect(await looked<string[]>(held.first as Source, url, 1440, 900, rail), url).toEqual(["Set up Warden"]);
    }
    const after = await looked<string[]>(held.watch as Source, "/", 1440, 900, rail);
    expect(after).toContain("Home");
    expect(after).not.toContain("Set up Warden");
  });

  it("shows the one step that is left, with one button, before signing on Home and Settings", async () => {
    const measure = `({
      title: document.querySelector('main h1').innerText,
      buttons: [...document.querySelectorAll('main .button.primary')].map((e) => e.getAttribute('href')),
      bottom: document.querySelector('main .button.primary').getBoundingClientRect().bottom
    })`;
    for (const url of ["/", "/settings"]) {
      const m = await looked<{ title: string; buttons: string[]; bottom: number }>(
        held.first as Source,
        url,
        1440,
        900,
        measure,
      );
      expect(m.title).toBe("One step is left: make yourself the approver");
      expect(m.buttons).toEqual(["/genesis"]);
      expect(m.bottom).toBeLessThanOrEqual(900);
    }
  });

  it("fits one setup form and its action at desktop and phone widths", async () => {
    const measure = `({
      words: document.querySelector('main').innerText.trim().split(/\\s+/).length,
      buttons: document.querySelectorAll('form.onboarding button').length,
      bottom: document.querySelector('form.onboarding button').getBoundingClientRect().bottom,
      width: document.documentElement.scrollWidth
    })`;
    for (const [width, height] of [
      [1440, 900],
      [390, 844],
    ] as const) {
      const m = await looked<{ words: number; buttons: number; bottom: number; width: number }>(
        held.first as Source,
        "/genesis",
        width,
        height,
        measure,
      );
      expect(m.words).toBeLessThan(150);
      expect(m.buttons).toBe(1);
      expect(m.bottom).toBeLessThanOrEqual(height);
      expect(m.width).toBe(width);
    }
  });

  it("opens a fresh install on one screen: the state, the next scan, one primary action", async () => {
    const hero = `(function () {
      return { page: document.documentElement.scrollHeight, primary: document.querySelectorAll('main .primary').length,
        text: document.querySelector('main').innerText, chip: (document.querySelector('.health-waiting') || {}).textContent || '',
        unknown: document.querySelectorAll('.health-unknown').length, across: document.documentElement.scrollWidth };
    })()`;
    type Hero = { page: number; primary: number; text: string; chip: string; unknown: number; across: number };
    for (const [name, source] of [
      ["watch", held.watch],
      ["defend", held.defend],
    ] as const) {
      const m = await looked<Hero>(source as Source, "/", 1440, 900, hero);
      expect(m.page, name).toBeLessThanOrEqual(900);
      expect(m.primary, name).toBe(1);
      expect(m.text, name).toContain("The next scheduled scan starts at");
      expect(m.chip, name).toBe("Warden: starting");
      expect(m.unknown, name).toBe(0);
      expect((await looked<Hero>(source as Source, "/", 390, 844, hero)).across, name).toBe(390);
    }
  });

  it("fits Warden's state at the foot of the menu in two lines at 232 pixels, in every state", async () => {
    for (const state of WARDEN_STATES) {
      const words = footWords(state, 12);
      const source = shellSource(
        "dem7hubq",
        { now: NOW, signOut: true, setupOpenSince: null, licensePill: "", healthPill: "" },
        `<h1>Now</h1><p data-shell-state="${state}" data-verdict-label="${words}">The install's own page.</p>`,
      );
      const m = await looked<{ text: string; lines: number; bottom: number }>(
        source,
        "/",
        1728,
        963,
        `(() => {
          const rail = document.querySelector('.sidebar');
          rail.style.width = '232px';
          const foot = rail.querySelector('[data-rail-checks]');
          const range = document.createRange(); range.selectNodeContents(foot);
          return {text:foot.textContent.trim(),lines:new Set([...range.getClientRects()].map((r) => Math.round(r.top))).size,bottom:foot.getBoundingClientRect().bottom};
        })()`,
      );
      expect(m.text, state).toBe(words);
      expect(m.lines, state).toBeLessThanOrEqual(2);
      expect(m.bottom, state).toBeLessThanOrEqual(963);
    }
  });

  it("keeps Install's identities to short rows at 1440, and Settings' notice to one", async () => {
    const tall = `(function () {
      var cells = [].slice.call(document.querySelectorAll('table.identities td, table.identities th'));
      return Math.max.apply(null, cells.map(function (c) { return Math.round(c.getBoundingClientRect().height); }));
    })()`;
    expect(await looked<number>(held.defend as Source, "/install", 1440, 900, tall)).toBeLessThanOrEqual(160);
    const notices = `document.body.innerText.split(${JSON.stringify(WATCHING_WORDS.no_board)}).length - 1`;
    expect(await looked<number>(held.defend as Source, "/settings?tab=watching", 1440, 900, notices)).toBe(1);
  });

  // Risks' rule list: each rule's name, its severity and its counts, measured per row.
  const RULE_ROWS = `[].slice.call(document.querySelectorAll('main .group-row')).map(function (row) {
    var a = row.querySelector(':scope > a'), c = row.querySelector('.cnt'), r = row.getBoundingClientRect();
    var t = document.createRange(); t.selectNodeContents(a);
    var text = [].slice.call(t.getClientRects());
    var ar = a.getBoundingClientRect(), cr = c.getBoundingClientRect();
    var hits = text.some(function (x) { return x.right > cr.left + 1 && x.left < cr.right - 1 && x.bottom > cr.top + 1 && x.top < cr.bottom - 1; });
    var outside = text.some(function (x) { return x.right > r.right + 1 || x.left < r.left - 1; });
    return { name: a.textContent, share: ar.width / r.width, lines: Math.round(ar.height / parseFloat(getComputedStyle(a).lineHeight || '20')),
      hits: hits, outside: outside, sameLine: cr.top < ar.bottom && cr.bottom > ar.top, below: cr.top >= ar.bottom - 1,
      cols: getComputedStyle(row).gridTemplateColumns.split(' ').length };
  })`;
  type RuleRow = {
    name: string;
    share: number;
    lines: number;
    hits: boolean;
    outside: boolean;
    sameLine: boolean;
    below: boolean;
    cols: number;
  };

  it.each([
    [1440, 900],
    [390, 844],
  ] as const)("shows the incident action, coverage gap and Install's answer at %i px", async (width, height) => {
    const source = held.attack as Source;
    const home = await looked<{ action: number; gap: number; width: number; primary: number }>(
      source,
      "/",
      width,
      height,
      `({
        action: document.querySelector(".band .button.sign").getBoundingClientRect().bottom,
        gap: document.querySelector(".band .band-quiet").getBoundingClientRect().bottom,
        width: document.documentElement.scrollWidth,
        primary: document.querySelectorAll(".band a[data-primary]").length
      })`,
    );
    expect(home).toMatchObject({ width, primary: 1 });
    expect(home.action).toBeLessThan(height);
    expect(home.gap).toBeLessThan(height);
    const install = await looked<number>(
      source,
      "/install",
      width,
      height,
      `document.querySelector("[data-health-state]").getBoundingClientRect().bottom`,
    );
    expect(install).toBeLessThan(height);
  });

  it("gives Risks' rule names the row's width at 390, the counts under them, and one line per rule at 1440", async () => {
    const narrow = await looked<RuleRow[]>(held.attack as Source, "/posture", 390, 844, RULE_ROWS);
    expect(narrow.length).toBeGreaterThan(8);
    for (const r of narrow) {
      expect(r.share, r.name).toBeGreaterThan(0.6);
      expect(r.hits, `${r.name}: the name runs under the counts`).toBe(false);
      expect(r.outside, `${r.name}: the name runs out of its row`).toBe(false);
      expect(r.below, `${r.name}: the counts sit beside the name`).toBe(true);
      expect(r.lines, r.name).toBeLessThanOrEqual(3);
    }
    const wide = await looked<RuleRow[]>(held.attack as Source, "/posture", 1440, 900, RULE_ROWS);
    for (const r of wide) {
      expect(r.cols, r.name).toBe(3);
      expect(r.sameLine, `${r.name}: the counts left the name's line`).toBe(true);
      expect(r.hits, r.name).toBe(false);
    }
  });

  it.each(["eks", "ecs"] as const)(
    "keeps the signed Install overview and changed parameters within their reading budgets on %s",
    async (hosting) => {
      const c = await freshConsole({
        installedScanner: true,
        wall: () => NOW.getTime(),
        ended: { agoMs: 300_000, reported: true },
        firstScan: { liveRecord: true, variant: hosting === "ecs" ? { hosting } : {} },
      });
      const source: Source = {
        name: "installed scanner",
        serve(method, url, body) {
          return c.serve({ method, url, headers: { cookie: "wardensec_local_as=alice" }, body: body ?? "" });
        },
      };
      const overview = await looked<{
        height: number;
        words: number;
        next: number;
        closed: boolean;
        reference: boolean;
        inline: number;
        footprint: string;
        pieces: { links: number; words: number };
        needs: { status: string; text: string; links: number }[];
      }>(
        source,
        "/install",
        1728,
        963,
        `(() => {
          const pieces = document.querySelector('#where');
          const fold = document.querySelector('#support');
          const page = {
            height: document.documentElement.scrollHeight,
            words: document.querySelector('main').innerText.trim().split(/\\s+/).length,
            next: document.querySelector('[data-health-state]').getBoundingClientRect().bottom,
            closed: !fold.open
          };
          fold.open = true;
          return {
            ...page,
            reference: !!document.querySelector('main a[href="/install/reference/parameters"]'),
            inline: document.querySelectorAll('main table.params, main table.identities, main table.release-now').length,
            footprint: document.querySelector('#features a').pathname,
            pieces: {
              links: pieces.querySelectorAll('a[href="/install/pieces"]').length,
              words: pieces.innerText.trim().split(/\\s+/).length
            },
            needs: Array.from(document.querySelectorAll('#needs > ol.needs > li'), row => ({
              status: row.firstElementChild.innerText,
              text: row.querySelector('.need-text').innerText,
              links: row.querySelectorAll('a[href]').length
            }))
          };
        })()`,
      );
      expect(overview.closed).toBe(true);
      expect(overview.reference).toBe(true);
      expect(overview.inline).toBe(0);
      expect(overview.footprint).toBe("/install/reference/footprint");
      expect(overview.pieces.links).toBe(1);
      expect(overview.pieces.words).toBeLessThanOrEqual(60);
      expect(overview.height).toBeLessThanOrEqual(1926);
      expect(overview.words).toBeLessThanOrEqual(600);
      expect(overview.next).toBeLessThan(963);
      const { needs } = overview;
      expect(needs.length).toBeGreaterThan(0);
      for (const row of needs) {
        expect(["Failing", "Look", "Not checked"], row.text).toContain(row.status);
        expect(row.text.trim().split(/\s+/).length, row.text).toBeLessThanOrEqual(20);
        expect(row.links, row.text).toBe(1);
      }
      const tiles = await looked<string>(
        source,
        "/install",
        1440,
        900,
        "getComputedStyle(document.querySelector('.tile-row .tile').parentElement).alignItems",
      );
      expect(tiles).toBe("start");
      const params = await looked<number>(
        source,
        "/install/reference/parameters",
        1728,
        963,
        `(() => {
        if (!document.querySelector('details.param-all summary')) throw Error('missing parameter disclosure');
        return [...document.querySelectorAll('table.params')].filter(t => !t.closest('details:not([open])')).reduce((h,t) => h+t.getBoundingClientRect().height,0);
      })()`,
      );
      expect(params).toBeLessThanOrEqual(963);
    },
    // Under load this took 20.4 s. This checks the full signed overview and its referenced parameters in Chromium.
    65_000,
  );

  it("fits Install's parameters in their card at 1440, every column in sight and no tall rows, and stacks them at 390", async () => {
    // The parameters nobody can change from this page are a second table, in a fold: open it and hold both to the same.
    const params = (table: string) => `(function () {
      document.querySelectorAll('details[data-param-read-only]').forEach(function (d) { d.open = true; });
      var t = document.querySelector(${JSON.stringify(table)}), box = t.closest('section') || t.parentElement;
      var b = box.getBoundingClientRect();
      var heads = [].slice.call(t.querySelectorAll('thead th')).map(function (h) { var r = h.getBoundingClientRect(); return { h: h.textContent, right: r.right, width: r.width }; });
      // Blank: how far the row runs below the lowest line of text in any of its cells.
      var rows = [].slice.call(t.querySelectorAll('tbody tr')).map(function (r) {
        var range = document.createRange(), low = r.getBoundingClientRect().top;
        range.selectNodeContents(r);
        [].slice.call(range.getClientRects()).forEach(function (x) { if (x.width > 0.5 && x.height > 0.5) low = Math.max(low, x.bottom); });
        return { key: r.getAttribute('data-param'), h: r.getBoundingClientRect().bottom - low };
      });
      var cut = [];
      [].slice.call(t.querySelectorAll('tbody td, tbody th')).forEach(function (c) {
        var w = document.createTreeWalker(c, NodeFilter.SHOW_TEXT), range = document.createRange();
        for (var n = w.nextNode(); n; n = w.nextNode()) {
          if (!/\\S/.test(n.nodeValue)) continue;
          range.selectNodeContents(n);
          [].slice.call(range.getClientRects()).forEach(function (x) { if (x.width > 0.5 && (x.right > b.right + 1 || x.left < b.left - 1)) cut.push(n.nodeValue.trim().slice(0, 30)); });
        }
      });
      var sr = [].slice.call(document.querySelectorAll('table input.sr-only')).map(function (i) {
        var r = i.getBoundingClientRect();
        return { id: i.id || i.value.slice(0, 12), w: r.width, h: r.height, cellPos: getComputedStyle(i.closest('td')).position };
      });
      return { box: b.right, scroll: t.parentElement.scrollWidth - t.parentElement.clientWidth, pageOverflow: document.documentElement.scrollWidth - window.innerWidth, cellPos: getComputedStyle(t.querySelector('tbody td')).position, sr: sr, heads: heads, rows: rows, cut: cut };
    })()`;
    type Params = {
      box: number;
      scroll: number;
      pageOverflow: number;
      cellPos: string;
      sr: { id: string; w: number; h: number; cellPos: string }[];
      heads: { h: string; right: number; width: number }[];
      rows: { key: string; h: number }[];
      cut: string[];
    };
    // After the first signature the parameters are Install's own reference page.
    const tables = async (width: number, height: number) => {
      const at = (table: string) =>
        looked<Params>(held.attack as Source, "/install/reference/parameters", width, height, params(table));
      return [await at("table.params"), await at("details[data-param-read-only] table.params")] as const;
    };
    const wide = await tables(1440, 900);
    expect(wide[0].rows.map((r) => r.key)).toContain("gate.OwnerEmail");
    expect(wide[1].rows.map((r) => r.key)).toContain("hub.ProxiedRegions");
    for (const t of wide) {
      expect(t.scroll).toBeLessThanOrEqual(1);
      expect(t.pageOverflow).toBeLessThanOrEqual(0);
      expect(t.cellPos).toBe("relative");
    }
    // After the first signature the copyable digests that shared Install's page with the parameters are on Version.
    const SR = `[].slice.call(document.querySelectorAll('table input.sr-only')).map(function (i) {
      var r = i.getBoundingClientRect();
      return { id: i.id || i.value.slice(0, 12), w: r.width, h: r.height, cellPos: getComputedStyle(i.closest('td')).position };
    })`;
    const version = (width: number, height: number) =>
      looked<Params["sr"]>(held.attack as Source, "/install/reference/version", width, height, SR);
    const wideSr = [...wide.flatMap((t) => t.sr), ...(await version(1440, 900))];
    expect(wideSr.length).toBeGreaterThan(0);
    for (const s of wideSr) {
      expect(s.w, s.id).toBeLessThanOrEqual(1);
      expect(s.h, s.id).toBeLessThanOrEqual(1);
      expect(s.cellPos, s.id).toBe("relative");
    }
    for (const t of wide) {
      for (const h of t.heads) {
        expect(h.right, h.h).toBeLessThanOrEqual(t.box + 1);
        expect(h.width, h.h).toBeGreaterThan(60);
      }
      expect(t.cut).toEqual([]);
      for (const r of t.rows) expect(r.h, `${r.key}: blank below its words`).toBeLessThanOrEqual(24);
    }
    const narrow = await tables(390, 844);
    for (const t of narrow) {
      expect(t.scroll).toBeLessThanOrEqual(1);
      expect(t.pageOverflow).toBeLessThanOrEqual(0);
      expect(t.cellPos).toBe("relative");
      expect(t.cut).toEqual([]);
    }
    const narrowSr = [...narrow.flatMap((t) => t.sr), ...(await version(390, 844))];
    expect(narrowSr.length).toBeGreaterThan(0);
    for (const s of narrowSr) {
      expect(s.w, s.id).toBeLessThanOrEqual(1);
      expect(s.h, s.id).toBeLessThanOrEqual(1);
      expect(s.cellPos, s.id).toBe("relative");
    }
  });

  it("draws the refused-feed notice on Vulnerabilities as the card's own words, with one border", async () => {
    const BOXES = `(function () {
      var p = document.querySelector('#fixes p.warn'), s = getComputedStyle(p);
      return { border: s.borderTopStyle + ' ' + s.borderLeftStyle, padding: parseFloat(s.paddingLeft), text: p.textContent.length };
    })()`;
    for (const width of [1440, 390]) {
      const m = await looked<{ border: string; padding: number; text: number }>(
        shellSource("dem7hubq"),
        "/vulnerabilities",
        width,
        900,
        BOXES,
      );
      expect(m.text).toBe(REFUSED_FEED.length);
      expect(m.border, `${width}`).toBe("none none");
      expect(m.padding, `${width}`).toBe(0);
    }
    // A notice among a card's other content keeps its own box.
    const among = await looked<{ border: string }>(shellSource("dem7hubq"), "/notice", 1440, 900, BOXES);
    expect(among.border).toBe("solid solid");
  });

  it("names the install beside the wordmark in full at 1440", async () => {
    const NAME = `(function () {
      var s = document.querySelector('.sidebar-brand small'), r = s.getBoundingClientRect(), rail = document.querySelector('.sidebar').getBoundingClientRect();
      return { text: s.textContent, fits: s.scrollWidth <= s.clientWidth + 1, inside: r.right <= rail.right + 1 && r.left >= rail.left - 1, shown: r.width > 0 };
    })()`;
    for (const instance of ["dem7hubq", "mmmmwwww"]) {
      const m = await looked<{ text: string; fits: boolean; inside: boolean; shown: boolean }>(
        shellSource(instance),
        "/",
        1440,
        900,
        NAME,
      );
      expect(m.text).toBe(instance);
      expect(m.shown, instance).toBe(true);
      expect(m.fits, instance).toBe(true);
      expect(m.inside, instance).toBe(true);
    }
  });

  it("starts Findings' blocks at the content edge every other page uses", async () => {
    const EDGE = `(function () {
      var h = document.querySelector('main h1').getBoundingClientRect().left;
      var card = document.querySelector('main [data-hourly-found]');
      return { h1: h, card: card === null ? null : card.getBoundingClientRect().left };
    })()`;
    type Edge = { h1: number; card: number | null };
    for (const width of [1440, 390]) {
      const reading = await looked<Edge>(held.defend as Source, "/install", width, 900, EDGE);
      const empty = await looked<Edge>(held.defend as Source, "/findings", width, 900, EDGE);
      expect(empty.h1, `No board yet at ${width}`).toBeCloseTo(reading.h1, 0);
      const listed = await looked<Edge>(held.attack as Source, "/findings", width, 900, EDGE);
      expect(listed.card, `the change-check card at ${width}`).not.toBeNull();
      expect(listed.card ?? 0, `the change-check card at ${width}`).toBeGreaterThanOrEqual(listed.h1 - 1);
    }
  });

  // The four runbooks whose tables hold the longest identifiers. The page itself does not scroll sideways, so what runs
  // past the window is lost: the tables are measured, not the page.
  it.each([390, 641, 768, 861, 1000, 1001, 1280, 1440])("keeps every runbook table whole at %i px", async (width) => {
    const TABLES = `(function () {
      var cut = [], split = [];
      [].slice.call(document.querySelectorAll('.runbook table')).forEach(function (t) {
        var r = t.getBoundingClientRect();
        if (r.right > innerWidth + 1 || r.left < 0) cut.push(Math.round(r.right - innerWidth));
        [].slice.call(t.querySelectorAll('td code')).forEach(function (c) {
          var room = c.closest('td').clientWidth, whole = document.createRange();
          if (c.closest('pre')) return;
          whole.selectNodeContents(c);
          if (/^\\w{1,30}$/.test(c.textContent) && room > 300 && whole.getClientRects().length > 1) split.push(c.textContent);
        });
      });
      return { tables: document.querySelectorAll('.runbook table').length, cut: cut, split: split };
    })()`;
    for (const id of ["R-upkeep", "R-01", "R-16", "R-17"]) {
      const m = await looked<{ tables: number; cut: number[]; split: string[] }>(
        held.attack as Source,
        `/runbooks/${id}`,
        width,
        900,
        TABLES,
      );
      expect(m.tables, id).toBeGreaterThan(0);
      expect({ cut: m.cut, split: m.split }, id).toEqual({ cut: [], split: [] });
    }
  });

  // Each source/viewport is an independent journey. Measure and exercise the same page instead of
  // launching three isolated contexts per journey under a shared unit-test timeout.
  let postScanSource: Source | undefined;
  const postScan = async (): Promise<Source> => {
    if (postScanSource !== undefined) return postScanSource;
    const c = await freshConsole({
      defend: true,
      wall: () => NOW.getTime(),
      ended: { agoMs: 300_000, reported: true },
      firstScan: { liveRecord: true },
      pager: "none",
    });
    postScanSource = {
      name: "post-scan",
      async serve(method, url, body) {
        const r = await c.serve({ method, url, headers: { cookie: "wardensec_local_as=alice" }, body: body ?? "" });
        return { status: r.status, headers: r.headers, body: r.body };
      },
    };
    return postScanSource;
  };
  it.each([
    ["attack", 1440],
    ["attack", 390],
    ["post-scan", 1440],
    ["post-scan", 390],
  ] as const)(
    "puts critical rows and post-scan risks on the first phone screen, with keyboard access to details: %s at %i",
    async (name, width) => {
      const source = name === "attack" ? (held.attack as Source) : await postScan();
      const destination = await looked<string>(source, "/findings", width, 1000, `location.pathname`, async (page) => {
        const geometry = await page.evaluate<{
          top: number;
          across: number;
          cause: {
            present: boolean;
            display: string;
            visibility: string;
            width: number;
            height: number;
            right: number;
            clip: string;
            clipPath: string;
            overflow: string;
            scrollWidth: number;
            clientWidth: number;
          };
        }>(
          `(function () {
            var c = document.querySelector('[data-warden-alert]:not([hidden])');
            var st = c ? getComputedStyle(c) : null;
            var r = c ? c.getBoundingClientRect() : null;
            return {
              top: document.querySelector('.row.sev-critical').getBoundingClientRect().top,
              across: document.documentElement.scrollWidth,
              cause: c
                ? {
                    present: true,
                    display: st.display,
                    visibility: st.visibility,
                    width: r.width,
                    height: r.height,
                    right: r.right,
                    clip: st.clip,
                    clipPath: st.clipPath,
                    overflow: st.overflow,
                    scrollWidth: c.scrollWidth,
                    clientWidth: c.clientWidth,
                  }
                : {
                    present: false,
                    display: '',
                    visibility: '',
                    width: 0,
                    height: 0,
                    right: 0,
                    clip: '',
                    clipPath: '',
                    overflow: '',
                    scrollWidth: 0,
                    clientWidth: 0,
                  }
            };
          })()`,
        );
        expect(geometry.top).toBeLessThan(1000);
        expect(geometry.across).toBe(width);
        if (name === "post-scan") expect(geometry.cause.present).toBe(true);
        if (geometry.cause.present) {
          expect(geometry.cause.display).not.toBe("none");
          expect(geometry.cause.visibility).not.toBe("hidden");
          expect(geometry.cause.width).toBeGreaterThan(10);
          expect(geometry.cause.height).toBeGreaterThan(10);
          expect(geometry.cause.clip).not.toBe("rect(0px, 0px, 0px, 0px)");
          expect(geometry.cause.clipPath).not.toContain("inset(50%)");
          expect(geometry.cause.overflow).not.toBe("hidden");
          expect(geometry.cause.scrollWidth).toBeLessThanOrEqual(geometry.cause.clientWidth + 1);
          expect(geometry.cause.right).toBeLessThanOrEqual(width + 1);
        }
        await page.evaluate(`document.querySelector('details.triage-detail summary').focus()`);
        await page.keyboard.press("Enter");
        expect(await page.evaluate<boolean>(`document.querySelector('details.triage-detail').open`)).toBe(true);
        // Restore the original closed-disclosure state before testing row navigation.
        await page.keyboard.press("Enter");
        expect(await page.evaluate<boolean>(`document.querySelector('details.triage-detail').open`)).toBe(false);
        await page.evaluate(`document.querySelector('.row[href]').focus()`);
        await page.keyboard.press("ArrowDown");
        await Promise.all([page.waitForURL(/\/f\//, { waitUntil: "load" }), page.keyboard.press("Enter")]);
      });
      expect(destination).toMatch(/^\/f\//);
      if (name === "post-scan" && width === 390) {
        expect(
          await looked<number>(
            source,
            "/",
            390,
            1000,
            `document.querySelector('#fix-first .item').getBoundingClientRect().top`,
          ),
        ).toBeLessThan(1000);
      }
    },
    // Under load this took 14.4 s. It renders the post-scan console and follows the keyboard navigation into a finding.
    45_000,
  );

  it("keeps an AWS role's name on one line in Install's identities at 390", async () => {
    const LINES = `(function () {
      var out = {};
      [].slice.call(document.querySelectorAll('table.identities tbody th code')).forEach(function (c) {
        var r = document.createRange(); r.selectNodeContents(c);
        out[c.textContent] = [].slice.call(r.getClientRects()).filter(function (x) { return x.width > 0.5; }).length;
      });
      return out;
    })()`;
    const lines = await looked<Record<string, number>>(held.defend as Source, "/install/pieces", 390, 844, LINES);
    expect(lines.AWSCloudFormationStackSetAdministrationRole).toBe(1);
  });

  it.each(["/", "/posture", "/cases", "/defend", "/runs", "/settings", "/install"])(
    "keeps the health status and all six destinations visible on a phone at %s",
    async (url) => {
      const frame = `({
      links: [...document.querySelectorAll('.sidebar .nav a')].filter((a) => a.checkVisibility()).map((a) => a.pathname),
      status: [...document.querySelectorAll('.rail-badge .health')].filter((s) => s.checkVisibility()).map((s) => s.textContent)
    })`;
      const m = await looked<{ links: string[]; status: string[] }>(held.attack as Source, url, 390, 844, frame);
      expect(m.links, url).toEqual(RAIL.map((row) => row.href));
      expect(m.status, url).toEqual(["Active attack: 1 case", "Warden: working"]);
    },
  );

  it("keeps the case action and visible keyboard entry on the first phone screen", async () => {
    const reading = await looked<{ action: number; headline: number; skip: boolean }>(
      held.attack as Source,
      "/",
      390,
      844,
      `({
        action: document.querySelector('.band-act .quiet-link').getBoundingClientRect().bottom,
        headline: document.querySelector('main h1').getBoundingClientRect().height,
        skip: document.activeElement.classList.contains('skip') &&
          getComputedStyle(document.activeElement).outlineWidth === '2px' &&
          document.activeElement.getBoundingClientRect().top >= 0
      })`,
      async (page) => page.keyboard.press("Tab"),
    );
    expect(reading.action).toBeLessThan(844);
    expect(reading.headline).toBeLessThanOrEqual(100);
    expect(reading.skip).toBe(true);
  });

  // Before the first signature the bar links to the sections on this page; after it, to a page for each (the next test).
  it("keeps Install's section links below the sticky header", async () => {
    const geometry = `({
      top: document.querySelector('.install-links').getBoundingClientRect().top,
      header: document.querySelector('.pagehead').getBoundingClientRect().bottom
    })`;
    for (const width of [1440, 390]) {
      const m = await looked<{ top: number; header: number }>(
        held.first as Source,
        "/install",
        width,
        900,
        geometry,
        async (page) => {
          await page.evaluate("window.scrollTo(0, 1200)");
        },
      );
      expect(m.top, String(width)).toBeCloseTo(width === 1440 ? m.header : 0, 0);
    }
  });

  it.each([
    [1440, 900],
    [1024, 768],
    [768, 1024],
    [390, 844],
  ] as const)(
    "keeps the signed Install overview's section links pinned below the header at %ix%i",
    async (width, height) => {
      // `covered` names what a person would see or press in place of a link: the header, or content showing through.
      const measure = `(async () => {
        const nav = document.querySelector('main nav.install-pages');
        const bar = [nav, nav.parentElement].find((el) => getComputedStyle(el).position === 'sticky') ?? nav;
        const links = [...nav.querySelectorAll('a')];
        const boxes = links.map((a) => a.getBoundingClientRect());
        const at = bar.getBoundingClientRect();
        const header = Math.max(0, document.querySelector('.pagehead').getBoundingClientRect().bottom);
        const scrolled = window.scrollY;
        const covered = links.filter((a, i) => {
          const b = boxes[i];
          return !a.contains(document.elementFromPoint((b.left + b.right) / 2, (b.top + b.bottom) / 2));
        }).map((a) => a.textContent);
        // Every place another page links to here, and every control reached backwards from the foot of the page.
        const hidden = [];
        const oversized = [];
        const checkedTargets = new Set(['health', 'needs', 'health-agents']);
        const main = document.querySelector('main');
        const later = (el) => el.checkVisibility() && !bar.contains(el) &&
          (bar.compareDocumentPosition(el) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0;
        const settle = () => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
        const targets = [...main.querySelectorAll('[id]:not(svg *)')].filter(later);
        const controls = [...main.querySelectorAll('a[href], summary, button')].filter(later);
        const padTop = parseFloat(getComputedStyle(document.documentElement).scrollPaddingTop) || 0;
        for (const el of targets) {
          window.scrollTo(0, 0);
          location.hash = el.id;
          await settle();
          const barBottom = bar.getBoundingClientRect().bottom;
          const gap = el.getBoundingClientRect().top - barBottom;
          if (gap < -1) hidden.push('#' + el.id);
          const atBottom = window.scrollY >= document.documentElement.scrollHeight - innerHeight - 2;
          const limit = Math.max(0, padTop - barBottom) + 12 + 3;
          if (checkedTargets.has(el.id) && !atBottom && gap > limit) {
            oversized.push('#' + el.id + ':' + gap.toFixed(1) + '>' + limit.toFixed(1));
          }
        }
        for (const el of controls) {
          window.scrollTo(0, document.documentElement.scrollHeight);
          el.focus();
          await settle();
          if (el.getBoundingClientRect().top < bar.getBoundingClientRect().bottom - 1) hidden.push(el.textContent.trim());
        }
        return {
          scrolled,
          header,
          top: at.top,
          bottom: at.bottom,
          links: links.map((a) => a.textContent),
          inside: boxes.every((b) => b.top >= at.top && b.bottom <= at.bottom && b.left >= 0 && b.right <= innerWidth),
          opaque: getComputedStyle(bar).backgroundColor === getComputedStyle(document.querySelector('.pagehead')).backgroundColor,
          covered, hidden, oversized, targets: targets.length, controls: controls.length,
          across: document.documentElement.scrollWidth
        };
      })()`;
      const m = await looked<{
        scrolled: number;
        top: number;
        header: number;
        links: string[];
        inside: boolean;
        bottom: number;
        opaque: boolean;
        covered: string[];
        hidden: string[];
        oversized: string[];
        targets: number;
        controls: number;
        across: number;
      }>(held.attack as Source, "/install", width, height, measure, async (page) => {
        // The page itself is short. Its closed fold holds the places that other pages link to.
        await page.evaluate("document.querySelector('#support').open = true; window.scrollTo(0, 600)");
      });
      expect(m.scrolled).toBe(600);
      expect(m.links).toEqual(INSTALL_PAGE.sections.filter((s) => s.id !== "health").map((s) => s.title));
      expect(m.top, "the bar starts where the header ends").toBeCloseTo(m.header, 0);
      expect(m.inside, "every link is inside the bar and the window").toBe(true);
      expect(m.bottom, "the bar leaves the page most of the window").toBeLessThan(height / 4);
      expect(m.opaque, "nothing shows through the bar").toBe(true);
      expect(m.covered).toEqual([]);
      expect(m.targets).toBeGreaterThan(0);
      expect(m.controls).toBeGreaterThan(0);
      expect(m.hidden, "linked places and focused controls stop below the bar").toEqual([]);
      expect(m.oversized, "linked places land near the bar rather than leaving a stale margin gap").toEqual([]);
      expect(m.across).toBe(width);
    },
  );

  it("keeps signed Install title and links on one row wherever they fit (1116, 1117, 1159, 1160)", async () => {
    const measure = `(() => {
      const head = document.querySelector('main .install-head');
      const title = head.querySelector('h1');
      const nav = head.querySelector('nav.install-pages');
      const header = Math.max(0, document.querySelector('.pagehead').getBoundingClientRect().bottom);
      const t = title.getBoundingClientRect();
      const n = nav.getBoundingClientRect();
      return {
        headDisplay: getComputedStyle(head).display,
        headSticky: getComputedStyle(head).position === 'sticky',
        navSticky: getComputedStyle(nav).position === 'sticky',
        scrollHeight: document.documentElement.scrollHeight,
        sameRow: n.top < t.bottom,
        header,
        headTop: head.getBoundingClientRect().top,
        titleBottom: t.bottom,
        navTop: n.top,
      };
    })()`;
    const rows: Record<number, { scrollHeight: number; sameRow: boolean }> = {};
    for (const width of [1116, 1117, 1159, 1160]) {
      const topState = await looked<{
        headDisplay: string;
        headSticky: boolean;
        navSticky: boolean;
        scrollHeight: number;
        sameRow: boolean;
        header: number;
        headTop: number;
        titleBottom: number;
        navTop: number;
      }>(held.attack as Source, "/install", width, 900, measure);
      rows[width] = topState;
      const scrolledState = await looked<{
        headDisplay: string;
        headSticky: boolean;
        navSticky: boolean;
        scrollHeight: number;
        sameRow: boolean;
        header: number;
        headTop: number;
        titleBottom: number;
        navTop: number;
      }>(held.attack as Source, "/install", width, 900, measure, async (page) => {
        await page.evaluate("document.querySelector('#support').open = true; window.scrollTo(0, 600)");
      });
      if (width >= 1117) {
        expect(topState.headDisplay, `${width}: head stays a single flex row`).toBe("flex");
        expect(topState.headSticky, `${width}: head stays sticky`).toBe(true);
        expect(topState.sameRow, `${width}: title and links share one row`).toBe(true);
        expect(scrolledState.headTop, `${width}: head pins below header`).toBeCloseTo(scrolledState.header, 0);
      } else {
        expect(topState.headDisplay, `${width}: head releases title via display:contents`).toBe("contents");
        expect(topState.navSticky, `${width}: links stay sticky`).toBe(true);
        expect(scrolledState.titleBottom, `${width}: title scrolls away`).toBeLessThan(scrolledState.header);
        expect(scrolledState.navTop, `${width}: links pin below header`).toBeCloseTo(scrolledState.header, 0);
      }
    }
    expect(rows[1117]?.scrollHeight).toBe(rows[1160]?.scrollHeight);
    expect(rows[1159]?.scrollHeight).toBe(rows[1160]?.scrollHeight);
  });

  it("keeps a long resource visible inside a finding row", async () => {
    const measure = `(() => {
      const row = document.querySelector('.row:not([data-titled])');
      const cell = row.querySelector('.c-res');
      const name = document.createElement('code');
      name.className = 'estate-name';
      name.textContent = 'arn:aws:iam::111122223333:role/' + 'identity-name-without-spaces-'.repeat(6);
      cell.replaceChildren(name);
      const range = document.createRange();
      range.selectNodeContents(name);
      return {
        width: document.documentElement.scrollWidth,
        visible: cell.checkVisibility(),
        wraps: range.getClientRects().length > 1,
        fits: [...range.getClientRects()].every((rect) =>
          rect.right <= cell.getBoundingClientRect().right + 1 && rect.bottom <= cell.getBoundingClientRect().bottom + 1
        ) && cell.getBoundingClientRect().right <= row.getBoundingClientRect().right
      };
    })()`;
    for (const width of [1024, 390]) {
      const m = await looked<{ width: number; visible: boolean; wraps: boolean; fits: boolean }>(
        held.attack as Source,
        "/findings?view=all",
        width,
        900,
        measure,
      );
      expect(m).toEqual({ width, visible: true, wraps: true, fits: true });
    }
  });

  it("wraps the whole status and action inside Needs you", async () => {
    const measure = `(() => {
      const row = document.querySelector('.item.need:has(.since)');
      const status = row.querySelector('.since');
      const action = row.querySelector('.act');
      status.textContent = 'Attack in progress since 16:18 UTC, for 1 h 26 min (the case was opened 14:45 UTC as suspected)';
      action.textContent = 'Review the identities affected by this case';
      const within = (el) => {
        const range = document.createRange();
        range.selectNodeContents(el);
        return [...range.getClientRects()].every((rect) => rect.right <= el.parentElement.getBoundingClientRect().right + 1);
      };
      return { width: document.documentElement.scrollWidth, statusFits: within(status), actionFits: within(action) };
    })()`;
    for (const width of [1440, 390]) {
      expect(await looked(held.quiet as Source, "/", width, 844, measure)).toEqual({
        width,
        statusFits: true,
        actionFits: true,
      });
    }
  });

  // What a row, a heading and a count look like at a common laptop size, between the widths the gate walks.
  const WHOLE = `((selector) => [...document.querySelectorAll(selector)].map((el) => {
    const range = document.createRange();
    range.selectNodeContents(el);
    const box = el.getBoundingClientRect();
    const row = el.parentElement.getBoundingClientRect();
    return {
      text: el.textContent.trim(),
      cut: el.scrollWidth > el.clientWidth + 1,
      out: [...range.getClientRects()].some((r) => r.right > row.right + 1 || r.top < row.top - 1 || r.bottom > row.bottom + 1),
      lines: new Set([...range.getClientRects()].map((r) => Math.round(r.top))).size,
      width: box.width,
    };
  }))`;
  interface Whole {
    text: string;
    cut: boolean;
    out: boolean;
    lines: number;
    width: number;
  }

  it.each(LIGHT_SIZES.filter((s) => s.width > 1000))(
    "shows the encryption key heading whole on Findings at $name, its count on one line",
    async ({ width, height }) => {
      for (const scenario of [ECS, FIRST_SCAN] as const) {
        const [title, count] = await looked<[Whole[], Whole[]]>(
          await demoSource(scenario, PLAN_READY_S + 5),
          "/findings",
          width,
          height,
          `[".rule-t", ".count"].map((x) => ${WHOLE}("details[data-kms-deletion] > summary.rule > " + x))`,
        );
        expect(title, scenario).toHaveLength(1);
        expect(title[0]?.text).toMatch(/a customer encryption key is scheduled for deletion\.$/);
        expect(title[0]).toMatchObject({ cut: false, out: false });
        expect(count[0]).toMatchObject({ cut: false, out: false, lines: 1 });
      }
    },
  );

  it("shows a live attack's headline whole on Findings at every desktop width", async () => {
    // Minutes in, the reason beside the headline has grown to its full length.
    const late = await demoSource("attack", 300);
    for (const width of [1280, 1366, 1440, 1920]) {
      const [head] = await looked<Whole[]>(
        late,
        "/findings",
        width,
        800,
        `${WHOLE}('.lgroup[data-kind="case"] > .lg-what')`,
      );
      expect(head?.text, `${width}`).toMatch(/is breaking in\.$/);
      expect(head, `${width}`).toMatchObject({ cut: false, out: false });
    }
  });

  it("keeps a gap between a form's last field and its button, beside it at 1440 and above it at 390", async () => {
    const gaps = `(() => {
      document.querySelectorAll('main details').forEach((d) => { d.open = true; });
      return [...document.querySelectorAll('main form > input[type=text] + button')].map((b) => {
        const field = b.previousElementSibling.getBoundingClientRect();
        const box = b.getBoundingClientRect();
        return { beside: Math.round(box.left - field.right), under: Math.round(box.top - field.bottom),
          wide: document.documentElement.scrollWidth > innerWidth };
      });
    })()`;
    const note =
      '<label for="note">Why</label><input type="text" id="note" name="note"><button>Return to v1.0.0</button>';
    const plain = shellSource("wardensec", undefined, authorityDraftForm("release.adopt", note));
    expect(await looked(plain, "/", 1440, 900, gaps)).toEqual([{ beside: 8, under: expect.any(Number), wide: false }]);
    expect(await looked(plain, "/", 390, 844, gaps)).toEqual([{ beside: expect.any(Number), under: 8, wide: false }]);
    const rows = await looked<{ beside: number; under: number }[]>(
      held.attack as Source,
      "/install/reference/parameters",
      1440,
      900,
      gaps,
    );
    expect(rows.length).toBeGreaterThan(10);
    expect(rows.filter((r) => r.beside < 8 && r.under < 8)).toEqual([]);
  });

  it("never breaks a word in the Added column of Passkeys at 1280", async () => {
    const broken = `[...document.querySelectorAll('table.passkeys-table td:nth-child(3)')].flatMap((cell) => {
      const walk = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT);
      const found = [];
      for (let n = walk.nextNode(); n; n = walk.nextNode())
        for (const m of n.textContent.matchAll(/[A-Za-z]+/g)) {
          const range = document.createRange();
          range.setStart(n, m.index);
          range.setEnd(n, m.index + m[0].length);
          found.push([m[0], range.getClientRects().length]);
        }
      return found;
    })`;
    for (const scenario of [ECS, FIRST_SCAN] as const) {
      const words = await looked<[string, number][]>(await demoSource(scenario, 0), "/passkeys", 1280, 800, broken);
      expect(words.map(([w]) => w)).toContain("signature");
      expect(words.filter(([, lines]) => lines !== 1)).toEqual([]);
    }
  });

  // One browser tab on one origin, with the answers' own headers, so the page's policy holds the theme script as well.
  // The stylesheet comes late: whatever the page paints before it is on show.
  const themed = async (
    source: Source,
    url: string,
    os: "light" | "dark",
    stored: string | null,
    use: (page: PwPage, state: () => Promise<Themed>) => Promise<void>,
  ): Promise<void> => {
    const context = await browser.newContext({ viewport: { width: 1280, height: 800 }, colorScheme: os });
    try {
      const page = await context.newPage();
      await page.addInitScript(`(() => {
        if (${JSON.stringify(stored)} !== null && localStorage.getItem("wd-theme") === null) localStorage.setItem("wd-theme", ${JSON.stringify(stored)});
        window.seen = [];
        window.refused = [];
        document.addEventListener("securitypolicyviolation", (e) => window.refused.push(e.violatedDirective));
        const look = () => {
          const ground = document.body && getComputedStyle(document.documentElement).backgroundColor;
          if (ground && !window.seen.includes(ground)) window.seen.push(ground);
          requestAnimationFrame(look);
        };
        look();
      })()`);
      await page.route("http://layout.test/**", async (route) => {
        const u = new URL(route.request().url());
        const r = await source.serve("GET", u.pathname + u.search, null);
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(r.headers)) headers[k] = Array.isArray(v) ? v.join(", ") : String(v);
        delete headers["content-length"];
        if (u.pathname === CONSOLE_CSS_PATH) await new Promise((ok) => setTimeout(ok, 400));
        await route.fulfill({
          status: r.status,
          headers,
          body: typeof r.body === "string" ? Buffer.from(r.body, "utf8") : Buffer.from(r.body),
        });
      });
      await page.goto(`http://layout.test${url}`, { waitUntil: "load" });
      await use(page, () =>
        page.evaluate<Themed>(`({
          seen: window.seen,
          refused: window.refused,
          theme: document.documentElement.dataset.theme,
          ground: getComputedStyle(document.documentElement).backgroundColor,
          button: [...document.querySelectorAll("[data-theme-toggle] > span")].filter((e) => e.checkVisibility()).map((e) => e.innerText.trim()).join(),
          moving: document.getAnimations().filter((a) => a instanceof CSSTransition).length,
        })`),
      );
    } finally {
      await context.close();
    }
  };
  interface Themed {
    seen: string[];
    refused: string[];
    theme: string;
    ground: string;
    button: string;
    moving: number;
  }
  const DARK = { theme: "dark", ground: "rgb(10, 14, 20)", button: "Switch to light theme", refused: [] };
  const LIGHT = { theme: "light", ground: "rgb(245, 246, 248)", button: "Switch to dark theme", refused: [] };

  it.each([
    { on: "the console", source: () => held.quiet as Source, url: "/", next: "/findings" },
    { on: "the signer", source: () => signerSource(), url: "/sign", next: "/warrant" },
  ])(
    "$on shows the chosen theme from its first frame, keeps it over a reload, and is dark until light is chosen",
    async ({ source, url, next }) => {
      for (const junk of [null, "LIGHT"])
        await themed(source(), url, "light", junk, async (page, state) => {
          expect(await state()).toMatchObject({ ...DARK, seen: [DARK.ground] });
          await page.click("[data-theme-toggle]");
          expect(await state()).toMatchObject({ ...LIGHT, moving: 0 });
          await page.reload({ waitUntil: "load" });
          expect(await state()).toMatchObject({ ...LIGHT, seen: [LIGHT.ground] });
          await page.goto(`http://layout.test${next}`, { waitUntil: "load" });
          expect(await state()).toMatchObject({ ...LIGHT, seen: [LIGHT.ground] });
          await page.emulateMedia({ media: "print" });
          expect(await state()).toMatchObject({ ground: "rgb(255, 255, 255)", button: "" });
          await page.emulateMedia({ media: "screen" });
          await page.click("[data-theme-toggle]");
          await page.reload({ waitUntil: "load" });
          expect(await state()).toMatchObject({ ...DARK, seen: [DARK.ground] });
        });
      await themed(source(), url, "dark", "light", async (_page, state) => {
        expect(await state()).toMatchObject({ ...LIGHT, seen: [LIGHT.ground] });
      });
    },
    60_000,
  );

  it("uses the same heading scale in Cases, Settings and Install", async () => {
    const sizes = `['h1','h2','h3'].map((tag) => {
      const el = document.querySelector('main ' + tag);
      return el ? parseFloat(getComputedStyle(el).fontSize) : null;
    })`;
    for (const [path, expected] of [
      ["/cases", [28, 20, null]],
      ["/settings", [28, 20, null]],
      ["/install", [28, 20, 15]],
    ] as const) {
      expect(await looked(held.attack as Source, path, 1440, 900, sizes), path).toEqual(expected);
    }
  });

  const KIT_CHECKS = `(function() {
    const visible = (el) => {
      if (!el.checkVisibility({visibilityProperty:true, opacityProperty:true})) return false;
      for (let p = el; p; p = p.parentElement) {
        if (p.tagName === 'DETAILS' && !p.open && !p.querySelector(':scope > summary')?.contains(el)) return false;
      }
      return true;
    };
    const found = [];
    const probe = document.createElement('span');
    probe.style.color = 'var(--wd-action)';
    document.body.append(probe);
    const action = getComputedStyle(probe).color;
    probe.remove();
    const filled = [...document.querySelectorAll('a.button, button, summary.button, input[type=submit]')].filter((el) =>
      visible(el) && getComputedStyle(el).backgroundColor === action);
    if (filled.length > 1) found.push({
      rule:'primary button', a:'main', b:'', detail:filled.map((el) => el.textContent.trim()).join(' | ')
    });
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    for (let node = walker.nextNode(); node; node = walker.nextNode()) {
      const el = node.parentElement;
      if (!node.textContent.trim() || !visible(el) || el.matches('script,style,template') ||
          el.closest('.sr-only,.nm-q,[aria-hidden=true]')) continue;
      const size = parseFloat(getComputedStyle(el).fontSize);
      const range = document.createRange();
      range.selectNodeContents(node);
      const box = range.getBoundingClientRect();
      if (box.width && box.height && size < 13) {
        found.push({rule:'minimum type', a:el.tagName, b:node.textContent.trim().slice(0,40), detail:size + 'px'});
        break;
      }
    }
    return found;
  })()`;

  for (const vp of VIEWPORTS) {
    it(`holds at ${vp.width}x${vp.height}`, async () => {
      const failures: string[] = [];
      const grouped = new Map<string, { first: string; pages: number }>();
      const bySource = new Map<Source, Target[]>();
      for (const t of targets) bySource.set(t.source, [...(bySource.get(t.source) ?? []), t]);
      for (const [source, list] of bySource) {
        const context = await browser.newContext({ viewport: { width: vp.width, height: vp.height } });
        const page = await context.newPage();
        const assets = new Map<string, Reply>();
        await page.route("http://layout.test/**", async (route) => {
          const req = route.request();
          const u = new URL(req.url());
          const key = `${req.method()} ${u.pathname}${u.search}`;
          let r = assets.get(key);
          if (r === undefined) {
            r = await source.serve(req.method(), u.pathname + u.search, req.postData());
            // Stylesheets, scripts and fonts are the same bytes for every page; render each once.
            if (req.method() === "GET" && r.status === 200 && !HTML.test(String(r.headers["content-type"] ?? "")))
              assets.set(key, r);
          }
          const headers: Record<string, string> = {};
          for (const [k, v] of Object.entries(r.headers)) headers[k] = Array.isArray(v) ? v.join(", ") : String(v);
          delete headers["content-length"];
          await route.fulfill({
            status: r.status,
            headers,
            body: typeof r.body === "string" ? Buffer.from(r.body, "utf8") : Buffer.from(r.body),
          });
        });
        for (const t of list) {
          if (ONLY !== "" && !`${t.source.name} ${t.url}`.includes(ONLY)) continue;
          await page.goto(`http://layout.test${t.url}`, { waitUntil: "load" });
          if (t.url.startsWith("/__local/")) await page.waitForTimeout(150);
          const found = await page.evaluate<Found[]>(`${CHECKS}(${vp.wide}, ${vp.desktop}).concat(${KIT_CHECKS})`);
          if (found.length === 0) continue;
          for (const f of found) {
            const line = `${t.source.name} ${t.url} @${vp.width}: ${f.rule}: ${f.a} | ${f.b} | ${f.detail}`;
            failures.push(line);
            const key = `${f.rule} ${f.a.replace(/:nth-of-type\(\d+\)/g, "")} | ${f.b}`;
            const g = grouped.get(key);
            if (g === undefined) grouped.set(key, { first: line, pages: 1 });
            else g.pages += 1;
          }
          mkdirSync(SHOTS, { recursive: true });
          const name = `${t.source.name}-${t.url}`.replace(/[^A-Za-z0-9]+/g, "_").slice(0, 120);
          await page
            .screenshot({ path: join(SHOTS, `${name}-${vp.width}.png`), fullPage: false })
            .catch(() => undefined);
        }
        await context.close();
      }
      if (failures.length > 0) writeFileSync(join(SHOTS, `failures-${vp.width}.txt`), `${failures.join("\n")}\n`);
      const summary = [...grouped.values()].map(
        (g) => `${g.first}${g.pages > 1 ? ` (and ${g.pages - 1} more pages)` : ""}`,
      );
      expect(summary.slice(0, 40)).toEqual([]);
    }, 240_000);
  }
});

// The walk of tools/look-check.mjs again, with the light theme chosen: every page of the sample consoles.
interface Walk {
  findBrowser(): string | null;
  openBrowser(path: string | null): Promise<{
    tab(style: string, time?: string): Promise<LookTab>;
    close(): Promise<void>;
    lost: Promise<unknown>;
  }>;
  startSamples(): Promise<{ bases: Record<string, string>; time: string; run(): void; stop(): void }>;
  lookCheck(o: object): Promise<{ faults: object[]; missed: object[]; pages: { size: string }[] }>;
  line(fault: object): string;
}
interface LookTab {
  call(method: string, params: object): Promise<unknown>;
  run(fn: string): Promise<unknown>;
  go(url: string): Promise<void>;
}

const WALK = new URL("./look-check.mjs", import.meta.url);

// The open source export leaves that program out, and this walk with it.
describe.skipIf((!CAN_RUN && !REQUIRED) || !existsSync(WALK))(
  "the light theme on every page at 1440, 1280 and 390",
  () => {
    it("has no text on text, no cut text, no page wider than the window and no weak contrast", async () => {
      const look = (await import(WALK.href)) as Walk;
      const samples = await look.startSamples();
      const chrome = await look.openBrowser(look.findBrowser());
      try {
        const tab = async (style: string, time?: string) => {
          const t = await chrome.tab(style, time);
          await t.call("Page.addScriptToEvaluateOnNewDocument", {
            source: `try { localStorage.setItem("wd-theme", "light"); } catch {}`,
          });
          const go = async (url: string) => {
            await t.go(url);
            const drawn = await t.run(
              "() => document.documentElement.dataset.theme + ' ' + getComputedStyle(document.documentElement).backgroundColor",
            );
            if (drawn !== "light rgb(245, 246, 248)") throw new Error(`${url} is not light: ${drawn}`);
          };
          return { ...t, go };
        };
        const got = await look.lookCheck({
          bases: samples.bases,
          clock: samples,
          shared: { ...chrome, tab },
          rules: [1, 2, 3, 8],
          sizes: LIGHT_SIZES,
          live: false,
        });
        expect(got.missed).toEqual([]);
        expect(got.faults.map(look.line)).toEqual([]);
        for (const { name } of LIGHT_SIZES)
          expect(got.pages.filter((p) => p.size === name).length).toBeGreaterThan(100);
      } finally {
        await chrome.close();
        samples.stop();
      }
    }, 900_000);
  },
);

// The ledger-rules turn-on is one-time governance, not an incident: without a browser, the same sources and page
// list as the gate above prove its item renders only on Install (the Version page) and in the needs list, so no
// other measured page's first screen can move for it.
describe("the ledger-rules item's two places, without a browser", () => {
  it("appears on no measured page except Install › Version and /needs, and does appear there", async () => {
    const first = await firstSignatureSource();
    const postScanConsole = await freshConsole({
      defend: true,
      wall: () => NOW.getTime(),
      ended: { agoMs: 300_000, reported: true },
      firstScan: { liveRecord: true },
      pager: "none",
    });
    const postScan: Source = {
      name: "post-scan",
      async serve(method, url, body) {
        const r = await postScanConsole.serve({
          method,
          url,
          headers: { cookie: "wardensec_local_as=alice" },
          body: body ?? "",
        });
        return { status: r.status, headers: r.headers, body: r.body };
      },
    };
    const sources: Source[] = [
      await demoSource("attack", 0),
      await freshSource(false, "alice"),
      await freshSource(true, "alice"),
      first.source,
      signerSource(),
      postScan,
    ];
    const marked = new Set<string>();
    let pages = 0;
    for (const source of sources) {
      for (const url of await crawl(source, PAGES, 1, true)) {
        const r = await source.serve("GET", url, null);
        const body = typeof r.body === "string" ? r.body : Buffer.from(r.body).toString("utf8");
        if (!body.includes("<html")) continue;
        pages += 1;
        if (/(?:ledger rules|new rules? for the signed record) (?:that )?came with this release/.test(body)) {
          marked.add(url.replace(/[?#].*$/, ""));
        }
      }
    }
    expect(pages).toBeGreaterThan(50);
    expect([...marked].sort()).toEqual(["/install/reference/version", "/needs"]);
  }, 240_000);
});

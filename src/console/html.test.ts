import { createHash } from "node:crypto";
import { cpSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { makeTempDir } from "../testing/__fixtures__/temp.js";
import { MARK as KIT_MARK } from "./brand-geometry.js";
import { CASE_SUMMARY_CSS } from "./css-case-summary.js";
import { PLAN_CSS } from "./css-plan.js";
import {
  CONSOLE_FONTS,
  FONT_ASSETS,
  FONT_FACE_CSS,
  FONT_LICENCES,
  fontBytes,
  fontCandidates,
  fontForPath,
  fontPath,
  SIGNER_SERIF_FONT,
} from "./fonts.js";
import {
  CONSOLE_CSS,
  CONSOLE_CSS_PATH,
  CONSOLE_CSS_SHA,
  CONSOLE_STYLESHEET,
  FAVICON_LINK,
  FIRST_PAINT_CSS,
  fillChrome,
  firstPaintHead,
  HEALTH_HEADLINE_SLOT,
  HEALTH_SCAN_SLOT,
  HEALTH_SLOT,
  healthPill,
  MARK,
  noticePage,
  RAIL,
  RAIL_OWNER,
  type ShellInput,
  shell,
  signInCardPage,
  standaloneErrorPage,
  WORDMARK,
} from "./html.js";
import { THEME_GROUND, THEME_TOGGLE_HTML, themeHead } from "./theme.js";

// The console shell layout: a 232px rail, a 44px page header, and neither the 46px stacked header nor
// the 30px status band that together spent 76px of every screen saying the same three things. The measured start was
// 466px of chrome on /findings before the first finding row.

const base: ShellInput = {
  title: "Findings",
  nonce: "bm9uY2U=",
  instance: "acme",
  role: "keeper",
  active: "findings",
  body: "<p>body</p>",
};

const page = (over: Partial<ShellInput> = {}) => shell({ ...base, ...over });

// Autofill rules: a rule with an autofill selector may set only the field's own colours and the one inset ground.
const AUTOFILL_SEL = /:(?:-webkit-)?autofill/;
const AUTOFILL_RULE = /[^{}]*:(?:-webkit-)?autofill[^{}]*\{[^}]*\}/g;
const AUTOFILL_PROPS = new Set(["-webkit-text-fill-color", "caret-color", "background-color", "color", "box-shadow"]);
const AUTOFILL_INSET = "0 0 0 1000px var(--bg-1) inset";
function autofillRules(css: string): { sels: string[]; decls: [string, string][] }[] {
  return [...css.matchAll(/([^{}]+)\{([^{}]*)\}/g)]
    .map((m) => ({
      sels: (m[1] ?? "").split(",").map((x) => x.trim()),
      decls: (m[2] ?? "")
        .split(";")
        .map((d) => d.trim())
        .filter((d) => d !== "")
        .map((d): [string, string] => [d.slice(0, d.indexOf(":")).trim(), d.slice(d.indexOf(":") + 1).trim()]),
    }))
    .filter((r) => r.sels.some((x) => AUTOFILL_SEL.test(x)));
}
function autofillViolations(css: string): string[] {
  const out: string[] = [];
  for (const r of autofillRules(css)) {
    for (const x of r.sels) if (!AUTOFILL_SEL.test(x)) out.push(`${x}: shares a rule with an autofill selector`);
    for (const [prop, value] of r.decls) {
      if (!AUTOFILL_PROPS.has(prop)) out.push(`${r.sels.join(",")}: ${prop} is not allowed in an autofill rule`);
      else if (prop === "box-shadow" && value !== AUTOFILL_INSET) out.push(`${r.sels.join(",")}: box-shadow:${value}`);
    }
  }
  return out;
}

describe("the console shell", () => {
  it("puts navigation in one rail, split between what reads the environment and what reads Warden itself", () => {
    const out = page();
    expect(out).toContain('<nav class="sidebar" id="main-nav" aria-label="Main">');
    const rail = out.slice(out.indexOf('class="sidebar"'), out.indexOf('<div class="content">'));
    const order = [...rail.matchAll(/<span class="rail-item">.*?<a href="([^"]*)"/g)].map((m) => m[1]);
    expect(order).toEqual(["/", "/posture", "/cases", "/defend", "/runs", "/settings"]);
    // The rule between the two groups is the only line the rail draws.
    const rule = rail.indexOf('<div class="nav-rule">');
    expect(rule).toBeGreaterThan(rail.indexOf('href="/defend"'));
    expect(rule).toBeLessThan(rail.indexOf('href="/runs"'));
    expect(out).toContain('<a href="/findings" aria-current="page">');
    // Neither the stacked top header nor the status band survives.
    expect(out).not.toContain('class="statusbar"');
    expect(out).not.toContain('<header class="top">');
    expect(out).toContain('<header class="pagehead">');
  });

  it("draws the same rail for an approver and a viewer", () => {
    // Passkeys, the one keeper-only row, left the rail for Settings › People.
    const rail = (role: "keeper" | "viewer") => {
      const out = page({ role });
      return out.slice(out.indexOf('class="sidebar"'), out.indexOf('<div class="sidebar-foot"'));
    };
    expect(rail("viewer")).toEqual(rail("keeper"));
    expect(rail("keeper")).not.toContain('href="/passkeys"');
  });

  it("says which role is reading it, at the foot of the rail, with or without the status lines", () => {
    // The header this replaced printed "viewer" for anyone who was not exactly an operator, which is the wrong word
    // for the role that may set the model key and the Slack token.
    // the license pill's slot sits at the foot of the rail too, ahead of the role; the server fills it.
    //  reserves the health line and its pill slot ahead of the license pill (the subject of this assertion moved).
    // W14: the role in the glossary's word, with the plain word beside it.
    // the whole install id sits ahead of the role, so a long one is never only a cut chip.
    expect(page({ role: "keeper", instance: "6kk6vwgc" })).toContain(
      '<!--warden:license--><span class="install-id">Install <b class="mono">6kk6vwgc</b></span><span class="who">Your role: approver</span></div>',
    );
    expect(page({ role: "viewer" })).toContain('<span class="who">Your role: viewer (reads only)</span></div>');
    const withStatus = page({ role: "keeper", status: { lastRun: "a", nextRun: "b", running: "c" } });
    expect(withStatus).toContain('<div class="sidebar-foot"><span class="rail-badge" role="status">');
    expect(withStatus).toContain('<span class="who">Your role: approver</span></div>');
  });

  it("writes a count beside a nav row and nothing at all for a count of zero", () => {
    // A value that is the common case in a list of 500 renders as nothing, and a repeated zero is the
    // purest case of that.
    expect(page({ counts: { findings: 500 } })).toContain(
      '<a href="/findings" aria-current="page">Findings <span class="count">500</span></a>',
    );
    const none = page({ counts: { findings: 0, decisions: 0 } });
    expect(none).not.toContain('class="count"');
  });

  it("drops the instance chip when it is the product's own name", () => {
    // On the default instance id the header read "Warden wardensec", which looks like a typo rather than an
    // instance. put the mark ahead of the wordmark, so the brand row now ends at the wordmark when there is no chip.
    expect(page({ instance: "wardensec" })).toContain('<span class="wordmark">Warden</span></div>');
    expect(page({ instance: "WARDENSEC" })).toContain('<span class="wordmark">Warden</span></div>');
    expect(page({ instance: "acme" })).toContain('<small title="Install acme">acme</small>');
  });

  it("links the stylesheet rather than inlining it, and inlines the theme and the page script under the nonce", () => {
    const out = page();
    expect(out).toContain(`<link rel="stylesheet" href="${CONSOLE_CSS_PATH}">`);
    // the one inline style is the first-paint rule (the page's background before the stylesheet arrives); the
    // stylesheet itself is never inlined.
    expect(out.match(/<style/g)).toHaveLength(1);
    expect(out.replace(firstPaintHead("bm9uY2U="), "")).not.toContain("<style");
    expect(out.match(/<script/g)).toHaveLength(2);
    expect(out.match(/<script nonce="bm9uY2U=">/g)).toHaveLength(1);
    // The theme is set before the stylesheet is asked for, or a slow stylesheet would show the other theme first.
    expect(out).toContain(`${firstPaintHead("bm9uY2U=")}${themeHead("bm9uY2U=")}`);
    expect(out.indexOf("data-wd-theme")).toBeLessThan(out.indexOf('<link rel="stylesheet"'));
    // 24,342 bytes of CSS were inlined into every response and could never be cached.
    expect(out.length).toBeLessThan(CONSOLE_CSS.length);
  });

  it("offers one theme button on every page, which only a script that ran can show", () => {
    const signIn = signInCardPage("bm9uY2U=", "Sign in", ["x"], { label: "Continue", href: "/" });
    const failed = standaloneErrorPage("bm9uY2U=", 500, "Error", "x");
    const pages = [page(), noticePage("bm9uY2U=", 401, "Sign in", ["x"]).body, failed.body, signIn.body].map(String);
    for (const out of pages) {
      expect(out.split(THEME_TOGGLE_HTML)).toHaveLength(2);
      expect(out.match(/data-theme-toggle>/g)).toHaveLength(1);
      expect(out.match(/<script data-wd-theme /g)).toHaveLength(1);
      expect(out).toContain("Switch to light theme");
      expect(out).toContain("Switch to dark theme");
    }
    const shown = RULES.filter((r) => r.selectors.some((x) => x.endsWith(".theme-toggle")) && !inPrint(r))
      .filter((r) => r.decls.some(([p]) => p === "display"))
      .map((r) => [r.selectors.join(","), r.at.join(" "), r.decls.find(([p]) => p === "display")?.[1]]);
    expect(shown).toEqual([
      [".theme-toggle", "", "none"],
      [":root[data-theme] .theme-toggle", "@media screen", "inline-flex"],
    ]);
  });

  it("uses the breadcrumb the screen gives it, as markup, and the escaped title otherwise", () => {
    expect(page()).toContain('<span class="crumb crumb-tab">Findings</span>');
    expect(page({ crumb: '<a href="/findings">Findings</a><span class="sep">›</span>f/abc' })).toContain(
      '<span class="crumb" title="Findings › f/abc"><a href="/findings">Findings</a><span class="sep">›</span>f/abc</span>',
    );
    expect(page({ title: "<script>alert(1)</script>" })).not.toContain("<script>alert(1)");
  });

  it("takes main's padding off only for a screen that asked for it", () => {
    expect(page({ flush: true })).toContain('<main id="main" tabindex="-1" class="body flush">');
    expect(page()).toContain('<main id="main" tabindex="-1" class="body">');
  });

  it("aligns the license notice inside main and lists each sidebar destination once", () => {
    for (const active of ["findings", "ledger", "install", "needs"] as const) {
      const out = fillChrome(page({ active }), {
        signOut: false,
        setupOpenSince: null,
        now: new Date("2026-09-12T00:00:00Z"),
        licenseBanner: "<p>License notice</p>",
      });
      expect(out.slice(out.indexOf("<main"), out.indexOf("</main>"))).toContain("<p>License notice</p>");
      const dock = out.slice(out.indexOf('<div class="rail-dock">'), out.indexOf('<div class="content">'));
      const links = [...dock.matchAll(/<a href="([^"]+)"/g)].map((m) => m[1]);
      expect(new Set(links).size).toBe(links.length);
      expect(dock.match(/aria-current="page"/g)).toHaveLength(1);
      expect(dock).not.toContain(">Shortcuts<");
    }
  });

  it("puts the sign-out in the header and the setup banner above the body, each in its own slot", () => {
    const out = page({ status: { lastRun: "a", nextRun: "b", running: "c" } });
    const filled = fillChrome(out, {
      signOut: true,
      signOutIntent: "tok-123",
      setupOpenSince: "2026-09-10T00:00:00Z",
      now: new Date("2026-09-12T00:00:00Z"),
    });
    expect(filled).toContain(
      '<form class="signout" method="post" action="/signout"><input type="hidden" name="intent" value="tok-123"><button type="submit">Sign out</button></form>',
    );
    expect(filled).toContain("Setup is not finished: 1 thing");
    // A sentence cannot live inside a 44px bar, so the banner sits between the header and the body.
    expect(filled.indexOf("setup-banner")).toBeGreaterThan(filled.indexOf("</header>"));
    expect(filled.indexOf("setup-banner")).toBeLessThan(filled.indexOf("<main"));
    // Neither slot is left in the answer.
    expect(filled).not.toContain("warden:chrome");
    expect(filled).not.toContain("warden:setup");
    // The status lines the poller writes moved to the foot of the rail, out of the reading column.
    expect(filled).toContain('<div class="sidebar-foot"><span class="rail-badge" role="status">');
    // One status block: the health line says the last full scan; the rail adds only the next one and whether a
    // run is in progress. No second "Last run" clock.
    expect(filled).toContain('Next full scan <b data-live="next_run">b</b>');
    expect(filled).toContain('data-live="running">c</span>');
    expect(filled).not.toContain('data-live="last_run"');
    expect(filled).not.toContain("Last run");
  });

  it("keeps all six primary destinations and one status disclosure in the rail", () => {
    const out = page();
    const rail = out.slice(out.indexOf('class="sidebar"'), out.indexOf('<div class="content">'));
    for (const href of ["/", "/posture", "/cases", "/defend", "/runs", "/settings"]) {
      expect(rail, href).toContain(`<a href="${href}"`);
    }
    expect(rail.match(/<details class="rail-state">/g)).toHaveLength(1);
    expect(rail).toContain('<summary class="rail-line" aria-label="Show account status">');
    expect(CONSOLE_CSS).toContain(".sidebar-foot .rail-line{min-width:28px;min-height:36px");
    expect(CONSOLE_CSS).toContain(".livehead>.clock:not(.beat):not(.sep){display:none}");
    expect(CONSOLE_CSS).toContain(".sidebar:has(.nav-more) .nav a{grid-row:2");
    expect(CONSOLE_CSS).toContain(".sidebar-foot{grid-column:3/-1;grid-row:1");
  });

  it("names a failed read in the status fold, with the scan's age beside it", () => {
    const filled = fillChrome(page(), {
      now: new Date("2026-12-01T10:00:00Z"),
      signOut: true,
      setupOpenSince: null,
      healthHeadlineHtml: "Full scan stopped. 3 unjudged.",
      healthPill: '<a href="/install#check-steps.budget">Failing</a>',
      healthScanHtml: "· full scan 4 hours ago",
    });
    const foot = filled.slice(filled.indexOf('class="sidebar-foot"'));
    const fold = foot.slice(foot.indexOf('<div class="rail-more">'), foot.indexOf("</details>"));
    expect(fold).toContain("Full scan stopped. 3 unjudged.");
    expect(foot).not.toContain('href="/install#needs"');
    expect(fold).toContain('<span class="rail-scan" data-rail-scan>Full scan 4 hours ago</span>');
  });

  it("omit inactive status text from the shell", () => {
    const live = { kind: "ok" as const, needsYou: 0, openCases: 2, attack: null, contained: 0 };
    const out = fillChrome(page(), { signOut: false, setupOpenSince: null, now: new Date(0), live });
    expect(out).not.toMatch(/>Under attack|>Contained|>Attack in progress/);
    expect(out).not.toContain(">Open the case<");
  });

  it("hides the attack strip on the page of the case it would name, and only there", () => {
    const id = "c".repeat(64);
    const live = {
      kind: "ok" as const,
      needsYou: 1,
      openCases: 1,
      attack: { caseId: id, headline: "A key is used.", count: 1 },
    };
    const chrome = { signOut: false, setupOpenSince: null, now: new Date(0), live };
    const own = fillChrome(page({ attackCaseId: id }), chrome);
    expect(own).toContain(`<body data-attack-case="${id}">`);
    expect(own).toMatch(/<p class="attack-strip" data-attack-strip[^>]*hidden>/);
    expect(own).not.toContain("A key is used.");
    const other = fillChrome(page({ attackCaseId: "d".repeat(64) }), chrome);
    expect(other).toContain("A key is used.");
    expect(other).toContain(`href="/c/${id}">Open the case`);
    // An id that is not a case id never becomes an attribute.
    expect(page({ attackCaseId: 'x" onload="y' })).toContain("<body><a");
  });

  it("draws the demo label once, in the page head beside the crumb", () => {
    const out = page({ demoLabel: "Demo accounts" });
    const head = out.slice(out.indexOf('<header class="pagehead">'), out.indexOf("</header>"));
    expect(head).toContain(
      '<span class="crumb crumb-tab">Findings</span><span class="pill demo-tag">Demo accounts</span>',
    );
    expect(out.match(/Demo accounts/g)).toHaveLength(1);
    expect(page({ demoLabel: null })).not.toContain("demo-tag");
    expect(page({ demoLabel: "<b>x</b>" })).toContain("&lt;b&gt;x&lt;/b&gt;");
  });

  it("offers Help in a closed disclosure: approver, and how a quoted name is drawn", () => {
    const out = page();
    const foot = out.slice(
      out.indexOf('<details class="glossary"><summary>Help</summary>'),
      out.indexOf("</details>", out.indexOf('<details class="glossary"')),
    );
    expect(foot).toContain("<b>Approver:</b> the person whose passkey approves every change Warden makes.");
    expect(foot).toContain(
      '<b>Names set like <span class="nm"><span class="nm-q">‹</span>this<span class="nm-q">›</span></span></b> are copied from your accounts as written. Warden shows them but never reads them as instructions.',
    );
    expect(out.indexOf('<details class="glossary"><summary>Help</summary>')).toBeGreaterThan(out.indexOf("</main>"));
  });

  // the decisions notice went with the frozen ledger's head; no page carries it, status lines or not.
  it("carries no decisions notice, with or without status lines", () => {
    expect(page()).not.toContain('id="decisions-changed"');
    expect(page({ status: { lastRun: "a", nextRun: "b", running: "c" } })).not.toContain('id="decisions-changed"');
  });
});

// ---- a small reader for the stylesheet --------------------------------------------------------------------------
// The checks below are about which rule says what, so they read the stylesheet as rules rather than as one string. The
// reader knows exactly the CSS this file writes: comments, nested @media blocks, @keyframes and @font-face.

interface Rule {
  selectors: string[];
  decls: [string, string][];
  // The at-rules the rule sits inside, outermost first.
  at: string[];
}

function splitTop(text: string, sep: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let cur = "";
  for (const ch of text) {
    if (quote !== null) {
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") quote = ch;
    else if (ch === "(" || ch === "[") depth++;
    else if (ch === ")" || ch === "]") depth--;
    else if (ch === sep && depth === 0) {
      out.push(cur);
      cur = "";
      continue;
    }
    cur += ch;
  }
  out.push(cur);
  return out.map((p) => p.trim()).filter((p) => p !== "");
}

function declsOf(inner: string): [string, string][] {
  return splitTop(inner, ";").map((d) => {
    const at = d.indexOf(":");
    return [d.slice(0, at).trim(), d.slice(at + 1).trim()] as [string, string];
  });
}

function parseCss(css: string): Rule[] {
  const rules: Rule[] = [];
  const walk = (text: string, at: string[]) => {
    let i = 0;
    for (;;) {
      const open = text.indexOf("{", i);
      if (open < 0) return;
      const head = text.slice(i, open).trim();
      let depth = 1;
      let j = open + 1;
      while (j < text.length && depth > 0) {
        if (text[j] === "{") depth++;
        else if (text[j] === "}") depth--;
        j++;
      }
      const inner = text.slice(open + 1, j - 1);
      if (head.startsWith("@media") || head.startsWith("@keyframes")) walk(inner, [...at, head]);
      else if (head.startsWith("@font-face")) rules.push({ selectors: ["@font-face"], decls: declsOf(inner), at });
      else rules.push({ selectors: splitTop(head, ","), decls: declsOf(inner), at });
      i = j;
    }
  };
  walk(css.replace(/\/\*[\s\S]*?\*\//g, ""), []);
  return rules;
}

const RULES = parseCss(CONSOLE_CSS);
const isRoot = (r: Rule) => r.at.length === 0 && r.selectors.length === 1 && r.selectors[0] === ":root";
// The light theme: the brand tokens again, only on screen and only when the reader picked it.
const isLight = (r: Rule) =>
  r.at.join() === "@media screen" && r.selectors.length === 1 && r.selectors[0] === ':root[data-theme="light"]';
const inPrint = (r: Rule) => r.at.some((a) => a.startsWith("@media print"));
const ROOT_DECLS = new Map(RULES.filter(isRoot).flatMap((r) => r.decls));

// A value with every var(--x) replaced by what :root says --x is, all the way down.
function resolve(value: string, scope: ReadonlyMap<string, string> = ROOT_DECLS, depth = 0): string {
  if (depth > 10) throw new Error(`a custom property refers to itself: ${value}`);
  return value.replace(/var\((--[\w-]+)\)/g, (_m, name: string) => {
    // A property a rule sets for its own subtree (the list's --cols) stays as it is written; a colour that does not
    // resolve to a hex fails the colour checks on its own.
    const v = scope.get(name);
    return v === undefined ? `var(${name})` : resolve(v, scope, depth + 1);
  });
}

const BRAND: Readonly<Record<string, string>> = {
  "--wd-bg": "#0A0E14",
  "--wd-surface": "#111722",
  "--wd-raised": "#18202E",
  "--wd-line": "#273143",
  "--wd-line-strong": "#5A6578",
  "--wd-text": "#ECE8DF",
  "--wd-text-muted": "#A4AAB6",
  "--wd-action-hover": "#FFFFFF",
  "--wd-mark-field": "#1C2533",
  "--wd-light": "#8CC8F5",
  "--wd-seal": "#C9A45C",
  "--wd-seal-strong": "#DDBB76",
  "--wd-attack": "#F06A6A",
  "--wd-attack-fill": "#2A1417",
  "--wd-attack-line": "#B8383C",
  "--wd-caution": "#F0904A",
  // The three signals: a critical problem, a medium one, and a thing that works.
  "--wd-critical": "#FF6254",
  "--wd-medium": "#EFD25C",
  "--wd-good": "#46C08A",
};

// The kit's role names, each an alias of a brand token and never a new hex.
const ALIASES: Readonly<Record<string, string>> = {
  "--wd-action": "var(--wd-text)",
  "--wd-on-action": "var(--wd-bg)",
  "--wd-focus": "var(--wd-text)",
  "--wd-gate": "var(--wd-light)",
  "--wd-on-seal": "var(--wd-bg)",
};

// WCAG 2 relative luminance and contrast ratio.
function luminance(hex: string): number {
  const n = Number.parseInt(hex.slice(1), 16);
  const channel = (c: number) => {
    const v = c / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel((n >> 16) & 255) + 0.7152 * channel((n >> 8) & 255) + 0.0722 * channel(n & 255);
}
function contrast(a: string, b: string): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x) as [number, number];
  return (hi + 0.05) / (lo + 0.05);
}

const HEX = /^#[0-9A-Fa-f]{6}$/;
const UNCOLOURED = new Set(["inherit", "currentColor", "currentcolor", "transparent", "none"]);

describe("the shell's glossary", () => {
  // A term whose meaning continues its sentence takes no colon: "Names set like ‹this› are copied ...".
  it("joins a term to its meaning with a colon only where the meaning is a definition", () => {
    const text = (page().match(/<details class="glossary">[\s\S]*?<\/details>/)?.[0] ?? "").replace(/<[^>]*>/g, "");
    expect(text).toContain("Approver: the person whose passkey");
    expect(text).toContain("Names set like ‹this› are copied from your accounts");
    expect(text).not.toMatch(/›: are/);
  });
});

describe("the shell's brand, rail foot and watch strip", () => {
  it("draws the kit's small mark, solid with the gate cut out, beside the wordmark, as inline markup that CSS colors", () => {
    const out = page();
    const brand = out.slice(out.indexOf('<div class="sidebar-brand'), out.indexOf('<div class="nav">'));
    // One path, filled evenodd: the seal and signature line with the gate a hole through them, the website's drawing.
    expect(brand).toContain(
      `<svg class="mark" viewBox="0 0 64 64" width="28" height="28" aria-hidden="true" focusable="false"><path fill-rule="evenodd" d="${KIT_MARK.mono}"/></svg>`,
    );
    expect(KIT_MARK.mono.match(/M/g)).toHaveLength(5);
    expect(brand).toContain('<span class="wordmark">Warden</span>');
    expect(brand).not.toMatch(/#[0-9a-fA-F]{3,6}|fill="|stroke="|class="(mark-ink|mark-field|wd-gate)"/);
    const rule = (sel: string) => RULES.find((r) => !inPrint(r) && r.selectors.includes(sel));
    expect(new Map(rule(".sidebar-brand .mark")?.decls ?? []).get("fill")).toBe("currentColor");
    expect(new Map(rule(".sidebar-brand")?.decls ?? []).get("color")).toBe("var(--fg-1)");
    // The row centres both, and the wordmark's box is centred on its caps (lockup.browser.test.ts measures it).
    expect(new Map(rule(".sidebar-brand")?.decls ?? []).get("align-items")).toBe("center");
  });

  it("draws the same brand whatever the rail's health pill says, and nothing dims, hides or animates the mark", () => {
    const brandOf = (out: string) => {
      const from = out.indexOf('<div class="sidebar-brand');
      return out.slice(from, out.indexOf("</div>", from));
    };
    const chrome = (pill: string) => ({ signOut: false, setupOpenSince: null, now: new Date(0), healthPill: pill });
    const drawn = brandOf(page());
    expect(drawn.startsWith(`<div class="sidebar-brand">${MARK}${WORDMARK}`)).toBe(true);
    for (const state of ["OK", "Look", "Failing", "Not checked"] as const) {
      expect(brandOf(fillChrome(page(), chrome(healthPill(state)))), state).toBe(drawn);
    }
    const onMark = RULES.filter((r) =>
      r.selectors.some((x) => /sidebar-brand\s+(\.mark|svg|path)|wd-(gate|idle|live)/.test(x)),
    );
    expect(onMark.map((r) => r.selectors.join(","))).toEqual([".sidebar-brand .mark"]);
    for (const [prop] of onMark.flatMap((r) => r.decls)) {
      expect(["opacity", "animation", "visibility", "--wd-gate"]).not.toContain(prop);
    }
    expect(RULES.some((r) => r.at.some((a) => a.includes("wd-breathe")))).toBe(false);
  });

  it("keeps the rail foot to Warden's one state, with the rest in its fold, with or without status", () => {
    for (const out of [page(), page({ status: { lastRun: "a", nextRun: "b", running: "c" } })]) {
      const foot = out.slice(out.indexOf('class="sidebar-foot"'), out.indexOf('<div class="content">'));
      expect(foot).toContain(
        `>${HEALTH_SLOT}</span><details class="rail-state"><summary class="rail-line" aria-label="Show account status"></summary><div class="rail-more">${HEALTH_HEADLINE_SLOT}`,
      );
      const fold = foot.slice(foot.indexOf('<div class="rail-more">'));
      expect(fold).toContain(HEALTH_SCAN_SLOT);
      expect(fold).toContain("<!--warden:license-->");
      expect(fold).toContain('<span class="who">');
    }
    // The run strip is labelled in words, not an unlabelled row of bars.
    const runs = page({
      status: { lastRun: "a", nextRun: "b", running: "c" },
      watch: Array.from({ length: 7 }, () => ({ state: "ok" as const, label: "x" })),
    });
    expect(runs).toContain(
      '<p class="watch-label" id="watch-runs">Last 30 full scans, oldest first</p><ol class="watch-strip" aria-labelledby="watch-runs">',
    );
  });

  it("says Warden's one state at the foot in the page's words, and an open attack on a line above it", () => {
    const id = "c".repeat(64);
    const mark = (state: string, label: string) =>
      `<span hidden data-shell-state="${state}" data-verdict-label="${label}" data-needs-you="7"></span>`;
    const base = { signOut: false, setupOpenSince: null, now: new Date(0) };
    const foot = (out: string) => {
      const from = out.indexOf('<span class="rail-badge">');
      return out.slice(from, out.indexOf("<details", from));
    };
    const live = { kind: "ok" as const, needsYou: 0, openCases: 0, attack: null };
    const attacked = (count: number) => ({ ...live, attack: { caseId: id, headline: "A key is used.", count } });
    const gaps = mark("gaps", "Warden: working, 3 gaps");
    const one = foot(fillChrome(page(), { ...base, verdictHtml: gaps, live: attacked(1) }));
    expect(one).toContain(`href="/c/${id}">Active attack: 1 case</a>`);
    expect(one.indexOf("Active attack")).toBeLessThan(one.indexOf("Warden: working, 3 gaps"));
    expect(one).toMatch(/class="pill health health-look" [^>]*data-rail-checks[^>]* href="\/install#health">Warden: /);
    expect(foot(fillChrome(page(), { ...base, verdictHtml: gaps, live: attacked(2) }))).toContain(
      "Active attack: 2 cases",
    );
    // A case record that is quiet, contained or not read never changes what the foot says of Warden.
    const calm = [live, { ...live, contained: 1 }, { ...live, kind: "unread" as const }].map((read) =>
      foot(fillChrome(page(), { ...base, verdictHtml: mark("working", "Warden: working"), live: read })),
    );
    expect(new Set(calm).size).toBe(1);
    expect(calm[0]).toContain('class="pill health health-watching"');
    expect(calm[0]).toMatch(/data-rail-attack[^>]* hidden><\/a>/);
    // The page's own mark comes first, and its number stands in the menu.
    const own = fillChrome(page().replace("</main>", `${mark("not-watching", "Warden: not watching")}</main>`), base);
    expect(foot(own)).toMatch(/health-failing"[^>]*>Warden: not watching<\/a>/);
    expect(own).toContain('Needs you<span class="count">7</span>');
  });

  it("draws the attack strip's names as chips, with their ‹› kept in the text", () => {
    const live = {
      kind: "ok" as const,
      needsYou: 1,
      openCases: 1,
      attack: { caseId: "c".repeat(64), headline: "A key of ‹ci-deploy-bot› & more.", count: 1 },
    };
    const out = fillChrome(page(), { signOut: false, setupOpenSince: null, now: new Date(0), live });
    expect(out).toContain(
      '<span data-attack-text>A key of <span class="nm"><span class="nm-q">‹</span>ci-deploy-bot<span class="nm-q">›</span></span> &amp; more.</span>',
    );
  });

  it("fills the headline escaped and the pill from the closed list, and leaves nothing behind", () => {
    const chrome = { signOut: false, setupOpenSince: null, now: new Date(0) };
    // Before the first signature the foot says how far setup is.
    const filled = fillChrome(page(), {
      ...chrome,
      beforeSetup: true,
      healthHeadline: "2 <b>things</b> look off",
      healthPill: healthPill("Failing"),
    });
    expect(filled).toContain("2 &lt;b&gt;things&lt;/b&gt; look off");
    expect(filled).toContain(healthPill("Failing"));
    expect(filled).not.toContain("warden:health");
    const empty = fillChrome(page(), chrome);
    expect(empty).not.toContain("warden:health");
    expect(empty).not.toContain('class="health-row"');
  });

  it("offers exactly four pill states and refuses any other word", () => {
    // the pill is a link to /health ("Every page").
    expect(healthPill("OK")).toBe('<a class="pill health health-watching" href="/install#health">OK</a>');
    expect(healthPill("Look")).toContain("health-look");
    expect(healthPill("Not checked")).toContain("health-unknown");
    expect(() => healthPill("Fine" as never)).toThrow();
    expect(() => healthPill('Look"><script>' as never)).toThrow();
  });

  it("waits for seven recorded runs before drawing the history", () => {
    const status = { lastRun: "a", nextRun: "b", running: "c" };
    const two = [
      { state: "ok" as const, label: "complete" },
      { state: "failed" as const, label: "failed" },
    ];
    expect(page({ status, watch: two })).not.toContain('<ol class="watch-strip"');
    expect(page({ status, watch: [...two, ...two, ...two, { state: "running", label: "running" }] })).not.toContain(
      '<ol class="watch-strip"',
    );
  });

  it("draws the watch strip of the last 30 runs from a closed set of states, newest last, with no raw text as a class", () => {
    const runs = Array.from({ length: 40 }, (_, i) => ({
      state: (i % 3 === 0 ? "failed" : "ok") as "ok" | "failed",
      label: `run <${i}>: ${i % 3 === 0 ? "failed" : "complete"}`,
    }));
    const out = page({ status: { lastRun: "a", nextRun: "b", running: "c" }, watch: runs });
    const strip = out.slice(out.indexOf('<ol class="watch-strip"'), out.indexOf("</ol>"));
    expect(strip.match(/<li /g)).toHaveLength(30);
    // The newest 30: run 10 .. run 39, in that order.
    expect(strip).toContain("run &lt;10&gt;");
    expect(strip).not.toContain("run &lt;9&gt;");
    expect(strip.indexOf("run &lt;39&gt;")).toBeGreaterThan(strip.indexOf("run &lt;10&gt;"));
    expect(strip).toMatch(/class="tick tick-failed"/);
    // A tick says its state in words, not by colour alone.
    expect(strip).toContain('aria-label="run &lt;12&gt;: failed"');
    const hostile = page({ watch: [{ state: 'ok" onclick="x' as never, label: "x" }] });
    expect(hostile).not.toContain("onclick");
    expect(page({ watch: [] })).not.toContain("watch-strip");
  });

  it("styles the pill: Failing and Unknown are caution outlines, Watching is Paper, Contained is brass and Under attack is red", () => {
    const rule = (sel: string) => RULES.find((r) => !inPrint(r) && r.selectors.includes(sel));
    for (const sel of [".health-failing", ".health-unknown"]) {
      const d = new Map(rule(sel)?.decls ?? []);
      expect(d.get("background"), sel).toBe("transparent");
      const unknown = sel === ".health-unknown";
      expect(resolve(d.get("color") ?? ""), sel).toBe(BRAND[unknown ? "--wd-text" : "--wd-caution"]);
      expect(resolve(d.get("border") ?? ""), sel).toBe(`1px ${unknown ? "dashed" : "solid"} ${BRAND["--wd-caution"]}`);
    }
    const watching = new Map(rule(".health-watching")?.decls ?? []);
    expect(watching.get("color")).toBe("var(--fg-1)");
    expect(resolve(watching.get("color") ?? "")).toBe(BRAND["--wd-text"]);
    const held = new Map(rule(".health-contained")?.decls ?? []);
    expect(held.get("color")).toBe("var(--signed)");
    expect(resolve(held.get("border-color") ?? "")).toBe(BRAND["--wd-seal"]);
    const attack = new Map(rule(".health-under-attack")?.decls ?? []);
    expect(resolve(attack.get("background") ?? "")).toBe(BRAND["--wd-attack-fill"]);
    expect(resolve(attack.get("color") ?? "")).toBe(BRAND["--wd-attack"]);
    // Each pill state clears 4.5:1 on the rail's ground.
    for (const c of ["--wd-text", "--wd-caution", "--wd-seal", "--wd-attack"])
      expect(contrast(BRAND[c] as string, BRAND["--wd-surface"] as string)).toBeGreaterThanOrEqual(4.5);
    // The pill's glyph differs per state, so colour is never the only signal.
    for (const [pill, tile, mark] of [
      ["watching", "ok", "ok"],
      ["look", "look", "look"],
      ["failing", "fail", "failing"],
      ["unknown", "unknown", "unknown"],
    ]) {
      const value = `var(--mark-${mark})`;
      expect(new Map(rule(`.health-${pill}::before`)?.decls ?? []).get("content")).toBe(value);
      expect(new Map(rule(`.tile-${tile} .tile-state::before`)?.decls ?? []).get("content")).toBe(value);
    }
  });
});

describe("the stylesheet", () => {
  it("carries the sixteen brand tokens and the three signals exactly, once for each theme and once for paper, and no other color anywhere outside print", () => {
    for (const [name, value] of Object.entries(BRAND)) expect(ROOT_DECLS.get(name), name).toBe(value);
    // :root holds exactly those hex declarations; the kit's role names are aliases and never a new hex.
    expect(
      [...ROOT_DECLS]
        .filter(([, v]) => /#[0-9A-Fa-f]{3,8}\b/.test(v))
        .map(([k]) => k)
        .sort(),
    ).toEqual(Object.keys(BRAND).sort());
    for (const [name, value] of Object.entries(ALIASES)) expect(ROOT_DECLS.get(name), name).toBe(value);
    const body = CONSOLE_CSS.replace(/\/\*[\s\S]*?\*\//g, "");
    for (const name of Object.keys(BRAND)) {
      // Once in :root, once in the light theme, and once more in the print block, which redefines them for paper.
      expect(body.match(new RegExp(`${name}:#`, "g")), name).toHaveLength(3);
    }
    for (const rule of RULES) {
      if (inPrint(rule)) continue;
      for (const [prop, value] of rule.decls) {
        if ((isRoot(rule) || isLight(rule)) && prop in BRAND) continue;
        const where = `${rule.selectors.join(",")} { ${prop}:${value} }`;
        expect(value, where).not.toMatch(
          /#[0-9A-Fa-f]{3,8}\b|\brgba?\(|\bhsla?\(|\b(white|black|red|green|blue|gray|grey)\b/,
        );
      }
    }
    // The old palette is gone: no token, no value, no mention.
    expect(CONSOLE_CSS).not.toMatch(/--(char|soot|cinder|edge|ash|stone|bone|ember)\b|F26B1D|0E0C0A/i);
  });

  it("is dark until the reader picks light, never follows the system, and prints for paper", () => {
    const body = CONSOLE_CSS.replace(/\/\*[\s\S]*?\*\//g, "");
    expect(ROOT_DECLS.get("color-scheme")).toBe("dark");
    expect(body).not.toContain("prefers-color-scheme");
    // The attribute stands on the root alone: a page uses data-theme on its list items for something else.
    const themed = [...body.matchAll(/(\S{0,5})(\[data-theme[^\]]*\])/g)].map((m) =>
      `${m[1]}${m[2]}`.replace(/^.*(?=:root)/, ""),
    );
    expect([...new Set(themed)].sort()).toEqual([
      ":root[data-theme-switch]",
      ':root[data-theme="light"]',
      ":root[data-theme]",
    ]);
    const light = RULES.filter(isLight);
    expect(light).toHaveLength(1);
    expect(light[0]?.decls.map(([k]) => k).sort()).toEqual(["color-scheme", ...Object.keys(BRAND)].sort());
    expect(new Map(light[0]?.decls).get("color-scheme")).toBe("light");
    expect(new Map(light[0]?.decls).get("--wd-bg")).toBe(THEME_GROUND.light);
    expect(BRAND["--wd-bg"]).toBe(THEME_GROUND.dark);
    // Print redefines every brand token for paper: black on white, the hairline in grey, and the roles (seal, attack,
    // caution, light) in black, so a primary action still prints as a block with its text turned white.
    const print = RULES.filter((r) => inPrint(r) && r.selectors.length === 1 && r.selectors[0] === ":root");
    expect(print).toHaveLength(1);
    const paper = new Map(print[0]?.decls ?? []);
    expect([...paper.keys()].filter((k) => k in BRAND).sort()).toEqual(Object.keys(BRAND).sort());
    const scope = new Map([...ROOT_DECLS, ...paper]);
    for (const text of ["--fg-1", "--fg-2", "--fg-3", "--fg-4"]) {
      for (const ground of ["--bg-0", "--bg-1", "--bg-2"]) {
        expect(
          contrast(resolve(`var(${text})`, scope), resolve(`var(${ground})`, scope)),
          `${text} on ${ground}`,
        ).toBeGreaterThanOrEqual(7);
      }
    }
    expect(resolve("var(--wd-bg)", scope).toLowerCase()).toBe("#ffffff");
    for (const role of ["--wd-seal", "--wd-light", "--wd-attack", "--wd-attack-line", "--wd-caution"]) {
      expect(resolve(`var(${role})`, scope).toLowerCase(), role).toBe("#000000");
    }
    expect(resolve("var(--wd-action)", scope).toLowerCase()).toBe("#000000");
    expect(resolve("var(--wd-on-action)", scope).toLowerCase()).toBe("#ffffff");
  });

  it("holds to the type scale, the two families and the spacing scale it declares", () => {
    const body = CONSOLE_CSS.replace(/\/\*[\s\S]*?\*\//g, "");
    const tokens = [...body.matchAll(/--t-(\d+):(\d+px)/g)].map((m) => m[2]);
    expect(tokens).toEqual(["13px", "15px", "20px", "28px"]);
    expect(body).not.toMatch(/font-size:\s*[0-9.]+px/);
    // Every size used is one the scale declares.
    for (const m of body.matchAll(/var\(--t-(\d+)\)/g)) {
      expect(["13", "15", "20", "28"], m[0]).toContain(m[1]);
    }
    expect(ROOT_DECLS.get("--serif")).toBeUndefined();
    expect(ROOT_DECLS.get("--r")).toBe("6px");
    expect(ROOT_DECLS.get("--sans")?.startsWith('"Inter",')).toBe(true);
    expect(ROOT_DECLS.get("--mono")?.startsWith('"IBM Plex Mono",')).toBe(true);
    for (const sel of ["h1", ".sidebar-brand"]) {
      const rule = RULES.find((r) => !inPrint(r) && r.selectors.includes(sel) && r.decls.some(([p]) => p === "font"));
      expect(rule?.decls.find(([p]) => p === "font")?.[1], sel).toMatch(/^var\(--w-semibold\) .*var\(--sans\)$/);
    }
    expect(body).not.toContain("var(--serif)");
    const spacing = [...body.matchAll(/--s-[0-9]+:(\d+px)/g)].map((m) => m[1]);
    expect(spacing).toHaveLength(11);
  });

  it("sets capitals and positive tracking on .label and nowhere else", () => {
    const label = RULES.find((r) => !inPrint(r) && r.selectors.length === 1 && r.selectors[0] === ".label");
    const decls = new Map(label?.decls ?? []);
    expect(decls.get("text-transform")).toBe("uppercase");
    expect(decls.get("letter-spacing")).toBe(".14em");
    expect(decls.get("font")).toMatch(/var\(--mono\)$/);
    expect(decls.get("color")).toBe("var(--fg-3)");
    for (const rule of RULES) {
      for (const [prop, value] of rule.decls) {
        const where = `${rule.selectors.join(",")} { ${prop}:${value} }`;
        const only = rule.selectors.length === 1 && rule.selectors[0] === ".label";
        if (prop === "text-transform") expect(only, where).toBe(true);
        if (prop === "letter-spacing" || prop.startsWith("--ls-")) {
          const v = resolve(value);
          if (v !== "0" && !v.startsWith("-")) expect(only, where).toBe(true);
        }
      }
    }
  });

  it("reaches brass, red and the light through their role tokens", () => {
    // The role allowlists live in css.test.ts; this holds the tokens behind them.
    const roleTokens = new Set(
      [...ROOT_DECLS.keys()].filter((k) =>
        [BRAND["--wd-seal"], BRAND["--wd-attack"], BRAND["--wd-light"]].includes(resolve(`var(${k})`) as string),
      ),
    );
    for (const name of ["--wd-seal", "--wd-attack", "--wd-light", "--signed", "--attack", "--live", "--wd-gate"]) {
      expect(roleTokens.has(name), name).toBe(true);
    }
    // Critical is a red bar and a red word, never a fill: a red ground is an attack in progress.
    expect(resolve("var(--sev-critical)")).toBe(BRAND["--wd-critical"]);
    const crit = RULES.find((r) => !inPrint(r) && r.selectors.includes(".sev.sev-critical"));
    expect(new Map(crit?.decls ?? []).has("background")).toBe(false);
    expect(contrast(BRAND["--wd-caution"] as string, BRAND["--wd-attack-fill"] as string)).toBeGreaterThanOrEqual(4.5);
    expect(contrast(BRAND["--wd-critical"] as string, BRAND["--wd-attack-fill"] as string)).toBeGreaterThanOrEqual(4.5);
  });

  it("holds every text color to at least 4.5:1 on the ground it can sit on, and puts only Ink on a Paper block", () => {
    const grounds = ["--wd-bg", "--wd-surface", "--wd-raised"].map((g) => BRAND[g] as string);
    let pairs = 0;
    for (const rule of RULES) {
      if (inPrint(rule) || rule.at.some((a) => a.startsWith("@keyframes"))) continue;
      const d = new Map(rule.decls);
      const where = rule.selectors.join(",");
      const text = [d.get("color"), rule.selectors.some((s) => /\btext\b/.test(s)) ? d.get("fill") : undefined];
      const bgRaw = d.get("background") ?? d.get("background-color");
      const bg = bgRaw === undefined || UNCOLOURED.has(bgRaw) ? undefined : resolve(bgRaw);
      if (bg !== undefined && bg.toUpperCase() === BRAND["--wd-text"] && d.has("color")) {
        expect(resolve(d.get("color") ?? ""), `${where}: text on Paper is Ink`).toBe(BRAND["--wd-bg"]);
      }
      for (const raw of text) {
        if (raw === undefined || UNCOLOURED.has(raw)) continue;
        const fg = resolve(raw);
        expect(fg, where).toMatch(HEX);
        const against = bg !== undefined && HEX.test(bg) ? [bg] : grounds;
        for (const ground of against) {
          pairs++;
          expect(contrast(fg, ground), `${where}: ${fg} on ${ground}`).toBeGreaterThanOrEqual(4.5);
        }
      }
    }
    expect(pairs).toBeGreaterThan(100);
    // Control edges meet the 3:1 non-text rule on both grounds a control sits on.
    for (const ground of ["--wd-bg", "--wd-surface"]) {
      expect(contrast(BRAND["--wd-line-strong"] as string, BRAND[ground] as string), ground).toBeGreaterThanOrEqual(3);
    }
    // The attack edge and the brass and caution rules are non-text edges and clear 3:1 on the attack ground too.
    for (const edge of ["--wd-attack-line", "--wd-seal", "--wd-caution"]) {
      expect(contrast(BRAND[edge] as string, BRAND["--wd-bg"] as string), edge).toBeGreaterThanOrEqual(3);
    }
  });

  it("the autofill exception cannot carry a glow, a gradient or a filter in beside the inset ground", () => {
    expect(
      autofillViolations(
        ".card,input:autofill{box-shadow:0 0 0 1000px var(--bg-1) inset,0 0 24px #fff;text-shadow:0 0 4px red;background:linear-gradient(red,blue);filter:blur(1px)}",
      ),
    ).toEqual([
      ".card: shares a rule with an autofill selector",
      ".card,input:autofill: box-shadow:0 0 0 1000px var(--bg-1) inset,0 0 24px #fff",
      ".card,input:autofill: text-shadow is not allowed in an autofill rule",
      ".card,input:autofill: background is not allowed in an autofill rule",
      ".card,input:autofill: filter is not allowed in an autofill rule",
    ]);
    expect(autofillViolations("input:autofill{background-color:var(--bg-1);color:var(--fg-1)}")).toEqual([]);
  });

  it("draws no shadow, gradient or glow, keeps a single corner radius and moves for 120ms at most", () => {
    const all = CONSOLE_CSS.replace(/\/\*[\s\S]*?\*\//g, "");
    // The one exception: the rules that draw a field's own ground back over a browser's autofill fill, as an inset
    // ground colour. Every selector of such a rule is an autofill one, and only these declarations may stand in it.
    expect(autofillViolations(all)).toEqual([]);
    expect(autofillRules(all).length).toBeGreaterThan(0);
    const body = all.replace(AUTOFILL_RULE, "");
    expect(body).not.toMatch(/box-shadow|text-shadow|gradient\(|drop-shadow|backdrop-filter|filter:/);
    for (const rule of RULES) {
      for (const [prop, value] of rule.decls) {
        const where = `${rule.selectors.join(",")} { ${prop}:${value} }`;
        if (prop === "border-radius") expect(["0", "6px"], where).toContain(resolve(value));
        // The gate's slow breathing is the one motion over 120ms; it is a loop on the mark and moves nothing else.
        if (prop === "animation" && value.startsWith("wd-breathe 4.8s")) continue;
        for (const m of resolve(value).matchAll(/(?<![\w.-])(\d*\.?\d+)(ms|s)(?![\w-])/g)) {
          const ms = Number(m[1]) * (m[2] === "s" ? 1000 : 1);
          expect(ms, where).toBeLessThanOrEqual(120);
        }
      }
    }
    // Every animation is behind no-preference, and reduce takes them all away.
    for (const rule of RULES) {
      if (rule.decls.some(([p, v]) => (p === "animation" || p === "transition") && !v.startsWith("none"))) {
        expect(rule.at.join(" "), rule.selectors.join(",")).toContain("prefers-reduced-motion:no-preference");
      }
    }
    expect(body).toContain(
      "@media (prefers-reduced-motion:reduce){*{transition:none !important;animation:none !important",
    );
  });

  it("themes every kind of field, email and time included, and puts its own ground back over a browser's autofill", () => {
    const body = CONSOLE_CSS.replace(/\/\*[\s\S]*?\*\//g, "");
    // The co-founder's email field once drew as an unstyled grey box: the field rules named text and number only.
    const field = RULES.find(
      (r) => r.selectors.includes("input[type=email]") && r.decls.some(([p]) => p === "background"),
    );
    expect(field?.selectors).toEqual(
      expect.arrayContaining(["input[type=text]", "input[type=email]", "input[type=time]"]),
    );
    expect(body).toMatch(/input:-webkit-autofill[^{]*\{[^}]*-webkit-text-fill-color:var\(--fg-1\)/);
    expect(body).toMatch(/input:autofill[^{]*\{[^}]*background-color:var\(--bg-1\)/);
    expect(body).toContain("color-scheme:dark");
  });

  it("keeps the focus ring, the 36px row and the list grid", () => {
    const body = CONSOLE_CSS.replace(/\/\*[\s\S]*?\*\//g, "");
    // The ring is never removed except for a focus that is not keyboard focus.
    expect(body.match(/outline:none/g)).toHaveLength(1);
    expect(body).toContain(":focus:not(:focus-visible){outline:none}");
    expect(body).toContain(":focus-visible{outline:2px solid var(--focus)");
    // The filled severity badge's old tints and the whole-row critical tint stay gone.
    expect(body).not.toContain("--crit-tint");
    expect(body).not.toContain("--crit-row");
    expect(body).not.toContain("table.findings");
    expect(body).not.toContain("min-width:1290px");
    expect(body).toContain("--h-row:36px");
    expect(body).toContain("height:var(--h-row)");
    // The finding and its resource each have a flexible share of the row.
    expect(body).toContain("--cols:3px 80px var(--state-col) minmax(0,1fr) 160px minmax(0,1fr) 44px 40px");
    for (const width of ["1240px", "1040px", "900px", "760px"]) {
      expect(body, width).toContain(`@media (max-width:${width}){.list{--cols:`);
    }
    expect(body).not.toContain("@media (min-width:1340px)");
    // Wide rows retain the compact one-line treatment.
    expect(body).toContain(".row>*{min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}");
  });

  it("loads nothing but its own fonts", () => {
    // The rules carry no url() at all; the served stylesheet carries the seven font URLs and nothing else.
    expect(CONSOLE_CSS).not.toContain("url(");
    expect(CONSOLE_CSS).not.toContain("@import");
    const urls = [...CONSOLE_STYLESHEET.matchAll(/url\(([^)]*)\)/g)].map((m) => m[1]);
    expect(urls.sort()).toEqual(CONSOLE_FONTS.map(fontPath).sort());
  });
});

// ---- the fonts --------------------------------------------------------------------------------------------------

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const FONT_DIR = join(ROOT, "assets", "fonts");
const scratch = makeTempDir("warden-fonts-");
afterAll(() => rmSync(scratch, { recursive: true, force: true }));

describe("the console's fonts", () => {
  it("are the three faces in use, each content-addressed and answered by the route table", () => {
    expect(CONSOLE_FONTS.map((f) => `${f.family} ${f.weight}`)).toEqual([
      "Inter 400",
      "Inter 600",
      "IBM Plex Mono 400",
    ]);
    for (const f of CONSOLE_FONTS) {
      const path = fontPath(f);
      expect(path).toMatch(/^\/a\/[0-9a-f]{64}\.woff2$/);
      // In the route table, and the bytes it answers with hash to the name.
      expect(fontForPath(path)).toBe(f);
      const bytes = fontBytes(f);
      expect(bytes, f.file).not.toBeNull();
      expect(
        createHash("sha256")
          .update(bytes ?? "")
          .digest("hex"),
      ).toBe(path.slice(3, 67));
      expect(bytes?.subarray(0, 4).toString("latin1")).toBe("wOF2");
      expect(FONT_FACE_CSS).toContain(`font-family:"${f.family}";font-style:normal;font-weight:${f.weight};`);
    }
    expect(FONT_FACE_CSS.match(/@font-face/g)).toHaveLength(CONSOLE_FONTS.length);
    expect(FONT_FACE_CSS).toContain("font-display:swap");
    // A path that is not exactly one of these is not a font.
    for (const near of ["/a/", `${fontPath(CONSOLE_FONTS[0] as (typeof CONSOLE_FONTS)[number])}?x`, "/a/../x.woff2"]) {
      expect(fontForPath(near), near).toBeUndefined();
    }
  });

  it("serve the stylesheet with the faces first, under the hash of the whole file", () => {
    expect(CONSOLE_STYLESHEET).toBe(`${FONT_FACE_CSS}\n${CONSOLE_CSS}\n${PLAN_CSS}\n${CASE_SUMMARY_CSS}`);
    expect(CONSOLE_CSS_PATH).toBe(`/a/${CONSOLE_CSS_SHA}.css`);
    expect(createHash("sha256").update(CONSOLE_STYLESHEET, "utf8").digest("hex").startsWith(CONSOLE_CSS_SHA)).toBe(
      true,
    );
  });

  it("ship exactly the pinned files, their licences and a SHA256SUMS that agrees with the code", () => {
    expect(readdirSync(FONT_DIR).sort()).toEqual(FONT_ASSETS.map((a) => a.slice("assets/fonts/".length)).sort());
    const sums = readFileSync(join(FONT_DIR, "SHA256SUMS"), "utf8").trim().split("\n").sort();
    expect(sums).toEqual([...CONSOLE_FONTS, SIGNER_SERIF_FONT].map((f) => `${f.sha256}  ${f.file}`).sort());
    for (const licence of FONT_LICENCES) {
      expect(readFileSync(join(FONT_DIR, licence), "utf8"), licence).toContain("SIL OPEN FONT LICENSE Version 1.1");
    }
    // Recorded in the third-party notices, by file and hash.
    const deps = readFileSync(join(ROOT, "NOTICE"), "utf8");
    expect(sums).toHaveLength(4);
    expect(deps).toContain("lists the four hashes above");
    expect(deps).toContain("pins the same four in code");
    for (const f of CONSOLE_FONTS) {
      expect(deps, f.file).toContain(f.file);
      expect(deps, f.file).toContain(f.sha256);
    }
  });

  it("refuse a file that does not hash to its pin, and a tree that has none", () => {
    const tree = join(scratch, "tampered");
    cpSync(FONT_DIR, join(tree, "assets", "fonts"), { recursive: true });
    const face = CONSOLE_FONTS[1] as (typeof CONSOLE_FONTS)[number];
    const bytes = readFileSync(join(tree, "assets", "fonts", face.file));
    bytes[bytes.length - 1] = (bytes[bytes.length - 1] ?? 0) ^ 1;
    writeFileSync(join(tree, "assets", "fonts", face.file), bytes);
    // A module under <tree>/src/console resolves assets/fonts two levels up, the way the source tree does.
    const moduleUrl = pathToFileURL(join(tree, "src", "console", "fonts.js")).href;
    expect(fontCandidates(face.file, { moduleUrl })[1]).toBe(join(tree, "assets", "fonts", face.file));
    expect(fontBytes(face, { moduleUrl })).toBeNull();
    expect(fontBytes(CONSOLE_FONTS[0] as (typeof CONSOLE_FONTS)[number], { moduleUrl })).not.toBeNull();
    const empty = pathToFileURL(join(scratch, "empty", "src", "console", "fonts.js")).href;
    expect(fontBytes(face, { moduleUrl: empty })).toBeNull();
  });
});

describe("grouped navigation", () => {
  it("links Fix, Activity and Settings to the original page URLs", () => {
    expect(RAIL.map((row) => row.label)).toEqual(["Home", "Risks", "Cases", "Defend", "Runs", "Settings"]);
    const tabs = (active: ShellInput["active"]) =>
      page({ active }).match(/<nav class="section-tabs"[^>]*>(.*?)<\/nav>/)?.[1] ?? "";
    expect(tabs("findings")).toContain('<a href="/findings" aria-current="page">Findings<');
    expect(tabs("findings")).toContain('href="/vulnerabilities"');
    expect(tabs("ledger")).toContain('<a href="/ledger" aria-current="page">Ledger</a>');
    expect(tabs("install")).toContain('<a href="/install" aria-current="page">Install</a>');
    expect(tabs("passkeys")).toContain('href="/rules"');
    expect(RAIL_OWNER.footprint).toBe("settings");
  });
});

// Until the stylesheet arrives a page paints the dark background rather than flashing white:
// browser's default canvas, which is white. The shell names the dark scheme and sets the background itself, first thing
// in <head>, and asks for a cross-document view transition so one page fades into the next.
describe("the first paint", () => {
  const NONCE = "bm9uY2U=";

  it("is dark: the color-scheme meta and the nonce'd first-paint style lead <head>, ahead of the stylesheet", () => {
    const out = page();
    const head = out.slice(0, out.indexOf("</head>"));
    // Right after the charset: a CSP meta (the demo's) is inserted at the same point, so it comes first and these follow.
    expect(head.startsWith(`<!doctype html><html lang="en"><head><meta charset="utf-8">${firstPaintHead(NONCE)}`)).toBe(
      true,
    );
    expect(firstPaintHead(NONCE)).toBe(
      `<meta name="color-scheme" content="dark"><style nonce="${NONCE}" data-snappy>${FIRST_PAINT_CSS}</style>`,
    );
    expect(head.indexOf("data-snappy")).toBeLessThan(head.indexOf('<link rel="stylesheet"'));
    expect(head.indexOf("data-snappy")).toBeLessThan(head.indexOf("<title>"));
  });

  it("carries the kit's favicon as a data: URI in the page head, the 401 and 503 head included", () => {
    const icon = /<link rel="icon" type="image\/svg\+xml" href="data:image\/svg\+xml,([^"]+)">/;
    for (const out of [page(), String(noticePage(NONCE, 401, "Sign in", ["x"]).body)]) {
      const head = out.slice(0, out.indexOf("</head>"));
      const svg = decodeURIComponent(icon.exec(head)?.[1] ?? "");
      expect(svg).toContain('viewBox="0 0 64 64"');
      expect(svg).toContain("prefers-color-scheme:dark");
      expect(svg).not.toMatch(/<script|on\w+=/);
    }
    expect(FAVICON_LINK).toBe(icon.exec(page())?.[0]);
  });

  it("paints the page colour of either theme and crossfades between pages, and nothing else", () => {
    const char = /--wd-bg:(#[0-9A-Fa-f]{6});/.exec(CONSOLE_CSS)?.[1];
    expect(char).toBe("#0A0E14");
    // The crossfade only on a wide screen for a reader who has not asked for less motion: a phone's viewport change
    // aborts a transition and throws.
    expect(FIRST_PAINT_CSS).toBe(
      `html{background:${char};color-scheme:dark}html:where([data-theme=light]){background:${THEME_GROUND.light};color-scheme:light}@media (min-width:721px) and (prefers-reduced-motion:no-preference){@view-transition{navigation:auto}}`,
    );
    // Small enough that it is not the stylesheet coming back in under another name.
    expect(FIRST_PAINT_CSS.length).toBeLessThan(240);
  });

  it("refuses a nonce that could break out of the attribute", () => {
    expect(() => firstPaintHead('x" onload="y')).toThrow();
    expect(() => firstPaintHead("")).toThrow();
  });

  it("carries the same first paint on the 401 and 503 answers", () => {
    const out = String(noticePage(NONCE, 503, "Not ready", ["Starting."]).body);
    expect(out.startsWith(`<!doctype html><html lang="en"><head><meta charset="utf-8">${firstPaintHead(NONCE)}`)).toBe(
      true,
    );
    expect(out.match(/<style/g)).toHaveLength(1);
  });
});

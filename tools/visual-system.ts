import { pathToFileURL } from "node:url";
import { parseArgs } from "node:util";
import { CONSOLE_CSS } from "../src/console/css.js";
import { CASE_CSS } from "../src/console/css-case.js";
import { CASE_SUMMARY_CSS } from "../src/console/css-case-summary.js";
import { FIRST_CSS } from "../src/console/css-first.js";
import { INSTALL_CSS } from "../src/console/css-install.js";
import { NOW_CSS } from "../src/console/css-now.js";
import { PLAN_CSS } from "../src/console/css-plan.js";
import { CONSOLE_STYLESHEET, FIRST_PAINT_CSS } from "../src/console/html.js";
import { SIGNER_CSS } from "../src/signer/page.js";
import { brandingSettings, consoleTokens } from "./edge-branding.js";

export interface VisualSystemReport {
  readonly paletteTokenCount: number;
  readonly typeSizeTokens: readonly string[];
  readonly radiusTokens: readonly string[];
  readonly weightTokens: readonly string[];
  readonly sharedComponentsPresent: readonly string[];
  readonly missingComponents: readonly string[];
  readonly signerEmbedsConsoleCss: boolean;
  readonly rawColorViolations: readonly string[];
  readonly fontSizeViolations: readonly string[];
  readonly radiusViolations: readonly string[];
  readonly weightViolations: readonly string[];
  readonly brandingColorViolations: readonly string[];
  readonly readability: ReadabilityCssReport;
  readonly ok: boolean;
}

export interface ReadabilityCssReport {
  readonly contrastViolations: readonly string[];
  readonly typeScaleViolations: readonly string[];
  readonly lineLengthViolations: readonly string[];
  readonly spacingScaleViolations: readonly string[];
  readonly controlViolations: readonly string[];
  readonly reducedMotionViolations: readonly string[];
  readonly tableScrollViolations: readonly string[];
  readonly cutoffCssViolations: readonly string[];
  readonly ok: boolean;
}

export interface RenderedPage {
  readonly state: string;
  readonly url: string;
  readonly html: string;
}

export interface ReadabilityPageReport {
  readonly pagesChecked: number;
  readonly hierarchyViolations: readonly string[];
  readonly cutoffHtmlViolations: readonly string[];
  readonly tableHtmlViolations: readonly string[];
  readonly wallOfSentencesViolations: readonly string[];
  readonly duplicateStatusViolations: readonly string[];
  readonly ok: boolean;
}

const SHARED_COMPONENTS = [
  ".card",
  ".button",
  "button.primary",
  ".banner",
  ".tag",
  ".sev",
  "dl.rows-grid",
  "details.fold",
  ".sidebar",
  ".pagehead",
] as const;

const RAW_COLOR = /#[0-9a-f]{3,8}\b|\brgba?\(|\bhsla?\(/gi;

function collectStrings(value: unknown, path = ""): Array<{ path: string; value: string }> {
  if (typeof value === "string") return [{ path, value }];
  if (Array.isArray(value)) return value.flatMap((v, i) => collectStrings(v, `${path}[${i}]`));
  if (value !== null && typeof value === "object") {
    return Object.entries(value).flatMap(([k, v]) => collectStrings(v, path ? `${path}.${k}` : k));
  }
  return [];
}

/** The first :root with the reader's light choice laid over it, as one sheet: the audits read it like the dark one. */
export function lightSheet(css: string): string {
  const light = /:root\[data-theme="light"\]\{([^}]*)\}/.exec(css)?.[1] ?? "";
  return css.replace(rootBlock(css), (dark) => `${dark};${light}`);
}
function rootBlock(css: string): string {
  return /:root\{([^}]*--wd-bg:#[^}]*)\}/.exec(css)?.[1] ?? "";
}

function stripPrintMedia(css: string): string {
  let out = css;
  for (;;) {
    const idx = out.indexOf("@media print{");
    if (idx < 0) break;
    let depth = 0;
    let i = out.indexOf("{", idx);
    for (; i < out.length; i++) {
      if (out[i] === "{") depth++;
      else if (out[i] === "}" && --depth === 0) break;
    }
    out = `${out.slice(0, idx)}${out.slice(i + 1)}`;
  }
  return out;
}

export function auditVisualSystem(): VisualSystemReport {
  const palette = consoleTokens();
  const root = rootBlock(CONSOLE_CSS);
  const typeSizeTokens = [...root.matchAll(/(--t-\d+):([^;}]+)/g)].map((m) => `${m[1]}:${m[2]}`);
  const radiusTokens = [...root.matchAll(/(--r):([^;}]+)/g)].map((m) => `${m[1]}:${m[2]}`);
  const weightTokens = [...root.matchAll(/(--w-[a-z]+):(\d{3})\b/g)].map((m) => `${m[1]}:${m[2]}`);

  const signerEmbedsConsoleCss = SIGNER_CSS.includes(CONSOLE_CSS);
  const signerExtra = signerEmbedsConsoleCss ? SIGNER_CSS.replace(CONSOLE_CSS, "") : SIGNER_CSS;

  const rawColorViolations: string[] = [];
  const moduleSheets: ReadonlyArray<readonly [string, string]> = [
    ["css-case", CASE_CSS],
    ["css-case-summary", CASE_SUMMARY_CSS],
    ["css-first", FIRST_CSS],
    ["css-install", INSTALL_CSS],
    ["css-now", NOW_CSS],
    ["css-plan", PLAN_CSS],
    ["signer-extra", signerExtra],
  ];
  for (const [name, css] of moduleSheets) {
    const cleaned = stripPrintMedia(css).replace(/url\(data:[^)]+\)/g, "");
    for (const match of cleaned.matchAll(RAW_COLOR)) rawColorViolations.push(`${name}: ${match[0]}`);
  }
  const firstPaintHexes = [...FIRST_PAINT_CSS.matchAll(/#[0-9a-f]{3,8}\b/gi)].map((m) => m[0].toLowerCase());
  const lightTokens = resolveRootTokens(lightSheet(CONSOLE_CSS));
  const allowedBg = new Set([palette["--wd-bg"], lightTokens["--wd-bg"]?.toLowerCase()]);
  for (const hex of firstPaintHexes) {
    if (!allowedBg.has(hex)) rawColorViolations.push(`first-paint: ${hex}`);
  }

  const allCss = `${CONSOLE_STYLESHEET}\n${signerExtra}`;
  const nonPrintCss = stripPrintMedia(allCss).replace(/@font-face\{[^}]*\}/g, "");

  const fontSizeViolations: string[] = [];
  for (const m of nonPrintCss.matchAll(/font-size:\s*([^;}]+)/g)) {
    const value = (m[1] ?? "").trim();
    if (!/^(?:var\(--t-\d+\)|inherit)$/.test(value)) fontSizeViolations.push(value);
  }

  const radiusViolations: string[] = [];
  for (const m of nonPrintCss.matchAll(/border-radius:\s*([^;}]+)/g)) {
    const value = (m[1] ?? "").trim();
    if (!/^(?:0|var\(--r\))$/.test(value)) radiusViolations.push(value);
  }

  const weightViolations: string[] = [];
  for (const m of nonPrintCss.matchAll(/font-weight:\s*([^;}]+)/g)) {
    const value = (m[1] ?? "").trim();
    if (!/^var\(--w-(?:regular|semibold)\)$/.test(value)) weightViolations.push(value);
  }

  const allowedBranding = new Set(Object.values(palette).map((hex) => `${hex.slice(1)}ff`));
  const brandingColorViolations: string[] = [];
  for (const entry of collectStrings(brandingSettings())) {
    if (/^[0-9a-f]{8}$/i.test(entry.value) && !allowedBranding.has(entry.value.toLowerCase())) {
      brandingColorViolations.push(`${entry.path}: ${entry.value}`);
    }
  }

  const sharedComponentsPresent = SHARED_COMPONENTS.filter((sel) => CONSOLE_STYLESHEET.includes(sel));
  const missingComponents = SHARED_COMPONENTS.filter((sel) => !CONSOLE_STYLESHEET.includes(sel));
  const readability = auditReadability(CONSOLE_STYLESHEET);
  const light = auditReadability(lightSheet(CONSOLE_STYLESHEET));

  const ok =
    Object.keys(palette).length === 19 &&
    typeSizeTokens.length === 4 &&
    radiusTokens.length === 1 &&
    weightTokens.length === 2 &&
    signerEmbedsConsoleCss &&
    missingComponents.length === 0 &&
    rawColorViolations.length === 0 &&
    fontSizeViolations.length === 0 &&
    radiusViolations.length === 0 &&
    weightViolations.length === 0 &&
    brandingColorViolations.length === 0 &&
    readability.ok &&
    light.ok;

  return {
    paletteTokenCount: Object.keys(palette).length,
    typeSizeTokens,
    radiusTokens,
    weightTokens,
    sharedComponentsPresent,
    missingComponents,
    signerEmbedsConsoleCss,
    rawColorViolations,
    fontSizeViolations,
    radiusViolations,
    weightViolations,
    brandingColorViolations,
    readability,
    ok,
  };
}

interface ParsedRule {
  readonly selector: string;
  readonly body: string;
  readonly media: string;
}

function parseCssRules(css: string): ParsedRule[] {
  const clean = stripPrintMedia(css)
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/@font-face\{[^}]*\}/g, "");
  const out: ParsedRule[] = [];
  const walk = (src: string, media: string): void => {
    let i = 0;
    while (i < src.length) {
      while (i < src.length && /\s/.test(src[i] as string)) i++;
      if (i >= src.length) break;
      const open = src.indexOf("{", i);
      if (open < 0) break;
      const head = src.slice(i, open).trim();
      let depth = 1;
      let j = open + 1;
      while (j < src.length && depth > 0) {
        if (src[j] === "{") depth++;
        else if (src[j] === "}") depth--;
        j++;
      }
      const body = src.slice(open + 1, j - 1);
      if (head.startsWith("@media")) {
        walk(body, media === "" ? head : `${media} && ${head}`);
      } else if (!head.startsWith("@keyframes") && !head.startsWith("@view-transition")) {
        out.push({ selector: head, body, media });
      }
      i = j;
    }
  };
  walk(clean, "");
  return out;
}

function parseDeclarations(body: string): Array<{ prop: string; value: string }> {
  return body
    .split(";")
    .map((part) => {
      const colon = part.indexOf(":");
      if (colon < 0) return null;
      return { prop: part.slice(0, colon).trim().toLowerCase(), value: part.slice(colon + 1).trim() };
    })
    .filter((d): d is { prop: string; value: string } => d !== null && d.prop !== "");
}

function parseHexRgb(hex: string): readonly [number, number, number] | null {
  const m = /^#([0-9a-f]{6})$/i.exec(hex.trim());
  if (m === null) return null;
  const n = Number.parseInt(m[1] as string, 16);
  return [(n >> 16) & 255, (n >> 8) & 255, n & 255];
}

function linearChannel(c: number): number {
  const s = c / 255;
  return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
}

export function relativeLuminance(hex: string): number {
  const rgb = parseHexRgb(hex);
  if (rgb === null) throw new Error(`invalid hex color: ${hex}`);
  return 0.2126 * linearChannel(rgb[0]) + 0.7152 * linearChannel(rgb[1]) + 0.0722 * linearChannel(rgb[2]);
}

export function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(fgHex);
  const l2 = relativeLuminance(bgHex);
  return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
}

export function compositeOver(fgHex: string, bgHex: string, alpha: number): string {
  const fg = parseHexRgb(fgHex);
  const bg = parseHexRgb(bgHex);
  if (fg === null || bg === null) throw new Error(`invalid hex pair: ${fgHex} / ${bgHex}`);
  const mix = (a: number, b: number) => Math.round(a * alpha + b * (1 - alpha));
  return `#${[mix(fg[0], bg[0]), mix(fg[1], bg[1]), mix(fg[2], bg[2])]
    .map((v) => v.toString(16).padStart(2, "0"))
    .join("")}`;
}

export function resolveRootTokens(css: string): Readonly<Record<string, string>> {
  const raw: Record<string, string> = {};
  for (const decl of parseDeclarations(rootBlock(css).replace(/\/\*[\s\S]*?\*\//g, ""))) {
    if (decl.prop.startsWith("--")) raw[decl.prop] = decl.value;
  }
  const resolve = (val: string, depth = 0): string => {
    if (depth > 8) return val;
    const m = /^var\((--[a-z0-9-]+)\)$/i.exec(val.trim());
    if (m !== null && raw[m[1] as string] !== undefined) return resolve(raw[m[1] as string] as string, depth + 1);
    return val;
  };
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(raw)) out[k] = resolve(v);
  return out;
}

function pxOf(val: string | undefined, tokens: Readonly<Record<string, string>>): number | null {
  if (val === undefined) return null;
  let v = val.trim();
  const ref = /^var\((--[a-z0-9-]+)\)$/i.exec(v);
  if (ref !== null) v = (tokens[ref[1] as string] ?? "").trim();
  const px = /^(-?\d+(?:\.\d+)?)px$/i.exec(v);
  return px === null ? null : Number(px[1]);
}

const BODY_PROSE_SELECTORS = [
  "p.warn",
  "p.bad",
  ".banner",
  ".setup-banner",
  ".flash",
  "main .coverage-gap",
  ".feature p",
  ".feed-item .what p",
  "main ol.feed p",
  ".group-row",
  ".setting-states",
  ".case-row p.case-sev-why",
  ".plan-follow",
] as const;

const PROSE_MAX_WIDTH_SELECTORS = [
  "main p",
  "main .lede",
  ".warn",
  ".banner",
  "main ul.gaps li",
  ".page-title .sub",
  ".page-head .sub",
  ".step-notes",
  ".defend-head .defend-coverage",
  ".cc-response .case-decision",
  ".case-plan .plan-follow",
  ".case-plan .step-note",
  "dl.where-answer dd",
] as const;

const REQUIRED_32PX_CONTROLS = [
  ".signout",
  ".section-tabs a",
  "details>summary",
  ".chip",
  ".control",
  ".search",
  ".attack-strip a",
  ".rail-line",
  "a.pill",
  "nav.toc a",
  "nav.install-links a",
  ".item .act",
  "button.link",
  ".need-act",
  ".button-row>a",
] as const;

const SPACING_PROPS = new Set([
  "margin",
  "margin-top",
  "margin-right",
  "margin-bottom",
  "margin-left",
  "margin-inline",
  "margin-inline-start",
  "margin-inline-end",
  "margin-block",
  "margin-block-start",
  "margin-block-end",
  "padding",
  "padding-top",
  "padding-right",
  "padding-bottom",
  "padding-left",
  "padding-inline",
  "padding-inline-start",
  "padding-inline-end",
  "padding-block",
  "padding-block-start",
  "padding-block-end",
  "gap",
  "row-gap",
  "column-gap",
]);

function matchesSelector(ruleSelector: string, target: string): boolean {
  const norm = (s: string) =>
    s
      .replace(/\s*([>+~])\s*/g, "$1")
      .replace(/\s+/g, " ")
      .trim();
  const want = norm(target);
  return ruleSelector.split(",").some((part) => norm(part) === want);
}

export function auditReadability(css = CONSOLE_STYLESHEET): ReadabilityCssReport {
  const tokens = resolveRootTokens(css);
  const rules = parseCssRules(css);

  const contrastViolations: string[] = [];
  const checkContrast = (fgTok: string, bgTok: string, min: number) => {
    const fg = tokens[fgTok];
    const bg = tokens[bgTok];
    if (fg === undefined || bg === undefined || !parseHexRgb(fg) || !parseHexRgb(bg)) {
      contrastViolations.push(`unresolved token pair ${fgTok} on ${bgTok}`);
      return;
    }
    const ratio = contrastRatio(fg, bg);
    if (ratio < min) contrastViolations.push(`${fgTok}(${fg}) on ${bgTok}(${bg}) = ${ratio.toFixed(2)}:1 (< ${min}:1)`);
  };
  for (const bg of ["--bg-0", "--bg-1", "--bg-2"]) {
    checkContrast("--fg-1", bg, 7.0);
    checkContrast("--fg-2", bg, 7.0);
    checkContrast("--fg-3", bg, 4.5);
  }
  for (const fg of ["--warn", "--ok", "--bad", "--crit", "--high", "--med", "--low", "--info", "--signed", "--live"]) {
    checkContrast(fg, "--bg-0", 4.5);
    checkContrast(fg, "--bg-1", 4.5);
  }
  checkContrast("--attack", "--attack-fill", 4.5);
  checkContrast("--fg-1", "--attack-fill", 7.0);
  checkContrast("--on-accent", "--accent", 4.5);

  const fgMuted = tokens["--fg-3"] ?? "";
  const bgSurface = tokens["--bg-1"] ?? "";
  for (const r of rules) {
    if (r.media.includes("prefers-contrast")) continue;
    for (const d of parseDeclarations(r.body)) {
      if (d.prop !== "opacity") continue;
      const alpha = Number(d.value);
      if (!Number.isFinite(alpha) || alpha >= 1 || alpha <= 0) continue;
      if (
        /:disabled|::placeholder|::before|::after|\[hidden\]|\.tick\b|\.live-dot\b|\.nm-q\b|\bsvg\b|\bpath\b/.test(
          r.selector,
        )
      ) {
        continue;
      }
      if (parseHexRgb(fgMuted) && parseHexRgb(bgSurface)) {
        const eff = compositeOver(fgMuted, bgSurface, alpha);
        const ratio = contrastRatio(eff, bgSurface);
        if (ratio < 4.5) {
          contrastViolations.push(
            `${r.selector}: opacity:${alpha} drops muted text on --bg-1 to ${ratio.toFixed(2)}:1 (< 4.5:1)`,
          );
        }
      }
    }
  }

  const typeScaleViolations: string[] = [];
  for (const [k, v] of Object.entries(tokens)) {
    if (!/^--t-\d+$/.test(k)) continue;
    const px = pxOf(v, tokens);
    if (px === null || px < 12) typeScaleViolations.push(`${k}: ${v} (< 12px)`);
  }
  let bodyPx: number | null = null;
  for (const r of rules) {
    if (r.media !== "" || !matchesSelector(r.selector, "body")) continue;
    for (const d of parseDeclarations(r.body)) {
      if (d.prop === "font-size") bodyPx = pxOf(d.value, tokens);
      else if (d.prop === "font") {
        const tok = d.value.match(/var\((--t-\d+)\)/)?.[1];
        if (tok !== undefined) bodyPx = pxOf(tokens[tok], tokens);
      }
    }
  }
  if (bodyPx === null || bodyPx < 14) typeScaleViolations.push(`body font-size ${bodyPx ?? "unknown"}px (< 14px)`);

  for (const sel of BODY_PROSE_SELECTORS) {
    let lastPx: number | null = null;
    for (const r of rules) {
      if (r.media !== "" || !matchesSelector(r.selector, sel)) continue;
      for (const d of parseDeclarations(r.body)) {
        if (d.prop === "font-size") lastPx = pxOf(d.value, tokens);
        else if (d.prop === "font") {
          const tok = d.value.match(/var\((--t-\d+)\)/)?.[1];
          if (tok !== undefined) lastPx = pxOf(tokens[tok], tokens);
        }
      }
    }
    if (lastPx !== null && lastPx < 14) {
      typeScaleViolations.push(`${sel}: font-size ${lastPx}px (< 14px)`);
    }
  }

  const lineLengthViolations: string[] = [];
  const proseVal = tokens["--w-prose"] ?? "";
  const proseCh = /^(\d+(?:\.\d+)?)ch$/i.exec(proseVal.trim());
  if (proseCh === null || Number(proseCh[1]) > 60) {
    lineLengthViolations.push(`--w-prose: ${proseVal || "missing"} (must be <= 60ch for <= 80 chars in Inter)`);
  }
  for (const sel of PROSE_MAX_WIDTH_SELECTORS) {
    let lastMax: string | null = null;
    for (const r of rules) {
      if (r.media !== "" || !matchesSelector(r.selector, sel)) continue;
      for (const d of parseDeclarations(r.body)) {
        if (d.prop === "max-width") lastMax = d.value;
      }
    }
    if (lastMax === "none") lineLengthViolations.push(`${sel}: max-width:none removes prose line cap`);
  }

  const spacingScaleViolations: string[] = [];
  for (const r of rules) {
    for (const d of parseDeclarations(r.body)) {
      if (!SPACING_PROPS.has(d.prop)) continue;
      const stripped = d.value.replace(/calc\([^)]*\)/g, (expr) => (expr.includes("--s-") ? "" : expr));
      for (const tok of stripped.split(/\s+/)) {
        const m = /^(-?\d+(?:\.\d+)?)px$/i.exec(tok);
        if (m === null) continue;
        const n = Number(m[1]);
        if (n === 0 || n === 1 || n === -1) continue;
        spacingScaleViolations.push(`${r.selector}: ${d.prop}:${d.value}`);
        break;
      }
    }
  }

  const controlViolations: string[] = [];
  for (const tok of ["--h-control", "--h-button", "--h-input", "--h-nav"]) {
    const px = pxOf(tokens[tok], tokens);
    if (px === null || px < 32) controlViolations.push(`${tok}: ${tokens[tok] ?? "missing"} (< 32px)`);
  }
  for (const sel of REQUIRED_32PX_CONTROLS) {
    let maxH = 0;
    for (const r of rules) {
      if (!matchesSelector(r.selector, sel)) continue;
      for (const d of parseDeclarations(r.body)) {
        if (d.prop !== "height" && d.prop !== "min-height") continue;
        const px = pxOf(d.value, tokens);
        if (px !== null && px > maxH) maxH = px;
      }
    }
    if (maxH < 32) controlViolations.push(`${sel}: control height ${maxH}px (< 32px)`);
  }
  const focusRule = rules.find((r) => r.media === "" && matchesSelector(r.selector, ":focus-visible"));
  const focusOutline = focusRule
    ? parseDeclarations(focusRule.body).find((d) => d.prop === "outline")?.value
    : undefined;
  if (focusOutline === undefined || !/\b[2-9]px\b/.test(focusOutline)) {
    controlViolations.push(`:focus-visible missing >= 2px outline (${focusOutline ?? "none"})`);
  }
  for (const r of rules) {
    if (!r.selector.replace(/:not\([^)]*\)/g, "").includes(":focus-visible")) continue;
    for (const d of parseDeclarations(r.body)) {
      if (d.prop === "outline" && /^(?:none|0)$/i.test(d.value)) {
        controlViolations.push(`${r.selector}: disables :focus-visible outline`);
      }
    }
  }

  const reducedMotionViolations: string[] = [];
  const hasReduce = rules.some(
    (r) =>
      r.media.includes("prefers-reduced-motion:reduce") &&
      r.body.includes("transition:none") &&
      r.body.includes("animation:none"),
  );
  if (!hasReduce) reducedMotionViolations.push("missing @media (prefers-reduced-motion:reduce) override");
  for (const r of rules) {
    if (r.media.includes("prefers-reduced-motion")) continue;
    for (const d of parseDeclarations(r.body)) {
      if ((d.prop === "transition" || d.prop === "animation") && !/^none\b/i.test(d.value)) {
        reducedMotionViolations.push(
          `${r.selector}: ${d.prop}:${d.value} outside prefers-reduced-motion:no-preference`,
        );
      }
    }
  }

  const tableScrollViolations: string[] = [];
  const hasMobileStack = rules.some(
    (r) =>
      r.media.includes("max-width:640px") &&
      r.selector.includes("table:not(.keep-grid)") &&
      r.body.includes("display:block"),
  );
  if (!hasMobileStack) tableScrollViolations.push("missing @media (max-width:640px) table:not(.keep-grid) stacking");
  for (const sel of [".scroll", ".vscroll"]) {
    const okBox = rules.some(
      (r) =>
        matchesSelector(r.selector, sel) && r.body.includes("overflow-x:auto") && r.body.includes("max-width:100%"),
    );
    if (!okBox) tableScrollViolations.push(`${sel}: missing overflow-x:auto and max-width:100%`);
  }

  const cutoffCssViolations: string[] = [];
  const whereWraps = rules.some(
    (r) =>
      r.media.includes("min-width:761px") &&
      matchesSelector(r.selector, ".row>.c-where") &&
      r.body.includes("white-space:normal") &&
      r.body.includes("overflow-wrap:anywhere"),
  );
  if (!whereWraps) cutoffCssViolations.push(".row>.c-where: missing desktop wrap rule");
  const tdResClips = rules.some(
    (r) => r.media === "" && matchesSelector(r.selector, "td .res") && r.body.includes("text-overflow:ellipsis"),
  );
  if (tdResClips) cutoffCssViolations.push("td .res: silent text-overflow:ellipsis");
  for (const sel of [".coverage-gap>a", ".tile-note code"]) {
    const noBreak = rules.some((r) => matchesSelector(r.selector, sel) && r.body.includes("white-space:nowrap"));
    if (!noBreak) cutoffCssViolations.push(`${sel}: missing white-space:nowrap`);
  }
  const statusNoBreak = rules.some(
    (r) =>
      matchesSelector(r.selector, "table.rules td:nth-child(4)") &&
      r.body.includes("overflow-wrap:normal") &&
      r.body.includes("word-break:normal"),
  );
  if (!statusNoBreak) cutoffCssViolations.push("table.rules td:nth-child(4): missing word-break protection");

  const ok =
    contrastViolations.length === 0 &&
    typeScaleViolations.length === 0 &&
    lineLengthViolations.length === 0 &&
    spacingScaleViolations.length === 0 &&
    controlViolations.length === 0 &&
    reducedMotionViolations.length === 0 &&
    tableScrollViolations.length === 0 &&
    cutoffCssViolations.length === 0;

  return {
    contrastViolations,
    typeScaleViolations,
    lineLengthViolations,
    spacingScaleViolations,
    controlViolations,
    reducedMotionViolations,
    tableScrollViolations,
    cutoffCssViolations,
    ok,
  };
}

function stripClosedDetailsHtml(html: string): string {
  let out = html;
  for (;;) {
    const next = out.replace(/<details(?![^>]*\bopen\b)[^>]*>[\s\S]*?<\/details>/gi, "");
    if (next === out) return out;
    out = next;
  }
}

function decodeEntities(s: string): string {
  return s
    .replaceAll("&amp;", "&")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&quot;", '"')
    .replaceAll("&#39;", "'")
    .replaceAll("&nbsp;", " ");
}

function splitSentences(text: string): string[] {
  return text
    .replace(/\s+/g, " ")
    .trim()
    .split(/(?<=[.!?])\s+(?=[A-Z0-9‹"'])/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function plainTextOf(fragment: string): string {
  return decodeEntities(
    fragment
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/\s+/g, " ")
      .trim(),
  );
}

export function auditRenderedPages(pages: readonly RenderedPage[]): ReadabilityPageReport {
  const hierarchyViolations: string[] = [];
  const cutoffHtmlViolations: string[] = [];
  const tableHtmlViolations: string[] = [];
  const wallOfSentencesViolations: string[] = [];
  const duplicateStatusViolations: string[] = [];

  for (const page of pages) {
    const label = `[${page.state}] ${page.url}`;
    const mainMatch = /<main\b[^>]*>([\s\S]*?)<\/main>/i.exec(page.html);
    const body = mainMatch?.[1] ?? /<body\b[^>]*>([\s\S]*?)<\/body>/i.exec(page.html)?.[1] ?? page.html;
    const visible = stripClosedDetailsHtml(body)
      .replace(/<script[\s\S]*?<\/script>/gi, "")
      .replace(/<style[\s\S]*?<\/style>/gi, "")
      .replace(/<noscript[\s\S]*?<\/noscript>/gi, "");

    if (/<main\b/i.test(page.html) && !/<h1\b[^>]*>[\s\S]*?<\/h1>/i.test(visible)) {
      hierarchyViolations.push(`${label}: missing visible <h1> in <main>`);
    }

    const pathOnly = page.url.replace(/[?#].*$/, "");
    if (pathOnly === "/" || pathOnly === "/defend") {
      const dep = /data-defend-deployment="(active|absent)"/i.exec(visible);
      const h1 = /<h1\b/i.exec(visible);
      if (dep !== null && h1 !== null && dep.index < h1.index) {
        hierarchyViolations.push(`${label}: steady-state defend deployment (${dep[1]}) precedes <h1>`);
      }
    }

    for (const m of body.matchAll(/<span\b([^>]*\bclass="[^"]*\bc-where\b[^"]*"[^>]*)>([\s\S]*?)<\/span>/gi)) {
      const attrs = m[1] ?? "";
      // A hidden cell is never drawn, so nothing of it is cut off. It only feeds the preview panel.
      if (/role="columnheader"|\shidden\b/i.test(attrs)) continue;
      const text = plainTextOf(m[2] ?? "");
      if (text !== "" && text !== "Where" && !/\btitle="[^"]+"/i.test(attrs)) {
        cutoffHtmlViolations.push(`${label}: .c-where missing title for "${text.slice(0, 40)}"`);
        break;
      }
    }

    for (const m of body.matchAll(
      /<text\b[^>]*class="ln-kind"[^>]*>([^<]*)<tspan\b[^>]*class="ln-mark"[^>]*>([^<]*)<\/tspan><\/text>/gi,
    )) {
      const kind = decodeEntities(m[1] ?? "");
      const mark = decodeEntities(m[2] ?? "");
      if ([...kind].length + 1 + [...mark].length > 19) {
        cutoffHtmlViolations.push(`${label}: lineage node labels collide ("${kind}" + "${mark}")`);
      }
    }

    let tableSearch = 0;
    for (;;) {
      const idx = body.indexOf("keep-grid", tableSearch);
      if (idx < 0) break;
      tableSearch = idx + 9;
      const before = body.slice(Math.max(0, idx - 240), idx);
      if (/<table\b[^>]*class="[^"]*$/i.test(before) && !/class="[^"]*\b(?:v?scroll)\b/i.test(before)) {
        tableHtmlViolations.push(`${label}: .keep-grid table outside .scroll/.vscroll wrapper`);
      }
    }

    const proseScan = visible
      .replace(/<(p|li|dd)\b[^>]*\bdata-signed\b[^>]*>[\s\S]*?<\/\1>/gi, "")
      .replace(/<pre\b[^>]*>[\s\S]*?<\/pre>/gi, "");

    for (const m of proseScan.matchAll(/<(p|dd)\b([^>]*)>([\s\S]*?)<\/\1>/gi)) {
      // A value that is a list is no wall of text: each of its items is judged below.
      if (/<(?:ul|ol)\b/i.test(m[3] ?? "")) continue;
      const inner = (m[3] ?? "").replace(/^\s*<(?:b|strong)>[^<]{1,40}\.<\/(?:b|strong)>\s*/i, "");
      const text = plainTextOf(inner);
      if (text.length < 40) continue;
      const sents = splitSentences(text);
      if (sents.length > 3) {
        wallOfSentencesViolations.push(`${label} <${m[1]}> (${sents.length} sentences): "${text.slice(0, 80)}"`);
      }
    }

    for (const m of proseScan.matchAll(/<li\b([^>]*)>([\s\S]*?)<\/li>/gi)) {
      const raw = m[2] ?? "";
      if (/<(?:p|ul|ol|table|section|div)\b/i.test(raw)) continue;
      const inner = raw.replace(/^\s*<(?:b|strong)>[^<]{1,40}\.<\/(?:b|strong)>\s*/i, "");
      const text = plainTextOf(inner);
      if (text.length < 40) continue;
      const sents = splitSentences(text);
      if (sents.length > 3) {
        wallOfSentencesViolations.push(`${label} <li> (${sents.length} sentences): "${text.slice(0, 80)}"`);
      }
    }

    const statusCounts = new Map<string, number>();
    for (const m of visible.matchAll(
      /<(?:p|div)\b[^>]*\b(?:class="[^"]*\b(?:warn|banner|band-lede|coverage-gap)\b[^"]*"|role="status")[^>]*>([\s\S]*?)<\/(?:p|div)>/gi,
    )) {
      const text = plainTextOf(m[1] ?? "");
      if (text.length < 40) continue;
      statusCounts.set(text, (statusCounts.get(text) ?? 0) + 1);
    }
    for (const [text, count] of statusCounts) {
      if (count >= 3) {
        duplicateStatusViolations.push(`${label}: status repeated ${count}x ("${text.slice(0, 70)}")`);
      }
    }
  }

  const ok =
    hierarchyViolations.length === 0 &&
    cutoffHtmlViolations.length === 0 &&
    tableHtmlViolations.length === 0 &&
    wallOfSentencesViolations.length === 0 &&
    duplicateStatusViolations.length === 0;

  return {
    pagesChecked: pages.length,
    hierarchyViolations,
    cutoffHtmlViolations,
    tableHtmlViolations,
    wallOfSentencesViolations,
    duplicateStatusViolations,
    ok,
  };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const parsed = parseArgs({ options: { json: { type: "boolean", default: false } } });
  const report = auditVisualSystem();
  if (parsed.values.json) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(
      `${[
        "# Visual System Audit",
        `- Palette tokens: ${report.paletteTokenCount}`,
        `- Type sizes: ${report.typeSizeTokens.join(", ")}`,
        `- Radius: ${report.radiusTokens.join(", ")}`,
        `- Weights: ${report.weightTokens.join(", ")}`,
        `- Shared components: ${report.sharedComponentsPresent.length}/${SHARED_COMPONENTS.length}`,
        `- Signer embeds console CSS: ${report.signerEmbedsConsoleCss}`,
        `- Status: ${report.ok ? "pass" : "fail"}`,
      ].join("\n")}\n`,
    );
  }
  if (!report.ok) process.exitCode = 1;
}

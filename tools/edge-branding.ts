import { LOCKUP, MARK, WORDMARK } from "../src/console/brand-geometry.js";
import { CONSOLE_CSS, FAVICON_SVG } from "../src/console/css.js";

// The sign-in page's appearance (AWS::Cognito::ManagedLoginBranding in infra/cloudformation/wardensec-edge.yaml), built
// from the console's own tokens so the two cannot drift: every colour below is a `--wd-*` value of the stylesheet, and
// the logo and the tab icon are the kit's drawings. The template carries the result as static YAML (CloudFormation
// has no way to compute it); tools/edge-template.test.ts holds the template equal to what this file builds and prints
// the YAML to paste when they differ.

/** The `--wd-*` tokens of the console's dark theme, by name, as the stylesheet's first :root block gives them. */
export function consoleTokens(): Readonly<Record<string, string>> {
  const root = /:root\{([^}]*--wd-bg:#[^}]*)\}/.exec(CONSOLE_CSS)?.[1] ?? "";
  const tokens: Record<string, string> = {};
  for (const m of root.matchAll(/(--wd-[a-z-]+):(#[0-9A-Fa-f]{6})/g))
    tokens[m[1] as string] = (m[2] as string).toLowerCase();
  return tokens;
}

/** A token as the `rrggbbaa` the branding settings take: lower case, no `#`, fully opaque. */
function colour(name: string): string {
  const v = consoleTokens()[name];
  if (v === undefined) throw new Error(`the console has no token ${name}`);
  return `${v.slice(1)}ff`;
}

type Json = string | number | boolean | Json[] | { [k: string]: Json };

/** The same values for both modes: the sign-in page stays dark. */
const both = (mode: Json): { [k: string]: Json } => ({ darkMode: mode, lightMode: mode });

/** The settings document, as the API takes it (`Settings` of the resource). */
export function brandingSettings(): Json {
  const c = colour;
  const bg = c("--wd-bg");
  const surface = c("--wd-surface");
  const raised = c("--wd-raised");
  const line = c("--wd-line");
  const strong = c("--wd-line-strong");
  const text = c("--wd-text");
  const muted = c("--wd-text-muted");
  const hover = c("--wd-action-hover");
  const caution = c("--wd-caution");
  return {
    categories: {
      global: {
        colorSchemeMode: "DARK",
        pageFooter: { enabled: true },
        pageHeader: { enabled: true },
        spacingDensity: "REGULAR",
      },
      form: {
        displayGraphics: true,
        instructions: { enabled: true },
        languageSelector: { enabled: false },
        location: { horizontal: "CENTER", vertical: "CENTER" },
        sessionTimerDisplay: "NONE",
      },
    },
    components: {
      alert: { borderRadius: 2, ...both({ error: { backgroundColor: raised, borderColor: caution } }) },
      favicon: { enabledTypes: ["SVG"] },
      form: {
        backgroundImage: { enabled: false },
        borderRadius: 2,
        logo: { enabled: true, formInclusion: "IN", location: "CENTER", position: "TOP" },
        ...both({ backgroundColor: surface, borderColor: line }),
      },
      pageBackground: { image: { enabled: false }, ...both({ color: bg }) },
      pageText: { ...both({ bodyColor: text, descriptionColor: muted, headingColor: text }) },
      phoneNumberSelector: { displayType: "TEXT" },
      primaryButton: {
        ...both({
          active: { backgroundColor: text, textColor: bg },
          defaults: { backgroundColor: text, textColor: bg },
          disabled: { backgroundColor: raised, borderColor: line },
          hover: { backgroundColor: hover, textColor: bg },
        }),
      },
      secondaryButton: {
        ...both({
          active: { backgroundColor: raised, borderColor: text, textColor: text },
          defaults: { backgroundColor: bg, borderColor: strong, textColor: text },
          hover: { backgroundColor: raised, borderColor: text, textColor: text },
        }),
      },
    },
    componentClasses: {
      buttons: { borderRadius: 2 },
      divider: { ...both({ borderColor: line }) },
      dropDown: {
        borderRadius: 2,
        ...both({
          defaults: { itemBackgroundColor: surface },
          hover: { itemBackgroundColor: raised, itemBorderColor: strong, itemTextColor: text },
          match: { itemBackgroundColor: raised, itemTextColor: text },
        }),
      },
      focusState: { ...both({ borderColor: text }) },
      idpButtons: { icons: { enabled: false } },
      input: {
        borderRadius: 2,
        ...both({ defaults: { backgroundColor: bg, borderColor: strong }, placeholderColor: muted }),
      },
      inputDescription: { ...both({ textColor: muted }) },
      inputLabel: { ...both({ textColor: text }) },
      link: { ...both({ defaults: { textColor: text }, hover: { textColor: hover } }) },
      optionControls: {
        ...both({
          defaults: { backgroundColor: bg, borderColor: strong },
          selected: { backgroundColor: text, foregroundColor: bg },
        }),
      },
      statusIndicator: {
        ...both({
          error: { backgroundColor: raised, borderColor: caution, indicatorColor: caution },
          pending: { indicatorColor: muted },
          success: { backgroundColor: surface, borderColor: text, indicatorColor: text },
          warning: { backgroundColor: raised, borderColor: caution, indicatorColor: caution },
        }),
      },
    },
  };
}

/**
 * The sign-in logo is the kit's lockup-horizontal-on-dark.svg. Cognito takes no <style>, class or transform on a path,
 * and the viewBox is doubled because the kit's width, 10478.5, is not a whole number.
 */
export function lockupSvg(): string {
  const t = consoleTokens();
  const ink = (name: string): string => (t[name] ?? "").toUpperCase();
  const scale = (LOCKUP.markToCap * WORDMARK.capHeight) / 64;
  const markTop = -WORDMARK.capHeight / 2 - 32 * scale;
  const wordX = 64 * scale + LOCKUP.gap * scale - WORDMARK.x0;
  const width = wordX + WORDMARK.x1;
  const box = Math.ceil(width / LOGO_RATIO_FIT);
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${2 * width} ${2 * box}">`,
    `<g transform="scale(2) translate(0 ${(box - 64 * scale) / 2 - markTop})">`,
    `<g transform="translate(0 ${markTop}) scale(${scale})">`,
    `<path fill="${ink("--wd-text")}" d="${MARK.rim}"/>`,
    `<path fill="${ink("--wd-mark-field")}" d="${MARK.field}"/>`,
    `<path fill="${ink("--wd-light")}" d="${MARK.gate}"/>`,
    `</g><g transform="translate(${wordX} 0)"><path fill="${ink("--wd-text")}" d="${WORDMARK.d}"/></g></g></svg>`,
  ].join("");
}

/** The tab icon the console serves, with its dark-scheme colours written as attributes (no <style> in an asset). */
export function faviconSvg(): string {
  return FAVICON_SVG.replace(/<style>[\s\S]*?<\/style>/, "")
    .replace('class="f"', 'fill="#ECE8DF"')
    .replace('class="g"', 'fill="#0E1320"');
}

export interface BrandingAsset {
  Category: "FORM_LOGO" | "FAVICON_SVG";
  ColorMode: "DARK";
  Extension: "SVG";
  Bytes: string;
}

const b64 = (s: string): string => Buffer.from(s, "utf8").toString("base64");

/**
 * What Cognito's managed-login asset validator accepts in an SVG. The service's own error is the rule (live):
 * `FORM_LOGO, extension SVG, colorMode DARK: element [svg#role|aria-label] is not allowed`. So the
 * allowlist is closed: plain shapes with presentation attributes, no role, no aria-*, no style, no class, no id, no
 * script, no link. The page names the logo in its own markup, so the SVG needs no accessible name. Byte limits are
 * deliberately tighter than the 2 MB request cap, so one asset never crowds the others.
 */
export const SVG_ALLOWED: Readonly<Record<string, readonly string[]>> = {
  svg: ["xmlns", "viewBox", "width", "height"],
  g: ["transform", "fill"],
  path: ["d", "fill"],
  circle: ["cx", "cy", "r", "fill"],
  rect: ["x", "y", "width", "height", "rx", "ry", "fill"],
  ellipse: ["cx", "cy", "rx", "ry", "fill"],
  polygon: ["points", "fill"],
  polyline: ["points", "fill"],
  line: ["x1", "y1", "x2", "y2", "stroke"],
};
export const SVG_MAX_BYTES: Readonly<Record<BrandingAsset["Category"], number>> = {
  FORM_LOGO: 100 * 1024,
  FAVICON_SVG: 20 * 1024,
};
/**
 * the live error is the only published rule: `Assets of SubType LOGO must have a width:height ratio between 1:1
 * and 4:1`. The docs state no ratio for a favicon, so none is held. FIT is the margin lockupSvg() builds to.
 */
export const LOGO_RATIO_MIN = 1;
export const LOGO_RATIO_MAX = 4;
export const LOGO_RATIO_FIT = 3.9;

/** The root's viewBox, and its width and height attributes when present, as sizes; undefined when missing or malformed. */
function svgSizes(svg: string): Array<{ w: number; h: number; from: string }> | undefined {
  const root = /<svg\b[^>]*>/.exec(svg)?.[0] ?? "";
  const vb = /\sviewBox="([^"]*)"/.exec(root);
  if (vb === null) return undefined;
  const n = (vb[1] ?? "")
    .trim()
    .split(/[\s,]+/)
    .map(Number);
  if (n.length !== 4 || n.some((v) => !Number.isFinite(v))) return undefined;
  const out = [{ w: n[2] as number, h: n[3] as number, from: "viewBox" }];
  const wa = /\swidth="([^"]*)"/.exec(root)?.[1];
  const ha = /\sheight="([^"]*)"/.exec(root)?.[1];
  if (wa !== undefined || ha !== undefined) {
    const px = (v: string | undefined, fallback: number): number =>
      v === undefined ? fallback : /^\d+(\.\d+)?(px)?$/.test(v.trim()) ? Number.parseFloat(v) : Number.NaN;
    out.push({ w: px(wa, out[0]?.w ?? 0), h: px(ha, out[0]?.h ?? 0), from: "width/height" });
  }
  return out;
}

/** Every reason the asset would be refused; empty when it passes. */
export function svgProblems(category: BrandingAsset["Category"], svg: string): string[] {
  const out: string[] = [];
  const size = Buffer.byteLength(svg, "utf8");
  if (size > SVG_MAX_BYTES[category]) out.push(`${category}: ${size} bytes exceeds ${SVG_MAX_BYTES[category]}`);
  if (/<!|<\?|<\/?(script|style|foreignObject|image|use|a)\b/i.test(svg))
    out.push(`${category}: a doctype, comment, instruction, script, style or reference element`);
  const tags = [...svg.matchAll(/<(\/?)([A-Za-z][\w:-]*)((?:\s+[^\s=>/]+="[^"]*")*)\s*(\/?)>/g)];
  const rest = svg.replace(/<(\/?)([A-Za-z][\w:-]*)((?:\s+[^\s=>/]+="[^"]*")*)\s*(\/?)>/g, "");
  if (rest.trim() !== "") out.push(`${category}: text or markup outside plain elements`);
  if (tags[0]?.[2] !== "svg" || tags[0]?.[1] !== "") out.push(`${category}: the root is not <svg>`);
  for (const [, , name, attrs] of tags) {
    const allowed = SVG_ALLOWED[name ?? ""];
    if (allowed === undefined) {
      out.push(`${category}: element [${name}] is not allowed`);
      continue;
    }
    for (const a of (attrs ?? "").matchAll(/\s+([^\s=>/]+)=/g)) {
      if (!allowed.includes(a[1] ?? "")) out.push(`${category}: element [${name}#${a[1]}] is not allowed`);
    }
  }
  const sizes = svgSizes(svg);
  if (sizes === undefined) out.push(`${category}: the root has no viewBox of four numbers`);
  for (const { w, h, from } of sizes ?? []) {
    if (!(w > 0 && h > 0)) {
      out.push(`${category}: ${from} ${w}x${h} is not a positive size`);
      continue;
    }
    if (category === "FORM_LOGO" && (w / h < LOGO_RATIO_MIN || w / h > LOGO_RATIO_MAX))
      out.push(
        `${category}: ${from} ${w}x${h} is ${(w / h).toFixed(2)}:1, outside ${LOGO_RATIO_MIN}:1 to ${LOGO_RATIO_MAX}:1`,
      );
  }
  return out;
}

export function brandingAssets(): BrandingAsset[] {
  const assets: Array<[BrandingAsset["Category"], string]> = [
    ["FORM_LOGO", lockupSvg()],
    ["FAVICON_SVG", faviconSvg()],
  ];
  const bad = assets.flatMap(([c, svg]) => svgProblems(c, svg));
  if (bad.length > 0) throw new Error(`managed-login assets Cognito would refuse:\n${bad.join("\n")}`);
  return assets.map(([Category, svg]) => ({ Category, ColorMode: "DARK", Extension: "SVG", Bytes: b64(svg) }));
}

/** The resource's properties as the template writes them, to paste under `ManagedLoginBranding.Properties`. */
export function brandingYaml(): string {
  const indent = (n: number): string => " ".repeat(n);
  const scalar = (v: string | number | boolean): string =>
    typeof v === "string" && /^[A-Za-z0-9_+/=-]+$/.test(v) && !/^(true|false|null|yes|no|on|off|[0-9.]+)$/i.test(v)
      ? v
      : JSON.stringify(v);
  const write = (v: Json, depth: number): string[] => {
    if (Array.isArray(v)) return [`${indent(depth)}[${v.map((x) => scalar(x as string)).join(", ")}]`];
    if (typeof v !== "object") return [scalar(v)];
    return Object.entries(v).flatMap(([k, x]) => {
      if (typeof x !== "object" || Array.isArray(x)) {
        const one = Array.isArray(x) ? `[${x.map((y) => scalar(y as string)).join(", ")}]` : scalar(x);
        return [`${indent(depth)}${k}: ${one}`];
      }
      return [`${indent(depth)}${k}:`, ...write(x, depth + 2)];
    });
  };
  const assets = brandingAssets().flatMap((a) => [
    `${indent(8)}- Category: ${a.Category}`,
    `${indent(10)}ColorMode: ${a.ColorMode}`,
    `${indent(10)}Extension: ${a.Extension}`,
    `${indent(10)}Bytes: ${a.Bytes}`,
  ]);
  return [
    `${indent(6)}UseCognitoProvidedValues: false`,
    `${indent(6)}ReturnMergedResources: false`,
    `${indent(6)}Settings:`,
    ...write(brandingSettings(), 8),
    `${indent(6)}Assets:`,
    ...assets,
  ].join("\n");
}

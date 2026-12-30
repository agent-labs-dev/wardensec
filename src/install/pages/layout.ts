import { randomBytes } from "node:crypto";
import { MARK } from "../../console/brand-geometry.js";
import { PAGE } from "../copy.js";

// The setup page's shell: no script, no form field, one style block admitted by a per-response nonce, nothing loaded
// from anywhere.

const REFRESH_MAX_SECONDS = 3600;

export function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function newNonce(): string {
  return randomBytes(18).toString("base64");
}

const NONCE = /^[A-Za-z0-9+/]{16,64}={0,2}$/;

export function pageHeaders(nonce: string): Record<string, string> {
  if (!NONCE.test(nonce)) throw new Error("a style nonce is base64");
  return {
    "content-type": "text/html; charset=utf-8",
    "cache-control": "no-store",
    "content-security-policy": `default-src 'none'; style-src 'nonce-${nonce}'; img-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "strict-transport-security": "max-age=31536000",
  };
}

// The console's own palette and type (src/console/css.ts), held to it by layout.test.ts, and a light set of the same roles
// for a person whose browser asks for one. This page loads nothing, so the faces are the ones already installed.
export const DARK = {
  bg: "#0A0E14",
  card: "#111722",
  raised: "#18202E",
  line: "#273143",
  edge: "#5A6578",
  ink: "#ECE8DF",
  muted: "#A4AAB6",
  caution: "#F0904A",
} as const;
export const LIGHT = {
  bg: "#F7F6F2",
  card: "#FFFFFF",
  raised: "#EFEDE7",
  line: "#D9D6CD",
  edge: "#767D8A",
  ink: "#141922",
  muted: "#555C69",
  caution: "#9A4A0C",
} as const;
const vars = (set: Readonly<Record<string, string>>) =>
  Object.entries(set)
    .map(([name, value]) => `--${name}:${value}`)
    .join(";");

const STYLE = `
:root{color-scheme:light dark;${vars(LIGHT)};
--sans:"Inter",ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
--mono:"IBM Plex Mono",ui-monospace,"SF Mono",SFMono-Regular,Menlo,Consolas,"Liberation Mono",monospace}
@media (prefers-color-scheme:dark){:root{${vars(DARK)}}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 var(--sans);letter-spacing:-.011em;
font-variant-numeric:tabular-nums}
.top{display:flex;align-items:center;gap:8px 12px;min-height:44px;padding:0 16px;background:var(--card);
border-bottom:1px solid var(--line)}
.top .brand{display:flex;align-items:center;gap:8px;font-size:20px;font-weight:600;line-height:1.3;color:var(--ink)}
.top svg{display:block;flex:none;fill:currentColor;fill-rule:evenodd}
main{max-width:880px;margin:0 auto;padding:24px 16px 48px}
h1,h2,h3{font-weight:600;line-height:1.3;margin:0}
h1{font-size:28px;letter-spacing:-.01em}
h2{font-size:20px}
h3{font-size:15px}
header p{margin:4px 0 0;color:var(--muted);overflow-wrap:anywhere}
.progress{display:flex;align-items:center;gap:12px;margin:12px 0 0}
.progress strong{font-weight:600;white-space:nowrap}
progress{appearance:none;-webkit-appearance:none;flex:1 1 auto;min-width:0;height:8px;border:1px solid var(--edge);border-radius:6px;background:var(--card);
overflow:hidden}
progress::-webkit-progress-bar{background:var(--card)}
progress::-webkit-progress-value{background:var(--ink)}
progress::-moz-progress-bar{background:var(--ink)}
.note{margin:12px 0 0;color:var(--muted)}
.message{margin:16px 0 0;padding:16px;border:1px solid var(--line);border-radius:6px;background:var(--card)}
.message p{margin:0 0 16px}
a{color:var(--ink);text-underline-offset:3px}
:focus-visible{outline:2px solid var(--ink);outline-offset:2px}
.button{display:inline-flex;align-items:center;min-height:44px;padding:0 24px;border-radius:6px;background:var(--ink);
color:var(--bg);font-weight:600;text-decoration:none}
.group{margin:32px 0 12px}
.row,.estate{background:var(--card);border:1px solid var(--line);border-radius:6px}
.row{margin:8px 0;padding:0 16px}
.row.next>p{margin:8px 0}
.row.next{margin:16px 0 0;padding:16px;border-left:3px solid var(--ink)}
.row.next.s-problem{border-left-color:var(--caution)}
.next .eyebrow{margin:0 0 4px;color:var(--muted);font-size:13px}
.head{display:flex;gap:4px 12px;align-items:baseline;justify-content:space-between}
.head h3,.head h2{min-width:0;overflow-wrap:anywhere}
.row summary .head,.here .head{padding:12px 0}
.pill{flex:none;font-size:13px;color:var(--muted);white-space:nowrap}
.s-needs_you .pill,.s-waiting .pill,.s-unavailable .pill{color:var(--ink)}
.s-problem .pill{color:var(--caution);font-weight:600}
.s-done .pill::before{content:"\\2713\\A0"}
.row summary .pill::after{content:"\\203A";display:inline-block;width:1em;text-align:right;color:var(--muted);font-weight:400}
.row details[open]>summary .pill::after{content:"\\2304"}
.found>summary{color:var(--muted);text-decoration:underline;text-underline-offset:3px}
code{font:13px/1.45 var(--mono);overflow-wrap:anywhere}
summary{cursor:pointer;list-style:none}
summary::-webkit-details-marker{display:none}
.row summary p,.here p{margin:-8px 0 12px;color:var(--muted)}
.purpose{color:var(--muted);margin:4px 0 8px}
.summary{margin:8px 0}
dl{display:grid;grid-template-columns:minmax(120px,200px) minmax(0,1fr);gap:4px 16px;margin:8px 0}
dt{color:var(--muted);min-width:0;overflow-wrap:anywhere}
dd{margin:0;min-width:0;overflow-wrap:anywhere}
.fix{margin:12px 0;padding:12px 0 0;border-top:1px solid var(--line)}
.fix p{margin:0 0 8px}
.fix .label{font-weight:600;margin-right:6px}
.fix a{font-weight:600}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);border:1px solid var(--line);border-radius:6px;
padding:8px 12px;font:13px/1.45 var(--mono);margin:8px 0 0}
.meta{color:var(--muted);font-size:13px;margin:8px 0}
.estate{margin:8px 0;padding:16px}
.estate.lead{background:none;border:0;padding:0;margin:32px 0 12px}
.estate.lead p{color:var(--muted);margin:4px 0 0}
.estate h2{font-size:15px;margin:0 0 4px}
.estate.lead h2{font-size:20px}
.estate p{margin:4px 0}
.estate dl{grid-template-columns:minmax(150px,240px) minmax(0,1fr)}
.estate dl .why,.estate dl .sum{grid-column:1/-1}
.estate dl.cost{grid-template-columns:minmax(0,1fr) minmax(200px,max-content)}
.estate .figure{text-align:right;font-weight:600}
.estate .sum,.estate .why{color:var(--muted);font-size:13px}
.estate .why{margin-bottom:8px}
.estate .tag{font-weight:400;font-size:13px;color:var(--muted)}
.estate .total{font-weight:600;margin:12px 0 0}
.estate ul{margin:8px 0;padding-left:20px}
.estate li{margin:4px 0}
.estate details{margin-top:8px}
.estate summary{color:var(--muted);min-height:24px;text-decoration:underline;text-underline-offset:3px}
.estate summary:hover{color:var(--ink)}
@media (max-width:560px){
.estate dl:not(.cost){grid-template-columns:minmax(0,1fr)}
.estate dl.cost{grid-template-columns:minmax(0,1fr) minmax(88px,max-content)}
.estate dl.cost .tag{display:block}
.row dl{grid-template-columns:minmax(0,1fr)}
dd+dt{margin-top:4px}
.row.next .button{width:100%;justify-content:center}
}
`;

export interface Shell {
  title: string;
  nonce: string;
  // Already-escaped markup for <main>.
  main: string;
  // Seconds until the browser reloads the page, or null for a page that does not reload itself.
  refresh: number | null;
}

export function renderShell(shell: Shell): string {
  const seconds = shell.refresh === null ? null : Math.min(REFRESH_MAX_SECONDS, Math.max(1, Math.round(shell.refresh)));
  const refresh = seconds === null ? "" : `<meta http-equiv="refresh" content="${seconds}">`;
  return [
    "<!doctype html>",
    '<html lang="en">',
    "<head>",
    '<meta charset="utf-8">',
    '<meta name="viewport" content="width=device-width, initial-scale=1">',
    '<meta name="referrer" content="no-referrer">',
    '<meta name="robots" content="noindex">',
    refresh,
    `<title>${escapeHtml(shell.title)}</title>`,
    `<style nonce="${escapeHtml(shell.nonce)}">${STYLE}</style>`,
    "</head>",
    "<body>",
    `<div class="top"><span class="brand"><svg viewBox="0 0 64 64" width="24" height="24" aria-hidden="true" focusable="false"><path d="${MARK.mono}"/></svg>Warden</span></div>`,
    `<main>${shell.main}</main>`,
    "</body>",
    "</html>",
  ]
    .filter((line) => line !== "")
    .join("\n");
}

// A page that says one thing: every refusal and every failure the responder answers with. It is served on the console's
// own address, so the way on is that address's root: no host is taken from the request.
export function messagePage(p: { nonce: string; heading: string; sentence: string }): string {
  return renderShell({
    title: p.heading,
    nonce: p.nonce,
    refresh: null,
    main: `<header><h1>${escapeHtml(p.heading)}</h1></header><div class="message"><p>${escapeHtml(p.sentence)}</p><a class="button" href="/">${escapeHtml(PAGE.openConsole)}</a></div>`,
  });
}

import { randomBytes } from "node:crypto";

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

const STYLE = `
:root{color-scheme:light dark;--bg:#f6f5f2;--card:#fff;--ink:#1d1f23;--muted:#5d636d;--line:#dcdad4;
--done:#1f7a4d;--waiting:#a15c00;--needs:#1f5fbf;--problem:#b3261e;--quiet:#6b7079;--waived:#8a5a00}
@media (prefers-color-scheme:dark){:root{--bg:#15171a;--card:#1d2024;--ink:#e8e6e1;--muted:#a3a8b0;--line:#33373d;
--done:#5fc594;--waiting:#e6a545;--needs:#79a8f0;--problem:#f08a82;--quiet:#9aa0a8;--waived:#d9aa55}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:880px;margin:0 auto;padding:28px 18px 56px}
header h1{font-size:22px;margin:0 0 4px;letter-spacing:-.01em}
header p{margin:0;color:var(--muted)}
.note{margin:18px 0;padding:12px 14px;border:1px solid var(--line);border-radius:8px;background:var(--card)}
.row{background:var(--card);border:1px solid var(--line);border-left:5px solid var(--quiet);border-radius:8px;
margin:14px 0;padding:14px 16px}
.row h2{font-size:16px;margin:0;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.row .n{color:var(--muted);font-weight:500;min-width:2.2em}
.pill{font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;padding:1px 8px;border-radius:99px;
border:1px solid currentColor;margin-left:auto}
.purpose{color:var(--muted);margin:4px 0 8px}
.summary{margin:8px 0}
dl{display:grid;grid-template-columns:minmax(120px,max-content) 1fr;gap:4px 14px;margin:8px 0;font-size:14px}
dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.fix{border-top:1px dashed var(--line);margin-top:10px;padding-top:10px}
.fix .label{font-weight:600;margin-right:6px}
.fix a{display:inline-block;margin-top:6px;font-weight:600}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);border:1px solid var(--line);border-radius:6px;
padding:8px 10px;font:13px/1.45 ui-monospace,SFMono-Regular,Consolas,monospace;margin:8px 0 0}
.meta{color:var(--muted);font-size:13px;margin:8px 0 0}
.s-done{border-left-color:var(--done)}.s-done .pill{color:var(--done)}
.s-waiting{border-left-color:var(--waiting)}.s-waiting .pill{color:var(--waiting)}
.s-needs_you{border-left-color:var(--needs)}.s-needs_you .pill{color:var(--needs)}
.s-problem{border-left-color:var(--problem)}.s-problem .pill{color:var(--problem)}
.s-not_needed{border-left-color:var(--quiet)}.s-not_needed .pill{color:var(--quiet)}
.s-waived{border-left-color:var(--waived)}.s-waived .pill{color:var(--waived)}
a{color:var(--needs)}
.estate{background:var(--card);border:1px solid var(--line);border-radius:8px;margin:14px 0;padding:14px 16px}
.estate h2{font-size:15px;margin:0 0 8px;text-transform:uppercase;letter-spacing:.05em;color:var(--muted)}
.estate.lead h2{font-size:18px;text-transform:none;letter-spacing:-.01em;color:var(--ink)}
.estate dl{grid-template-columns:minmax(150px,max-content) 1fr}
.estate dl.cost{grid-template-columns:minmax(180px,1fr) max-content}
.estate dl.cost .why,.estate dl.cost .sum{grid-column:1/-1}
.estate .figure{text-align:right;font-variant-numeric:tabular-nums;font-weight:600}
.estate .sum{color:var(--muted);font-size:13px}
.estate .why{color:var(--muted);font-size:13px;margin-bottom:6px}
.estate .tag{font-weight:400;font-size:12px;color:var(--muted)}
.estate .total{font-weight:600;margin:10px 0 0}
.estate ul{margin:8px 0;padding-left:20px;color:var(--muted);font-size:14px}
.estate li{margin:4px 0}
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
    `<main>${shell.main}</main>`,
    "</body>",
    "</html>",
  ]
    .filter((line) => line !== "")
    .join("\n");
}

// A page that says one thing: every refusal and every failure the responder answers with.
export function messagePage(p: { nonce: string; heading: string; sentence: string }): string {
  return renderShell({
    title: p.heading,
    nonce: p.nonce,
    refresh: null,
    main: `<header><h1>${escapeHtml(p.heading)}</h1></header><p class="note">${escapeHtml(p.sentence)}</p>`,
  });
}

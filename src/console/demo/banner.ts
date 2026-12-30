import { createHash } from "node:crypto";
import { INSTALLED_MODEL_CHOICE } from "../../model/scanner-words.js";
import { escHtml } from "../../render/dashboard.js";
import { FIRST_PAINT_CSS, firstPaintHead } from "../html.js";
import { DEMO_DIR, DEMO_HOW_INSTALL_URL, DEMO_INSTALL_URL, DEMO_SITE_URL, RECORDING_VERSION } from "./site.js";
import { TOUR_CSS } from "./tour.js";

// what every page of the public demo carries on top of the console's own page.

export const DEMO_BANNER_WORDS = {
  lead: "Demo on recorded data",
  cta: "Install Watch free",
  replay: "Replay",
  replay_title: "Replay the attack from before the first call",
  start: "Start here",
  site: "Website",
  how: "How install works",
  menu: "Demo menu",
  clock_title: "The time in the recording",
  scope: "Multi-account EKS",
  safety: "Nothing you do leaves this page.",
} as const;

/**
 * The recording shows example activity. Installed lanes require a signed choice. Every page that
 * shows an AI feature says so above its content (tools/demo-guard.ts refuses an export where one does not).
 */
export const DEMO_PREVIEW_WORDS = `Recorded example. ${INSTALLED_MODEL_CHOICE} Installed chat answers record questions without a model.`;
/** The notice's first line, always in view; the rest of DEMO_PREVIEW_WORDS opens under it. */
const PREVIEW_LEAD = "Recorded example. Fixed rules run by default.";
export const AI_FEATURE_MARKERS =
  /\b(?:AI agents?|AI models?|second opinion|Ask Warden|agent triage|triage agent|Bedrock)\b/i;

/** The words a person reads on a page: no script, no style, no markup. */
export function visibleText(page: string): string {
  return page
    .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&amp;/g, "&")
    .replace(/&#39;|&apos;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/\s+/g, " ");
}

/** The one notice a demo page carries: a line, with the rest a press away, so the page's own first card stays in view. */
export function demoPreviewHtml(): string {
  const rest = DEMO_PREVIEW_WORDS.slice(PREVIEW_LEAD.length).trim();
  return `<details class="demo-preview" data-demo-preview><summary>${escHtml(PREVIEW_LEAD)}</summary> <p>${escHtml(rest)}</p></details>`;
}

/** The preview notice, first in the page's content, on a page that shows an AI feature. */
export function demoPreviewNotice(page: string): string {
  if (page.includes("data-demo-preview")) return page;
  const notice = demoPreviewHtml();
  const main = /<main\b[^>]*>/.exec(page);
  if (main !== null) return page.replace(main[0], () => `${main[0]}${notice}`);
  return page.replace(page.includes("</header>") ? /<\/header>/ : /<body[^>]*>/, (m) => `${m}${notice}`);
}

export const DEMO_CONTAIN_WORDS = {
  empty: "No containment yet in this recording.",
  sign: "Sign the plan",
  sign_tail: " to watch Defend contain it.",
  later: "Defend records one when a signed plan finishes.",
  practice: (n: number) =>
    `${n} practice ${n === 1 ? "run" : "runs"} of Defend in the last 30 days, kept out of the figures.`,
} as const;

const CONTAIN_PANEL = /<section class="card" id="contain-rolling" data-contain="(empty|ok)">[\s\S]*?<\/section>/;
const EMPTY_LEAD = /<p>[^<]*<\/p>/;
const DRILLS = /<p class="muted">(\d+) (?:test|dry) runs? not counted\.<\/p>/;
const SIGN_LINK = /href="(\/defend\/plans\/[0-9A-Za-z]+\/sign)"/;

export function demoContainPanel(page: string): string {
  const sign = SIGN_LINK.exec(page)?.[1];
  const next =
    sign === undefined
      ? DEMO_CONTAIN_WORDS.later
      : `<a href="${sign}">${DEMO_CONTAIN_WORDS.sign}</a>${DEMO_CONTAIN_WORDS.sign_tail}`;
  return page.replace(CONTAIN_PANEL, (panel, kind: string) => {
    const named = panel.replace(
      DRILLS,
      (_m, n: string) => `<p class="muted">${DEMO_CONTAIN_WORDS.practice(Number(n))}</p>`,
    );
    return kind === "empty" ? named.replace(EMPTY_LEAD, () => `<p>${DEMO_CONTAIN_WORDS.empty} ${next}</p>`) : named;
  });
}

const NOSCRIPT_REFRESH = /<noscript><meta http-equiv="refresh" content="\d+"><\/noscript>/gi;

/** A page of the static demo never reloads itself: there is no newer one to load. */
export function demoShellPolish(page: string): string {
  return page.replace(NOSCRIPT_REFRESH, "");
}

/**
 * The widest screen on which the banner folds its links under the Demo menu. The full row (label, clock, Tour button,
 * links, Replay) needs about 920 CSS px; a 1,440 px window zoomed to 200% is 720 px wide, and at 150% it is 960 px.
 * Wider than this the links keep their own width and only the label wraps, so no control is ever cut off the edge.
 */
export const DEMO_BANNER_COMPACT_MAX_PX = 959;

export const DEMO_BANNER_CSS = `
:root{--banner-h:33px}
html{scroll-padding-top:calc(var(--banner-h,33px) + 16px)}
.skip:focus{top:calc(var(--banner-h,33px) + 8px);z-index:60}
html.demo-swap body{visibility:hidden}
.demo-banner{position:sticky;top:0;z-index:50;display:flex;flex-wrap:nowrap;align-items:center;gap:var(--s-3,12px);min-height:32px;padding:var(--s-1,4px) var(--s-4,16px);background:var(--bg-2,#18202E);color:var(--fg-2,#ECE8DF);border-bottom:var(--hairline,1px) solid var(--line-1,#273143);font:var(--w-regular,400) var(--t-13,13px)/1.4 var(--sans,system-ui,sans-serif);white-space:nowrap}
.demo-info{min-width:0;white-space:normal}
.demo-scope{margin-left:var(--s-2,8px)}
.demo-banner .demo-links>.demo-scope-menu{display:none}
@media (max-width:1100px){.demo-scope{display:block;margin-left:0;font-size:var(--t-12,12px)}}
.demo-banner strong{color:var(--fg-1,#ECE8DF);font-weight:var(--w-semibold,600)}
.demo-banner .demo-clock{font-variant-numeric:tabular-nums lining-nums;color:var(--fg-3,#A4AAB6)}
.demo-banner .demo-clock:empty{display:none}
.demo-banner .demo-links{display:flex;align-items:center;gap:var(--s-1,4px) var(--s-2,8px);margin-left:auto;flex-shrink:0}
.demo-banner a{color:var(--fg-1,#ECE8DF);text-decoration:underline;text-underline-offset:2px;text-decoration-thickness:1px}
.demo-banner a:hover{text-decoration-thickness:2px}
.demo-banner a:focus-visible,.demo-banner button:focus-visible{outline:2px solid var(--focus,#ECE8DF);outline-offset:2px;border-radius:var(--r,4px)}
.demo-banner button{font:inherit;color:var(--fg-2,#ECE8DF);background:transparent;border:var(--hairline,1px) solid var(--line-2,#273143);border-radius:var(--r,4px);padding:0 var(--s-2,8px);height:24px;min-height:24px;cursor:pointer}
.demo-banner button:hover{color:var(--fg-1,#ECE8DF);border-color:var(--fg-3,#A4AAB6)}
.demo-banner [data-demo-slot]:not(:empty)::before{content:"·";margin-right:var(--s-2,8px)}
.demo-banner .demo-tour-dock{font:inherit;font-weight:var(--w-semibold,600);color:var(--fg-1,#ECE8DF);text-decoration:none;border:var(--hairline,1px) solid var(--line-3,#5A6578);border-radius:var(--r,4px);padding:0 var(--s-2,8px);min-height:24px;display:inline-flex;align-items:center;font-variant-numeric:tabular-nums lining-nums}
.demo-banner .demo-tour-dock:hover{border-color:var(--fg-3,#A4AAB6)}
.demo-banner .demo-tour-dock[aria-expanded=true]{background:var(--bg-3,#18202E)}
.demo-banner .demo-menu{display:none;margin-left:auto}
.demo-banner .demo-menu::after{content:"";display:inline-block;width:6px;height:6px;margin:0 0 3px var(--s-2,8px);border:solid currentColor;border-width:0 1.5px 1.5px 0;transform:rotate(45deg);vertical-align:middle}
.demo-banner[data-open] .demo-menu::after{transform:rotate(-135deg);margin-bottom:-1px}
@media (max-width:${DEMO_BANNER_COMPACT_MAX_PX}px){
.demo-banner{flex-wrap:nowrap;gap:var(--s-2,8px);min-height:40px;padding:3px var(--s-3,12px)}
.demo-info{overflow:hidden;white-space:nowrap;text-overflow:ellipsis}
.demo-info .demo-scope{display:none}
.demo-banner .demo-clock{display:none}
.pill.demo-tag{display:none}
.demo-banner .demo-tour-dock{order:1;min-height:32px;margin-left:auto}
.demo-banner .demo-menu{order:3;display:inline-flex;align-items:center;margin-left:0;min-height:32px;color:var(--fg-1,#ECE8DF)}
.demo-banner .demo-links{order:2;display:flex;align-items:center;margin-left:0;font-size:0}
.demo-banner .demo-links>*{display:none;font-size:var(--t-14,14px)}
.demo-banner[data-open] .demo-links{position:absolute;top:100%;right:0;left:0;flex-direction:column;align-items:stretch;gap:0;margin:0;padding:var(--s-2,8px) var(--s-3,12px);background:var(--bg-2,#18202E);border-bottom:var(--hairline,1px) solid var(--line-1,#273143);white-space:normal}
.demo-banner[data-open] .demo-links>*{display:block}
.demo-banner[data-open] .demo-links>.demo-scope-menu{display:block;padding:var(--s-2,8px) 0;color:var(--fg-2,#ECE8DF);line-height:1.5}
.demo-banner[data-open] .demo-links>a,.demo-banner[data-open] .demo-links>[data-demo-slot]>button,.demo-banner[data-open] .demo-cta a{display:block;padding:var(--s-2,8px) 0;min-height:40px;box-sizing:border-box;height:auto;background:none;color:var(--fg-1,#ECE8DF);font-weight:inherit;text-decoration:underline}
.demo-banner .demo-links>[data-demo-slot]>button{width:100%;text-align:left;border:0;padding-left:0}
.demo-banner [data-demo-slot]:not(:empty)::before{content:none}
}
@media (max-width:720px){.demo-banner{min-height:44px;padding-block:0;border-bottom:0;box-shadow:inset 0 -1px var(--line-1,#273143)}.demo-banner .demo-tour-dock,.demo-banner .demo-menu{position:relative;border-color:transparent;background:none}
/* A thumb gets the bar's whole height; the button is drawn smaller inside it. */
.demo-banner .demo-tour-dock::before,.demo-banner .demo-menu::before{content:"";position:absolute;inset:6px 0;border:var(--hairline,1px) solid var(--line-3,#5A6578);border-radius:var(--r,4px)}
.demo-banner .demo-tour-dock,.demo-banner .demo-menu,.demo-banner[data-open] .demo-links>a,.demo-banner[data-open] .demo-links>[data-demo-slot]>button,.demo-banner[data-open] .demo-cta a{min-height:44px}
.demo-banner[data-open] .demo-links>.demo-scope-menu{padding:12px 0}.demo-scope-menu a{position:relative;display:inline-block;padding:12px 0;margin:-12px 0}}
.demo-toast{position:fixed;left:50%;top:calc(var(--banner-h,33px) + 12px);transform:translateX(-50%);z-index:60;max-width:min(560px,calc(100vw - 32px));padding:var(--s-2,8px) var(--s-4,16px);background:var(--bg-3,#18202E);color:var(--fg-1,#ECE8DF);border:var(--hairline,1px) solid var(--line-2,#273143);border-radius:var(--r,4px);font:var(--w-regular,400) var(--t-14,14px)/1.4 var(--sans,system-ui,sans-serif);box-shadow:0 6px 24px rgba(0,0,0,.4)}
.demo-dialog{max-width:min(520px,calc(100vw - 32px));border:var(--hairline,1px) solid var(--line-2,#273143);border-radius:var(--r,4px);background:var(--bg-1,#111722);color:var(--fg-1,#ECE8DF);padding:var(--s-5,20px);font:var(--w-regular,400) var(--t-15,15px)/1.5 var(--sans,system-ui,sans-serif)}
.demo-dialog::backdrop{background:rgba(0,0,0,.55)}
.demo-dialog h2{margin:0 0 var(--s-2,8px);font-size:var(--t-17,17px)}
.demo-dialog p{margin:0 0 var(--s-3,12px);color:var(--fg-2,#ECE8DF)}
.demo-dialog .demo-dialog-act{display:flex;flex-wrap:wrap;gap:var(--s-3,12px);align-items:center;margin-top:var(--s-4,16px)}
.demo-dialog a{color:var(--fg-1,#ECE8DF);text-decoration:underline;text-underline-offset:2px}
.demo-dialog button{font:inherit;min-height:32px;padding:0 var(--s-4,16px);border-radius:var(--r,4px);border:var(--hairline,1px) solid var(--line-2,#273143);background:var(--bg-3,#18202E);color:var(--fg-1,#ECE8DF);cursor:pointer}
.demo-preview{max-width:none;margin:0 0 var(--s-4,16px);padding:0 var(--s-3,12px);border:var(--hairline,1px) solid var(--line-2,#273143);border-radius:var(--r,4px);color:var(--fg-2,#ECE8DF);font-size:var(--t-13,13px);line-height:1.5}
.demo-preview>summary{padding:var(--s-15,6px) 0;cursor:pointer}
.demo-preview>p{max-width:none;margin:0;padding:0 0 var(--s-2,8px)}
@media (max-width:720px){.demo-preview{margin-bottom:var(--s-3,12px)}.demo-preview>summary{min-height:44px;box-sizing:border-box;padding:var(--s-3,12px) 0}}
/* The bar above already shows the recording's time, so the page header does not repeat it. */
@media (min-width:960px){.pagehead .livehead>.clock,.pagehead .livehead:has(>.clock:only-child){display:none}}
.chat-demo-note{margin:var(--s-2,8px) 0 0;color:var(--fg-3,#A4AAB6);font-size:var(--t-12,12px)}
.chat-demo-asks{display:flex;flex-wrap:wrap;gap:var(--s-2,8px);margin:var(--s-2,8px) 0 0;padding:0;list-style:none}
.chat-demo-asks button{font:inherit;font-size:var(--t-13,13px);min-height:32px;padding:0 var(--s-3,12px);border-radius:var(--r,4px);border:var(--hairline,1px) solid var(--line-2,#273143);background:transparent;color:var(--fg-1,#ECE8DF);cursor:pointer}
${TOUR_CSS}`;

/**
 * The banner's markup: one line. The Tour button sits beside the clock, where the guided tour folds to. The links live
 * in one span, because the website's wrapper adds its own link there; the call to action is the anchor it always was,
 * and the Replay button is drawn into the slot by the runtime (it needs the runtime to do anything). Under 960px the bar
 * stays one row: the label, the Tour button and the Demo menu, which every link folds under, the call to action and
 * what the demo covers too.
 */
export function demoBannerHtml(): string {
  const w = DEMO_BANNER_WORDS;
  // Plain text between the links, as the website's wrapper expects (it reuses the separator it finds).
  const sep = " · ";
  const scope = (cls: string) =>
    `<span class="${cls}"><a href="${DEMO_SITE_URL}docs/supported-scope#limits-on-ecsfargate">${escHtml(w.scope)}</a> · v${escHtml(RECORDING_VERSION)} · ${escHtml(w.safety)}</span>`;
  return `<div class="demo-banner" role="note"><span class="demo-info"><strong>${escHtml(w.lead)}</strong>${scope("demo-scope")}</span><span class="demo-clock" data-demo-clock title="${escHtml(w.clock_title)}"></span><button type="button" class="demo-tour-dock" data-demo-tour aria-controls="demo-tour" aria-expanded="false">${escHtml(w.start)}</button><button type="button" class="demo-menu" aria-expanded="false" aria-controls="demo-links">${escHtml(w.menu)}</button><span class="demo-links" id="demo-links" data-demo-links>${scope("demo-scope-menu")}<a href="${DEMO_SITE_URL}">${escHtml(w.site)}</a>${sep}<a href="${DEMO_HOW_INSTALL_URL}">${escHtml(w.how)}</a>${sep}<span class="demo-cta"><a href="${DEMO_INSTALL_URL}">${escHtml(w.cta)}</a></span><span data-demo-slot></span></span></div>`;
}

export function demoCsp(nonce: string): string {
  const n = nonce === "" ? "" : ` 'nonce-${nonce}'`;
  return `default-src 'none'; script-src 'self'${n}; style-src 'self'${n}; font-src 'self'; img-src data:; connect-src 'self'; form-action 'none'; base-uri 'none'`;
}

// prerender a same-origin page once the pointer settles on its link (or it is pressed), so the click lands on a page
// already drawn.
export const SPECULATION_RULES = '{"prerender":[{"where":{"href_matches":"/*"},"eagerness":"moderate"}]}';

const CSP_META = /<meta http-equiv="Content-Security-Policy" content="[^"]*">/;
const NONCE_SHAPE = /^[A-Za-z0-9+/_=-]{1,64}$/;

/**
 * Any page of the export, dark from its first paint: the colour scheme and the first-paint style right after the page's
 * policy meta (or at the top of <head> when it has none), unless the shell already wrote them; and, where the policy
 * names a nonce, the speculation rules under it.
 */
export function snappyPage(page: string): string {
  const csp = CSP_META.exec(page);
  const named = csp === null ? undefined : /'nonce-([^']+)'/.exec(csp[0])?.[1];
  const nonce = named !== undefined && NONCE_SHAPE.test(named) ? named : null;
  let add = "";
  if (!page.includes("data-snappy")) {
    add +=
      nonce === null
        ? `<meta name="color-scheme" content="dark"><style data-snappy>${FIRST_PAINT_CSS}</style>`
        : firstPaintHead(nonce);
  }
  if (nonce !== null && !page.includes('type="speculationrules"')) {
    add += `<script type="speculationrules" nonce="${nonce}">${SPECULATION_RULES}</script>`;
  }
  if (add === "") return page;
  // After the shell's own first paint when it wrote one, so the order is policy, scheme, style, rules.
  const shellPaint = /<meta name="color-scheme" content="dark"><style[^>]*data-snappy>[^<]*<\/style>/.exec(page);
  const at =
    shellPaint !== null
      ? shellPaint.index + shellPaint[0].length
      : csp !== null
        ? csp.index + csp[0].length
        : (() => {
            const h = /<head>(<meta charset="utf-8">)?/.exec(page);
            return h === null ? -1 : h.index + h[0].length;
          })();
  if (at < 0) return page;
  return `${page.slice(0, at)}${add}${page.slice(at)}`;
}

/**
 * One console page as the demo serves it: the policy and the runtime first in <head>, the banner first in <body> after
 * its skip link, and the page's own address (with its query) on <html> so the runtime can answer a fetch the page
 * builds from it.
 */
export function decoratePage(page: string, url: string): string {
  // The page's own nonce, so its script and style still run; a page without one gets one fixed by its content, for
  // the banner's style.
  const nonce =
    /\snonce="([A-Za-z0-9+/_=-]+)"/.exec(page)?.[1] ??
    createHash("sha256").update(page, "utf8").digest("base64url").slice(0, 24);
  const n = ` nonce="${nonce}"`;
  // the policy first, then the page's first paint (the shell's, right after the charset), then the banner's style and
  // the runtime, at the foot of <head>: still ahead of every script the page runs.
  const csp = `<meta http-equiv="Content-Security-Policy" content="${demoCsp(nonce)}">`;
  const rest = `<style${n}>${DEMO_BANNER_CSS}</style><script src="/${DEMO_DIR}/manifest.js"></script><script src="/${DEMO_DIR}/runtime.js"></script>`;
  let out = page.replace(/<html lang="en">/, `<html lang="en" data-demo-url="${escHtml(url)}">`);
  out = out.replace(/<head>(<meta charset="utf-8">)?/, (m) => `${m}${csp}`);
  out = out.replace("</head>", () => `${rest}</head>`);
  // After the page's skip link, so the first Tab still lands on "Skip to the content".
  out = out.replace(
    /(<body[^>]*>)(<a class="skip"[^>]*>[^<]*<\/a>)?/,
    (_m, body: string, skip: string | undefined) => `${body}${skip ?? ""}${demoBannerHtml()}`,
  );
  return snappyPage(demoShellPolish(demoContainPanel(demoPreviewNotice(out))));
}

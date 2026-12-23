// The public demo's guided path: a rail of stops, each a deep link into the real console. The demo mode owns it because
// only the demo knows the recording's clock: a stop that waits on the recording counts down instead of opening a page
// that does not show it yet. It never signs for the visitor: the stops after signing open only once they have pressed
// the signer's own button. It runs under the demo's own policy, and nothing it does reaches a server.

import { CASE_STATUS_WORDS } from "../words/status.js";
import { DEMO_INSTALL_URL } from "./site.js";

/** The session key the rail keeps its state under (open or folded, the stop, a stop to show on the next page). */
export const DEMO_TOUR_KEY = "wd-demo-tour-v1";

export type TourPage = "now" | "findings" | "case" | "plan" | "signer" | "cost";

export interface TourStop {
  readonly id: string;
  readonly title: string;
  readonly text: string;
  /** What the stop says once the visitor has signed, when its own words would be untrue by then. */
  readonly signed?: { readonly title: string; readonly text: string };
  readonly page: TourPage;
  /** The parts of the page the stop marks. A stop whose parts are all missing falls back to the top of its page. */
  readonly anchors: readonly string[];
  /** The part the stop scrolls to, when it is not the first part it marks. */
  readonly to?: string;
  /** Alternative scroll targets tried in order when `to` is hidden at this viewport width. */
  readonly toAlt?: readonly string[];
  /** Folded parts the stop opens before it scrolls. */
  readonly opens?: readonly string[];
  /** The stop needs the case, the response plan, or the run that follows the visitor's own signature. */
  readonly waits?: "case" | "plan" | "result";
}

export const TOUR_STOPS: readonly TourStop[] = [
  {
    id: "attack",
    title: "An attack is happening",
    text: "A leaked CI key is being used right now. Warden caught it in 19 s. Let's stop it.",
    signed: {
      title: "The attack you stopped",
      text: "A leaked CI key was used to break in. Warden caught it in 19 s; the plan you signed contains it.",
    },
    page: "now",
    anchors: [".now-ember.attack"],
  },
  {
    id: "spread",
    title: "How it spread",
    text: "One case: the leaked key and everything it created, drawn as the tree it grew. Every line comes from an AWS record.",
    page: "case",
    anchors: ["#lineage"],
    to: "#lineage .lineage-wrap",
    toAlt: ["#lineage ol.lineage-list"],
    waits: "case",
  },
  {
    id: "findings",
    title: "What Watch found",
    text: "Open a finding to see the evidence from the scan. The case brings related activity together.",
    page: "findings",
    anchors: [".list"],
  },
  {
    id: "plan",
    title: "The plan",
    text: "Fixed code drafts one step for each thing the attacker made, each with its undo and a time limit. Nothing runs until a person signs.",
    page: "plan",
    anchors: ["[data-tour=plan]"],
    waits: "plan",
  },
  {
    id: "sign",
    title: "You sign",
    text: "One passkey signature runs the whole plan. Type the first two check words the console showed; the signer then shows all six, and you sign only if they match.",
    page: "signer",
    anchors: ["[data-tour=words]"],
    waits: "plan",
  },
  {
    id: "contained",
    title: "Contained",
    text: "Each step runs once you have signed, and AWS confirms it; the attacker's next calls are refused.",
    page: "case",
    anchors: [".cc-response"],
    to: ".cc-response ol.steps",
    waits: "result",
  },
  {
    id: "proof",
    title: "Why you can trust it",
    text: "Every fact cites the AWS record behind it, and a second model tried to disprove the explanation (preview, not in this release). The records are open below.",
    page: "case",
    anchors: ["#worked"],
    opens: ["#evidence"],
    to: "#evidence tbody tr",
    waits: "case",
  },
  {
    id: "cost",
    title: "What it watches and costs",
    text: "Use the monthly install subtotal at list price for your budget. Recorded AI use is a separate preview.",
    page: "cost",
    anchors: ["[data-tour=cost]"],
  },
];

/** The stop at which the visitor signs: no stop after it opens until they have. */
export const TOUR_SIGN_STOP = TOUR_STOPS.findIndex((s) => s.id === "sign");

/** The control on the signer page that signs in the demo. */
export const DEMO_SIGN_SELECTOR = "[data-demo-sign]";

/** The demo signer's own button that types the two gate words for the visitor; the product signer has none. */
export const DEMO_TYPE_SELECTOR = "[data-demo-type]";

export const TOUR_WORDS = {
  heading: "Guided tour",
  label: "Guided tour of the demo",
  dock: "Tour",
  of: "of",
  show: "Show me",
  next: "Next",
  back: "Back",
  fold: "Hide",
  ready_in: "Ready in",
  ready_tail: "The recording is still drafting the plan.",
  case_tail: "The attack has not opened its case yet.",
  sign_wait: "Next opens once you have signed.",
  skip: "Skip: sign for me",
  unsigned: "This stop follows your signature. Sign the plan first.",
  to_sign: "Go to signing",
  running: "Running:",
  running_wait: "Running. Next update in",
  containing: "Containing the attack",
  contained: "Contained in",
  contained_tail: "s after your signature.",
  install_link: "Watch an agent install it",
  finish: "You just stopped an attack with one signature.",
  finish_wait: "You signed. Warden is containing it.",
  finish_text: "In your install the plan is drafted from your own AWS records, and your own passkey signs it.",
  install: "Install Watch free",
  how_link: "How install works",
  close: "Close tour",
  done: "The tour is closed. Open it again from Tour in the demo bar.",
  stop_word: "Stop",
} as const;

/**
 * The narrowest screen on which the open rail takes a column of its own: the console's column then keeps the 1,208 px it
 * has on a 1,440 px screen, the width its pages are laid out for (1,208 + 232 px of nav + 392 px of rail). Narrower,
 * the rail is a strip along the foot of the console's column.
 */
export const TOUR_SIDE_MIN_PX = 1832;
export const TOUR_FOLLOW_MS = 8000;

export const TOUR_CSS = `
.demo-tour{position:fixed;right:16px;bottom:16px;z-index:55;width:min(360px,calc(100vw - 32px));max-height:calc(100vh - var(--banner-h,33px) - 32px);overflow:auto;background:var(--bg-1,#111722);color:var(--fg-1,#ECE8DF);border:var(--hairline,1px) solid var(--line-2,#273143);border-radius:var(--r,4px);box-shadow:0 10px 32px rgba(0,0,0,.5);font:var(--w-regular,400) var(--t-14,14px)/1.45 var(--sans,system-ui,sans-serif)}
.demo-tour[hidden]{display:none}
.demo-tour-head{display:flex;align-items:center;gap:var(--s-2,8px);padding:var(--s-3,12px) var(--s-4,16px) var(--s-2,8px)}
.demo-tour-head h2{margin:0;font:var(--w-semibold,600) var(--t-15,15px)/1.3 var(--sans,system-ui,sans-serif)}
.demo-tour-head .demo-tour-count{color:var(--fg-3,#A4AAB6);font-variant-numeric:tabular-nums lining-nums}
.demo-tour-head button{margin-left:auto}
.demo-tour-head button[hidden]{display:none}
.demo-tour ol{list-style:none;margin:0;padding:0 var(--s-4,16px);display:flex;gap:4px}
.demo-tour ol li{flex:1}
.demo-tour ol button{width:100%;height:6px;min-height:0;padding:0;border:0;border-radius:3px;background:var(--line-2,#273143);cursor:pointer}
.demo-tour ol button[aria-current=step]{background:var(--fg-1,#ECE8DF)}
.demo-tour ol button.done{background:var(--fg-3,#A4AAB6)}
.demo-tour ol button:disabled{opacity:.4;cursor:default}
.demo-tour-body{padding:var(--s-3,12px) var(--s-4,16px) var(--s-4,16px)}
.demo-tour-body h3{margin:0 0 var(--s-1,4px);font:var(--w-semibold,600) var(--t-15,15px)/1.3 var(--sans,system-ui,sans-serif)}
.demo-tour-body p{margin:0 0 var(--s-3,12px);color:var(--fg-2,#ECE8DF)}
.demo-tour-body p:empty{display:none}
.demo-tour-body .demo-tour-wait{color:var(--fg-1,#ECE8DF);font-variant-numeric:tabular-nums lining-nums}
.demo-tour-act{display:flex;flex-wrap:wrap;gap:var(--s-2,8px);align-items:center}
.demo-tour button,.demo-tour a.demo-tour-btn{font:inherit;min-height:36px;padding:0 var(--s-3,12px);border-radius:var(--r,4px);border:var(--hairline,1px) solid var(--line-2,#273143);background:transparent;color:var(--fg-1,#ECE8DF);cursor:pointer;text-decoration:none;display:inline-flex;align-items:center;white-space:nowrap}
.demo-tour button.primary,.demo-tour a.demo-tour-btn.primary{background:var(--wd-action,#ECE8DF);border-color:var(--wd-action,#ECE8DF);color:var(--wd-on-action,#0A0E14);font-weight:var(--w-semibold,600)}
.demo-tour button.primary:hover,.demo-tour a.demo-tour-btn.primary:hover{background:var(--wd-action-hover,#FFFFFF);border-color:var(--wd-action-hover,#FFFFFF)}
.demo-tour button[hidden],.demo-tour a[hidden],.demo-tour button[data-tour-mobile-close]{display:none}
.demo-tour button:disabled{opacity:.55;cursor:default}
.demo-tour button:focus-visible,.demo-tour a:focus-visible{outline:2px solid var(--focus,#ECE8DF);outline-offset:2px}
.demo-tour a{color:var(--fg-1,#ECE8DF);text-decoration:underline;text-underline-offset:2px}
.demo-tour-pill{position:fixed;right:16px;bottom:16px;z-index:55;font:var(--w-semibold,600) var(--t-14,14px)/1 var(--sans,system-ui,sans-serif);min-height:40px;padding:0 var(--s-4,16px);border-radius:20px;border:var(--hairline,1px) solid var(--line-2,#273143);background:var(--bg-1,#111722);color:var(--fg-1,#ECE8DF);box-shadow:0 6px 20px rgba(0,0,0,.45);cursor:pointer}
.demo-tour-pill[hidden]{display:none}
.demo-tour-pill:focus-visible{outline:2px solid var(--focus,#ECE8DF);outline-offset:2px}
.demo-tour-hl{outline:2px solid var(--focus,#ECE8DF)!important;outline-offset:4px;border-radius:var(--r,4px);scroll-margin-top:calc(var(--banner-h,33px) + 24px)}
.demo-tour-sr{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
/* The rail never covers what it points at. On a wide screen the open rail takes a column of its own: the page
   is narrowed by the rail's width. Below that, the open rail sits at the foot of the screen and the page is padded by
   its height; on the signer page its sticky sign bar stands on top of the rail, so the plan's steps keep the rest.
   Folded, it is the Tour button in the demo bar and takes nothing from the page. Focus never lands under either. */
:root{--demo-tour-w:392px}
html.demo-tour-side body{padding-right:var(--demo-tour-w)}
html.demo-tour-side .demo-banner{margin-right:calc(-1 * var(--demo-tour-w))}
html.demo-tour-side .panel{right:var(--demo-tour-w)}
html.demo-tour-side .demo-tour{top:calc(var(--banner-h,33px) + 16px);bottom:auto;max-height:calc(100vh - var(--banner-h,33px) - 32px)}
html.demo-tour-foot body{padding-bottom:var(--demo-tour-h,0px)}
html.demo-tour-foot{scroll-padding-bottom:calc(var(--demo-tour-h,0px) + 16px)}
html.demo-tour-foot .sign-bar{bottom:var(--demo-tour-bar,0px)}
/* The side column only where the console keeps the width its pages are laid out for: narrowed below that, the
   case page kept its two columns and each step wrapped every few words. Between a phone and that width the open rail is
   a strip along the foot of the console's own column, one row high: the page keeps its full width and layout, and is
   padded by the strip so nothing ends under it. */
@media (min-width:861px){html.demo-tour-foot .app>.rail-dock{max-height:calc(100vh - var(--demo-dock-top,0px))}}
@media (min-width:600px){
html.demo-tour-foot .demo-tour{left:var(--demo-tour-left,0px);right:0;bottom:0;width:auto;max-height:45vh;border-radius:0;border-width:var(--hairline,1px) 0 0;box-shadow:0 -8px 24px rgba(0,0,0,.35);display:grid;grid-template-columns:minmax(200px,240px) minmax(0,1fr);column-gap:var(--s-5,24px);align-items:start;padding:var(--s-3,12px) var(--s-5,24px)}
html.demo-tour-foot .demo-tour[hidden]{display:none}
html.demo-tour-foot .demo-tour-head{grid-column:1;grid-row:1;padding:0 0 var(--s-2,8px)}
html.demo-tour-foot .demo-tour ol{grid-column:1;grid-row:2;padding:0}
html.demo-tour-foot .demo-tour-body{grid-column:2;grid-row:1/span 2;padding:0;display:grid;grid-template-columns:minmax(0,1fr) auto;column-gap:var(--s-5,24px);align-items:center}
html.demo-tour-foot .demo-tour-body h3,html.demo-tour-foot .demo-tour-body p{grid-column:1;margin:0}
html.demo-tour-foot .demo-tour-body h3{margin-bottom:var(--s-1,4px)}
html.demo-tour-foot .demo-tour-act{grid-column:2;grid-row:1/span 3;flex-wrap:nowrap}
}
/* A phone: a compact sheet flush with the foot of the screen, Back and Next always in reach. It stays open while a stop
   is shown, and the page is padded by its height. */
@media (max-width:599px){
.demo-tour{left:0;right:0;bottom:0;width:auto;max-height:40vh;border-radius:0;border-width:var(--hairline,1px) 0 0;box-shadow:0 -8px 24px rgba(0,0,0,.35);padding:var(--s-2,8px) var(--s-3,12px) calc(var(--s-2,8px) + env(safe-area-inset-bottom,0px));font-size:var(--t-13,13px)}
.demo-tour-head,.demo-tour ol{display:none}
.demo-tour-body{padding:0}
.demo-tour-body h3{font-size:var(--t-14,14px);margin:0;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.demo-tour-body p{margin:2px 0 0}
.demo-tour-act{flex-wrap:wrap;gap:var(--s-2,8px);margin-top:var(--s-2,8px)}
.demo-tour-act>[data-tour-back]{margin-left:auto}
.demo-tour button,.demo-tour a.demo-tour-btn{min-height:36px;padding:0 var(--s-2,8px)}
.demo-tour button[data-tour-mobile-close]:not([hidden]){display:inline-flex}
.demo-tour-pill{right:8px;bottom:calc(12px + env(safe-area-inset-bottom,0px));min-height:36px}
}
@media (prefers-reduced-motion:no-preference){.demo-tour-hl{transition:outline-color .3s}}
`;

/** The rail itself, as the export writes it to /_demo/tour.js. The runtime loads it on every demo page. */
export function demoTourJs(): string {
  const consts = JSON.stringify({
    KEY: DEMO_TOUR_KEY,
    STOPS: TOUR_STOPS,
    SIGN: TOUR_SIGN_STOP,
    PRESS: DEMO_SIGN_SELECTOR,
    TYPE: DEMO_TYPE_SELECTOR,
    W: TOUR_WORDS,
    CONTAINED: CASE_STATUS_WORDS.contained,
    INSTALL: DEMO_INSTALL_URL,
    SIDE_MIN: TOUR_SIDE_MIN_PX,
    FOLLOW_MS: TOUR_FOLLOW_MS,
  });
  return `(function () {
  'use strict';
  var C = ${consts};
  var M = window.WD_DEMO;
  var R = window.WD_DEMO_RUNTIME;
  var doc = document;
  if (!M || !R || !doc.body || doc.querySelector('.demo-tour')) return;
  var N = C.STOPS.length;
  var SIGN = C.SIGN;

  // ---- state: open or folded, the stop, a stop to mark once its page has loaded, the finish card --------------------
  var memory = null;
  var load = function () {
    try { var s = JSON.parse(sessionStorage.getItem(C.KEY) || 'null'); if (s && typeof s.stop === 'number') return s; } catch (e) {}
    return memory;
  };
  var save = function () { memory = st; try { sessionStorage.setItem(C.KEY, JSON.stringify(st)); } catch (e) {} };
  // The first visit opens the rail on a screen wide enough for its strip; on a phone it starts folded into the demo
  // bar, so the first screen is the console's own. After that it stays as the visitor left it.
  var phone = !!(window.matchMedia && window.matchMedia('(max-width: 599px)').matches);
  var st = load() || { open: !phone, stop: 0, pending: null };
  if (st.stop < 0 || st.stop >= N) st.stop = 0;

  // ---- where each stop lives, from the manifest and the recording's clock --------------------------------------------
  var norm = function (p) { return (p || '/').replace(/\\/index\\.html$/, '/').replace(/\\/+$/, '') || '/'; };
  var here = norm(location.pathname);
  var tour = M.tour || {};
  var plans = M.plans || {};
  var planIds = Object.keys(plans).sort(function (a, b) { return plans[a] - plans[b]; });
  var firstPlanAt = planIds.length === 0 ? null : plans[planIds[0]];
  var where = function () { return R.where(); };
  // The recording follows a signed track only once the visitor has pressed sign: the rail never signs on its own.
  var signedPlan = function (w) { return w.track.indexOf('p:') === 0 ? w.track.slice(2).replace(/@.*$/, '') : null; };
  var signed = function () { return signedPlan(where()) !== null; };
  var allowed = function (i) { return i <= SIGN || signed(); };
  // The plan a visitor would sign now: the signed one, or the newest draft the recording has reached.
  var currentPlan = function () {
    var w = where();
    var s = signedPlan(w);
    if (s) return s;
    var id = null;
    for (var i = 0; i < planIds.length; i++) if (plans[planIds[i]] <= w.t) id = planIds[i];
    return id;
  };
  var urlOf = function (stop) {
    var p = C.STOPS[stop].page;
    if (p === 'now') return '/';
    if (p === 'findings') return '/findings';
    if (p === 'case') return tour.case || '/cases';
    if (p === 'cost') return tour.cost || '/';
    var plan = currentPlan();
    if (plan === null) return null;
    if (p === 'plan') return '/defend/plans/' + plan;
    var key = (M.warrants || {})[plan];
    return key ? '/warrant/#' + key : '/defend/plans/' + plan;
  };
  var isHere = function (url) { return url !== null && norm(url.replace(/#.*$/, '')) === here; };
  // A stop's own page; the signing stop also lives on the plan's hand-off, where its check words stand before the signer.
  var livesHere = function (k) {
    if (isHere(urlOf(k))) return true;
    var plan = k === SIGN ? currentPlan() : null;
    return plan !== null && here === '/defend/plans/' + plan + '/sign';
  };
  // Seconds until a waiting stop can be shown; 0 when it can, -1 when it follows a signature not made yet.
  var waitFor = function (stop) {
    var need = C.STOPS[stop].waits;
    var w = where();
    if (need === 'case') {
      if (w.track !== 'main' || typeof tour.case_from_s !== 'number') return 0;
      return Math.max(0, Math.ceil(tour.case_from_s - w.t));
    }
    if (need === 'plan') {
      if (signedPlan(w) || firstPlanAt === null) return 0;
      return Math.max(0, Math.ceil(firstPlanAt - w.t));
    }
    if (need === 'result') {
      if (!signedPlan(w)) return -1;
      var tr = M.tracks[w.track];
      if (!tr || typeof tr.result_s !== 'number') return 0;
      return Math.max(0, Math.ceil(tr.result_s - w.t));
    }
    return 0;
  };
  // The run the visitor's signature started has contained the attack: what the rail says after signing waits for it.
  var done = function () {
    var w = where();
    if (!signedPlan(w)) return false;
    // The recording clock can reach the result before the case header refreshes.
    if (isHere(tour.case || '/cases')) {
      var status = doc.querySelector('.cc-headline .cc-status');
      if (!status || !(status.textContent || '').startsWith(C.CONTAINED + ' ·')) return false;
    }
    var tr = M.tracks[w.track];
    return !tr || typeof tr.result_s !== 'number' || w.t >= tr.result_s;
  };
  // What the contained stop says, bound to the run: the case's own count while it runs, then the time from the
  // signature to contained.
  var resultLine = function () {
    var w = where();
    var tr = M.tracks[w.track];
    if (!tr || typeof tr.result_s !== 'number') return '';
    if (done()) return C.W.contained + ' ' + Math.round(tr.result_s - tr.from) + ' ' + C.W.contained_tail;
    var box = doc.querySelector('.cc-response');
    var m = box ? /(\\d+) of (\\d+) done/.exec(box.textContent || '') : null;
    if (m) return C.W.running + ' ' + m[0] + '.';
    if (w.t >= tr.result_s) return C.W.finish_wait;
    return C.W.running_wait + ' ' + Math.max(0, Math.ceil(tr.result_s - w.t)) + ' s.';
  };

  // ---- the stop follows the visitor ----------------------------------------------------------------------------
  // A Replay takes the signature back: the rail returns to the signing stop.
  if (!signed() && (st.stop > SIGN || st.finish)) { st.stop = SIGN; st.finish = false; st.wait_sign = true; }
  // The visitor signed while on the signing stop: the rail moves on to the result, where the signer has taken them.
  if (st.stop === SIGN && st.wait_sign && signed()) { st.stop = SIGN + 1; st.wait_sign = false; st.finish = false; }
  // A page reached on its own (the nav, a link) moves the rail to the nearest stop that lives on it.
  if ((st.pending === null || st.pending === undefined) && !livesHere(st.stop)) {
    var best = -1;
    for (var k = 0; k < N; k++) {
      // Once signed, the stops before signing are history: a page they live on keeps the rail where it is.
      if (!allowed(k) || !livesHere(k) || (signed() && k < SIGN)) continue;
      if (best < 0 || Math.abs(k - st.stop) < Math.abs(best - st.stop) || (Math.abs(k - st.stop) === Math.abs(best - st.stop) && k > best)) best = k;
    }
    if (best >= 0) { st.stop = best; st.finish = false; }
  }
  save();

  // ---- marking a stop's part of the page -------------------------------------------------------------------------
  var marked = [];
  // A part is visible when connected, laid out with non-zero size, and neither it nor an ancestor is hidden.
  var isVisible = function (el) {
    if (!el || el.isConnected === false) return false;
    var r = el.getBoundingClientRect();
    if (!(r.height > 0) || (typeof r.width === 'number' && !(r.width > 0))) return false;
    if (typeof getComputedStyle === 'function') {
      for (var cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
        var cs = getComputedStyle(cur);
        if (cs && (cs.display === 'none' || cs.visibility === 'hidden')) return false;
      }
    }
    return true;
  };
  // The first part a selector names that is drawn and visible: a part hidden at this viewport width or kept empty
  // until the recording fills it is passed over for the next.
  var pick = function (sel) {
    var all = [];
    try { all = [].slice.call(doc.querySelectorAll(sel)); } catch (e) {}
    for (var i = 0; i < all.length; i++) if (isVisible(all[i]) && all[i].getBoundingClientRect().height > 0) return all[i];
    return null;
  };
  // The page's live script may still be drawing what the stop shows: once it has, the stop is marked again there.
  var remark = function (stop) {
    [2500, 6000].forEach(function (ms) {
      setTimeout(function () {
        if (st.stop !== stop) return;
        var first = pick(C.STOPS[stop].anchors[0]);
        if (first && marked.indexOf(first) < 0) mark(stop);
      }, ms);
    });
  };
  var unmark = function () { marked.forEach(function (el) { el.classList.remove('demo-tour-hl'); }); marked = []; };
  // The stop marked on this page, so a part the page's live script redraws is marked again where it now is.
  var markedStop = -1;
  // Opens and marks the stop's parts; returns the part to scroll to.
  var highlight = function (stop) {
    unmark();
    markedStop = stop;
    var s = C.STOPS[stop];
    (s.opens || []).forEach(function (sel) { var d = pick(sel); if (d && d.tagName === 'DETAILS') d.open = true; });
    var first = null;
    s.anchors.forEach(function (sel) {
      var el = pick(sel);
      if (!el) return;
      // A folded part opens, so what the stop names is on screen.
      if (el.tagName === 'DETAILS') el.open = true;
      var inner = el.querySelector && el.querySelector(':scope > details');
      if (inner) inner.open = true;
      el.classList.add('demo-tour-hl');
      marked.push(el);
      if (!first) first = el;
    });
    if (s.toAlt && s.toAlt.length) {
      var alts = (s.to ? [s.to] : []).concat(s.toAlt);
      for (var j = 0; j < alts.length; j++) {
        var hit = pick(alts[j]);
        if (hit) return hit;
      }
    }
    return (s.to ? pick(s.to) : null) || first;
  };
  var mark = function (stop) {
    var target = highlight(stop);
    if (!target) { window.scrollTo(0, 0); return; }
    place(target);
    follow(target);
  };
  // The part is placed in the screen the rail leaves free: below the banner and the page's sticky head, above what the
  // rail and a sticky sign bar take at the foot. A part taller than that is shown from its top.
  // The free band of the screen, top and bottom, as the screen stands now.
  var band = function () {
    layout();
    var bannerEl = doc.querySelector('.demo-banner');
    var bannerH = Math.max(
      parseFloat(getComputedStyle(root).getPropertyValue('--banner-h')) || 0,
      bannerEl && getComputedStyle(bannerEl).position === 'sticky' ? bannerEl.getBoundingClientRect().height : 0
    );
    var head = doc.querySelector('.pagehead');
    var headH = head && getComputedStyle(head).position === 'sticky' ? head.getBoundingClientRect().height : 0;
    var clearTop = bannerH + headH + 12;
    var avail = window.innerHeight - clearTop - foot - 12;
    return { top: clearTop, bottom: clearTop + avail };
  };
  // Where the page scrolls to place the part: centred in the band when it fits, else its top at the band's top.
  var placeAt = function (part, b) {
    var r = part.getBoundingClientRect();
    var avail = b.bottom - b.top;
    return window.scrollY + r.top - b.top - (r.height < avail ? (avail - r.height) / 2 : 0);
  };
  var place = function (part) {
    var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    var y = placeAt(part, band());
    window.scrollTo({ top: Math.max(0, y), behavior: reduce ? 'auto' : 'smooth' });
  };
  // Whether the part is clear of the banner and the rail: whole inside the band when it fits, else its top at the
  // band's top. A part the page cannot scroll any nearer to counts as clear.
  var placed = function (part) {
    var b = band();
    var r = part.getBoundingClientRect();
    var fits = r.height <= b.bottom - b.top;
    if (fits ? r.top >= b.top - 2 && r.bottom <= b.bottom + 2 : Math.abs(r.top - b.top) <= 2) return true;
    var max = typeof root.scrollHeight === 'number' ? Math.max(0, root.scrollHeight - window.innerHeight) : Infinity;
    return Math.abs(Math.max(0, Math.min(max, placeAt(part, b))) - window.scrollY) <= 2;
  };
  // The page may still be growing when a stop opens (the recording draws the plan above the proof a moment later):
  // for a few seconds, a part that the page moves is placed again, until the visitor scrolls or the time is up.
  var moved = false;
  ['wheel', 'touchstart', 'keydown', 'mousedown'].forEach(function (ev) {
    window.addEventListener(ev, function () { moved = true; }, { passive: true, capture: true });
  });
  var watcher = null;
  // Once the page has stopped scrolling, the placed part is checked again where it now stands.
  var settle = null;
  window.addEventListener('scroll', function () { if (settle) settle(); }, { passive: true });
  var follow = function (part) {
    if (watcher) { watcher.disconnect(); watcher = null; }
    if (typeof ResizeObserver !== 'function') return;
    moved = false;
    var until = Date.now() + C.FOLLOW_MS;
    var at = part.getBoundingClientRect().top + window.scrollY;
    var atFoot = foot;
    var again = function (p) { part = p; at = part.getBoundingClientRect().top + window.scrollY; atFoot = foot; place(part); };
    // The page's live script may draw the part again: the stop's part as it now stands, or null when there is none.
    var current = function () {
      if (!isVisible(part) && markedStop === st.stop) {
        var swapped = highlight(st.stop);
        if (swapped && swapped !== part) return swapped;
      }
      return part.isConnected === false ? null : part;
    };
    var stop = function () { w.disconnect(); if (watcher === w) { watcher = null; settle = null; } };
    var w = new ResizeObserver(function () {
      if (!moved && Date.now() <= until && !isVisible(part) && markedStop === st.stop) {
        var swapped = highlight(st.stop);
        if (swapped && swapped !== part) { again(swapped); return; }
      }
      if (moved || Date.now() > until || !part.isConnected) { stop(); return; }
      layout();
      var now = part.getBoundingClientRect().top + window.scrollY;
      // The rail changed height or the part grew past the band: placed again even without a 24 px vertical shift.
      if (Math.abs(foot - atFoot) >= 4 || !placed(part)) { again(part); return; }
      if (Math.abs(now - at) < 24) return;
      again(part);
    });
    w.observe(doc.body);
    w.observe(panel);
    watcher = w;
    // Each scroll pushes the check back; it runs 160 ms after the last one.
    var due = 0;
    var pending = false;
    var check = function () {
      var left = due - Date.now();
      if (left > 0) { setTimeout(check, left); return; }
      pending = false;
      if (watcher !== w || moved || Date.now() > until) return;
      var now = current();
      if (now !== null && (now !== part || !placed(now))) again(now);
    };
    settle = function () {
      due = Date.now() + 160;
      if (!pending) { pending = true; setTimeout(check, 160); }
    };
    settle();
    setTimeout(stop, C.FOLLOW_MS);
  };

  // ---- keeping clear of the page ----------------------------------------------------------------------------
  // The rail never covers what it points at. Wide: the open rail takes a column the page is narrowed by (CSS
  // .demo-tour-side). Otherwise the open rail sits at the foot of the screen and the page is padded by its height; a
  // sticky sign bar stands on top of it. Folded, it is the Tour button in the demo bar. foot is what the rail and the
  // sign bar take from the foot of the screen.
  var root = doc.documentElement;
  var foot = 0;
  var px = function (n) { return Math.round(n) + 'px'; };
  var media = function (q) { return !!(window.matchMedia && window.matchMedia(q).matches); };
  var signBar = function () {
    var bar = doc.querySelector('.sign-bar');
    return bar && bar.getBoundingClientRect().height > 0 ? bar : null;
  };
  var hadBar = false;
  var layout = function () {
    var bar = signBar();
    // The signer draws its bar after loading: the rail's actions follow it (the bar's own button signs).
    if ((bar !== null) !== hadBar) { hadBar = bar !== null; draw(); return; }
    var side = st.open && media('(min-width: ' + C.SIDE_MIN + 'px)');
    var nav = doc.querySelector('.app > .rail-dock') || doc.querySelector('.app > .sidebar');
    var dock = nav && getComputedStyle(nav).position === 'sticky' ? nav.getBoundingClientRect() : null;
    var navRight = dock ? dock.right : 0;
    // The preview notice above the app scrolls away. Keep the bottom control in view even before that.
    root.style.setProperty('--demo-dock-top', px(Math.max(0, dock ? dock.top : 0)));
    root.style.setProperty('--demo-tour-left', px(Math.max(0, navRight)));
    root.classList.toggle('demo-tour-side', side);
    root.classList.toggle('demo-tour-foot', !side);
    var barH = bar && getComputedStyle(bar).position === 'sticky' ? bar.getBoundingClientRect().height : 0;
    if (side || !st.open) {
      foot = side ? 0 : barH;
      root.style.setProperty('--demo-tour-h', '0px');
      root.style.setProperty('--demo-tour-bar', '0px');
      return;
    }
    // The open rail is flush with the foot of the screen; the page is padded by its height and a little air.
    var h = panel.getBoundingClientRect().height;
    root.style.setProperty('--demo-tour-h', px(h + 16));
    root.style.setProperty('--demo-tour-bar', px(h));
    foot = h + barH;
  };

  // ---- the rail --------------------------------------------------------------------------------------------------
  var el = function (tag, cls, text) {
    var e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  var button = function (cls, text) { var b = el('button', cls, text); b.type = 'button'; return b; };
  var panel = el('aside', 'demo-tour');
  panel.setAttribute('aria-label', C.W.label);
  panel.id = 'demo-tour';
  var head = el('div', 'demo-tour-head');
  var h = el('h2', null, C.W.heading);
  var count = el('span', 'demo-tour-count');
  var fold = button(null, C.W.fold);
  fold.setAttribute('aria-expanded', 'true');
  fold.setAttribute('aria-controls', 'demo-tour');
  head.appendChild(h); head.appendChild(count); head.appendChild(fold);
  panel.appendChild(head);
  var dots = el('ol');
  dots.setAttribute('aria-label', C.W.heading);
  var dotButtons = [];
  C.STOPS.forEach(function (s, i) {
    var li = el('li');
    var b = button();
    b.setAttribute('aria-label', C.W.stop_word + ' ' + (i + 1) + ': ' + s.title);
    b.addEventListener('click', function () { go(i, false); });
    li.appendChild(b);
    dots.appendChild(li);
    dotButtons.push(b);
  });
  panel.appendChild(dots);
  var body = el('div', 'demo-tour-body');
  var title = el('h3');
  var text = el('p');
  var wait = el('p', 'demo-tour-wait');
  var act = el('div', 'demo-tour-act');
  var show = button('primary', C.W.show);
  var skip = button(null, C.W.skip);
  skip.setAttribute('data-tour-skip', '');
  var install = el('a', 'demo-tour-btn primary', C.W.install);
  install.href = C.INSTALL;
  var how = el('a', 'demo-tour-btn', C.W.how_link);
  how.href = tour.how || '/';
  var back = button(null, C.W.back);
  back.setAttribute('data-tour-back', '');
  var next = button(null, C.W.next);
  next.setAttribute('data-tour-next', '');
  var close = button(null, C.W.close);
  close.setAttribute('data-tour-close', '');
  var mobileClose = button(null, C.W.close);
  mobileClose.setAttribute('data-tour-mobile-close', '');
  [show, skip, install, how, back, next, close, mobileClose].forEach(function (b) { act.appendChild(b); });
  body.appendChild(title); body.appendChild(text); body.appendChild(wait); body.appendChild(act);
  panel.appendChild(body);
  var say = el('p', 'demo-tour-sr');
  say.setAttribute('role', 'status');
  say.setAttribute('aria-live', 'polite');
  panel.appendChild(say);
  doc.body.appendChild(panel);
  // Folded, the rail is the Tour button in the demo bar; a page without the bar gets a button of its own.
  var dock = doc.querySelector('.demo-banner [data-demo-tour]');
  if (!dock) {
    dock = button('demo-tour-pill');
    dock.setAttribute('data-demo-tour', '');
    doc.body.appendChild(dock);
  }
  dock.setAttribute('aria-controls', 'demo-tour');

  var extra = null;
  var draw = function () {
    var i = st.stop;
    var s = C.STOPS[i];
    panel.hidden = !st.open;
    dock.setAttribute('aria-expanded', st.open ? 'true' : 'false');
    dock.textContent = C.W.dock + ' ' + (i + 1) + '/' + N;
    count.textContent = (i + 1) + ' ' + C.W.of + ' ' + N;
    dotButtons.forEach(function (b, j) {
      if (j === i && !st.finish) b.setAttribute('aria-current', 'step'); else b.removeAttribute('aria-current');
      b.className = j < i || st.finish ? 'done' : '';
      b.disabled = !allowed(j);
    });
    if (extra) { extra.parentNode.removeChild(extra); extra = null; }
    // The finish card: one way on (early access), one way to read on, one way to close.
    fold.hidden = !!st.finish;
    [install, how, close].forEach(function (b) { b.hidden = !st.finish; });
    mobileClose.hidden = !!st.finish;
    [show, skip, next].forEach(function (b) { b.hidden = !!st.finish; });
    back.disabled = !st.finish && i === 0;
    if (st.finish) {
      // The claim waits for the run: until the case is contained, the card says what is happening and counts it.
      var ok = done();
      title.textContent = ok ? C.W.finish : C.W.finish_wait;
      text.textContent = C.W.finish_text;
      wait.textContent = ok ? '' : resultLine();
      layout();
      return;
    }
    var said = s.signed && signed() ? s.signed : s;
    if (s.waits === 'result' && !done()) said = { title: C.W.containing, text: s.text };
    title.textContent = (i + 1) + '. ' + said.title;
    text.textContent = said.text;
    // Signing opens the stops after it; the contained stop opens the rest once the run has contained the case.
    next.disabled = (i === SIGN && !signed()) || (s.waits === 'result' && !done());
    skip.hidden = true;
    var n = waitFor(i);
    show.textContent = C.W.show;
    show.hidden = false;
    if (n === -1) {
      // A stop that follows the signature, reached before it: the way back to signing, never a signature made for them.
      wait.textContent = C.W.unsigned;
      show.textContent = C.W.to_sign;
      show.disabled = false;
    } else if (n > 0 && s.waits !== 'result') {
      wait.textContent = C.W.ready_in + ' ' + n + ' s.' + (s.waits === 'plan' ? ' ' + C.W.ready_tail : s.waits === 'case' ? ' ' + C.W.case_tail : '');
      show.disabled = true;
    } else {
      wait.textContent = s.waits === 'result' ? resultLine() : '';
      show.disabled = urlOf(i) === null;
    }
    if (i === SIGN && !signed()) {
      wait.textContent = n > 0 ? wait.textContent : C.W.sign_wait;
      // On the signer page the sign bar's own button is the one to press; elsewhere the rail offers to press it there.
      var onSigner = !!doc.querySelector(C.PRESS) || signBar() !== null;
      show.hidden = onSigner;
      skip.hidden = false;
      skip.disabled = n !== 0 || urlOf(i) === null;
    }
    if (s.page === 'cost') {
      var rec = doc.querySelector('a[href="/agent-install/"]');
      if (rec) {
        extra = el('a', 'demo-tour-btn', C.W.install_link);
        extra.href = '/agent-install/';
        act.insertBefore(extra, back);
      }
    }
    layout();
  };
  var announce = function () {
    var s = C.STOPS[st.stop];
    var named = s.signed && signed() ? s.signed.title : s.title;
    if (s.waits === 'result' && !done()) named = C.W.containing;
    say.textContent = st.finish ? (done() ? C.W.finish : C.W.finish_wait) : C.W.stop_word + ' ' + (st.stop + 1) + ' ' + C.W.of + ' ' + N + ': ' + named;
  };
  // Presses the signer's own sign button, as the visitor would. The demo signer's typed gate waits for the first two
  // check words: its own demo button types them in the open, so the field shows them before the sign press.
  var press = function () {
    var t = doc.querySelector(C.TYPE);
    if (t && !t.disabled) t.click();
    var b = doc.querySelector(C.PRESS);
    if (!b || b.disabled) return false;
    b.click();
    return true;
  };
  // Opens stop i: marks it here when this is its page, or goes to its page and marks it there.
  var open = function (i) {
    var n = waitFor(i);
    if (n === -1) { go(SIGN, true); return; }
    if (n !== 0 && C.STOPS[i].waits !== 'result') return;
    var url = urlOf(i);
    if (url === null) return;
    var bare = norm(url.replace(/#.*$/, ''));
    var hash = url.indexOf('#') < 0 ? '' : url.slice(url.indexOf('#'));
    if (bare === here && (hash === '' || hash === location.hash)) {
      mark(i);
      if (st.press) { st.press = false; save(); pressSoon(); }
      return;
    }
    st.pending = i;
    save();
    location.href = url;
    // The signer reads its hand-off from the address once: a new hand-off on the same page loads it again.
    if (bare === here) location.reload();
  };
  // The signer draws its button once it has read the plan: the press waits for it, a few seconds at most.
  var pressSoon = function () {
    var tries = 0;
    var t = setInterval(function () {
      if (press() || ++tries > 30) clearInterval(t);
    }, 200);
  };
  var go = function (i, showIt) {
    st.stop = Math.max(0, Math.min(N - 1, i));
    st.finish = false;
    st.open = true;
    if (st.stop === SIGN && !signed()) st.wait_sign = true;
    save();
    draw();
    announce();
    if (showIt) open(st.stop);
  };
  show.addEventListener('click', function () { open(st.stop); });
  skip.addEventListener('click', function () {
    st.wait_sign = true;
    if (press()) { save(); return; }
    st.press = true;
    save();
    open(SIGN);
  });
  back.addEventListener('click', function () {
    if (st.finish) { go(N - 1, true); return; }
    go(st.stop - 1, true);
  });
  next.addEventListener('click', function () {
    if (st.stop === N - 1) { st.finish = true; save(); draw(); announce(); install.focus(); return; }
    if (!allowed(st.stop + 1)) return;
    go(st.stop + 1, true);
  });
  var toggle = function (on) {
    st.open = on;
    save();
    draw();
    fold.setAttribute('aria-expanded', on ? 'true' : 'false');
    if (on) { (st.finish ? install : show.hidden ? next : show).focus(); announce(); }
    else { dock.focus(); say.textContent = C.W.done; }
  };
  [fold, close, mobileClose].forEach(function (b) {
    b.addEventListener('click', function () { toggle(false); });
  });
  doc.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && !e.defaultPrevented && st.open && !doc.querySelector('[aria-modal="true"]:not([hidden])')) {
      e.preventDefault();
      toggle(false);
    }
  });
  // The Tour button in the demo bar opens the rail where the visitor left it, and folds it again.
  doc.addEventListener('click', function (e) {
    var a = e.target && e.target.closest ? e.target.closest('[data-demo-tour]') : null;
    if (!a) return;
    e.preventDefault();
    toggle(!st.open);
  });

  draw();
  // The result stop's line moves with the case's own count, the moment the page redraws it.
  if (typeof MutationObserver === 'function') {
    new MutationObserver(function () {
      if ((!st.finish && C.STOPS[st.stop].waits !== 'result') || waitFor(SIGN + 1) < 0 || (st.finish && done())) return;
      var line = resultLine();
      if (wait.textContent !== line) wait.textContent = line;
    }).observe(doc.body, { childList: true, subtree: true, characterData: true });
  }
  // A stop opened on another page is marked once this one has drawn.
  if (st.pending !== null && st.pending !== undefined) {
    var p = st.pending;
    st.pending = null;
    save();
    if (isHere(urlOf(p))) {
      // The console's own script may still be drawing the page's live parts.
      setTimeout(function () { mark(p); }, 350);
      setTimeout(function () { if (marked.length === 0) mark(p); }, 1500);
      remark(p);
      if (st.press) { st.press = false; save(); pressSoon(); }
    }
  }
  // The rail keeps clear of the page as it and the page change size (the signer draws its sign bar after loading).
  window.addEventListener('resize', layout);
  if (typeof ResizeObserver === 'function') { var ro = new ResizeObserver(layout); ro.observe(panel); }
  // Each second: a stop that waits counts down, the result stop reads the run, and a signature made on this page moves
  // the rail on. When a wait ends on the stop's own page, the stop is shown there.
  var lastWait = waitFor(st.stop);
  var lastSigned = signed();
  var lastDone = done();
  setInterval(function () {
    var nowSigned = signed();
    if (nowSigned !== lastSigned) {
      lastSigned = nowSigned;
      if (nowSigned && st.stop === SIGN && st.wait_sign) { st.wait_sign = false; st.stop = SIGN + 1; save(); announce(); }
      draw();
    }
    layout();
    if (markedStop === st.stop && (marked.length === 0 ? pick(C.STOPS[st.stop].anchors[0]) !== null : marked.some(function (e) { return !e.isConnected; }))) highlight(st.stop);
    // The finish card and the contained stop change their words the moment the run contains the case.
    var nowDone = done();
    if (nowDone !== lastDone) { lastDone = nowDone; draw(); announce(); }
    if (st.finish) { if (!nowDone) draw(); return; }
    if (!C.STOPS[st.stop].waits) return;
    var n = waitFor(st.stop);
    if (C.STOPS[st.stop].waits === 'result') draw();
    if (n === lastWait) return;
    var was = lastWait;
    lastWait = n;
    draw();
    var url = urlOf(st.stop);
    if (was > 0 && n === 0 && isHere(url) && C.STOPS[st.stop].waits !== 'result') { mark(st.stop); remark(st.stop); }
  }, 1000);
})();
`;
}

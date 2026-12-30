import { escHtml } from "../../render/dashboard.js";
import { PLAN_DATA, PLAN_WORDS_JS, SIGNER_CSS } from "../../signer/page.js";
import { FAVICON_LINK } from "../css.js";
import { THEME_COLOR_META, THEME_TOGGLE_HTML } from "../theme.js";
import { DEMO_BANNER_CSS, demoBannerHtml, demoPreviewHtml } from "./banner.js";
import { DEMO_STATE_KEY } from "./runtime.js";
import { DEMO_DIR, DEMO_INSTALL_URL, DEMO_WARRANT_PATH } from "./site.js";

// the demo's stand-ins for the signer's two pages. A plan carries the product signer's typed gate: the six check words
// and the plan id are not drawn until the first two are typed as the console shows them, and Sign waits for that. The
// demo adds one marked button beside the field that types those two words for a visitor with no console beside them;
// the product signer has no such button. Sign plays a demo passkey sheet; on a plan the recording can carry on, it then
// switches to the run where that draft was signed and opens the case at its top. A plan not drafted yet, a draft the
// recording has already replaced and a plan already signed each say so beside a Sign that cannot be pressed: a
// signature over a replaced draft does nothing.

/** The demo signer's own additions to the signer's stylesheet (the local harness's signer page uses them too). */
export const DEMO_SIGNER_CSS = `
.demo-mark{margin-left:var(--s-3);font:var(--w-regular) var(--t-11)/1 var(--mono);color:var(--fg-3);
border:var(--hairline) solid var(--line-1);border-radius:var(--r);padding:var(--s-1) var(--s-2);text-transform:uppercase;letter-spacing:.12em}
.sign-tail p{margin:0 0 var(--s-2);color:var(--fg-2)}
.sign-act{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-4);margin:var(--s-5) 0 var(--s-3)}
.sign-act button.primary{height:48px;padding:0 var(--s-8);font-size:var(--t-17)}
.sign-act .status{margin:0;color:var(--fg-2)}
.sign-back{font-size:var(--t-13)}
`;

const DEMO_FINAL_CSS = `
pre.warrant{white-space:pre-wrap;overflow-wrap:anywhere;font:var(--w-regular) var(--t-13)/1.5 var(--mono);border:var(--hairline) solid var(--line-1);border-radius:var(--r);padding:var(--s-3)}
.demo-final{margin:var(--s-5) 0 var(--s-3);padding:var(--s-4) var(--s-5);border:var(--hairline) solid var(--signed);border-radius:var(--r)}
.demo-final h2{margin:0 0 var(--s-2)}
.demo-final p{margin:0 0 var(--s-3);color:var(--fg-2)}
.demo-final[hidden]{display:none}
div.sign-bar .sign-gate{flex:1 1 280px}
.demo-aside{display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2) var(--s-4);margin:var(--s-5) 0 0;padding:var(--s-3) var(--s-4);border:var(--hairline) dashed var(--line-3);border-radius:var(--r)}
.demo-aside p{margin:0;font-size:var(--t-14);color:var(--fg-2)}
.demo-aside button.demo-type{width:auto;height:36px;margin:0;padding:0 var(--s-3);font-size:var(--t-13)}
@media (max-width:560px){div.sign-bar{position:static}}
div.sign-note{flex:1 1 100%;display:flex;flex-wrap:wrap;align-items:center;gap:var(--s-2) var(--s-4)}
div.sign-note:empty{display:none}
div.sign-note p{margin:0;font-size:var(--t-14);color:var(--fg-2)}
div.sign-note a.button.primary{display:inline-flex;align-items:center;height:44px;padding:0 var(--s-6);font-size:var(--t-15)}
.demo-sheet{position:fixed;inset:0;z-index:70;display:flex;align-items:center;justify-content:center;background:color-mix(in srgb,var(--bg-0) 72%,transparent)}
.demo-sheet[hidden]{display:none}
.demo-sheet-card{width:min(360px,calc(100vw - 32px));padding:var(--s-6) var(--s-5);background:var(--bg-1);border:var(--hairline) solid var(--line-3);border-radius:var(--r);text-align:center}
.demo-sheet-key{width:56px;height:56px;margin:0 auto var(--s-4);border:2px solid var(--fg-1);border-radius:50%;animation:demo-key 1s ease-in-out infinite}
.demo-sheet-card p{margin:0;color:var(--fg-2)}
.demo-sheet-card p.demo-sheet-title{margin:0 0 var(--s-2);font:var(--w-semibold) var(--t-17)/1.3 var(--sans);color:var(--fg-1)}
@keyframes demo-key{50%{transform:scale(.88);opacity:.6}}
@media (prefers-reduced-motion:reduce){.demo-sheet-key{animation:none}}
`;

export const DEMO_SIGN_WORDS = {
  touch: "Sign with your passkey",
  chips_label: "Check words: the console shows the same six",
  gate_label: "Type the first two words shown on your console.",
  gate_error: "These are not this plan's words. Go back to your console.",
  gate_fill: "Demo: type the two words for me",
  compare: "Compare the other four words with your console, then sign",
  plan_label: "Plan",
  sheet_title: "Demo passkey",
  sheet: "In your install, your browser asks for your passkey here.",
  demo_line: "Demo: no real key; the recording continues as if you signed.",
  demo_line_record: "Demo: no real key, so this record changes nothing here.",
  drafting: "The plan is still being drafted (ready at {at}).",
  replaced:
    "The recording has replaced this draft with a newer one. In your install a signature over a replaced draft does nothing.",
  current: "Open the current plan",
  already: "In this recording the plan is already signed. Replay the attack from the banner to sign it yourself.",
  final_heading: "In your install, your passkey signs here",
  final_plan:
    "Your browser asks for your passkey: Touch ID, Windows Hello, a phone or a security key, whichever you enrolled. One signature covers exactly the plan above, and the console checks it against your approvers' keys before a single step runs.",
  final_warrant:
    "Your browser asks for your passkey, and one signature covers exactly this record. The console hands it to the ledger writer, which checks it against the ledger's rules and writes it at the next position; only then does the setting change.",
  back: "Back to the console without signing",
  back_settings: "Back to Settings",
  missing: "This link carries nothing the demo recorded. Open the case and sign from there.",
  to_case: "Back to the case",
  install: "Install Watch free",
} as const;

function shell(title: string, mainId: string, body: string, script: string): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; font-src data:; img-src data:; connect-src 'self'; form-action 'none'; base-uri 'none'"><meta name="referrer" content="strict-origin"><title>${escHtml(title)} · Warden AI signer</title>${FAVICON_LINK}${THEME_COLOR_META}<script src="/${DEMO_DIR}/theme.js"></script><style>${SIGNER_CSS}${DEMO_SIGNER_CSS}${DEMO_FINAL_CSS}${DEMO_BANNER_CSS}</style><script src="/${DEMO_DIR}/manifest.js"></script><script src="/${DEMO_DIR}/runtime.js"></script></head><body>${demoBannerHtml()}<header class="top"><span class="brand">Warden signer</span><span class="demo-mark" title="Demo: nothing is signed">Demo</span>${THEME_TOGGLE_HTML}</header><main id="${mainId}" data-page="${mainId}">${demoPreviewHtml()}${body}</main><script src="/${DEMO_DIR}/${script}"></script></body></html>`;
}

/** /sign/: a plan, a plan control or a decision, as the signer lays it out, ending at the passkey step. */
export function demoSignPage(): string {
  return shell(
    "Sign",
    "signer",
    `<h1>Sign</h1><p class="lede" id="signer-lede" role="status">Reading what you are about to sign.</p>`,
    "sign.js",
  );
}

/** /warrant/: an authority record (a Settings change) in the kernel's words, or a response plan in its own words,
 *  ending at the passkey step. */
export function demoWarrantPage(): string {
  return shell(
    "Sign this record",
    "warrant",
    `<h1 id="warrant-title">Sign this record</h1><p class="lede" id="warrant-lede" role="status">Read this. If it is what you mean, sign with your passkey.</p><section class="decision warrant" id="warrant-said"></section><details class="exact-record" id="warrant-exact"><summary>Show the exact record</summary><pre class="warrant" id="warrant-body"></pre></details><div id="warrant-act"></div>`,
    "warrant.js",
  );
}

const SHARED_JS = (words: typeof DEMO_SIGN_WORDS) => `
  var W = ${JSON.stringify({ ...words, INSTALL: DEMO_INSTALL_URL, DIR: `/${DEMO_DIR}`, WARRANT: DEMO_WARRANT_PATH, KEY: DEMO_STATE_KEY })};
  var M = window.WD_DEMO || {};
  var el = function (tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };
  var link = function (href, text) { var a = el('a', null, text); a.setAttribute('href', href); return a; };
  var key = location.hash.replace(/^#/, '');
  // Another record on this same page is a new hash, not a new page: draw it afresh.
  window.addEventListener('hashchange', function () { location.reload(); });
  var load = function (kind) {
    if (!/^[0-9a-f]{20}$/.test(key)) return Promise.resolve(null);
    return fetch(W.DIR + '/' + kind + '/' + key + '.json', { credentials: 'same-origin' }).then(function (r) { return r.ok ? r.json() : null; });
  };
  var finalStep = function (words, backHref, backText) {
    var box = el('section', 'demo-final');
    box.hidden = true;
    box.setAttribute('aria-live', 'polite');
    box.appendChild(el('h2', null, W.final_heading));
    box.appendChild(el('p', null, words));
    var row = el('p', 'sign-back');
    row.appendChild(link(backHref, backText));
    row.appendChild(document.createTextNode(' \\u00b7 '));
    row.appendChild(link(W.INSTALL, W.install));
    box.appendChild(row);
    return box;
  };
  // The recording's clock as the console shows it, in UTC.
  var clock = function (s) {
    var ms = (M.epoch || 0) + Math.round(s * 1000);
    var d = Math.floor((((ms % 86400000) + 86400000) % 86400000) / 1000);
    var two = function (n) { return (n < 10 ? '0' : '') + n; };
    return two(Math.floor(d / 3600)) + ':' + two(Math.floor(d / 60) % 60) + ':' + two(d % 60);
  };
  // Where a response plan stands in the recording: null when the recording cannot carry it on (no signed run of it).
  var planState = function (d) {
    var rt = window.WD_DEMO_RUNTIME;
    if (!d || !d.back || !d.track || !rt) return null;
    var at = rt.where();
    if (at.track !== 'main') return { k: 'already' };
    if (d.window && at.t < d.window[0]) return { k: 'drafting', ready: d.window[0] };
    if (d.window && d.window[1] !== null && at.t >= d.window[1]) return { k: 'stale', t: at.t };
    return { k: 'ready' };
  };
  // The plan the recording shows at t: the latest drafted by then, opened at its hand-off, where its plan id and six
  // check words stand before the signer asks for the first two.
  var currentPlan = function (t, fallback) {
    var best = null;
    var from = -1;
    Object.keys(M.plans || {}).forEach(function (id) {
      var a = M.plans[id];
      var k = M.warrants ? M.warrants[id] : null;
      if (k && k !== key && a <= t && a > from) { best = id; from = a; }
    });
    return best === null ? fallback : '/defend/plans/' + best + '/sign/';
  };
  var markSigned = function () {
    try {
      var s = JSON.parse(sessionStorage.getItem(W.KEY) || 'null');
      if (s) { s.signed = true; sessionStorage.setItem(W.KEY, JSON.stringify(s)); }
    } catch (e) {}
  };
  // The sign bar sits at the foot of the screen when there is room. A plan reveals its id and six check words
  // once the first two words match. Other records show all six words beside the button.
  // Sign plays the passkey sheet, then opens the case for a signed plan or explains the passkey step.
  var planIdOf = function (d) {
    var r = (d.rows || []).filter(function (x) { return x[0] === 'Plan'; })[0];
    return r ? r[1] : '';
  };
  // The demo fill button and helper line sit below the plan. On phones the sign bar follows them in the page flow.
  var touch = function (fin, words, d, gated, host) {
    var aside = el('div', 'demo-aside');
    var demoLine = el('p');
    aside.appendChild(demoLine);
    host.appendChild(aside);
    var bar = el('div', 'sign-bar');
    bar.setAttribute('data-tour', 'words');
    var list = words ? words.split(' ').filter(function (x) { return x; }) : [];
    var w = el('div', 'sign-bar-words');
    bar.appendChild(w);
    var gate = gated && list.length >= 2;
    if (list.length > 0 && !gate) {
      w.appendChild(el('p', 'sign-bar-label', W.chips_label));
      var chips = el('ol', 'check-words');
      list.forEach(function (x) { chips.appendChild(el('li', null, x)); });
      w.appendChild(chips);
    }
    var pressed = false;
    var canSign = false;
    var ready = function () { return true; };
    var sync = function () {};
    var field = null;
    var input = null;
    var fill = null;
    var typed = function () { return String(input.value || '').trim().toLowerCase().split(/\\s+/).join(' '); };
    var want = list.slice(0, 2).join(' ');
    if (gate) {
      field = el('div', 'sign-gate');
      var label = el('label', null, W.gate_label);
      label.setAttribute('for', 'sign-gate-input');
      input = el('input');
      input.id = 'sign-gate-input';
      input.type = 'text';
      input.value = '';
      input.setAttribute('autocomplete', 'off');
      input.setAttribute('autocapitalize', 'none');
      input.setAttribute('autocorrect', 'off');
      input.setAttribute('spellcheck', 'false');
      input.setAttribute('aria-describedby', 'sign-gate-error');
      input.setAttribute('aria-invalid', 'false');
      var error = el('p', 'flash error sign-gate-error', W.gate_error);
      error.id = 'sign-gate-error';
      error.setAttribute('role', 'alert');
      error.hidden = true;
      fill = el('button', 'demo-type', W.gate_fill);
      fill.type = 'button';
      fill.setAttribute('data-demo-type', '');
      field.appendChild(label);
      field.appendChild(input);
      field.appendChild(error);
      bar.appendChild(field);
      aside.insertBefore(fill, demoLine);
      ready = function () { return typed() === want; };
      var shown = false;
      var reveal = function (on) {
        if (on === shown) return;
        shown = on;
        w.textContent = '';
        if (!on) return;
        w.appendChild(el('p', 'sign-bar-label', W.compare));
        var pid = planIdOf(d);
        if (pid) {
          var id = el('p', 'plan-id');
          id.appendChild(el('span', 'plan-id-label', W.plan_label));
          id.appendChild(el('span', 'plan-id-value', pid));
          w.appendChild(id);
        }
        var six = el('ol', 'check-words');
        list.forEach(function (x) { six.appendChild(el('li', null, x)); });
        w.appendChild(six);
      };
      var judge = function () {
        var wrong = typed() !== '' && want.indexOf(typed()) !== 0;
        error.hidden = !wrong;
        input.setAttribute('aria-invalid', wrong ? 'true' : 'false');
        reveal(ready());
        sync();
      };
      ['input', 'change', 'keyup'].forEach(function (t) { input.addEventListener(t, judge); });
      fill.addEventListener('click', function () {
        if (pressed) return;
        input.value = want;
        judge();
      });
    }
    var b = el('button', 'primary', W.touch);
    b.type = 'button';
    b.setAttribute('data-demo-sign', '');
    bar.appendChild(b);
    var note = el('div', 'sign-note');
    note.setAttribute('role', 'status');
    bar.appendChild(note);
    var sheet = el('div', 'demo-sheet');
    sheet.hidden = true;
    sheet.setAttribute('data-demo-sheet', '');
    sheet.setAttribute('role', 'dialog');
    sheet.setAttribute('aria-modal', 'true');
    sheet.setAttribute('aria-label', W.sheet_title);
    var card = el('div', 'demo-sheet-card');
    card.appendChild(el('div', 'demo-sheet-key'));
    card.appendChild(el('p', 'demo-sheet-title', W.sheet_title));
    card.appendChild(el('p', null, W.sheet));
    sheet.appendChild(card);
    // On the page itself, above the sticky bar and the tour, so nothing prints over the passkey moment.
    document.body.appendChild(sheet);
    sync = function () {
      b.disabled = pressed || !canSign || !ready();
      if (fill !== null) fill.disabled = pressed;
    };
    if (gate) {
      input.addEventListener('keydown', function (e) { if (e && e.key === 'Enter' && ready()) b.click(); });
    }
    var drawn = '';
    var draw = function () {
      if (pressed) return;
      var s = planState(d);
      var k = s === null ? 'record' : s.k;
      var href = k === 'stale' ? currentPlan(s.t, d.back) : '';
      if (k + href === drawn) return;
      drawn = k + href;
      note.textContent = '';
      canSign = k === 'ready' || k === 'record';
      sync();
      demoLine.textContent = k === 'record' ? W.demo_line_record : W.demo_line;
      // Only what stops a signature stands in the bar.
      if (k === 'drafting') note.appendChild(el('p', null, W.drafting.replace('{at}', clock(s.ready))));
      else if (k === 'already') note.appendChild(el('p', null, W.already));
      else if (k === 'stale') {
        note.appendChild(el('p', null, W.replaced));
        var open = link(href, W.current);
        open.className = 'button primary';
        note.appendChild(open);
      }
    };
    draw();
    setInterval(draw, 1000);
    b.addEventListener('click', function () {
      drawn = '';
      draw();
      if (pressed || b.disabled) return;
      pressed = true;
      sync();
      sheet.hidden = false;
      setTimeout(function () {
        var s = planState(d);
        if (s !== null && s.k === 'ready' && window.WD_DEMO_RUNTIME.sign(d.track)) {
          markSigned();
          location.href = d.back.replace(/#.*$/, '');
          return;
        }
        sheet.hidden = true;
        if (s !== null) { pressed = false; drawn = ''; draw(); return; }
        fin.hidden = false;
        fin.scrollIntoView({ block: 'nearest' });
      }, 1000);
    });
    return bar;
  };
`;

export function demoSignJs(): string {
  return `(function () {
  'use strict';${SHARED_JS(DEMO_SIGN_WORDS)}
  var root = document.getElementById('signer');
  var lede = document.getElementById('signer-lede');
  load('sign').then(function (d) {
    if (!d) { lede.textContent = W.missing; lede.className = 'lede flash error'; return; }
    document.title = d.title + ' \\u00b7 Warden AI signer';
    root.querySelector('h1').textContent = d.heading;
    lede.textContent = d.lede;
    var seals = el('section', 'seals');
    var box = el('div', 'seal');
    box.appendChild(el('p', 'seal-label', 'Check words: the console showed the same six'));
    box.appendChild(el('p', 'seal-words', d.seal));
    var grid = el('div', 'sigil');
    d.sigil.forEach(function (row) {
      for (var i = 0; i < row.length; i++) grid.appendChild(el('span', row.charAt(i) === 'E' ? 'cell seal' : 'cell paper'));
    });
    box.appendChild(grid);
    seals.appendChild(box);
    root.appendChild(seals);
    var s = el('section', 'decision warrant');
    s.appendChild(el('h2', null, d.sentence));
    if (d.class_words) s.appendChild(el('p', 'class-words', d.class_words));
    var dl = el('dl');
    d.rows.forEach(function (r) { dl.appendChild(el('dt', null, r[0])); dl.appendChild(el('dd', null, r[1])); });
    s.appendChild(dl);
    if (d.steps.length > 0) {
      var ol = el('ol', 'sign-steps');
      d.steps.forEach(function (st) {
        var li = el('li');
        li.appendChild(el('span', 'n', String(st.n)));
        var b = el('div');
        b.appendChild(el('p', null, st.line));
        st.notes.forEach(function (n) { b.appendChild(el('p', 'note', n)); });
        li.appendChild(b);
        ol.appendChild(li);
      });
      s.appendChild(ol);
    }
    if (d.tail.length > 0) {
      var tail = el('div', 'sign-tail');
      d.tail.forEach(function (t) { tail.appendChild(el('p', null, t)); });
      s.appendChild(tail);
    }
    var fin = finalStep(W.final_plan, d.back, W.back);
    var back = el('p', 'sign-back');
    back.appendChild(link(d.back, W.back));
    s.appendChild(back);
    root.appendChild(s);
    root.appendChild(fin);
    root.appendChild(touch(fin, d.seal, d, false, root));
  }, function () { lede.textContent = W.missing; });
})();
`;
}

/** Resolves a response-plan step target's reference and kind for both the demo warrant signer and exported reconciliation. */
export function resolveTargetRef(target: unknown): { readonly ref: string; readonly kind: string } {
  if (typeof target !== "object" || target === null) return { ref: "", kind: "unknown" };
  const t = target as Record<string, unknown>;
  const kind =
    typeof t.type === "string" && t.type.length > 0
      ? t.type
      : typeof t.kind === "string" && t.kind.length > 0
        ? t.kind
        : "resource";
  const base =
    (typeof t.arn === "string" && t.arn.length > 0 && t.arn) ||
    (typeof t.instance_id === "string" && t.instance_id.length > 0 && t.instance_id) ||
    (typeof t.bucket === "string" && t.bucket.length > 0 && t.bucket) ||
    (typeof t.cluster_arn === "string" && t.cluster_arn.length > 0 && t.cluster_arn) ||
    "";
  const keyId = typeof t.key_id === "string" && t.key_id.length > 0 ? t.key_id : "";
  const ref = base ? (keyId ? `${base} (key ${keyId})` : base) : keyId;
  return { ref, kind };
}

/** The /warrant/ page's script, served from /_demo/warrant.js. A response plan is drawn as the signer draws it: one
 *  heading, a block per step, the exact record behind one disclosure, and the check words beside the button. */
export function demoWarrantJs(): string {
  return `(function () {
  'use strict';${SHARED_JS(DEMO_SIGN_WORDS)}
  var PLAN = ${JSON.stringify(PLAN_DATA)};
  var own = function (o, k) { return Object.prototype.hasOwnProperty.call(o, k); };
  var utcMs = function (v) { var t = Date.parse(v); return isNaN(t) ? null : t; };
  var accountOfTarget = function (t) { return t.cloud === 'aws' ? String(t.account) : (String(t.cluster_arn).split(':')[4] || ''); };
  ${resolveTargetRef.toString()}
${PLAN_WORDS_JS}
  var lede = document.getElementById('warrant-lede');
  var said = document.getElementById('warrant-said');
  var exact = document.getElementById('warrant-exact');
  // A response plan's warrant carries the plan's canonical bytes as its exact record; anything else is drawn as words.
  var planOf = function (d) {
    try { var b = JSON.parse(d.exact); return b && b.kind === PLAN.kind && Array.isArray(b.steps) ? b : null; } catch (e) { return null; }
  };
  // The plan as blocks, each account named as the plan page names it (the console's aliases, never signed).
  var write = function (parent, text) { parent.textContent = text; return parent; };
  var blocks = function (b, aliases) {
    var v = planBlocksOf(b, aliases);
    var held = b.steps.filter(function (s) { return s.tranche === 'held'; }).length;
    var head = el('section', 'defend-act defend-plan');
    if (!b.drill) head.appendChild(decisionCard(v.decision, write));
    head.appendChild(el('p', 'line needs', held > 0
      ? 'The waiting steps need another approver’s signature, or your confirmation by mail and a waiting period. You can cancel them until they run.'
      : 'One signature covers the whole plan.'));
    if (b.drill) head.appendChild(el('p', 'line counts', v.counts));
    if (b.created || b.expires_at) {
      head.appendChild(el('p', 'line times', 'Signed plan window (UTC): drafted ' + String(b.created || '') + ', expires ' + String(b.expires_at || '') + '.'));
    }
    // A name beside an account is the console's own word for it; the ids are what the signature names.
    if (v.named.length > 0) {
      head.appendChild(el('p', 'line aliases', 'Names from your console, not signed: ' + v.named.map(function (n) { return n.name + ' (' + n.id + ')'; }).join(', ') + '. The 12-digit ids are what you sign.'));
    }
    var sec = el('section', 'plan-blocks');
    sec.setAttribute('data-tour', 'plan');
    var ol = el('ol', 'sign-steps');
    v.steps.forEach(function (x) {
      var li = el('li', x.held ? 'held' : null);
      li.appendChild(el('span', 'n', String(x.n)));
      var body = el('div', 'block');
      var h = el('p', 'step-head');
      h.appendChild(el('b', 'verb', x.verb));
      if (x.secure) h.appendChild(el('span', 'tag', 'closes the way in'));
      if (x.held) h.appendChild(el('span', 'tag', 'waits for one more check'));
      if (x.critical) h.appendChild(el('span', 'tag tag-critical', 'critical'));
      body.appendChild(h);
      body.appendChild(el('p', 'step-target', x.target));
      var rawStep = b.steps[x.n - 1];
      if (rawStep && rawStep.target) {
        var resolved = resolveTargetRef(rawStep.target);
        if (resolved.ref) {
          body.appendChild(el('p', 'note target-ref', 'Target reference (' + resolved.kind + '): ' + resolved.ref));
        }
      }
      stepCost(body, x, write);
      x.notes.forEach(function (n) { body.appendChild(el('p', 'note', n)); });
      body.appendChild(stepHow(x));
      li.appendChild(body);
      ol.appendChild(li);
    });
    sec.appendChild(ol);
    if (v.follow !== null) sec.appendChild(el('p', 'line follow', v.follow + (v.follow_from === null ? '' : ' ' + v.follow_from)));
    if (v.tasks.length > 0) {
      var tail = el('div', 'sign-tail');
      tail.appendChild(el('p', 'tasks-head', 'You do these yourself'));
      var ul = el('ul');
      v.tasks.forEach(function (t) { ul.appendChild(el('li', null, t)); });
      tail.appendChild(ul);
      sec.appendChild(tail);
    }
    return [head, sec];
  };
  // A link with nothing recorded behind it: say so once, with the way back to the case, and draw no empty record.
  var missing = function () {
    lede.textContent = W.missing;
    said.hidden = true;
    exact.hidden = true;
    var back = link((M.tour && M.tour.case) || '/', W.to_case);
    back.className = 'button primary';
    var row = el('p', 'sign-back');
    row.appendChild(back);
    document.getElementById('warrant-act').appendChild(row);
  };
  load('warrant').then(function (d) {
    if (!d) { missing(); return; }
    document.getElementById('warrant-body').textContent = d.exact;
    lede.textContent = 'You are signing as ' + d.who + '. Read this. If it is what you mean, sign with your passkey.';
    var b = planOf(d);
    var act = document.getElementById('warrant-act');
    if (b) {
      document.getElementById('warrant-title').textContent = 'Sign the response';
      said.className = 'plan-said';
      blocks(b, d.aliases || null).forEach(function (n) { said.appendChild(n); });
      // The exact record: the words signed, line for line, and its two facts, above the canonical bytes.
      var words = el('section', 'decision plan-words');
      d.lines.forEach(function (l) {
        var cls = /^\\([0-9]{1,2}\\) /.test(l) ? 'plan-line sub' : (/:$/.test(l) ? 'plan-line tranche' : 'plan-line');
        words.appendChild(el('p', cls, l));
      });
      var dl0 = el('dl');
      d.rows.forEach(function (r) { dl0.appendChild(el('dt', null, r[0])); dl0.appendChild(el('dd', null, r[1])); });
      words.appendChild(dl0);
      exact.insertBefore(words, document.getElementById('warrant-body'));
    } else {
      said.appendChild(el('h2', null, d.sentence));
      d.lines.forEach(function (l) { said.appendChild(el('p', 'line', l)); });
      var dl = el('dl');
      d.rows.forEach(function (r) { dl.appendChild(el('dt', null, r[0])); dl.appendChild(el('dd', null, r[1])); });
      said.appendChild(dl);
    }
    // A response plan (its one sign path is a warrant) goes back to its case and can carry the recording on.
    var fin = d.back ? finalStep(W.final_plan, d.back, W.back) : finalStep(W.final_warrant, '/settings', W.back_settings);
    act.appendChild(fin);
    // The bar is a child of the page itself, so it stays stuck to the foot of the screen the whole way down.
    document.getElementById('warrant').appendChild(touch(fin, d.check, d, b !== null, act));
  }, missing);
})();
`;
}

import { DEMO_CHAT_KINDS, DEMO_CHAT_QUESTIONS } from "../__fixtures__/demo-chat.js";
import { CASE_OPEN_S, FIRST_CALL_S } from "../__fixtures__/scenarios.js";
import { DEMO_BANNER_WORDS } from "./banner.js";
import { DEMO_DIR, DEMO_INSTALL_URL, DEMO_TOUR_PATH, DEMO_WALK_PREFIX } from "./site.js";
import { DEMO_TOUR_KEY, TOUR_STOPS, TOUR_WORDS } from "./tour.js";

// the static demo's client runtime, loaded before the console's own script on every page. The console's client code is
// unchanged: it polls /live.json, fetches its parts, posts its chat questions, exactly as it does in an install.

/** The session key the demo clock and track live under. */
export const DEMO_STATE_KEY = "wd-demo-v1";

export const DEMO_DIALOG_WORDS = {
  heading: "This is the demo",
  lead: "Nothing here is sent anywhere: the demo runs on a recording, in your browser.",
  form: "In your install this form drafts a record, and an approver signs it with a passkey before anything changes.",
  filter:
    "The demo holds the views it recorded, and this one is not among them. In your install every filter and search runs on your own data.",
  walk: "An example change, walked to the signature: turning the agents off",
  install: "Install Watch free",
  close: "Close",
} as const;

/** What the runtime itself says: the replay's countdown, the chat's fallback and nearest answer. */
export const DEMO_RUNTIME_WORDS = {
  /** The replay's countdown to the first call, each second. */
  starts_in: "Attack starts in {n} s",
  /** Said from the first call until the case opens. */
  started: "The attack has started. The case opens as soon as the calls add up.",
  /** The answer to a question the recording has no answer for: the questions it has, as buttons. */
  fallback: "The demo has answers recorded for these questions:",
  fallback_note:
    "Demo answer unavailable for this question. The recording has no usable reply. Try again with a listed question.",
  install_more: "Watch an agent install it, as recorded",
  /** Under an answer given for the recorded question nearest the one typed. */
  nearest: "Recorded answer to the nearest question the demo has:",
} as const;

/** Replay starts this long before the first call. */
export const DEMO_REPLAY_LEAD_S = 3;

/**
 * A question in none of the recorded kinds' words, or in a kind this recording has no answer for, mapped by its
 * words to the nearest recorded question, in order of preference: what the attacker can reach or took is the data
 * question where the recording has one, else what is happening (which names the reach).
 */
export const DEMO_CHAT_NEAREST: readonly (readonly [RegExp, readonly string[]])[] = [
  [/\b(data|safe|safety|reach|reachable|exposed|access)\b/, ["data", "explain"]],
  [/\b(stolen|steal|stole|taken|took|exfiltrat\w*|copied)\b/, ["data", "explain"]],
  // A question about the attack the recording has no answer for ("which keys did they use?") gets what is happening,
  // marked as the nearest recorded answer, never passed off as an answer to the question asked.
  [/\b(attack\w*|case|breach\w*|incident|intru\w*|hack\w*|leak\w*)\b/, ["explain"]],
];

/**
 * The deep links a page takes (`?t=`): `plan-ready` (the first plan drafted, or a plan page's own plan), `contained`
 * (the first plan signed and its case contained) or a number of seconds after the first call.
 */
export const DEMO_SEEK_PARAM = "t";

const KINDS = DEMO_CHAT_KINDS.map(([kind, words]) => [kind, words.source]);
const NEAREST = DEMO_CHAT_NEAREST.map(([words, kinds]) => [words.source, kinds]);

/** The runtime itself, as the export writes it to /_demo/runtime.js. */
export function demoRuntimeJs(walkKey: string): string {
  const consts = JSON.stringify({
    KEY: DEMO_STATE_KEY,
    DIR: `/${DEMO_DIR}`,
    KINDS,
    NEAREST,
    FIRST: FIRST_CALL_S,
    CASE_OPEN: CASE_OPEN_S,
    LEAD: DEMO_REPLAY_LEAD_S,
    SEEK: DEMO_SEEK_PARAM,
    ASK: DEMO_CHAT_QUESTIONS,
    WORDS: DEMO_DIALOG_WORDS,
    SAY: DEMO_RUNTIME_WORDS,
    REPLAY: DEMO_BANNER_WORDS.replay,
    REPLAY_TITLE: DEMO_BANNER_WORDS.replay_title,
    INSTALL: DEMO_INSTALL_URL,
    TOUR: DEMO_TOUR_PATH,
    TOUR_KEY: DEMO_TOUR_KEY,
    TOUR_DOCK: TOUR_WORDS.dock,
    TOUR_N: TOUR_STOPS.length,
    WALK: `${DEMO_WALK_PREFIX}${walkKey}/`,
    WALK_KEY: walkKey,
  });
  return `(function () {
  'use strict';
  var C = ${consts};
  var M = window.WD_DEMO;
  if (!M || !M.tracks || !M.tracks.main) return;
  var realFetch = window.fetch ? window.fetch.bind(window) : null;
  var RealDate = Date;
  var realNow = function () { return RealDate.now(); };
  var doc = document;
  var MAIN = M.tracks.main;
  // The main track starts before the first call (MAIN.from, in the recording's seconds); a first visit enters it a few
  // seconds before the plan is ready (M.entry_s), and a plan's own page opened cold enters where that plan appears.
  var FROM = typeof MAIN.from === 'number' ? MAIN.from : 0;
  var pageUrl = doc.documentElement.getAttribute('data-demo-url') || location.pathname;
  var pageSearch = pageUrl.indexOf('?') < 0 ? '' : pageUrl.slice(pageUrl.indexOf('?'));
  var planPage = /^\\/(defend\\/)?plans\\/([0-9A-HJKMNP-TV-Z]{26})\\/?$/.exec(pageUrl.replace(/\\?.*$/, ''));
  // When this page's own plan is drafted; null off a plan page or for a plan the recording does not know.
  var planOwn = planPage && M.plans && typeof M.plans[planPage[2]] === 'number' ? M.plans[planPage[2]] : null;
  var firstPlan = function () {
    var at = null;
    if (M.plans) Object.keys(M.plans).forEach(function (id) { if (at === null || M.plans[id] < at) at = M.plans[id]; });
    return at;
  };
  var entryFor = function () {
    if (planOwn !== null) return planOwn;
    return typeof M.entry_s === 'number' ? M.entry_s : FROM;
  };
  var clampMain = function (t) { return Math.max(FROM, Math.min(MAIN.end, t)); };
  var mainAt = function (t) { return { v: M.v, start: realNow() - (clampMain(t) - FROM) * 1000, track: 'main' }; };

  // ---- the demo clock ------------------------------------------------------------------------------------------
  var memory = null;
  var read = function () {
    try { var s = JSON.parse(sessionStorage.getItem(C.KEY) || 'null'); if (s && typeof s.start === 'number') return s; } catch (e) {}
    return memory;
  };
  var write = function (s) { memory = s; try { sessionStorage.setItem(C.KEY, JSON.stringify(s)); } catch (e) {} };
  // A deep link's moment: plan-ready, contained, or seconds after the first call. Anything else is not a seek.
  var seekTo = function (spec) {
    if (spec === 'contained') {
      var first = null;
      if (M.plans) Object.keys(M.plans).forEach(function (id) { if (first === null || M.plans[id] < M.plans[first]) first = id; });
      var name = first !== null && M.tracks['p:' + first] ? 'p:' + first : null;
      if (name === null) Object.keys(M.tracks).forEach(function (k) { if (name === null && typeof M.tracks[k].result_s === 'number') name = k; });
      var tr = name === null ? null : M.tracks[name];
      if (tr) {
        var t = typeof tr.result_s === 'number' ? tr.result_s : tr.from;
        return { v: M.v, start: realNow() - (tr.from - FROM) * 1000, track: name, at: realNow() - (t - tr.from) * 1000 };
      }
      spec = 'plan-ready';
    }
    if (spec === 'plan-ready') {
      var ready = planOwn !== null ? planOwn : firstPlan();
      return mainAt(ready !== null ? ready : entryFor());
    }
    if (/^-?[0-9]+(?:\\.[0-9]+)?$/.test(spec)) return mainAt(C.FIRST + Number(spec));
    return null;
  };
  var state = read();
  var seek = null;
  try { seek = new URLSearchParams(location.search || '').get(C.SEEK); } catch (e) {}
  var sought = seek === null ? null : seekTo(seek);
  if (sought !== null) {
    state = sought;
    write(state);
    // The link has done its work: a reload or a later page keeps the visitor's own clock.
    try {
      var rest = new URLSearchParams(location.search || '');
      rest.delete(C.SEEK);
      var left = rest.toString();
      history.replaceState(history.state, '', location.pathname + (left ? '?' + left : '') + location.hash);
    } catch (e) {}
  } else if (!state || state.v !== M.v) {
    state = mainAt(entryFor());
    write(state);
  } else if (planOwn !== null && state.track === 'main' && FROM + (realNow() - state.start) / 1000 < planOwn) {
    // A plan's page never opens before its plan is drafted: the clock moves on to that moment.
    state = mainAt(planOwn);
    write(state);
  }

  var where = function () {
    var now = realNow();
    var tr = state.track !== 'main' ? M.tracks[state.track] : null;
    if (tr) return { name: state.track, track: tr, t: Math.min(tr.end, tr.from + Math.max(0, now - state.at) / 1000) };
    return { name: 'main', track: MAIN, t: Math.min(MAIN.end, FROM + Math.max(0, now - state.start) / 1000) };
  };
  // The page's clock is the recording's: the moment the attack was recorded at, moved on by the demo clock (and on
  // past the recording's end), so "for 2 min" and "4 s ago" read as they did live.
  var demoNow = function () {
    var now = realNow();
    var tr = state.track !== 'main' ? M.tracks[state.track] : null;
    var t = tr ? tr.from + Math.max(0, now - state.at) / 1000 : FROM + Math.max(0, now - state.start) / 1000;
    return M.epoch + Math.round(t * 1000);
  };
  var DemoDate = function () {
    var a = arguments;
    if (!(this instanceof DemoDate)) return new RealDate(demoNow()).toString();
    if (a.length === 0) return new RealDate(demoNow());
    if (a.length === 1) return new RealDate(a[0]);
    return new RealDate(a[0], a[1], a.length > 2 ? a[2] : 1, a[3] || 0, a[4] || 0, a[5] || 0, a[6] || 0);
  };
  DemoDate.prototype = RealDate.prototype;
  DemoDate.now = demoNow;
  DemoDate.parse = RealDate.parse;
  DemoDate.UTC = RealDate.UTC;
  window.Date = DemoDate;
  var two = function (n) { return n < 10 ? '0' + n : String(n); };
  var clockOf = function (ms) { var d = new RealDate(ms); return two(d.getUTCHours()) + ':' + two(d.getUTCMinutes()) + ':' + two(d.getUTCSeconds()); };

  var frameAt = function (w) {
    var keys = w.track.keys;
    var i = 0;
    for (var j = 0; j < keys.length; j++) if (keys[j] <= w.t) i = j;
    return w.track.frames[i];
  };

  // ---- a page that draws counts is the current frame's (the export recorded it at every frame) --------------------
  var pageKey = doc.documentElement.getAttribute('data-demo-page');
  var baked = doc.documentElement.getAttribute('data-demo-body');
  var pageRec = null;
  if (pageKey && M.live[pageKey] !== undefined) {
    pageRec = frameAt(where())[M.live[pageKey]] || null;
    if (pageRec && pageRec[1] !== baked) doc.documentElement.classList.add('demo-swap');
    else pageRec = null;
  }

  // ---- recorded bodies -----------------------------------------------------------------------------------------
  var bodies = {};
  var body = function (id) {
    // Each body is gzipped on disk; a host that already sent it decoded hands over the text itself.
    if (!bodies[id]) bodies[id] = realFetch(C.DIR + '/b/' + id + '.gz', { credentials: 'same-origin' }).then(function (r) {
      if (!r.ok) throw new Error('missing');
      return r.arrayBuffer();
    }).then(function (buf) {
      var b = new Uint8Array(buf);
      if (b.length > 1 && b[0] === 0x1f && b[1] === 0x8b && typeof DecompressionStream === 'function') {
        return new Response(new Blob([b]).stream().pipeThrough(new DecompressionStream('gzip'))).text();
      }
      return new TextDecoder().decode(b);
    });
    return bodies[id];
  };
  var typeOf = function (path) { return /\\.json$|^\\/api\\//.test(path) ? 'application/json' : 'text/html; charset=utf-8'; };
  var answer = function (rec, path, headers, edit) {
    if (!rec) return Promise.resolve(new Response('', { status: 404, headers: { 'content-type': 'text/plain' } }));
    var status = rec[0], id = rec[1], etag = rec[2];
    var asked = headers && (headers['if-none-match'] || headers['If-None-Match']);
    if (etag && asked === etag) return Promise.resolve(new Response(null, { status: 304, headers: { etag: etag } }));
    return body(id).then(function (text) {
      var out = edit ? edit(text) : text;
      // A page that is leaving is never answered.
      if (out === null) return new Promise(function () {});
      var h = { 'content-type': typeOf(path), 'cache-control': 'no-store' };
      if (etag) h.etag = etag;
      return new Response(out, { status: status, headers: h });
    });
  };
  // The page whose plan a frame no longer holds: the case's current plan, the same page of it. Null when the plan
  // stands, was signed, or has no recorded successor.
  var successor = function (j) {
    if (!planPage || !j || !j.plans || !j.cases) return null;
    var id = planPage[2];
    for (var i = 0; i < j.plans.length; i++) if (j.plans[i].plan_id === id) return null;
    var section = doc.querySelector ? doc.querySelector('[data-plan-id="' + id + '"]') : null;
    if (!section || section.getAttribute('data-plan-state') !== 'drafted') return null;
    var caseId = section.getAttribute('data-case-id');
    var next = null;
    for (var k = 0; k < j.cases.length; k++) {
      if (j.cases[k].case_id !== caseId || !j.cases[k].response) continue;
      next = section.getAttribute('data-stage') === 'secure' ? j.cases[k].response.secure_plan_id : j.cases[k].response.plan_id;
    }
    if (!next || next === id || !M.plans || typeof M.plans[next] !== 'number') return null;
    return '/' + (planPage[1] || '') + 'plans/' + next + '/';
  };
  // The live record as this page reads it: stamped with the demo clock, so every clock on the page is the banner's, and
  // on a plan's page whose plan was replaced, the move to the current plan before any word says it was.
  var liveEdit = function (text) {
    var j;
    try { j = JSON.parse(text); } catch (e) { return text; }
    var next = successor(j);
    if (next !== null) {
      doc.documentElement.classList.add('demo-swap');
      location.replace(next);
      return null;
    }
    if (j && typeof j.at === 'string') j.at = new RealDate(demoNow()).toISOString();
    return JSON.stringify(j);
  };

  // ---- chat ------------------------------------------------------------------------------------------------------
  var kindOf = function (q) {
    var s = q.toLowerCase();
    for (var i = 0; i < C.KINDS.length; i++) if (new RegExp(C.KINDS[i][1]).test(s)) return C.KINDS[i][0];
    // A question that asks what is happening is answered as such; one that only names the attack takes the nearest
    // recorded answer (DEMO_CHAT_NEAREST); anything else gets the list of the questions the recording has answers for.
    return /(happen|explain|going on|summar)/.test(s) ? 'explain' : null;
  };
  // A question none of the kinds take, by its words: the recorded kinds to try, nearest first; null when none fits.
  var nearOf = function (q) {
    var s = q.toLowerCase();
    for (var i = 0; i < C.NEAREST.length; i++) if (new RegExp(C.NEAREST[i][0]).test(s)) return C.NEAREST[i][1];
    return null;
  };
  var esc = function (s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  };
  var turns = 0;
  // Each answer is stamped with the moment it was asked, on the recording's clock, and has an id of its own.
  var stamp = function (html) {
    var at = new RealDate(demoNow());
    turns++;
    return String(html)
      .replace(/(<time datetime=")[^"]*(">)[^<]*(<\\/time>)/, function (m, a, b, c) { return a + at.toISOString() + b + clockOf(at.getTime()) + ' UTC' + c; })
      .replace(/(<article class="chat-turn[^"]*" id=")([^"]*)(")/, function (m, a, b, c) { return a + b + '-' + turns + c; });
  };
  var fallback = function (q) {
    var asks = Object.keys(C.ASK).map(function (k) { return '<li><button type="button" class="chip" data-demo-ask>' + esc(C.ASK[k]) + '</button></li>'; }).join('');
    return stamp('<article class="chat-turn chat-explain fresh" id="chat-demo"><p class="chat-q"><span class="label">You</span><span class="chat-q-text">' + esc(q) + '</span><time datetime="">.</time></p><div class="chat-a"><span class="label">Warden</span><div class="chat-words"><p>' + esc(C.SAY.fallback) + '</p><ul class="chat-demo-asks">' + asks + '</ul></div></div><p class="chat-demo-note">' + esc(C.SAY.fallback_note) + '</p></article>');
  };
  // When the recording drafts its first plan, on the track the visitor is on; null once it has (or on a signed track).
  var firstPlanAt = function (w) {
    if (w.name !== 'main' || !M.plans) return null;
    var at = null;
    Object.keys(M.plans).forEach(function (id) { if (at === null || M.plans[id] < at) at = M.plans[id]; });
    return at !== null && at > w.t ? at : null;
  };
  var chat = function (form) {
    var q = (form.get('q') || '').trim();
    var json = function (status, v) { return new Response(JSON.stringify(v), { status: status, headers: { 'content-type': 'application/json' } }); };
    if (q === '') return Promise.resolve(json(400, { ok: false, words: 'Type a question first.', next: form.get('intent') || '' }));
    var typed = kindOf(q);
    // A typed kind the recording has no answer for falls through to the nearest recorded kinds for its words.
    var near = (nearOf(q) || []).filter(function (k) { return k !== typed; });
    var kinds = typed !== null ? [typed].concat(near) : near.length ? near : null;
    if (kinds === null) return Promise.resolve(json(200, { ok: true, html: fallback(q), next: form.get('intent') || '', intent: 'explain' }));
    var w = where();
    var table = (M.chat && M.chat[w.name]) || M.chat.main;
    var keys = table.keys;
    var i = 0;
    for (var j = 0; j < keys.length; j++) if (keys[j] <= w.t) i = j;
    var at = table.frames[i];
    var ctx = form.get('case') || '';
    var id = null;
    var kind = null;
    for (var n = 0; n < kinds.length && !id; n++) {
      kind = kinds[n];
      id = (at[ctx] || {})[kind] || (at[''] || {})[kind];
    }
    if (!id) return Promise.resolve(json(200, { ok: true, html: fallback(q), next: form.get('intent') || '', intent: 'explain' }));
    return body(id).then(function (t) {
      var j = JSON.parse(t);
      j.html = stamp(String(j.html).replace(/(<span class="chat-q-text">)[\\s\\S]*?(<\\/span>)/, function (m, a, b) { return a + esc(q) + b; }));
      // An answer to a question nearest the one typed says which question it answers.
      if (kind !== typed && C.ASK[kind]) {
        var said = '<p class="chat-demo-note">' + esc(C.SAY.nearest + ' \u201c' + C.ASK[kind] + '\u201d') + '</p>';
        j.html = /<\\/article>\\s*$/.test(j.html) ? j.html.replace(/<\\/article>\\s*$/, said + '</article>') : j.html + said;
      }
      // The recorded install exists only on the published demo; where it is linked, the install answer links it too.
      var rec = kind === 'install' ? doc.querySelector('a[href="/agent-install/"]') : null;
      if (rec) j.html = j.html.replace(/(<\\/div>)(<details|<\\/div><p class="chat-demo-note")/, function (m, a, b) { return '<p><a href="/agent-install/">' + esc(C.SAY.install_more) + '</a></p>' + a + b; });
      // A plan not drafted yet is counted down to the moment the recording drafts it, not to a promise.
      var due = firstPlanAt(w);
      if (due !== null) {
        var left = Math.max(0, Math.ceil(due - w.t));
        j.html = String(j.html).replace(/data-plan-eta="[0-9]+"/, 'data-plan-eta="' + left + '"').replace(/(data-eta-words="([^"]*)"[^>]*>)[^<]*/, function (m, a, tpl) { return a + tpl.replace('{n}', String(left)); });
      }
      j.next = form.get('intent') || j.next;
      return json(200, j);
    });
  };
  // A recorded question offered as a button: asked as if typed.
  doc.addEventListener('click', function (e) {
    var b = e.target && e.target.closest ? e.target.closest('[data-demo-ask]') : null;
    if (!b) return;
    var form = b.closest('section') ? b.closest('section').querySelector('form.chat-form') : doc.querySelector('form.chat-form');
    if (!form || !form.elements || !form.elements.q) return;
    form.elements.q.value = b.textContent;
    if (form.requestSubmit) form.requestSubmit(); else form.dispatchEvent(new Event('submit', { cancelable: true }));
  });

  // ---- fetch -------------------------------------------------------------------------------------------------------
  var plainHeaders = function (h) {
    var out = {};
    if (!h) return out;
    if (typeof h.forEach === 'function' && !Array.isArray(h)) { h.forEach(function (v, k) { out[k.toLowerCase()] = v; }); return out; }
    for (var k in h) if (Object.prototype.hasOwnProperty.call(h, k)) out[k.toLowerCase()] = h[k];
    return out;
  };
  window.fetch = function (input, init) {
    var raw = typeof input === 'string' ? input : (input && input.url) || '';
    var u;
    try { u = new URL(raw, location.href); } catch (e) { return realFetch(input, init); }
    if (u.origin !== location.origin || u.pathname.indexOf(C.DIR + '/') === 0) return realFetch(input, init);
    var method = ((init && init.method) || 'GET').toUpperCase();
    var headers = plainHeaders(init && init.headers);
    if (method === 'POST' && u.pathname === '/chat') return chat(new URLSearchParams(String((init && init.body) || '')));
    if (method !== 'GET') return Promise.resolve(new Response('', { status: 405 }));
    var key = u.pathname + u.search;
    if (u.pathname === '/findings/rows' && location.search === '' && pageSearch !== '') {
      key = u.pathname + pageSearch + (u.search ? '&' + u.search.slice(1) : '');
    }
    var w = where();
    var index = M.live[key];
    if (index !== undefined) return answer(frameAt(w)[index], u.pathname, headers, u.pathname === '/live.json' ? liveEdit : null);
    if (M.fixed[key]) return answer(M.fixed[key], u.pathname, headers);
    return answer(null, u.pathname, headers);
  };

  // ---- the dialog for forms the demo does not carry out ------------------------------------------------------------
  // One dialog, made once and shown again on every later action, so the page never collects copies of it. A read-only
  // filter or search says only that the demo did not record it; a form that drafts a record says what signing it
  // would take.
  var dialog = function (reading) {
    var d = doc.querySelector('dialog.demo-dialog');
    if (!d) {
      d = doc.createElement('dialog');
      d.className = 'demo-dialog';
      var h = doc.createElement('h2'); h.textContent = C.WORDS.heading; d.appendChild(h);
      var p1 = doc.createElement('p'); p1.textContent = C.WORDS.lead; d.appendChild(p1);
      var p2 = doc.createElement('p'); p2.className = 'demo-dialog-why'; d.appendChild(p2);
      var act = doc.createElement('div'); act.className = 'demo-dialog-act';
      var walk = doc.createElement('a'); walk.className = 'demo-dialog-walk'; walk.href = C.WALK; walk.textContent = C.WORDS.walk; act.appendChild(walk);
      var inst = doc.createElement('a'); inst.href = C.INSTALL; inst.textContent = C.WORDS.install; act.appendChild(inst);
      var close = doc.createElement('button'); close.type = 'button'; close.textContent = C.WORDS.close;
      close.addEventListener('click', function () { if (d.close) d.close(); else d.removeAttribute('open'); });
      act.appendChild(close);
      d.appendChild(act);
      doc.body.appendChild(d);
    }
    d.querySelector('.demo-dialog-why').textContent = reading ? C.WORDS.filter : C.WORDS.form;
    d.querySelector('.demo-dialog-walk').hidden = !!reading;
    if (!d.open) { if (d.showModal) d.showModal(); else d.setAttribute('open', ''); }
  };

  var pageFor = function (url) { return M.pages.indexOf(url) >= 0; };
  // site.ts staticUrl, for a URL without a fragment (demo-export.test.ts holds the two to the same answers).
  var staticOf = function (url) {
    var at = url.indexOf('?');
    if (at < 0 || at === url.length - 1) return at < 0 ? url : url.slice(0, at);
    var path = url.slice(0, at);
    var slug = url.slice(at + 1).replace(/[^A-Za-z0-9.-]/g, function (c) { return '_' + c.charCodeAt(0).toString(16); });
    return (path.charAt(path.length - 1) === '/' ? path : path + '/') + 'q/' + slug + '/';
  };
  window.WD_DEMO_STATIC = staticOf;

  // A link to a page the demo does not have (the signing page's register and remove, which the published demo points
  // at /not-in-demo) opens the same dialog as a form the demo does not carry out, and the page stays where it is.
  var offDemo = function (a) {
    var href = a.getAttribute('href') || '';
    if (href === '/not-in-demo' || href.indexOf('/not-in-demo?') === 0 || href.indexOf('/not-in-demo#') === 0) return true;
    var u;
    try { u = new URL(href, location.href); } catch (e) { return false; }
    return u.origin !== location.origin && /(^|\\.)(example\\.com|example\\.test|test|invalid)$/.test(u.hostname);
  };
  doc.addEventListener('click', function (e) {
    var a = e.target && e.target.closest ? e.target.closest('a[href]') : null;
    if (!a || !offDemo(a)) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    dialog();
  }, true);

  doc.addEventListener('submit', function (e) {
    var form = e.target;
    if (!form || form.tagName !== 'FORM') return;
    var action = form.getAttribute('action') || location.pathname;
    var method = (form.getAttribute('method') || 'get').toLowerCase();
    if (method === 'post' && action === '/chat' && form.classList.contains('chat-form')) return;
    e.preventDefault();
    e.stopImmediatePropagation();
    if (method === 'get') {
      var params = new URLSearchParams(new FormData(form));
      var q = params.toString();
      var hashAt = action.indexOf('#');
      var hash = hashAt < 0 ? '' : action.slice(hashAt);
      var bare = hashAt < 0 ? action : action.slice(0, hashAt);
      var url = q === '' ? bare : bare + '?' + q;
      if (pageFor(url)) { location.href = staticOf(url) + hash; return; }
      dialog(true);
      return;
    }
    // A read-only check the recording answered: its page, as the console draws it after the check.
    if (pageFor(action)) { location.href = action + '/'; return; }
    var data = new FormData(form);
    if (/\\/authority\\/policy\\.change\\/draft$/.test(action) && data.get('key') === C.WALK_KEY) { location.href = C.WALK; return; }
    dialog();
  }, true);

  // ---- the page's own frame, its scripts, and the banner -----------------------------------------------------------
  // A count-bearing page was written as the recording stood at the first visit's moment, with its scripts held back
  // (type text/x-demo-later). When the recording stands elsewhere, the body of this frame replaces it before they run,
  // so one page never mixes two moments.
  var nonceOf = function () {
    var s = doc.querySelector('script[type="text/x-demo-later"]') || doc.querySelector('script[nonce]');
    return s ? (s.nonce || s.getAttribute('nonce') || '') : '';
  };
  var held = function () { return doc.querySelectorAll ? [].slice.call(doc.querySelectorAll('script[type="text/x-demo-later"]')) : []; };
  var run = function (text, nonce, before) {
    var s = doc.createElement('script');
    if (nonce) s.nonce = nonce;
    s.textContent = text;
    if (before) before.parentNode.replaceChild(s, before); else doc.body.appendChild(s);
  };
  var reveal = function () { doc.documentElement.classList.remove('demo-swap'); };
  // A live part's page counts its clock from the moment it was written; in the demo that moment is now.
  var restamp = function () {
    var at = new RealDate(demoNow());
    if (!doc.querySelectorAll || !isFinite(at.getTime())) return;
    [].slice.call(doc.querySelectorAll('[data-live-parts][data-now]')).forEach(function (el) { el.setAttribute('data-now', at.toISOString()); });
  };
  var swapPage = function () {
    var nonce = nonceOf();
    var scripts = held();
    if (pageRec === null) { restamp(); scripts.forEach(function (old) { run(old.textContent, nonce, old); }); return Promise.resolve(); }
    var code = scripts.map(function (old) { return old.textContent; });
    var safety = setTimeout(reveal, 2500);
    return body(pageRec[1]).then(function (text) {
      // The frame's body is the page without its banner and scripts: keep the skip link before the banner so first Tab
      // lands on Skip, matching static HTML.
      var tpl = doc.createElement('template');
      tpl.innerHTML = text;
      var frag = doc.importNode(tpl.content, true);
      // Suppress incoming autofocus on swapped demo frames so first Tab still lands on Skip, never a form submit button.
      if (frag.querySelectorAll) {
        [].slice.call(frag.querySelectorAll('[autofocus]')).forEach(function (el) { el.removeAttribute('autofocus'); });
      }
      var nextSkip = frag.querySelector ? frag.querySelector('a.skip') : null;
      var oldSkip = doc.querySelector('body > a.skip') || doc.querySelector('a.skip');
      var banner = doc.querySelector('.demo-banner');
      var keepSkip = !nextSkip && oldSkip ? oldSkip : null;
      [].slice.call(doc.body.childNodes).forEach(function (n) { if (n !== banner && n !== keepSkip) doc.body.removeChild(n); });
      if (banner && nextSkip) doc.body.insertBefore(nextSkip, banner);
      else if (banner && keepSkip && keepSkip.nextSibling !== banner) doc.body.insertBefore(keepSkip, banner);
      doc.body.appendChild(frag);
      doc.documentElement.setAttribute('data-demo-body', pageRec[1]);
      var caseHeading = doc.querySelector('.cc-case .cc-headline h1');
      if (caseHeading) doc.title = caseHeading.textContent.trim() + ' · Warden AI';
      restamp();
      code.forEach(function (c) { run(c, nonce, null); });
    }, function () {
      restamp();
      scripts.forEach(function (old) { run(old.textContent, nonce, old); });
    }).then(function () {
      clearTimeout(safety);
      reveal();
    });
  };

  // A few seconds before the first call, counted down on every page until the case opens.
  var replay = function () {
    state = mainAt(C.FIRST - C.LEAD);
    state.toast = true;
    write(state);
    location.href = '/';
  };
  // Every clock on the page (the banner's, the page's own) reads the demo clock, written in one pass and in
  // the form the page drew it: with seconds or without.
  var clocks = function () {
    var full = clockOf(demoNow());
    if (!doc.querySelectorAll) return;
    [].slice.call(doc.querySelectorAll('[data-demo-clock], [data-live-clock], [data-clock]')).forEach(function (el) {
      var words = (/^\\d\\d:\\d\\d UTC$/.test(el.textContent) ? full.slice(0, 5) : full) + ' UTC';
      if (el.textContent !== words) el.textContent = words;
    });
  };
  var banner = function () {
    var bar = doc.querySelector('.demo-banner');
    if (!bar) return;
    var slot = bar.querySelector('[data-demo-slot]');
    if (slot && !slot.firstChild) {
      var b = doc.createElement('button');
      b.type = 'button';
      b.textContent = C.REPLAY;
      b.title = C.REPLAY_TITLE;
      b.addEventListener('click', replay);
      slot.appendChild(b);
    }
    // The Tour button names the stop the visitor left the tour on from the first paint, before the tour has loaded.
    var dock = bar.querySelector('[data-demo-tour]');
    try {
      var ts = JSON.parse(sessionStorage.getItem(C.TOUR_KEY) || 'null');
      if (dock && ts && typeof ts.stop === 'number' && ts.stop >= 0 && ts.stop < C.TOUR_N) dock.textContent = C.TOUR_DOCK + ' ' + (ts.stop + 1) + '/' + C.TOUR_N;
    } catch (e) {}
    // The recording's clock, checked five times a second so no page clock runs a second apart from it.
    clocks();
    setInterval(clocks, 200);
    // Under 960px the links fold under the Demo button.
    var menu = bar.querySelector('.demo-menu');
    if (menu) {
      menu.addEventListener('click', function () {
        var open = !bar.hasAttribute('data-open');
        if (open) bar.setAttribute('data-open', ''); else bar.removeAttribute('data-open');
        menu.setAttribute('aria-expanded', open ? 'true' : 'false');
      });
      doc.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && bar.hasAttribute('data-open')) { bar.removeAttribute('data-open'); menu.setAttribute('aria-expanded', 'false'); menu.focus(); }
      });
    }
    // The banner's height, for the rail below it (css.ts --banner-h); set here, so the console's own measure defers.
    var root = doc.documentElement;
    var size = function () { root.style.setProperty('--banner-h', Math.round(bar.getBoundingClientRect().height) + 'px'); };
    size();
    if (typeof ResizeObserver === 'function') new ResizeObserver(size).observe(bar);
    else window.addEventListener('resize', size);
  };
  // After a replay, each page counts down to the first call and then waits with the visitor for the case.
  var replayed = function () {
    if (!state.toast || !doc.body) return;
    var t = doc.createElement('p');
    t.className = 'demo-toast';
    t.setAttribute('role', 'status');
    t.setAttribute('data-demo-countdown', '');
    doc.body.appendChild(t);
    var step = function () {
      var w = where();
      if (w.name !== 'main' || w.t >= C.CASE_OPEN) {
        delete state.toast;
        write(state);
        if (t.parentNode) t.parentNode.removeChild(t);
        return;
      }
      var left = Math.ceil(C.FIRST - w.t);
      var words = left > 0 ? C.SAY.starts_in.replace('{n}', String(left)) : C.SAY.started;
      if (t.textContent !== words) t.textContent = words;
      setTimeout(step, 200);
    };
    step();
  };
  // The chat page opens on one answered exchange: the recording's answer to its first question, at this moment.
  var seedChat = function () {
    var log = doc.querySelector('section.chat[data-chat="page"] .chat-log');
    if (!log || !log.querySelector('.chat-empty')) return;
    var form = new URLSearchParams();
    form.set('q', C.ASK.explain);
    chat(form).then(function (r) { return r.json(); }).then(function (j) {
      if (!j || j.ok !== true || !log.querySelector('.chat-empty')) return;
      var parsed = new DOMParser().parseFromString('<div>' + String(j.html).replace(/ fresh"/, '"') + '</div>', 'text/html');
      var empty = log.querySelector('.chat-empty');
      [].slice.call(parsed.body.firstChild.childNodes).forEach(function (n) { log.insertBefore(doc.importNode(n, true), empty); });
      empty.parentNode.removeChild(empty);
    }).catch(function () {});
  };
  var ready = function () {
    banner();
    swapPage().then(function () {
      replayed();
      seedChat();
      // The guided path, on every demo page.
      if (doc.body && !doc.querySelector('script[src="' + C.TOUR + '"]')) {
        var s = doc.createElement('script');
        s.src = C.TOUR;
        doc.body.appendChild(s);
      }
      // Each page was written as the recording stood when it was first reached; ask the page to read the current
      // frame now rather than at its first poll.
      setTimeout(function () { try { doc.dispatchEvent(new Event('visibilitychange')); } catch (e) {} }, 50);
    });
  };
  window.WD_DEMO_RUNTIME = {
    where: function () { var w = where(); return { track: w.name, t: w.t }; },
    replay: replay,
    // The recording signs each plan at every moment the attack changed while it stood (track, then track@<s>). A
    // signature follows the run signed latest at or before the visitor's moment: signed against the screen they read,
    // so nothing they saw is undone, and the clock steps back at most the few seconds since that moment.
    sign: function (track) {
      if (!M.tracks[track]) return false;
      var t = where().t;
      var pick = null;
      Object.keys(M.tracks).forEach(function (k) {
        if (k !== track && k.indexOf(track + '@') !== 0) return;
        var f = M.tracks[k].from;
        var p = pick === null ? null : M.tracks[pick].from;
        if (p === null || (f <= t ? p > t || f > p : p > t && f < p)) pick = k;
      });
      state = { v: M.v, start: state.start, track: pick, at: realNow() };
      write(state);
      return true;
    }
  };
  if (doc.readyState === 'loading') doc.addEventListener('DOMContentLoaded', ready); else ready();
})();
`;
}

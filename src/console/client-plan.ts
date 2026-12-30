import { PLAN_STATE_WORDS, STEP_STATUS_WORDS } from "./plan/words.js";
import { TIME_LEFT_JS } from "./words/sign-path.js";
import { CASE_STATUS_WORDS } from "./words/status.js";

// the response panel's live script, served inline under the page's CSP nonce beside the console's own (client.ts). It
// never submits anything. Defend handles the signing ceremony.

export const PLAN_JS = String.raw`(function () {
  'use strict';
  var doc = document;
  var plans = doc.querySelectorAll('[data-plan-id]');
  var clock = doc.querySelector('[data-live-clock]');
  // A clock inside a live part is its own script's (client-case.ts): the read's time, never the record's.
  if (clock && clock.closest && clock.closest('[data-live-parts]')) clock = null;
  var waiting = doc.querySelector('[data-waiting-plans]');
  if (plans.length === 0 && !clock && !waiting) return;
  var STEP_WORDS = ${JSON.stringify(STEP_STATUS_WORDS)};
  var PLAN_WORDS = ${JSON.stringify(PLAN_STATE_WORDS)};
  var CASE_WORDS = ${JSON.stringify(CASE_STATUS_WORDS)};
  var ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
  var etag = null;
  var last = null;
  var skew = 0;
  var failures = 0;

  function pad(n) { return n < 10 ? '0' + n : String(n); }
  function hms(ms) { var d = new Date(ms); return pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds()) + ' UTC'; }
  ${TIME_LEFT_JS}
  function now() { return Date.now() + skew; }
  function setText(el, text) { if (el && el.textContent !== text) el.textContent = text; }
  function show(el, on) { if (el) { if (on) el.removeAttribute('hidden'); else el.setAttribute('hidden', ''); } }
  function q(root, sel) { return root.querySelector(sel); }
  function ago(iso) {
    var t = Date.parse(iso || '');
    if (isNaN(t)) return '';
    var s = Math.max(0, Math.round((now() - t) / 1000));
    if (s < 90) return s + ' s';
    if (s < 5400) return Math.round(s / 60) + ' min';
    return Math.round(s / 3600) + ' h';
  }
  function flash(el) {
    if (!el) return;
    el.classList.remove('changed');
    void el.offsetWidth;
    el.classList.add('changed');
    setTimeout(function () { el.classList.remove('changed'); }, 1200);
  }

  function stepTime(s) {
    if (s.status === 'running' && s.started_at) return 'running ' + ago(s.started_at);
    if ((s.status === 'done' || s.status === 'undone' || s.status === 'failed') && s.finished_at) {
      return 'finished ' + hms(Date.parse(s.finished_at));
    }
    return '';
  }

  function drawPlan(section, p) {
    show(q(section, '[data-plan-field="gone"]'), false);
    if (section.getAttribute('data-plan-state') !== p.state) {
      section.setAttribute('data-plan-state', p.state);
      flash(q(section, '[data-plan-field="state"]'));
    }
    setText(q(section, '[data-plan-field="state"]'), PLAN_WORDS[p.state] || p.state);
    var done = 0;
    for (var i = 0; i < p.steps.length; i++) {
      var s = p.steps[i];
      if (s.status === 'done') done++;
      var li = q(section, 'li[data-step="' + s.n + '"]');
      if (!li) continue;
      if (li.getAttribute('data-status') !== s.status) {
        li.setAttribute('data-status', s.status);
        flash(li);
      }
      setText(q(li, '[data-step-field="status"]'), STEP_WORDS[s.status] || s.status);
      var time = q(li, '[data-step-field="time"]');
      if (time) {
        if (s.started_at) time.setAttribute('data-started', s.started_at); else time.removeAttribute('data-started');
        time.setAttribute('data-status', s.status);
        setText(time, stepTime(s));
      }
      var result = q(li, '[data-step-field="result"]');
      if (result) { setText(result, s.result || ''); show(result, !!s.result); }
    }
    var signed = !!p.signed_at;
    if (signed) setText(q(section, '[data-plan-field="progress"]'), done + ' of ' + p.steps.length + ' done');
    var sign = q(section, '[data-plan-field="sign"]');
    if (sign && p.state !== 'drafted') show(sign, false);
    var who = q(section, '[data-plan-field="signed"]');
    if (who && signed) { setText(who, 'Signed by ' + (p.signed_by || 'an approver') + ' at ' + hms(Date.parse(p.signed_at)) + '.'); show(who, true); }
    var follow = q(section, '[data-plan-field="follow"]');
    if (follow && p.follow) {
      var origin = follow.getAttribute('data-origin') || 'the attacker';
      setText(follow, (p.follow.armed ? 'On' : 'Off') + ': anything new ' + origin + ' or what it created makes is contained as it appears. ' + p.follow.contained + ' so far, up to ' + p.follow.max + ', until ' + hms(Date.parse(p.follow.until)) + '.');
    }
  }

  // A drafted plan the live record no longer holds was replaced by a newer draft (the swarm grew, or the plan aged
  // out). It can never be signed, so its sign button goes at once, and the page moves to the case's current plan: a
  // server render, never markup built here. Nothing typed is lost, because a drafted plan's page has no field.
  var moving = false;
  function replaced(section, data) {
    show(q(section, '[data-plan-field="sign"]'), false);
    show(q(section, '[data-plan-field="gone"]'), true);
    if (moving) return;
    var caseId = section.getAttribute('data-case-id');
    var next = null;
    for (var i = 0; i < data.cases.length; i++) {
      if (data.cases[i].case_id !== caseId) continue;
      var r = data.cases[i].response;
      if (!r) continue;
      next = section.getAttribute('data-stage') === 'secure' ? r.secure_plan_id : r.plan_id;
    }
    if (!next || !ULID.test(next)) return;
    // On the case page the part swap (client-case.ts) brings the new plan in place and says so; no reload there.
    if (doc.querySelector('[data-live-parts]')) return;
    moving = true;
    // A plan's own page (its live view, or its sign page under Defend) opens the current plan in Defend.
    var onPlanPage = /^(\/defend)?\/plans\/[0-9A-HJKMNP-TV-Z]{26}\/?$/.exec(location.pathname);
    setTimeout(function () {
      if (onPlanPage) location.replace('/defend/plans/' + next); else location.reload();
    }, 1200);
  }

  function draw(data) {
    if (!data || data.v !== 1) return;
    show(doc.querySelector('[data-live-off]'), !data.live);
    if (!data.live) return;
    last = data;
    var at = Date.parse(data.at);
    if (!isNaN(at)) skew = at - Date.now();
    var byId = {};
    for (var i = 0; i < data.plans.length; i++) byId[data.plans[i].plan_id] = data.plans[i];
    var shown = {};
    // Re-read the panels each time: the case page swaps its response part in place when your accounts change.
    plans = doc.querySelectorAll('[data-plan-id]');
    for (var j = 0; j < plans.length; j++) {
      var section = plans[j];
      var id = section.getAttribute('data-plan-id');
      shown[id] = true;
      var p = byId[id];
      if (p) drawPlan(section, p);
      else if (section.getAttribute('data-plan-state') === 'drafted') replaced(section, data);
    }
    var responses = doc.querySelectorAll('[data-response-case]');
    for (var k = 0; k < responses.length; k++) {
      var caseId = responses[k].getAttribute('data-response-case');
      for (var c = 0; c < data.cases.length; c++) {
        var kase = data.cases[c];
        if (kase.case_id !== caseId) continue;
        var offer = q(responses[k], '[data-secure-offer]');
        var sec = kase.response ? kase.response.secure_plan_id : null;
        if (offer && sec && ULID.test(sec) && !shown[sec]) {
          var link = q(offer, '[data-secure-link]');
          if (link) link.setAttribute('href', '/defend/plans/' + sec);
          if (offer.hasAttribute('hidden')) { show(offer, true); flash(offer); }
        }
        var st = q(responses[k], '[data-case-field="status"]');
        if (st) setText(st, CASE_WORDS[kase.status]);
        var line = q(responses[k], '[data-case-status]');
        if (line && line.getAttribute('data-case-status') !== kase.status) {
          line.setAttribute('data-case-status', kase.status);
          line.classList.toggle('case-attack', kase.status === 'active_attack');
        }
      }
    }
    tick();
  }

  // Once a second: the clock, the heartbeat, the deadlines and the running steps' elapsed time. No request.
  function tick() {
    if (clock) setText(clock, hms(now()));
    var beat = doc.querySelector('[data-live-field="last_event"]');
    if (beat && last && last.heartbeat) {
      var a = ago(last.heartbeat.last_event_at);
      setText(beat, a === '' ? '' : 'last event ' + a + ' ago');
    }
    var counts = doc.querySelectorAll('[data-countdown]');
    for (var i = 0; i < counts.length; i++) {
      var t = Date.parse(counts[i].getAttribute('data-countdown') || '');
      if (isNaN(t)) continue;
      setText(counts[i], timeLeftWords((t - now()) / 1000));
    }
    var running = doc.querySelectorAll('[data-step-field="time"][data-status="running"][data-started]');
    for (var j = 0; j < running.length; j++) setText(running[j], 'running ' + ago(running[j].getAttribute('data-started')));
  }

  function poll() {
    if (doc.hidden) { setTimeout(poll, 5000); return; }
    var headers = { accept: 'application/json' };
    if (etag) headers['if-none-match'] = etag;
    (doc.wardenPollLive || fetch)('/live.json', { credentials: 'same-origin', cache: 'no-store', headers: headers }).then(function (res) {
      if (res.status === 304) { failures = 0; return null; }
      if (!res.ok) throw new Error('status');
      etag = res.headers.get('etag');
      failures = 0;
      return res.json();
    }).then(function (data) {
      if (!data) return;
      draw(data);
      // The shell's poller (client.ts) hears this and skips its own fetch: one /live.json poll per page.
      try { doc.dispatchEvent(new CustomEvent('wardensec:live', { detail: data })); } catch (e) {}
    }).catch(function () {
      // An answer that cannot be drawn counts as a failure too: the next poll is still scheduled.
      failures++;
      if (failures >= 3) show(doc.querySelector('[data-live-off]'), true);
    }).then(function () { setTimeout(poll, doc.hidden ? 5000 : 2000); });
  }
  setInterval(tick, 1000);
  tick();
  if (doc.readyState === 'loading') doc.addEventListener('DOMContentLoaded', poll, { once: true });
  else poll();
})();`;

/** The sign hand-off's live check: a replaced plan withdraws its sign action in place and links to the current plan. */
export const HANDOFF_JS = `(function () {
  'use strict';
  var doc = document;
  var section = doc.querySelector('[data-plan-id]');
  if (!section) return;
  var ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
  function show(el, on) { if (el) { if (on) el.removeAttribute('hidden'); else el.setAttribute('hidden', ''); } }
  function poll() {
    if (doc.hidden) { setTimeout(poll, 5000); return; }
    (doc.wardenPollLive || fetch)('/live.json', { credentials: 'same-origin', cache: 'no-store', headers: { accept: 'application/json' } }).then(function (res) {
      if (!res.ok) throw new Error('status');
      return res.json();
    }).then(function (data) {
      if (!data || data.v !== 1 || !data.live) return;
      var id = section.getAttribute('data-plan-id');
      var caseId = section.getAttribute('data-case-id');
      var still = false;
      for (var i = 0; i < data.plans.length; i++) if (data.plans[i].plan_id === id) still = true;
      if (still) return;
      var next = null;
      for (var j = 0; j < data.cases.length; j++) {
        if (data.cases[j].case_id !== caseId) continue;
        var r = data.cases[j].response;
        if (!r) continue;
        next = r.plan_id || r.contain_plan_id || r.secure_plan_id;
      }
      var stale = section.querySelector('[data-plan-field="sign"]');
      if (stale && stale.parentNode) stale.parentNode.removeChild(stale);
      var gone = section.querySelector('[data-plan-field="gone"]');
      show(gone, true);
      if (gone && next && ULID.test(next)) {
        var link = gone.querySelector('[data-superseded-link]');
        if (link) link.setAttribute('href', '/defend/plans/' + next);
      }
    }).catch(function () {}).then(function () { setTimeout(poll, doc.hidden ? 5000 : 2000); });
  }
  poll();
})();`;

/**
 * Defend's Waiting list, live: the plans drafted and not signed, redrawn from each /live.json read the plan script
 * makes (it announces each one as `wardensec:live`). Served only on /defend, beside PLAN_JS. Every value is written as
 * text, and the two ids in the links are checked to their shapes first.
 */
export const WAITING_JS = `(function () {
  'use strict';
  var doc = document;
  var waiting = doc.querySelector('[data-waiting-plans]');
  if (!waiting) return;
  var ULID = /^[0-9A-HJKMNP-TV-Z]{26}$/;
  // the live record's clock (a demo replays a recorded day): a sign-by time is compared with it, never the browser's.
  var skew = 0;
  function now() { return Date.now() + skew; }
  function pad(n) { return n < 10 ? '0' + n : String(n); }
  function hms(ms) { var d = new Date(ms); return pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds()) + ' UTC'; }
  function show(el, on) { if (el) { if (on) el.removeAttribute('hidden'); else el.setAttribute('hidden', ''); } }
  function flash(el) { el.classList.add('changed'); setTimeout(function () { el.classList.remove('changed'); }, 1200); }
  ${TIME_LEFT_JS}
  // Defend's Waiting list: the plans drafted and not signed, redrawn from the live record when the set changes. Every
  // value is written as text; the two ids in the links are checked to their shapes first.
  function drawWaiting(data) {
    var at = Date.parse(data.at);
    if (!isNaN(at)) skew = at - Date.now();
    var heads = {};
    for (var i = 0; i < data.cases.length; i++) heads[data.cases[i].case_id] = data.cases[i].headline;
    var rows = [];
    for (var j = 0; j < data.plans.length; j++) {
      var p = data.plans[j];
      var by = Date.parse(p.expires_at);
      if (p.state !== 'drafted' || !ULID.test(p.plan_id) || !/^[0-9a-f]{64}$/.test(p.case_id) || isNaN(by) || by <= now()) continue;
      rows.push(p);
    }
    rows.sort(function (a, b) { return Date.parse(a.expires_at) - Date.parse(b.expires_at); });
    var key = rows.map(function (p) { return p.plan_id; }).join(',');
    if (waiting.getAttribute('data-k') === key) return;
    waiting.setAttribute('data-k', key);
    while (waiting.firstChild) waiting.removeChild(waiting.firstChild);
    for (var k = 0; k < rows.length; k++) {
      var r = rows[k];
      var li = doc.createElement('li');
      li.className = 'waiting-plan';
      var main = doc.createElement('div');
      main.className = 'waiting-plan-main';
      var head = doc.createElement('p');
      head.className = 'waiting-plan-case';
      var a = doc.createElement('a');
      a.setAttribute('href', '/c/' + r.case_id + '#response');
      a.textContent = heads[r.case_id] || 'A case';
      head.appendChild(a);
      var line = doc.createElement('p');
      line.className = 'muted';
      line.appendChild(doc.createTextNode('Response plan, ' + r.steps.length + (r.steps.length === 1 ? ' step' : ' steps') + '. Sign by ' + hms(Date.parse(r.expires_at)).slice(0, 5) + ' UTC, '));
      var t = doc.createElement('time');
      t.setAttribute('data-countdown', r.expires_at);
      t.textContent = timeLeftWords((Date.parse(r.expires_at) - now()) / 1000);
      line.appendChild(t);
      line.appendChild(doc.createTextNode('.'));
      main.appendChild(head);
      main.appendChild(line);
      var sign = doc.createElement('a');
      var viewOnly = waiting.hasAttribute('data-view-only');
      sign.className = !viewOnly && k === 0 ? 'button primary' : 'button secondary';
      sign.setAttribute('href', '/defend/plans/' + r.plan_id);
      sign.textContent = viewOnly ? 'View plan' : 'Review and sign';
      li.appendChild(main);
      li.appendChild(sign);
      waiting.appendChild(li);
      flash(li);
    }
    var order = doc.querySelector('[data-orders-card] a.button');
    if (order) {
      order.classList.toggle('primary', rows.length === 0);
      order.classList.toggle('secondary', rows.length > 0);
    }
    show(waiting, rows.length > 0);
    var none = doc.querySelector('[data-waiting-none]');
    var section = doc.getElementById('waiting');
    show(none, rows.length === 0 && !(section && section.hasAttribute('data-pending')));
  }

  doc.addEventListener('wardensec:live', function (e) { if (e.detail && e.detail.v === 1 && e.detail.live) drawWaiting(e.detail); });
})();`;

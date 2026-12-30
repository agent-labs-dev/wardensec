// The chat's script, served in the shell's one nonce'd <script> after CONSOLE_JS and inert on any page without a chat
// panel.

export const CHAT_JS = String.raw`(function () {
  'use strict';
  var doc = document;
  var roots = doc.querySelectorAll('[data-chat]');
  var hasPlans = doc.querySelector('[data-plan]');
  if (roots.length === 0 && !hasPlans) return;

  var STEPS = ['pending', 'running', 'done', 'failed', 'undone', 'stopped'];
  var STEP_WORDS = { pending: 'waiting', running: 'running', done: 'done', failed: 'failed', undone: 'undone', stopped: 'stopped' };
  var PLANS = ['drafted', 'signed', 'running', 'done', 'partly_failed', 'stopped', 'expired', 'superseded'];
  var PLAN_WORDS = {
    drafted: 'Ready to sign', signed: 'Signed, starting', running: 'Running', done: 'Done',
    partly_failed: 'Partly failed', stopped: 'Stopped', expired: 'Expired', superseded: 'Replaced by a newer draft'
  };
  var CASE_ID = /^[0-9a-f]{64}$/;
  var has = function (list, v) { return list.indexOf(v) >= 0; };
  var own = function (o, k) { return o && Object.prototype.hasOwnProperty.call(o, k); };
  var clock = function (iso) { return typeof iso === 'string' && iso.length >= 19 ? iso.slice(11, 19) + ' UTC' : ''; };

  // The same escaped markup the page was rendered from, adopted node by node.
  var adopt = function (markup) {
    var parsed = new DOMParser().parseFromString('<div>' + markup + '</div>', 'text/html');
    var holder = parsed.body.firstChild;
    var kids = holder ? [].slice.call(holder.childNodes) : [];
    return kids.map(function (n) { return doc.importNode(n, true); });
  };

  var el = function (tag, cls, text) {
    var e = doc.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  };

  // ---- a plan not drafted yet: its countdown, from the seconds the page was rendered with ------------------
  var etas = function (root) {
    if (!root || !root.querySelectorAll) return;
    [].forEach.call(root.querySelectorAll('[data-plan-eta]'), function (e) {
      var left = Number(e.getAttribute('data-plan-eta'));
      var words = e.getAttribute('data-eta-words') || '';
      var now = e.getAttribute('data-eta-now') || '';
      if (!isFinite(left) || words.indexOf('{n}') < 0) return;
      var t0 = Date.now();
      var tick = function () {
        var n = Math.max(0, Math.round(left - (Date.now() - t0) / 1000));
        e.textContent = n > 0 ? words.replace('{n}', String(n)) : now;
        if (n > 0) setTimeout(tick, 1000);
      };
      tick();
    });
  };
  etas(doc);

  // ---- asking ------------------------------------------------------------------------------------------------------
  var failWords = function (status, again) {
    if (status === 400) return 'This panel\'s form has expired. Reload the page and ask again.';
    if (status === 403) return 'The console did not accept this question from this page. Reload the page and ask again.';
    if (status === 413) return 'That was too long for the console. Ask it in fewer words.';
    // An ended session answers 401, or redirects to a sign-in page that fetch cannot read: then every question fails.
    if (status === 401 || again) return 'The console did not answer. Reload the page to sign in again. Nothing was drafted.';
    return 'The console did not answer. Nothing was drafted; ask again in a moment.';
  };

  var wire = function (root) {
    var form = root.querySelector('form.chat-form');
    var log = root.querySelector('.chat-log');
    if (!form || !log || !form.elements) return;
    var input = form.elements.q;
    var token = form.elements.intent;
    var caseField = form.elements['case'];
    var submit = form.querySelector('button[type=submit]');
    var dock = root.getAttribute('data-chat') === 'dock';
    var busy = false;
    var fails = 0;
    var chips = [].slice.call(root.querySelectorAll('[data-ask]'));
    var setBusy = function (on) {
      busy = on;
      if (submit) submit.disabled = on;
      chips.forEach(function (chip) { chip.disabled = on; });
    };

    // Bring the newest turn's start into view: inside the dock's own scroll box on Now, on the page on /chat.
    var scroll = function () {
      var last = log.lastElementChild;
      if (!last) return;
      try {
        if (dock) log.scrollTop += last.getBoundingClientRect().top - log.getBoundingClientRect().top;
        else last.scrollIntoView({ block: 'nearest' });
      } catch (e) {}
    };
    var trim = function () {
      if (!dock) return;
      var turns = log.querySelectorAll('.chat-turn');
      for (var i = 0; i < turns.length - 2; i++) turns[i].parentNode.removeChild(turns[i]);
    };

    var send = function (raw) {
      var q = String(raw || '').trim();
      if (busy || q === '' || !input || !token) return;
      setBusy(true);
      var empty = log.querySelector('.chat-empty');
      if (empty) empty.parentNode.removeChild(empty);

      var pending = el('article', 'chat-turn chat-pending fresh');
      var asked = el('p', 'chat-q');
      asked.appendChild(el('span', 'label', 'You'));
      asked.appendChild(el('span', 'chat-q-text', q));
      pending.appendChild(asked);
      var said = el('div', 'chat-a');
      said.appendChild(el('span', 'label', 'Warden'));
      var status = el('p', 'chat-status chat-working', 'Reading the live record');
      said.appendChild(status);
      pending.appendChild(said);
      log.appendChild(pending);
      trim();
      scroll();

      var body = new URLSearchParams();
      body.set('intent', token.value);
      body.set('q', q);
      if (caseField && caseField.value) body.set('case', caseField.value);
      body.set('as', 'json');
      fetch('/chat', {
        method: 'POST',
        credentials: 'same-origin',
        cache: 'no-store',
        headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
        body: body.toString()
      })
        .then(function (r) {
          var type = (r.headers && r.headers.get('content-type')) || '';
          if (type.indexOf('application/json') === 0) { fails = 0; return r.json(); }
          fails += 1;
          return { ok: false, words: failWords(r.status, fails > 1) };
        })
        .then(function (j) {
          if (j && typeof j.next === 'string') token.value = j.next;
          if (j && j.ok === true && typeof j.html === 'string') {
            var nodes = adopt(j.html);
            nodes.forEach(function (n) { log.insertBefore(n, pending); etas(n); });
            log.removeChild(pending);
            if (input.value.trim() === q) input.value = '';
            trim();
            scroll();
            schedule(400);
            return;
          }
          status.classList.remove('chat-working');
          pending.classList.add('chat-error');
          status.textContent = j && typeof j.words === 'string' ? j.words : failWords(0);
        })
        .catch(function () {
          fails += 1;
          status.classList.remove('chat-working');
          pending.classList.add('chat-error');
          status.textContent = failWords(0, fails > 1);
        })
        .then(function () {
          setBusy(false);
          if (input && !dock) input.focus();
        });
    };

    form.addEventListener('submit', function (e) { e.preventDefault(); send(input ? input.value : ''); });
    chips.forEach(function (b) {
      b.addEventListener('click', function () { if (!b.disabled) send(b.textContent); });
    });
  };
  [].slice.call(roots).forEach(wire);

  // ---- plans, live ---------------------------------------------------------------------------------------------------
  var ask = doc.wardenAsk || function (url, init, read) { return fetch(url, init).then(read); };
  var refetching = {};
  var waits = {};
  var refetch = function (block, caseId, stage) {
    if (!CASE_ID.test(caseId) || (stage !== 'contain' && stage !== 'secure')) return;
    var key = caseId + '/' + stage;
    // With no validator the next poll gets a whole answer, so a plan that did not arrive is asked for again.
    var wait = own(waits, key) ? waits[key] : { at: 0, ms: 2500 };
    if (refetching[key] || Date.now() < wait.at) { etag = null; return; }
    refetching[key] = true;
    var done = false;
    ask('/chat/plan/' + caseId + '/' + stage, { credentials: 'same-origin', cache: 'no-store', headers: { accept: 'text/html' } }, function (r) { return r.ok ? r.text() : null; })
      .then(function (t) {
        if (t === null || !block.parentNode) return;
        var nodes = adopt(t);
        var fresh = nodes[0];
        if (!fresh || !fresh.getAttribute) return;
        // The same plan again (the live record moved before the draft did): keep the block and its sign control.
        if (fresh.getAttribute('data-plan') === block.getAttribute('data-plan')) return;
        var note = el('p', 'plan-redraft', 'Updated at ' + clock(new Date().toISOString()) + ': the attack changed, so the plan did. Sign this one.');
        note.setAttribute('role', 'status');
        var head = fresh.querySelector('.plan-head');
        if (head && head.parentNode) head.parentNode.insertBefore(note, head.nextSibling);
        setTimeout(function () { if (note.parentNode) note.parentNode.removeChild(note); }, 6000);
        fresh.classList.add('fresh');
        block.parentNode.replaceChild(fresh, block);
        done = true;
      })
      .catch(function () {})
      .then(function () {
        refetching[key] = false;
        if (done) { delete waits[key]; return; }
        // It failed, or the new draft is not written yet: ask again, less and less often.
        waits[key] = { at: Date.now() + wait.ms, ms: Math.min(30000, wait.ms * 2) };
        etag = null;
      });
  };

  var paint = function (block, p) {
    var state = has(PLANS, p.state) ? p.state : null;
    var word = block.querySelector('[data-plan-state]');
    if (word && state) {
      if (word.textContent !== PLAN_WORDS[state]) {
        word.textContent = PLAN_WORDS[state];
        word.className = 'plan-state plan-' + state;
      }
    }
    var steps = Array.isArray(p.steps) ? p.steps : [];
    var done = 0;
    steps.forEach(function (s) {
      if (!s || typeof s.n !== 'number' || s.n % 1 !== 0 || !has(STEPS, s.status)) return;
      if (s.status === 'done') done++;
      var li = block.querySelector('[data-step="' + s.n + '"]');
      if (!li) return;
      if (li.getAttribute('data-status') !== s.status) {
        li.setAttribute('data-status', s.status);
        li.className = 'step step-' + s.status + ' changed';
        var st = li.querySelector('.step-status');
        if (st) st.textContent = STEP_WORDS[s.status];
      }
      var res = li.querySelector('.step-result');
      if (res && typeof s.result === 'string' && res.textContent !== s.result) res.textContent = s.result;
    });
    var total = block.querySelectorAll('[data-step]').length;
    var prog = block.querySelector('[data-plan-progress]');
    if (prog && steps.length > 0) prog.textContent = done + ' of ' + total + ' done';
    if (typeof p.signed_at === 'string') {
      var sign = block.querySelector('[data-plan-sign]');
      if (sign) sign.hidden = true;
      var signed = block.querySelector('[data-plan-signed]');
      if (signed && signed.textContent === '') signed.textContent = 'Signed at ' + clock(p.signed_at) + '. The steps run one by one below.';
    }
    var f = p.follow;
    var follow = block.querySelector('.plan-follow');
    if (follow && f && typeof f.contained === 'number' && typeof f.max === 'number' && f.armed === true) {
      follow.textContent = 'On: anything new the attacker makes is contained as it appears. ' + f.contained + ' so far, up to ' + f.max + ', until ' + clock(f.until) + '.';
    }
  };

  var apply = function (j) {
    if (!j || j.live !== true || !Array.isArray(j.plans)) return;
    var plans = {};
    j.plans.forEach(function (p) { if (p && typeof p.plan_id === 'string') plans[p.plan_id] = p; });
    var cases = {};
    (Array.isArray(j.cases) ? j.cases : []).forEach(function (c) { if (c && typeof c.case_id === 'string') cases[c.case_id] = c; });
    [].slice.call(doc.querySelectorAll('[data-plan]')).forEach(function (block) {
      var id = block.getAttribute('data-plan');
      var caseId = block.getAttribute('data-plan-case') || '';
      var stage = block.getAttribute('data-plan-stage');
      var c = own(cases, caseId) ? cases[caseId] : null;
      var r = c && c.response ? c.response : null;
      var current = r ? (stage === 'secure' ? r.secure_plan_id : r.plan_id) : null;
      if (typeof current === 'string' && current !== id) { refetch(block, caseId, stage); return; }
      delete waits[caseId + '/' + stage];
      if (own(plans, id)) paint(block, plans[id]);
    });
  };

  // ---- the poll: shared with any other poller on the page --------------------------------------------------------
  // Another panel on the same page may already poll /live.json. Whoever polls says so on the document as
  // 'wardensec:live' with the answer as its detail; this listens, and skips its own poll while answers arrive.
  var etag = null;
  var heard = 0;
  var mine = false;
  var timer = null;
  doc.addEventListener('wardensec:live', function (e) {
    if (mine || !e || !e.detail) return;
    heard = Date.now();
    apply(e.detail);
  });
  var poll = function () {
    timer = null;
    if (!doc.querySelector('[data-plan]')) { schedule(5000); return; }
    if (doc.hidden || Date.now() - heard < 4000) { schedule(2500); return; }
    var headers = { accept: 'application/json' };
    if (etag) headers['if-none-match'] = etag;
    (doc.wardenPollLive || fetch)('/live.json', { credentials: 'same-origin', cache: 'no-store', headers: headers })
      .then(function (r) {
        if (r.status === 304 || !r.ok) return null;
        var t = r.headers && r.headers.get('etag');
        etag = t || null;
        return r.json();
      })
      .then(function (j) {
        if (!j) return;
        apply(j);
        mine = true;
        try { doc.dispatchEvent(new CustomEvent('wardensec:live', { detail: j })); } catch (e) {}
        mine = false;
      })
      .catch(function () {})
      .then(function () { schedule(2500); });
  };
  var schedule = function (ms) {
    if (timer !== null) clearTimeout(timer);
    timer = setTimeout(poll, ms);
  };
  schedule(1200);
})();`;

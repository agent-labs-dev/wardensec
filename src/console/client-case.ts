// The live part of the Cases list and the case page, appended to the console's one script (client.ts) so it runs under
// the same CSP nonce.

export const CASE_JS = `
(function () {
  'use strict';
  var doc = document;
  var root = doc.querySelector('[data-live-parts]');
  if (!root) return;
  var src = root.getAttribute('data-live-parts') || '';
  if (src.charAt(0) !== '/' || src.charAt(1) === '/') return;
  var version = root.getAttribute('data-version') || '';
  var etag = null;
  var busy = false;
  var started = Date.parse(root.getAttribute('data-now') || '');
  var offset = isFinite(started) ? started - Date.now() : 0;
  var POLL_MS = 2500;

  var pad = function (n) { return (n < 10 ? '0' : '') + n; };
  var clockWords = function (ms) {
    var d = new Date(ms);
    return pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds()) + ' UTC';
  };
  var agoWords = function (iso, now) {
    var t = Date.parse(iso || '');
    if (!isFinite(t)) return 'never';
    var s = Math.max(0, Math.round((now - t) / 1000));
    if (s < 60) return s + ' s ago';
    if (s < 3600) return Math.floor(s / 60) + ' min ago';
    if (s < 86400) return Math.floor(s / 3600) + ' h ago';
    var d = Math.floor(s / 86400);
    return d + (d === 1 ? ' day ago' : ' days ago');
  };

  var tick = function () {
    var now = Date.now() + offset;
    root.querySelectorAll('[data-live-clock]').forEach(function (el) { el.textContent = clockWords(now); });
    root.querySelectorAll('[data-live-ago]').forEach(function (el) { el.textContent = agoWords(el.getAttribute('data-at'), now); });
    root.querySelectorAll('time[data-ago]').forEach(function (el) { el.textContent = agoWords(el.getAttribute('datetime'), now); });
  };

  var beat = function () {
    root.classList.remove('cc-pulse');
    // Read layout so the class change restarts the 120 ms transition.
    void root.offsetWidth;
    root.classList.add('cc-pulse');
  };

  var keyed = function (el) {
    var out = {};
    el.querySelectorAll('[data-k]').forEach(function (n) { out[n.getAttribute('data-k')] = n.getAttribute('data-s') || ''; });
    return out;
  };

  // The plan ids a part shows, in order: the same list means the same plans, whose words are fixed by their hash.
  var planIds = function (el) {
    return [].slice.call(el.querySelectorAll('[data-plan-id]')).map(function (n) { return n.getAttribute('data-plan-id'); }).join(' ');
  };
  var named = function (el, sel, attr, value) {
    var hit = null;
    el.querySelectorAll(sel).forEach(function (n) { if (hit === null && n.getAttribute(attr) === value) hit = n; });
    return hit;
  };
  var sameHidden = function (here, next) {
    if (next.hasAttribute('hidden')) here.setAttribute('hidden', ''); else here.removeAttribute('hidden');
  };
  // Move the server's fresh children into the element the page already has, so nothing around it is rebuilt.
  var refill = function (here, next) {
    sameHidden(here, next);
    while (here.firstChild) here.removeChild(here.firstChild);
    while (next.firstChild) here.appendChild(next.firstChild);
  };

  // The same plans as before: the part stays where it is and only its counts and statuses move. The sign control is
  // the element the approver may be pointing at, so it is never rebuilt: it is only hidden once the plan is signed.
  var syncPlans = function (here, next) {
    var rs = here.querySelector('[data-case-field="response"]');
    var rn = next.querySelector('[data-case-field="response"]');
    if (rs && rn && rs.textContent !== rn.textContent) refill(rs, rn);
    next.querySelectorAll('[data-plan-id]').forEach(function (np) {
      var hp = named(here, '[data-plan-id]', 'data-plan-id', np.getAttribute('data-plan-id'));
      if (!hp) return;
      np.querySelectorAll('[data-plan-field]').forEach(function (nf) {
        var hf = named(hp, '[data-plan-field]', 'data-plan-field', nf.getAttribute('data-plan-field'));
        if (!hf) return;
        if (nf.getAttribute('data-plan-field') === 'sign') { if (nf.hasAttribute('hidden')) hf.setAttribute('hidden', ''); return; }
        if (hf.textContent !== nf.textContent || hf.hasAttribute('hidden') !== nf.hasAttribute('hidden')) refill(hf, nf);
      });
      np.querySelectorAll('li[data-step]').forEach(function (nl) {
        var hl = named(hp, 'li[data-step]', 'data-step', nl.getAttribute('data-step'));
        if (!hl) return;
        if ((hl.getAttribute('data-s') || '') !== (nl.getAttribute('data-s') || '')) {
          hl.setAttribute('data-s', nl.getAttribute('data-s') || '');
          hl.setAttribute('data-status', nl.getAttribute('data-status') || '');
          hl.classList.remove('changed');
          void hl.offsetWidth;
          hl.classList.add('changed');
        }
        nl.querySelectorAll('[data-step-field]').forEach(function (nf) {
          var hf = named(hl, '[data-step-field]', 'data-step-field', nf.getAttribute('data-step-field'));
          if (!hf) return;
          if (nf.hasAttribute('data-started')) hf.setAttribute('data-started', nf.getAttribute('data-started')); else hf.removeAttribute('data-started');
          if (hf.textContent !== nf.textContent || hf.hasAttribute('hidden') !== nf.hasAttribute('hidden')) refill(hf, nf);
        });
      });
    });
    var no = next.querySelector('[data-secure-offer]');
    var ho = here.querySelector('[data-secure-offer]');
    if (no && ho) { sameHidden(ho, no); var nl = no.querySelector('[data-secure-link]'); var hl = ho.querySelector('[data-secure-link]'); if (nl && hl) hl.setAttribute('href', nl.getAttribute('href') || ''); }
  };

  // A different plan: the part is replaced, and the approver is told for a moment, so a button that moved is explained.
  var CHANGED_WORDS = 'The plan changed: review the new steps';
  var detailKey = function (d) {
    var s = d.querySelector('summary');
    return (d.id ? 'id:' + d.id + '|' : '') + (d.className ? 'class:' + d.className + '|' : '') + 'summary:' + (s ? s.textContent.trim() : '');
  };
  var focusKeyOf = function (el) {
    if (!el || el === doc.body) return null;
    if (el.tagName === 'SUMMARY') return 'summary:' + el.textContent.trim();
    var field = el.getAttribute && (el.getAttribute('data-plan-field') || el.getAttribute('data-step-field'));
    if (field) return 'field:' + field;
    if (el.id) return 'id:' + el.id;
    if (el.tagName === 'A' || el.tagName === 'BUTTON') return 'control:' + el.tagName + ':' + (el.getAttribute('href') || '') + ':' + el.textContent.trim();
    return null;
  };
  var findFocus = function (rootEl, key) {
    if (!key) return null;
    var hit = null;
    var parts = key.split(':');
    rootEl.querySelectorAll('summary, a, button, [data-plan-field], [data-step-field], [id]').forEach(function (n) {
      if (hit) return;
      if (parts[0] === 'summary' && n.tagName === 'SUMMARY' && n.textContent.trim() === key.slice(8)) hit = n;
      else if (parts[0] === 'field' && (n.getAttribute('data-plan-field') === parts[1] || n.getAttribute('data-step-field') === parts[1])) hit = n;
      else if (parts[0] === 'id' && n.id === parts[1]) hit = n;
      else if (parts[0] === 'control' && (n.tagName === 'A' || n.tagName === 'BUTTON') && n.textContent.trim() === key.split(':').slice(3).join(':')) hit = n;
    });
    return hit;
  };
  var announce = function (part, anchor) {
    var at = anchor && anchor.parentNode ? anchor : part.querySelector('[data-plan-id]');
    if (!at || !at.parentNode) return;
    var note = doc.createElement('p');
    note.className = 'plan-changed';
    note.setAttribute('role', 'status');
    note.textContent = CHANGED_WORDS;
    var host = anchor && anchor.closest ? (anchor.closest('details') || anchor.closest('[data-plan-id]') || at) : at;
    if (host.parentNode) host.parentNode.insertBefore(note, host); else at.parentNode.insertBefore(note, at);
    setTimeout(function () { if (note.parentNode) note.parentNode.removeChild(note); }, 6000);
  };

  var swap = function (markup) {
    var parsed = new DOMParser().parseFromString('<div>' + markup + '</div>', 'text/html');
    var holder = parsed.body.firstChild;
    if (!holder) return;
    [].slice.call(holder.querySelectorAll('[data-part]')).forEach(function (next) {
      var name = next.getAttribute('data-part');
      var here = null;
      root.querySelectorAll('[data-part]').forEach(function (p) { if (p.getAttribute('data-part') === name) here = p; });
      if (!here || !here.parentNode) return;
      var hadPlans = planIds(here);
      var adopted = doc.importNode(next, true);
      if (hadPlans !== '' && hadPlans === planIds(adopted)) { syncPlans(here, adopted); return; }
      var before = keyed(here);
      var open = [];
      here.querySelectorAll('details[open]').forEach(function (d) { open.push(detailKey(d)); });
      var activeEl = doc.activeElement;
      var focusKey = activeEl && here.contains(activeEl) ? focusKeyOf(activeEl) : null;
      var focusTop = activeEl && here.contains(activeEl) && activeEl.getBoundingClientRect ? activeEl.getBoundingClientRect().top : null;
      var scrollBefore = typeof window !== 'undefined' ? window.scrollY : 0;
      adopted.querySelectorAll('[data-k]').forEach(function (n) {
        var k = n.getAttribute('data-k');
        if (!Object.prototype.hasOwnProperty.call(before, k)) n.classList.add('fresh');
        else if (before[k] !== (n.getAttribute('data-s') || '')) n.classList.add('changed');
      });
      open.forEach(function (key) {
        adopted.querySelectorAll('details').forEach(function (d) { if (detailKey(d) === key || key.indexOf(detailKey(d)) >= 0 || detailKey(d).indexOf(key.split('|').pop() || '') >= 0) d.open = true; });
        // Equivalent disclosure under a new plan id: same summary or class stays open.
        var summaryKey = key.split('summary:').pop();
        adopted.querySelectorAll('details').forEach(function (d) {
          var s = d.querySelector('summary');
          if (s && summaryKey && s.textContent.trim() === summaryKey) d.open = true;
        });
      });
      here.parentNode.replaceChild(adopted, here);
      var restored = findFocus(adopted, focusKey);
      if (restored && restored.focus) {
        restored.focus({ preventScroll: true });
        if (focusTop !== null && restored.getBoundingClientRect && typeof window !== 'undefined' && window.scrollBy) {
          window.scrollBy(0, restored.getBoundingClientRect().top - focusTop);
        }
      } else if (typeof window !== 'undefined' && window.scrollTo) {
        window.scrollTo(0, scrollBefore);
      }
      if (name === 'headline') {
        var heading = adopted.querySelector('h1');
        var crumb = doc.querySelector('[data-case-crumb-name]');
        if (heading && crumb && heading.textContent !== crumb.textContent) refill(crumb, heading.cloneNode(true));
        if (heading && root.classList.contains('cc-case')) doc.title = heading.textContent.trim() + ' · Warden AI';
      }
      if (hadPlans !== '' && planIds(adopted) !== '') announce(adopted, restored);
    });
    tick();
  };

  var fetchParts = function () {
    return fetch(src, { credentials: 'same-origin', cache: 'no-store', headers: { accept: 'text/html' } })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (t) { if (t !== null && t !== '') { swap(t); return true; } return false; });
  };

  var liveRecord = false;
  var poll = function () {
    if (busy || doc.hidden) return;
    busy = true;
    var headers = { accept: 'application/json' };
    if (etag) headers['if-none-match'] = etag;
    (doc.wardenPollLive || fetch)('/live.json', { credentials: 'same-origin', cache: 'no-store', headers: headers })
      .then(function (r) {
        if (r.status === 304) { if (liveRecord) root.classList.remove('stale'); beat(); return null; }
        if (!r.ok) { root.classList.add('stale'); return null; }
        etag = r.headers.get('etag');
        return r.json();
      })
      .then(function (j) {
        if (!j || j.v !== 1) return null;
        try { doc.dispatchEvent(new CustomEvent('wardensec:live', { detail: j })); } catch (e) {}
        root.classList.remove('stale');
        liveRecord = j.live === true;
        if (!liveRecord) { root.classList.add('stale'); return null; }
        var last = j.heartbeat && j.heartbeat.last_event_at;
        if (typeof last === 'string') {
          root.querySelectorAll('[data-live-ago]').forEach(function (el) { el.setAttribute('data-at', last); });
        }
        beat();
        if (typeof j.version === 'string' && j.version !== version) {
          var want = j.version;
          // The version moves only once the parts arrived, so parts that did not arrive are asked for again on the next answer.
          return fetchParts().then(function (ok) {
            if (!ok) { etag = null; return; }
            version = want;
            root.setAttribute('data-version', version);
          });
        }
        return null;
      })
      .catch(function () { root.classList.add('stale'); })
      .then(function () { busy = false; tick(); });
  };

  // A case link still reaches its target when the surrounding details start folded.
  var openTarget = function () {
    var h = location.hash || '';
    if (h === '') return;
    var row = doc.getElementById(h.slice(1));
    if (!row || !root.contains(row)) return;
    var opened = false;
    for (var parent = row; parent && parent !== root; parent = parent.parentElement) {
      if (parent.tagName === 'DETAILS' && !parent.open) { parent.open = true; opened = true; }
    }
    if (opened && row.scrollIntoView) row.scrollIntoView({ block: 'center' });
  };
  if (typeof window !== 'undefined' && window.addEventListener) window.addEventListener('hashchange', openTarget);
  openTarget();

  tick();
  setInterval(tick, 1000);
  setInterval(poll, POLL_MS);
  doc.addEventListener('visibilitychange', function () { if (!doc.hidden) poll(); });
})();`;

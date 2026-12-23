import { CASE_JS } from "./client-case.js";
import { COMMAND_MENU_ROUTES, KEYBOARD_GO_MAP, KEYBOARD_SHEET_ROWS, KEYBOARD_TRUST_NOTE } from "./route-registry.js";
import { FINDING_STATE_GLOSSARY } from "./words/glossary.js";
import { ACCOUNT_STATUS_WORDS, CASE_STATUS_WORDS } from "./words/status.js";

const PANEL_STATE_LABELS: Readonly<Record<string, string>> = Object.fromEntries(
  Object.entries(FINDING_STATE_GLOSSARY).map(([k, v]) => [k, v.term]),
);

// tables stack on a phone. The labels are read by position from the header row's every cell, th and td alike: an empty
// corner cell over the row headings keeps its slot, so the labels after it stay over their own columns. Only the
// table's own head and body rows count: a table drawn inside a cell labels its own cells with its own headings.
export const TABLE_LABELS_JS = `(function (doc) {
  var tables = doc.querySelectorAll('main table');
  for (var t = 0; t < tables.length; t++) {
    var table = tables[t];
    var headRows = table.querySelectorAll(':scope > thead > tr');
    if (headRows.length === 0) continue;
    var heads = headRows[headRows.length - 1].children;
    if (heads.length === 0) continue;
    var rows = table.querySelectorAll(':scope > tbody > tr');
    for (var r = 0; r < rows.length; r++) {
      var cells = rows[r].children;
      var column = 0;
      for (var i = 0; i < cells.length; i++) {
        var cell = cells[i];
        var span = cell.colSpan || 1;
        var head = heads[column];
        column += span;
        if (!head || span !== 1 || cell.tagName !== 'TD' || cell.hasAttribute('data-label')) continue;
        var label = (head.textContent || '').trim();
        if (label !== '') cell.setAttribute('data-label', label);
      }
    }
  }
})(document);
`;

// Now under attack: after 20 s with no input while a plan waits for its signature, the banner's hidden coach line shows
// and its one action gets a ring. It shows once and stays; any motion is the stylesheet's, and only when the reader
// allows motion. A hidden tab is not idle time.
export const NOW_COACH_JS = String.raw`(function (doc) {
  'use strict';
  if (!doc.querySelector('[data-live-root][data-page="now"]')) return;
  var IDLE_MS = 20000;
  var last = Date.now();
  var shown = false;
  var poke = function () { last = Date.now(); };
  ['pointerdown', 'pointermove', 'keydown', 'wheel', 'touchstart', 'scroll'].forEach(function (t) {
    doc.addEventListener(t, poke, true);
  });
  var check = function () {
    setTimeout(check, 1000);
    if (doc.hidden) { if (!shown) last = Date.now(); return; }
    // Looked up on every tick: the live poll replaces the banner, and a redrafted plan brings a new action.
    var act = doc.querySelector('[data-live-root] a[data-primary]');
    var mark = doc.querySelector('[data-live-root] [data-coach]');
    if (!act || !mark) return;
    if (!shown && Date.now() - last < IDLE_MS) return;
    shown = true;
    if (mark.hidden) mark.hidden = false;
    if (!act.hasAttribute('data-coached')) act.setAttribute('data-coached', '');
  };
  setTimeout(check, 1000);
})(document);
`;

export const COPY_JS = String.raw`  // ---- copy a line the console will not write for you --------------------------------------------------------
  // The Settings page says where a git-only value lives and offers the exact line; this reads that value out of the
  // input beside the button, so nothing here builds markup and nothing here touches a value the server did not
  // already render. It is bound on the document because the fields can be replaced by a later render.
  doc.addEventListener('click', function (e) {
    var button = e.target && e.target.closest ? e.target.closest('[data-copy]') : null;
    if (!button) return;
    // The value beside the button, or the text of the element it names (a brief shown on the page as text).
    var from = button.getAttribute('data-copy-from');
    var field = from ? doc.getElementById(from) : button.previousElementSibling;
    if (!field) return;
    var text = typeof field.value === 'string' && field.value !== '' ? field.value : field.textContent;
    if (typeof text !== 'string') return;
    var status = from && doc.getElementById(from + '-status');
    button.focus({ preventScroll: true });
    var feedback = function (message) {
      if (!button.hasAttribute('data-copy-label')) button.setAttribute('data-copy-label', button.textContent || 'Copy');
      clearTimeout(button.copyTimer);
      button.textContent = message;
      button.copyTimer = setTimeout(function () {
        button.textContent = button.getAttribute('data-copy-label');
        button.removeAttribute('data-copy-label');
      }, 2000);
    };
    var done = function () {
      if (status) {
        field.hidden = true;
        status.textContent = 'Copied';
      } else {
        feedback('Copied');
      }
    };
    var manual = function () {
      if (status) {
        field.hidden = false;
        status.textContent = 'Not copied. Select and copy the text below.';
      } else {
        feedback('Copy manually');
      }
    };
    if (status) status.textContent = '';
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      try { navigator.clipboard.writeText(text).then(done, manual); }
      catch (_) { manual(); }
      return;
    }
    if (!doc.execCommand) { manual(); return; }
    if (status) field.hidden = false;
    try {
      if (typeof field.select === 'function') field.select();
      else {
        var range = doc.createRange();
        range.selectNodeContents(field);
        var sel = window.getSelection();
        sel.removeAllRanges();
        sel.addRange(range);
      }
      if (doc.execCommand('copy')) done(); else manual();
    } catch (_) { manual(); }
    finally { button.focus({ preventScroll: true }); }
  });

`;

// Each grid has one tab stop. Focus from a click or an arrow moves it within that grid.
export const NEWER_FINDINGS_KEYS_JS = String.raw`
  if (newer) newer.addEventListener('focusin', function (e) {
    var selected = e.target.closest('.row');
    if (!selected) return;
    newer.querySelectorAll('.row').forEach(function (row) {
      row.setAttribute('tabindex', row === selected ? '0' : '-1');
      if (row.tagName !== 'SUMMARY') row.setAttribute('aria-selected', row === selected ? 'true' : 'false');
    });
  });
  var newerKey = function (k, e) {
    if (!newer || !newer.contains(doc.activeElement)) return false;
    var links = [].filter.call(newer.querySelectorAll('.row'), function (row) {
      return row.offsetParent !== null && !row.hidden;
    });
    var index = links.indexOf(doc.activeElement);
    if (index < 0) return true;
    if (k === 'ArrowDown' || k === 'j') index++;
    else if (k === 'ArrowUp' || k === 'k') index--;
    else if (k === 'Home') index = 0;
    else if (k === 'End') index = links.length - 1;
    else return true;
    e.preventDefault();
    links[Math.max(0, Math.min(index, links.length - 1))].focus();
    return true;
  };`;

export const CONSOLE_JS =
  String.raw`(function () {
  'use strict';
  var doc = document;

  ${COPY_JS}

  // Settings › Licence: a chosen licence file is read into the form's text field, which is what posts. Text only, at
  // most 16 KiB; the file never leaves this tab any other way.
  doc.addEventListener('change', function (e) {
    var input = e.target;
    if (!input || !input.getAttribute || !input.files || !input.form) return;
    var name = input.getAttribute('data-fill');
    var into = name ? input.form.elements[name] : null;
    var file = input.files[0];
    if (!into || !file || file.size > 16384 || typeof FileReader === 'undefined') return;
    var reader = new FileReader();
    reader.onload = function () { if (typeof reader.result === 'string') into.value = reader.result.trim(); };
    reader.readAsText(file);
  });

  // ---- the live status poller ------------------------------------------------------------------------------------
  var live = doc.querySelectorAll('[data-live]');
  if (live.length > 0) {
    var refresh = function () {
      fetch('/api/status', { credentials: 'same-origin', headers: { accept: 'application/json' } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (s) {
          if (!s || typeof s !== 'object') return;
          if (!s.view || typeof s.view !== 'object') return;
          live.forEach(function (el) {
            var key = el.getAttribute('data-live');
            if (!key || !Object.prototype.hasOwnProperty.call(s.view, key)) return;
            var v = s.view[key];
            if (typeof v === 'string') el.textContent = v;
          });
        })
        .catch(function () {});
    };
    refresh();
    setInterval(refresh, 30000);
  }

  // ---- the command center: clocks, heartbeat and live sections (pages/now.ts) ------------------------------------
  // Only on a page that carries a live root. The clock, every "N s ago", every running duration and every "in …"
  // tick here each second from ISO times the server put in data-* attributes. /live.json is polled every 2.5 s with
  // the ETag it last answered, so a quiet install costs a 304; when its version moves, the page's own sections are
  // fetched from GET /now/live (the same server renderer as the first paint, escaped there) and swapped in place.
  // Items the tab has not seen before are marked so they slide in. Nothing here builds markup from a value: text is
  // written with textContent, and the fragment is parsed and adopted exactly as the findings row slice is.
  var liveRoot = doc.querySelector('[data-live-root]');
  // Every other shell page carries the attack strip under its header (html.ts ATTACK_SLOT) and the rail's live counts:
  // the same poll keeps them current there, so an attack that starts while the approver reads Findings lights the page.
  var strip = doc.querySelector('[data-attack-strip]');
  if (liveRoot || strip) {
    var two = function (n) { return n < 10 ? '0' + n : String(n); };
    var spanWords = function (ms) {
      var s = Math.max(0, Math.floor(ms / 1000));
      if (s < 60) return s + ' s';
      var m = Math.floor(s / 60);
      if (m < 60) return (s % 60 === 0 || m >= 10) ? m + ' min' : m + ' min ' + (s % 60) + ' s';
      var h = Math.floor(m / 60);
      if (h < 48) return m % 60 === 0 ? h + ' h' : h + ' h ' + (m % 60) + ' min';
      return Math.floor(h / 24) + ' days';
    };
    var stamp = function (el, name) {
      var t = Date.parse(el.getAttribute(name) || '');
      return isFinite(t) ? t : null;
    };
    var stale = false;
    var tickClocks = function () {
      var now = Date.now();
      var d = new Date(now);
      doc.querySelectorAll('[data-clock]').forEach(function (el) {
        el.textContent = two(d.getUTCHours()) + ':' + two(d.getUTCMinutes()) + ':' + two(d.getUTCSeconds()) + ' UTC';
      });
      doc.querySelectorAll('[data-ago]').forEach(function (el) {
        var t = stamp(el, 'data-ago');
        if (t === null) return;
        // A coarse age (the rail's one line) keeps its largest unit: "3 h ago", not "3 h 57 min ago".
        var words = spanWords(now - t);
        if (el.hasAttribute('data-coarse')) words = words.split(' ').slice(0, 2).join(' ');
        el.textContent = words + ' ago';
      });
      doc.querySelectorAll('[data-for]').forEach(function (el) {
        var t = stamp(el, 'data-for');
        if (t !== null) el.textContent = spanWords(now - t);
      });
      doc.querySelectorAll('[data-left]').forEach(function (el) {
        var t = stamp(el, 'data-left');
        if (t !== null) el.textContent = spanWords(Math.max(0, t - now));
      });
      doc.querySelectorAll('[data-until]').forEach(function (el) {
        var t = stamp(el, 'data-until');
        if (t !== null) el.textContent = t > now ? 'in ' + spanWords(t - now) : 'lapsed';
      });
      var beat = doc.querySelector('[data-beat]');
      var last = doc.querySelector('[data-hb=event]');
      if (beat && last) {
        var at = stamp(last, 'data-ago');
        beat.className = 'beat' + (stale ? ' stale' : (at === null || now - at > 600000 ? ' quiet' : ''));
      }
    };

    var seen = {};
    if (liveRoot) liveRoot.querySelectorAll('[data-key]').forEach(function (el) { seen[el.getAttribute('data-key')] = true; });
    var markNew = function (scope) {
      scope.querySelectorAll('[data-key]').forEach(function (el) {
        var key = el.getAttribute('data-key');
        if (!key || seen[key]) return;
        seen[key] = true;
        el.className = (el.className ? el.className + ' ' : '') + 'is-new';
        setTimeout(function () { el.className = el.className.replace(/\s*is-new/, ''); }, 4000);
      });
    };

    var page = liveRoot ? (liveRoot.getAttribute('data-page') || 'now') : '';
    var version = liveRoot ? (liveRoot.getAttribute('data-version') || '') : '';
    var etag = '';
    var busy = false;
    var heard = 0;
    var mine = false;

    var attackUpdates = doc.querySelector('[data-attack-updates]');
    var attackIds = function (root) {
      var state = root.querySelector('[data-attacks]');
      return state ? (state.getAttribute('data-attacks') || '').split(' ').filter(Boolean) : [];
    };

    // Preserve the item being read when a different-height section replaces the old DOM.
    var keepReading = function (change) {
      var view = doc.defaultView;
      var reading = view && view.scrollY > 0 ? doc.elementFromPoint(view.innerWidth / 2, view.innerHeight / 2) : null;
      var anchor = reading && reading.closest('[data-key], [data-sect]');
      var attr = anchor && (anchor.hasAttribute('data-key') ? 'data-key' : 'data-sect');
      var key = attr && anchor.getAttribute(attr);
      var top = key && anchor.getBoundingClientRect().top;
      change();
      if (!key) return;
      var next = Array.from(liveRoot.querySelectorAll('[' + attr + ']')).find(function (el) { return el.getAttribute(attr) === key; });
      if (next) view.scrollBy({ top: next.getBoundingClientRect().top - top, behavior: 'instant' });
    };

    var swap = function (markup) {
      var parsed = new DOMParser().parseFromString(markup, 'text/html');
      var fresh = parsed.querySelector('[data-live-root]');
      if (!fresh) return;
      if (attackUpdates) {
        var previous = attackIds(liveRoot);
        var added = attackIds(fresh).filter(function (id) { return previous.indexOf(id) < 0; });
        if (added.length) {
          attackUpdates.textContent = added.length === 1 ? 'A new attack is in progress.' : added.length + ' new attacks are in progress.';
        }
      }
      var quiet = fresh.getAttribute('data-home-quiet');
      if (quiet !== null) {
        liveRoot.setAttribute('data-home-quiet', quiet);
        paintHomeQuiet(quiet);
      }
      var have = {};
      liveRoot.querySelectorAll('[data-sect]').forEach(function (el) { have[el.getAttribute('data-sect')] = el; });
      var next = [].slice.call(fresh.querySelectorAll('[data-sect]'));
      var same = next.length === Object.keys(have).length && next.every(function (s) { return have[s.getAttribute('data-sect')]; });
      if (!same) {
        // The page's shape changed (a state with other sections): the whole root is replaced.
        var whole = doc.importNode(fresh, true);
        // The docked chat is not a section and the fragment never draws it: move the live node itself across, so
        // its transcript, its intent and what the approver is typing survive the swap.
        var dock = liveRoot.querySelector('.chat-dock');
        // The fragment marks where the dock goes (under attack it sits below Needs you); with no mark, under the state.
        if (dock) {
          var slot = whole.querySelector('[data-dock-slot]');
          var state = whole.querySelector('[data-sect="state"]') || whole.querySelector('[data-sect]');
          if (slot && slot.parentNode) slot.parentNode.replaceChild(dock, slot);
          else if (state && state.parentNode === whole) whole.insertBefore(dock, state.nextSibling);
          else whole.insertBefore(dock, whole.firstChild);
        }
        liveRoot.parentNode.replaceChild(whole, liveRoot);
        liveRoot = whole;
        markNew(liveRoot);
        return;
      }
      next.forEach(function (s) {
        var old = have[s.getAttribute('data-sect')];
        if (old.outerHTML === s.outerHTML) return;
        var copy = doc.importNode(s, true);
        // A sign button that still leads to the same place with the same words is the approver's target: the live
        // element moves into the new section rather than being redrawn under the cursor.
        old.querySelectorAll('a.sign').forEach(function (b) {
          var twin = null;
          copy.querySelectorAll('a.sign').forEach(function (n) {
            if (twin === null && n.getAttribute('href') === b.getAttribute('href') && n.textContent === b.textContent) twin = n;
          });
          if (twin && twin.parentNode) twin.parentNode.replaceChild(b, twin);
        });
        old.parentNode.replaceChild(copy, old);
        markNew(copy);
      });
    };

    var refresh = function () {
      return fetch('/now/live?page=' + encodeURIComponent(page), { credentials: 'same-origin', cache: 'no-store', headers: { accept: 'text/html' } })
        .then(function (r) { return r.ok ? r.text() : null; })
        .then(function (t) { if (t) { keepReading(function () { swap(t); }); tickClocks(); } });
    };

    var pulse = function () {
      var beat = doc.querySelector('[data-beat]');
      if (!beat) return;
      beat.className = beat.className + ' pulse';
      setTimeout(function () { beat.className = beat.className.replace(/\s*pulse/, ''); }, 160);
    };

    var setCount = function (href, n) {
      var a = doc.querySelector('.nav a[href="' + href + '"]');
      if (!a || typeof n !== 'number') return;
      var c = a.querySelector('.count');
      if (n <= 0) { if (c) a.removeChild(c); return; }
      if (!c) { c = doc.createElement('span'); c.className = 'count'; a.appendChild(c); }
      c.textContent = String(n);
    };

    // An unread answer keeps what the page drew and marks it stale: it never turns a live page into "not running".
    var setStale = function (on) {
      stale = on;
      var head = doc.querySelector('[data-livehead]');
      if (!head) return;
      var mark = head.querySelector('.stale-mark');
      if (on && !mark) {
        mark = doc.createElement('span');
        mark.className = 'stale-mark';
        mark.textContent = 'Stale: could not read the agent';
        head.insertBefore(mark, head.firstChild);
      } else if (!on && mark) {
        head.removeChild(mark);
      }
    };

    var CASE_HEX = /^[0-9a-f]{64}$/;
    // Text that carries quarantined names, written as text nodes with each ‹name› in its chip (model/cases.ts
    // nameChipHtml): built from elements and textContent, never parsed as markup.
    var nameText = function (el, str) {
      el.textContent = str.indexOf('‹') < 0 ? str : '';
      if (str.indexOf('‹') < 0) return;
      var re = /‹([^‹›\n]*)›/g, at = 0, m;
      while ((m = re.exec(str)) !== null) {
        if (m.index > at) el.appendChild(doc.createTextNode(str.slice(at, m.index)));
        var chip = doc.createElement('span');
        chip.className = 'nm';
        var open = doc.createElement('span');
        open.className = 'nm-q';
        open.textContent = '‹';
        var close = doc.createElement('span');
        close.className = 'nm-q';
        close.textContent = '›';
        chip.appendChild(open);
        chip.appendChild(doc.createTextNode(m[1]));
        chip.appendChild(close);
        el.appendChild(chip);
        at = m.index + m[0].length;
      }
      if (at < str.length) el.appendChild(doc.createTextNode(str.slice(at)));
    };

    var railAttack = doc.querySelector('[data-rail-attack]');
    var railCalm = doc.querySelector('[data-rail-calm]');
    var railStatus = doc.querySelector('[data-rail-status]');
    var paintHomeQuiet = function (quiet) {
      if (!railStatus) return;
      var attention = quiet !== 'yes';
      railStatus.textContent = attention ? 'Needs attention' : 'All quiet';
      railStatus.className = 'pill health ' + (attention ? 'health-look' : 'health-watching');
      railStatus.setAttribute('href', attention ? '#state' : '/install#health');
    };
    var paintRail = function (s) {
      if (!railAttack || !railCalm) return;
      if (s.live !== true && s.reason !== 'unread') return;
      var cases = Array.isArray(s.cases) ? s.cases : [];
      var attack = cases.find(function (c) {
        return c && c.status === 'active_attack' && typeof c.case_id === 'string' && CASE_HEX.test(c.case_id);
      });
      railAttack.textContent = attack ? ${JSON.stringify(ACCOUNT_STATUS_WORDS.under_attack)} : '';
      if (attack) {
        if (railAttack.setAttribute) railAttack.setAttribute('href', '/c/' + attack.case_id);
        if (railAttack.removeAttribute) railAttack.removeAttribute('aria-hidden');
      } else {
        if (railAttack.removeAttribute) railAttack.removeAttribute('href');
        if (railAttack.setAttribute) railAttack.setAttribute('aria-hidden', 'true');
      }
      railAttack.hidden = !attack;
      railCalm.hidden = !!attack;
      if (!railStatus) return;
      var homeQuiet = liveRoot && liveRoot.getAttribute('data-home-quiet');
      if (homeQuiet && s.reason !== 'unread') {
        paintHomeQuiet(homeQuiet === 'yes' && railStatus.hasAttribute('data-rail-healthy') ? 'yes' : 'no');
        return;
      }
      var counts = s.counters || {};
      var live = s.reason === 'unread' || counts.needs_you > 0 || counts.suspected > 0;
      var held = railStatus.hasAttribute('data-rail-held');
      var defendAttention = railStatus.hasAttribute('data-rail-defend-attention');
      var attention = live || held || defendAttention || !railStatus.hasAttribute('data-rail-healthy');
      railStatus.textContent = attention ? 'Needs attention' : 'All quiet';
      railStatus.className = 'pill health ' + (attention ? 'health-look' : 'health-watching');
      railStatus.setAttribute('href', !live && held && !defendAttention ? '/' : attention ? '/needs' : '/install#health');
    };

    var paintStrip = function (s) {
      if (!strip) return;
      var word = strip.querySelector('b');
      var text = strip.querySelector('[data-attack-text]');
      var link = strip.querySelector('[data-attack-link]');
      if (!word || !text || !link) return;
      if (s.live !== true) {
        if (s.reason !== 'unread') {
          word.textContent = '';
          text.textContent = '';
          link.textContent = '';
          if (link.removeAttribute) link.removeAttribute('href');
          if (strip.setAttribute) strip.setAttribute('aria-hidden', 'true');
          strip.hidden = true;
          return;
        }
        strip.className = 'attack-strip strip-unread';
        if (strip.setAttribute) strip.setAttribute('role', 'status');
        if (strip.removeAttribute) strip.removeAttribute('aria-hidden');
        word.textContent = 'Could not read the agent';
        text.textContent = 'The live record did not answer; that does not mean your accounts are quiet. Health says why.';
        link.textContent = 'Health';
        if (link.setAttribute) link.setAttribute('href', '/install#health');
        strip.hidden = false;
        return;
      }
      var active = (Array.isArray(s.cases) ? s.cases : []).filter(function (c) {
        return c && c.status === 'active_attack' && typeof c.case_id === 'string' && CASE_HEX.test(c.case_id);
      });
      // The page about one case (html.ts data-attack-case) already says that case: the strip names another, or hides.
      var own = doc.body ? doc.body.getAttribute('data-attack-case') : null;
      var others = active.filter(function (c) { return c.case_id !== own; });
      if (others.length === 0) {
        word.textContent = '';
        text.textContent = '';
        link.textContent = '';
        if (link.removeAttribute) link.removeAttribute('href');
        if (strip.setAttribute) strip.setAttribute('aria-hidden', 'true');
        strip.hidden = true;
        return;
      }
      strip.className = 'attack-strip';
      if (strip.setAttribute) strip.setAttribute('role', 'alert');
      if (strip.removeAttribute) strip.removeAttribute('aria-hidden');
      word.textContent = ${JSON.stringify(CASE_STATUS_WORDS.active_attack)} + (active.length > 1 ? ' (' + active.length + ' cases)' : '');
      nameText(text, typeof others[0].headline === 'string' ? others[0].headline : '');
      link.textContent = 'Open the case';
      if (link.setAttribute) link.setAttribute('href', '/c/' + others[0].case_id);
      strip.hidden = false;
    };

    // One answer from /live.json, whoever fetched it. Returns a promise when the page's sections need a refetch.
    var apply = function (s) {
      if (!s || typeof s !== 'object') return null;
      paintStrip(s);
      paintRail(s);
      if (s.live !== true) {
        if (s.reason !== 'none') { setStale(true); return null; }
        // The source went away: a page drawn live is now wrong, and the honest page for it is a fresh one.
        if (liveRoot && version !== '') location.reload();
        return null;
      }
      setStale(false);
      // A page drawn while the agent was not running, or could not be read, is redrawn whole once it answers.
      if (liveRoot && version === '') { location.reload(); return null; }
      var hb = s.heartbeat || {};
      var ev = doc.querySelector('[data-hb=event]');
      if (ev && typeof hb.last_event_at === 'string' && isFinite(Date.parse(hb.last_event_at))) ev.setAttribute('data-ago', hb.last_event_at);
      var rd = doc.querySelector('[data-hb=read]');
      if (rd && typeof hb.last_full_read_at === 'string' && isFinite(Date.parse(hb.last_full_read_at))) rd.setAttribute('data-ago', hb.last_full_read_at);
      var c = s.counters || {};
      setCount('/cases', (c.active || 0) + (c.suspected || 0));
      tickClocks();
      if (liveRoot && typeof s.version === 'string' && s.version !== version) { version = s.version; return refresh(); }
      return null;
    };

    // Another poller on the page (the case page, a plan, the chat) says what it heard as 'wardensec:live'; while
    // those answers arrive this one does not fetch, so a page polls /live.json once however many panels it carries.
    doc.addEventListener('wardensec:live', function (e) {
      if (mine || !e || !e.detail) return;
      heard = Date.now();
      apply(e.detail);
    });

    var pollLive = function () {
      if (busy || doc.hidden || Date.now() - heard < 4000) return;
      busy = true;
      var headers = { accept: 'application/json' };
      if (etag) headers['if-none-match'] = etag;
      (doc.wardenPollLive || fetch)('/live.json', { credentials: 'same-origin', cache: 'no-store', headers: headers })
        .then(function (r) {
          if (r.status === 304) return null;
          if (!r.ok) return null;
          var e = r.headers && r.headers.get ? r.headers.get('etag') : null;
          etag = e || '';
          return r.json();
        })
        .then(function (s) {
          pulse();
          if (!s || typeof s !== 'object') return null;
          mine = true;
          try { doc.dispatchEvent(new CustomEvent('wardensec:live', { detail: s })); } catch (err) {}
          mine = false;
          return apply(s);
        })
        .catch(function () {})
        .then(function () { busy = false; });
    };

    tickClocks();
    setInterval(function () { tickClocks(); }, 1000);
    setInterval(pollLive, 2500);
    doc.addEventListener('visibilitychange', function () { if (!doc.hidden) pollLive(); });

    // Now's own state (A3.1 "Live"): GET /api/now every 15 s, from the same computation as the page. The state can
    // move while the live source's version does not (the last complete read ages into Not watching, or no source is
    // wired at all), so when its key moves the sections are fetched and swapped as above.
    var nowKey = liveRoot ? liveRoot.getAttribute('data-now') : null;
    var defendKey = liveRoot ? liveRoot.getAttribute('data-defend-key') : null;
    if (nowKey !== null) {
      setInterval(function () {
        if (doc.hidden) return;
        fetch('/api/now', { credentials: 'same-origin', cache: 'no-store', headers: { accept: 'application/json' } })
          .then(function (r) { return r.ok ? r.json() : null; })
          .then(function (n) {
            if (!n || typeof n.key !== 'string') return null;
            var defend = typeof n.defend === 'string' ? n.defend : null;
            if (n.key === nowKey && defend === defendKey) return null;
            nowKey = n.key;
            defendKey = defend;
            return refresh();
          })
          .catch(function () {});
      }, 15000);
    }
  }

  // ---- the rail under a banner -----------------------------------------------------------------------------------
  // A banner above the app (the demo's) pushes the rail down; the rail is sized to the window less that height
  // (css.ts --banner-h). The banner's own declared height is a first guess for the paint before this runs; the height
  // measured here is what the rail is sized to, so a banner that wraps or grows never clips the rail's foot.
  var app = doc.querySelector('.app');
  var root = doc.documentElement;
  if (app && root && root.style) {
    var setBanner = function () {
      var banner = doc.querySelector('.demo-banner');
      var top = banner ? banner.getBoundingClientRect().height : 0;
      root.style.setProperty('--banner-h', Math.max(0, Math.round(top)) + 'px');
    };
    setBanner();
    window.addEventListener('resize', setBanner);
    var pageHead = doc.querySelector('.pagehead');
    if (pageHead && typeof ResizeObserver === 'function') {
      new ResizeObserver(function () {
        root.style.setProperty('--pagehead-h', pageHead.getBoundingClientRect().height + 'px');
      }).observe(pageHead);
    }
  }

  // ---- the phone bar's More ---------------------------------------------------------------------------------------
  // Under 720px the rail is one row; More opens the other rows and the run status. The link works without script (it
  // targets the rail, html.ts); with script it toggles in place and says so to a screen reader.
  var more = doc.querySelector('.nav-more');
  var rail = doc.getElementById('main-nav');
  if (more && rail) {
    more.addEventListener('click', function (e) {
      e.preventDefault();
      var open = !rail.hasAttribute('data-open');
      if (open) rail.setAttribute('data-open', ''); else rail.removeAttribute('data-open');
      more.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  }

  // ---- a long page's section list (nav.toc) -------------------------------------------------------------------
  // The link of the section being read carries aria-current, so the sticky list says where the reader is.
  doc.querySelectorAll('nav.toc').forEach(function (toc) {
    var links = [].slice.call(toc.querySelectorAll('a[href^="#"]'));
    var targets = links.map(function (a) { return doc.getElementById(decodeURIComponent((a.getAttribute('href') || '').slice(1))); });
    if (links.length === 0) return;
    var mark = function () {
      var best = -1;
      var line = 120;
      targets.forEach(function (t, i) { if (t && t.getBoundingClientRect().top <= line) best = i; });
      if (best < 0) best = 0;
      // At the foot of the page the last sections cannot scroll up to the line: the last one is the one being read.
      var root = doc.scrollingElement || doc.documentElement;
      if (root.scrollHeight > window.innerHeight + 2 && window.scrollY + window.innerHeight >= root.scrollHeight - 2) best = links.length - 1;
      links.forEach(function (a, i) {
        if (i === best) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current');
      });
    };
    var queued = false;
    window.addEventListener('scroll', function () {
      if (queued) return;
      queued = true;
      requestAnimationFrame(function () { queued = false; mark(); });
    }, { passive: true });
    mark();
  });

  var typing = function (el) {
    if (!el) return false;
    var tag = el.tagName;
    return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || el.isContentEditable === true;
  };

  // ---- top-bar Help link opens the shared glossary disclosure ----------------------------------------------------
  doc.addEventListener('click', function (e) {
    var link = e.target && e.target.closest ? e.target.closest('a.help-link[href="#console-help"]') : null;
    if (!link) return;
    var help = doc.getElementById('console-help');
    var box =
      help && help.tagName === 'DETAILS'
        ? help
        : help && help.nextElementSibling && help.nextElementSibling.tagName === 'DETAILS'
          ? help.nextElementSibling
          : help && help.closest
            ? help.closest('details')
            : null;
    if (box) {
      box.open = true;
      var sum = box.querySelector('summary');
      if (sum && sum.focus) sum.focus();
    }
  });

  // Keep the path to the active dialog interactive, including when the panel is nested inside the list layout.
  var modal = null;
  var opener = null;
  var blocked = [];
  var releaseModal = function () {
    blocked.forEach(function (el) { el.inert = false; });
    blocked = [];
    if (modal === menu) {
      menuInput.setAttribute('aria-expanded', 'false');
      menuInput.removeAttribute('aria-activedescendant');
    }
    if (modal === panel) panel.removeAttribute('aria-modal');
    modal = null;
  };
  var showModal = function (target, trigger) {
    if (modal === target) return;
    leader = false;
    if (modal) {
      modal.hidden = true;
      releaseModal();
    } else {
      opener = trigger || doc.activeElement;
    }
    modal = target;
    modal.hidden = false;
    for (var node = target; node && node !== doc.body; node = node.parentElement) {
      if (!node.parentElement) break;
      for (var sibling of node.parentElement.children) {
        if (sibling !== node && !sibling.inert) {
          sibling.inert = true;
          blocked.push(sibling);
        }
      }
    }
  };
  var closeModal = function () {
    modal.hidden = true;
    releaseModal();
    if (opener) opener.focus();
    opener = null;
  };
  var cycleFocus = function (e) {
    var stops = modal.querySelectorAll('input,button,a[href]');
    var first = stops[0];
    var last = stops[stops.length - 1];
    if (!modal.contains(doc.activeElement) || doc.activeElement === (e.shiftKey ? first : last)) {
      e.preventDefault();
      (e.shiftKey ? last : first).focus();
    }
  };

  // ---- the command menu ------------------------------------------------------------------------------------------
  // Cmd/Ctrl+K is the keyboard front door, generated from the same canonical route registry as the keyboard sheet.
  var menu = null;
  var menuInput = null;
  var menuList = null;
  var menuItems = [];
  var menuAt = 0;
  var menuStatus = null;
  var COMMANDS = [];
  var CMD_ROUTES = ${JSON.stringify(COMMAND_MENU_ROUTES.map((r) => [r.label, r.href, r.hint ?? ""]))};

  var buildCommands = function () {
    var out = [];
    var seenHref = {};
    var hasNav = doc.querySelectorAll('.nav a').length > 1;
    if (hasNav) {
      CMD_ROUTES.forEach(function (r) {
        seenHref[r[1]] = true;
        out.push({ group: 'Go to', label: r[0], hint: r[2] || '', run: function () { location.href = r[1]; } });
      });
    }
    doc.querySelectorAll('.nav a').forEach(function (a) {
      var href = a.getAttribute('href') || '/';
      if (seenHref[href]) return;
      seenHref[href] = true;
      out.push({ group: 'Go to', label: (a.textContent || '').replace(/\s*\d+$/, '').trim(), run: function () { location.href = href; } });
    });
    doc.querySelectorAll('.chips .chip').forEach(function (c) {
      var sev = (c.getAttribute('data-sev') || '').trim();
      if (!sev) return;
      out.push({ group: 'Filter', label: 'Severity ' + sev, run: function () { location.href = c.getAttribute('href') || '/findings'; } });
    });
    if (results) {
      out.push({ group: 'Filter', label: 'Search these findings', hint: '/', run: function () { openSearch(); } });
    }
    out.push({ group: 'Help', label: 'Keyboard shortcuts', hint: '?', run: openSheet });
    return out;
  };

  var renderMenu = function (q) {
    while (menuList.firstChild) menuList.removeChild(menuList.firstChild);
    menuItems = [];
    var needle = q.toLowerCase();
    var matched = COMMANDS.filter(function (c) { return c.label.toLowerCase().indexOf(needle) >= 0; });
    menuStatus.textContent = matched.length === 0 ? 'Nothing here matches "' + q + '".' : '';
    var lastGroup = '';
    matched.forEach(function (c) {
      if (c.group !== lastGroup) {
        lastGroup = c.group;
        var h = doc.createElement('li');
        h.className = 'cmdk-group';
        h.setAttribute('role', 'presentation');
        h.textContent = c.group;
        menuList.appendChild(h);
      }
      var li = doc.createElement('li');
      li.className = 'cmdk-item';
      li.id = 'cmdk-option-' + COMMANDS.indexOf(c);
      li.setAttribute('role', 'option');
      li.setAttribute('aria-selected', 'false');
      var name = doc.createElement('span');
      name.textContent = c.label;
      li.appendChild(name);
      if (c.hint) {
        var k = doc.createElement('span');
        k.className = 'hint';
        k.textContent = c.hint;
        li.appendChild(k);
      }
      li.addEventListener('click', function () { closeModal(); c.run(); });
      menuList.appendChild(li);
      menuItems.push({ el: li, cmd: c });
    });
    menuAt = 0;
    markMenu();
  };

  var markMenu = function () {
    menuItems.forEach(function (it, i) { it.el.setAttribute('aria-selected', i === menuAt ? 'true' : 'false'); });
    var at = menuItems[menuAt];
    if (at) menuInput.setAttribute('aria-activedescendant', at.el.id);
    else menuInput.removeAttribute('aria-activedescendant');
    if (at && at.el.scrollIntoView) at.el.scrollIntoView({ block: 'nearest' });
  };

  var ensureMenu = function () {
    if (menu) return;
    menu = doc.createElement('div');
    menu.className = 'cmdk';
    menu.hidden = true;
    var box = doc.createElement('div');
    box.className = 'cmdk-box';
    box.setAttribute('role', 'dialog');
    box.setAttribute('aria-modal', 'true');
    box.setAttribute('aria-label', 'Command menu');
    var head = doc.createElement('div');
    head.className = 'cmdk-head';
    menuInput = doc.createElement('input');
    menuInput.className = 'cmdk-input';
    menuInput.setAttribute('type', 'text');
    menuInput.setAttribute('role', 'combobox');
    menuInput.setAttribute('aria-autocomplete', 'list');
    menuInput.setAttribute('aria-controls', 'cmdk-list');
    menuInput.setAttribute('aria-expanded', 'false');
    menuInput.setAttribute('placeholder', 'Type a command or a page');
    menuInput.setAttribute('aria-label', 'Command menu');
    var closeBtn = doc.createElement('button');
    closeBtn.className = 'dialog-close';
    closeBtn.setAttribute('type', 'button');
    closeBtn.setAttribute('aria-label', 'Close command menu');
    closeBtn.textContent = 'Close';
    closeBtn.addEventListener('click', closeModal);
    head.appendChild(menuInput);
    head.appendChild(closeBtn);
    menuList = doc.createElement('ul');
    menuList.className = 'cmdk-list';
    menuList.id = 'cmdk-list';
    menuList.setAttribute('role', 'listbox');
    menuList.setAttribute('aria-label', 'Commands');
    box.appendChild(head);
    box.appendChild(menuList);
    menuStatus = doc.createElement('div');
    menuStatus.className = 'cmdk-empty';
    menuStatus.setAttribute('role', 'status');
    box.appendChild(menuStatus);
    menu.appendChild(box);
    doc.body.appendChild(menu);
    menuInput.addEventListener('input', function () { renderMenu(menuInput.value); });
    menu.addEventListener('mousedown', function (e) { if (e.target === menu) { e.preventDefault(); closeModal(); } });
  };

  var openMenu = function () {
    ensureMenu();
    COMMANDS = buildCommands();
    showModal(menu);
    menuInput.setAttribute('aria-expanded', 'true');
    menuInput.value = '';
    renderMenu('');
    menuInput.focus();
  };

  // ---- the shortcut sheet ----------------------------------------------------------------------------------------
  var sheet = null;
  var sheetClose = null;
  var SHORTCUTS = ${JSON.stringify(KEYBOARD_SHEET_ROWS)};

  var openSheet = function () {
    if (!sheet) {
      sheet = doc.createElement('div');
      sheet.className = 'sheet';
      sheet.hidden = true;
      var box = doc.createElement('div');
      box.className = 'sheet-box';
      box.setAttribute('role', 'dialog');
      box.setAttribute('aria-modal', 'true');
      box.setAttribute('aria-labelledby', 'sheet-title');
      var head = doc.createElement('div');
      head.className = 'sheet-head';
      var h = doc.createElement('h2');
      h.id = 'sheet-title';
      h.textContent = 'Keyboard';
      sheetClose = doc.createElement('button');
      sheetClose.className = 'dialog-close';
      sheetClose.setAttribute('type', 'button');
      sheetClose.setAttribute('aria-label', 'Close keyboard shortcuts');
      sheetClose.textContent = 'Close';
      sheetClose.addEventListener('click', closeModal);
      head.appendChild(h);
      head.appendChild(sheetClose);
      box.appendChild(head);
      var dl = doc.createElement('dl');
      SHORTCUTS.forEach(function (row) {
        var dt = doc.createElement('dt');
        dt.textContent = row[0];
        var dd = doc.createElement('dd');
        dd.textContent = row[1];
        dl.appendChild(dt);
        dl.appendChild(dd);
      });
      box.appendChild(dl);
      var note = doc.createElement('p');
      note.className = 'panel-hint';
      note.textContent = ${JSON.stringify(KEYBOARD_TRUST_NOTE)};
      box.appendChild(note);
      sheet.appendChild(box);
      doc.body.appendChild(sheet);
      sheet.addEventListener('mousedown', function (e) { if (e.target === sheet) { e.preventDefault(); closeModal(); } });
    }
    showModal(sheet);
    sheetClose.focus();
  };

  // ---- the list --------------------------------------------------------------------------------------------------
  var list = doc.querySelector('.withpanel .list[role=grid]') || doc.querySelector('.list[role=grid]');
  var newer = doc.querySelector('[data-hourly-found] .list[role=grid]');
  if (list === newer) list = null;
  ${NEWER_FINDINGS_KEYS_JS}
  var results = list || doc.querySelector('.withpanel[tabindex]');
  var panel = doc.getElementById('panel');
  var rows = [];
  var at = -1;
  var searchBox = null;

  var collect = function () {
    var cur = rows[at];
    rows = [];
    if (panel) list.querySelectorAll('[data-preview-row]').forEach(function (b) { b.hidden = false; });
    var all = list.querySelectorAll('.row');
    all.forEach(function (r) {
      if (r.offsetParent === null || r.hidden || r.getAttribute('data-filtered') === 'out') return;
      for (var n = r.parentNode; n && n !== list; n = n.parentNode) {
        if (n.tagName === 'DETAILS' && n !== r.parentNode && !n.hasAttribute('open')) return;
      }
      rows.push(r);
    });
    at = rows.indexOf(cur);
    all.forEach(function (r) {
      if (r !== rows[at]) {
        r.setAttribute('tabindex', '-1');
        r.setAttribute('aria-selected', 'false');
      }
    });
    if (at >= 0) return;
    if (rows.length) moveTo(0, false);
    else if (panel && !panel.hidden) togglePanel(false);
  };

  // The appended slice continues the group the list already ends on, so its leading rows arrive without a header of
  // their own. Left as a second .rows block they would sit under the previous group's heading while being counted by
  // nothing, so they are moved into the block that heading owns.
  var mergeRows = function () {
    if (!list) return;
    var blocks = [].slice.call(list.childNodes);
    for (var i = 1; i < blocks.length; i += 1) {
      var here = blocks[i];
      var prev = blocks[i - 1];
      if (!here.className || here.className !== 'rows' || !prev.className || prev.className !== 'rows') continue;
      [].slice.call(here.childNodes).forEach(function (n) { prev.appendChild(n); });
      list.removeChild(here);
    }
  };

  // A group header states how many of its severity this page holds and how many the whole filtered set holds. After a
  // slice is appended the first half has changed, so it is restated rather than left saying what page one said.
  var recount = function () {
    if (!list) return;
    list.querySelectorAll('.group').forEach(function (g) {
      var body = g.nextElementSibling;
      var count = g.querySelector('.count');
      if (!body || !count) return;
      var here = body.querySelectorAll('.row').length;
      var total = g.getAttribute('data-total');
      count.textContent = total && Number(total) > here ? here + ' of ' + total : String(here);
    });
  };

  // The cursor is not focus. One row is tabindex="0" and the rest -1, so Tab keeps moving between landmarks rather
  // than through fifty rows, and the cursor row carries aria-selected.
  var moveTo = function (i, focusIt) {
    if (!rows.length) return;
    if (rows[at]) {
      rows[at].setAttribute('aria-selected', 'false');
      rows[at].setAttribute('tabindex', '-1');
    }
    at = Math.max(0, Math.min(i, rows.length - 1));
    var row = rows[at];
    row.setAttribute('aria-selected', 'true');
    row.setAttribute('tabindex', '0');
    if (focusIt !== false) row.focus();
    fillPanel(row);
  };

  var step = function (delta) {
    var active = doc.activeElement;
    if (active && (active.hasAttribute('data-group') || active.tagName === 'SUMMARY')) {
      moveTo(at);
    } else moveTo(at + delta);
  };

  var STATE_LABELS = {};
  ${JSON.stringify(Object.entries(PANEL_STATE_LABELS))}.forEach(function (pair) { STATE_LABELS[pair[0]] = pair[1]; });
  var fillPanel = function (row) {
    if (!panel || panel.hidden) return;
    panel.setAttribute('role', 'dialog');
    panel.setAttribute('aria-label', 'Finding details');
    panel.scrollTop = 0;
    var peek = row.nextElementSibling;
    var title = row.querySelector('.title');
    while (panel.firstChild) panel.removeChild(panel.firstChild);
    var head = doc.createElement('div');
    head.className = 'panel-head';
    var h = doc.createElement('h2');
    h.className = 'panel-title';
    h.textContent = row.getAttribute('data-title') || (title ? title.textContent || '' : '');
    var closeBtn = doc.createElement('button');
    closeBtn.className = 'panel-close';
    closeBtn.setAttribute('type', 'button');
    closeBtn.setAttribute('aria-label', 'Close finding details');
    closeBtn.textContent = 'Close';
    closeBtn.addEventListener('click', function () { togglePanel(false); });
    head.appendChild(h);
    head.appendChild(closeBtn);
    panel.appendChild(head);
    var hint = doc.createElement('p');
    hint.className = 'panel-hint';
    hint.textContent = '\u2190 / Esc to close';
    panel.appendChild(hint);
    var whyText = row.getAttribute('data-why') || '';
    var fixText = row.getAttribute('data-fix') || '';
    var src = peek && peek.className === 'peek' ? peek.querySelector('.src') : null;
    if (whyText) {
      var wp = doc.createElement('p');
      wp.textContent = whyText;
      panel.appendChild(wp);
    } else if (peek && peek.className === 'peek') {
      var sentence = doc.createElement('p');
      sentence.textContent = (peek.textContent || '').replace(src ? src.textContent || '' : '', '').trim();
      panel.appendChild(sentence);
    }
    if (fixText) {
      var fp = doc.createElement('div');
      fp.className = 'panel-fix';
      var fl = doc.createElement('strong');
      fl.textContent = 'Fix: ';
      fp.appendChild(fl);
      fp.appendChild(doc.createTextNode(fixText));
      panel.appendChild(fp);
    }
    var rawState = row.getAttribute('data-state') || '';
    var stateLabel = STATE_LABELS[rawState.toUpperCase()] || rawState;
    var dl = doc.createElement('dl');
    dl.className = 'panel-kv';
    var severity = row.getAttribute('data-sev') || '';
    [['Severity', severity.charAt(0).toUpperCase() + severity.slice(1)], ['State', stateLabel],
     ['Where', text(row, '.c-where')], ['Resource', text(row, '[data-resource]') || text(row, '.c-res')],
     ['First seen by Warden', row.getAttribute('data-first-seen') || ''], ['Age', text(row, '.c-age')]]
      .forEach(function (pair) {
        if (!pair[1]) return;
        var dt = doc.createElement('dt');
        dt.textContent = pair[0];
        var dd = doc.createElement('dd');
        dd.textContent = pair[1];
        dl.appendChild(dt);
        dl.appendChild(dd);
      });
    panel.insertBefore(dl, hint);
    var href = row.getAttribute('href');
    var awsUrl = row.getAttribute('data-aws-url');
    if (href || awsUrl) {
      var acts = doc.createElement('p');
      acts.className = 'button-row';
      if (href) {
        var go = doc.createElement('a');
        go.className = 'button secondary';
        go.setAttribute('href', href);
        go.textContent = 'Open finding';
        acts.appendChild(go);
        var quiet = doc.createElement('a');
        quiet.className = 'button secondary';
        quiet.setAttribute('href', href + '#decide');
        quiet.textContent = 'Not a problem';
        acts.appendChild(quiet);
      }
      if (awsUrl) {
        var aws = doc.createElement('a');
        aws.className = 'button secondary';
        aws.setAttribute('href', awsUrl);
        aws.setAttribute('target', '_blank');
        aws.setAttribute('rel', 'noopener noreferrer');
        aws.textContent = 'Open in AWS Console';
        acts.appendChild(aws);
      }
      panel.insertBefore(acts, dl);
    }
    if (src && src.textContent) {
      var ev = doc.createElement('p');
      ev.className = 'panel-ev';
      ev.textContent = src.textContent;
      panel.appendChild(ev);
    }
  };

  var text = function (row, sel) {
    var el = row.querySelector(sel);
    return el ? (el.textContent || '').trim() : '';
  };

  var syncPanel = function () {
    if (panel.hidden) return;
    if (getComputedStyle(panel).position === 'fixed') {
      if (modal && modal !== panel) {
        if (panel.contains(opener)) opener = rows[at];
        panel.hidden = true;
      } else if (!modal) {
        showModal(panel, rows[at]);
        panel.setAttribute('aria-modal', 'true');
        panel.querySelector('.panel-close').focus();
      }
    } else if (modal === panel) {
      releaseModal();
      opener = null;
    }
  };
  if (panel && typeof window !== 'undefined') window.addEventListener('resize', syncPanel);
  doc.addEventListener('click', function (e) {
    if (panel && modal === panel && !panel.contains(e.target)) {
      e.preventDefault();
      closeModal();
    }
  }, true);

  var togglePanel = function (open) {
    if (!panel) return;
    if (open && rows[at]) {
      panel.hidden = false;
      fillPanel(rows[at]);
      if (typeof window !== 'undefined') syncPanel();
    } else if (!open && !panel.hidden) {
      if (modal === panel) closeModal();
      else {
        panel.hidden = true;
        if (rows[at]) rows[at].focus();
      }
    }
  };

  // ---- server-backed search (progressive enhancement) --------------------------------------------------------------
  // The search input is rendered by the server inside the GET filter form so search runs across the complete
  // canonical findings set before pagination. Pressing / focuses that input; plain form submit works with JS off.
  var applyFilter = function () {
    // Filtering runs server-side over the full findings dataset; no client-only row hiding.
  };

  var mountSearch = function () {
    if (!results || searchBox) return;
    searchBox = doc.querySelector('input[name="q"]') || doc.querySelector('.search');
    if (!searchBox) return;
    searchBox.addEventListener('keydown', function (e) {
      if (e.key === 'Escape') {
        e.preventDefault();
        (rows[at] || results).focus();
      }
    });
  };

  var openSearch = function () {
    if (!results) return;
    mountSearch();
    if (searchBox) {
      searchBox.focus();
      if (typeof searchBox.select === 'function') searchBox.select();
    }
  };

  // ---- load more, without re-sending the shell ---------------------------------------------------------------------
  var wireMore = function () {
    var more = list ? list.querySelector('.more-rows') : null;
    if (!more) return;
    more.addEventListener('click', function (e) {
      e.preventDefault();
      var page = more.getAttribute('data-more');
      var groups = list.querySelectorAll('.group');
      var lastGroup = groups.length > 0 ? groups[groups.length - 1].getAttribute('data-group') : '';
      var url = '/findings/rows' + location.search + (location.search ? '&' : '?') + 'page=' + encodeURIComponent(page) +
        (lastGroup ? '&from=' + encodeURIComponent(lastGroup) : '');
      more.textContent = 'Loading';
      fetch(url, { credentials: 'same-origin', headers: { accept: 'text/html' } })
        .then(function (r) { return r.ok ? r.text() : null; })
        .then(function (t) {
          if (t === null) { more.textContent = 'That did not load. Reload the page.'; return; }
          var parsed = new DOMParser().parseFromString('<div>' + t + '</div>', 'text/html');
          var holder = parsed.body.firstChild;
          // A static list of the children first. importNode copies rather than moves, so walking holder.firstChild
          // while inserting copies of it never empties holder and the loop does not end.
          var kids = holder ? [].slice.call(holder.childNodes) : [];
          kids.forEach(function (n) { list.insertBefore(doc.importNode(n, true), more); });
          // The fetched page ends with its own link to the page after it, saying how many it loads, or with none
          // when every row is drawn; this one is spent.
          list.removeChild(more);
          mergeRows();
          wireFolds();
          collect();
          recount();
          applyFilter();
          wireMore();
        })
        .catch(function () { more.textContent = 'That did not load. Reload the page.'; });
    });
  };

  var wireFolds = function () {
    list.querySelectorAll('details.row-fold').forEach(function (d) { d.addEventListener('toggle', collect); });
  };

  mountSearch();
  if (list) {
    collect();
    wireMore();
    doc.querySelectorAll('.group').forEach(function (g) {
      g.addEventListener('click', function () {
        g.setAttribute('aria-expanded', g.getAttribute('aria-expanded') === 'true' ? 'false' : 'true');
        collect();
      });
    });
    wireFolds();
    list.addEventListener('click', function (e) {
      var preview = e.target && e.target.closest ? e.target.closest('[data-preview-row]') : null;
      if (preview) {
        var index = rows.indexOf(doc.getElementById(preview.getAttribute('data-preview-row')));
        if (index >= 0) { moveTo(index, false); togglePanel(true); }
        return;
      }
      var row = e.target && e.target.closest ? e.target.closest('.row') : null;
      if (!row) return;
      var i = rows.indexOf(row);
      if (i >= 0) moveTo(i, false);
    });
  }

  // ---- keys ----------------------------------------------------------------------------------------------------
  var leader = false;
  var GO = {};
  ${JSON.stringify(Object.entries(KEYBOARD_GO_MAP))}.forEach(function (pair) { GO[pair[0]] = pair[1]; });

  doc.addEventListener('keydown', function (e) {
    if (e.defaultPrevented) return;
    var k = e.key;
    if ((e.metaKey || e.ctrlKey) && (k === 'k' || k === 'K')) { e.preventDefault(); openMenu(); return; }
    if (modal) {
      if (k === 'Escape' || (modal === panel && k === 'ArrowLeft') || (modal === sheet && k === '?')) {
        e.preventDefault();
        closeModal();
      } else if (k === 'Tab') cycleFocus(e);
      else if (k === '?' && !typing(doc.activeElement)) { e.preventDefault(); openSheet(); }
      else if (modal === menu && (e.target === menuInput || menuList.contains(e.target))) {
        if (k === 'ArrowDown') { e.preventDefault(); menuAt = Math.min(menuAt + 1, menuItems.length - 1); markMenu(); }
        else if (k === 'ArrowUp') { e.preventDefault(); menuAt = Math.max(menuAt - 1, 0); markMenu(); }
        else if (k === 'Enter' && menuItems[menuAt]) { e.preventDefault(); var c = menuItems[menuAt].cmd; closeModal(); c.run(); }
      }
      return;
    }
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    if (typing(doc.activeElement)) return;

    if (leader) {
      leader = false;
      if (Object.prototype.hasOwnProperty.call(GO, k)) { e.preventDefault(); location.href = GO[k]; return; }
    }
    if (k === 'g') { leader = true; setTimeout(function () { leader = false; }, 1200); return; }
    if (k === '?') { e.preventDefault(); openSheet(); return; }
    if (k === '/') { e.preventDefault(); openSearch(); return; }
    if (newerKey(k, e) || !list) return;
    if (k === 'j' || k === 'ArrowDown') { e.preventDefault(); step(1); }
    else if (k === 'k' || k === 'ArrowUp') { e.preventDefault(); step(-1); }
    else if (k === 'Home') { e.preventDefault(); moveTo(0); }
    else if (k === 'End') { e.preventDefault(); moveTo(rows.length - 1); }
    else if (k === 'ArrowRight') { e.preventDefault(); togglePanel(true); }
    else if (k === 'ArrowLeft' || k === 'Escape') { e.preventDefault(); togglePanel(false); }
  });
})();` +
  TABLE_LABELS_JS +
  NOW_COACH_JS +
  CASE_JS;

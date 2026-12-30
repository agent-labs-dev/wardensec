import { CASE_JS } from "./client-case.js";
import { COMMAND_MENU_ROUTES, KEYBOARD_GO_MAP, KEYBOARD_SHEET_ROWS, KEYBOARD_TRUST_NOTE } from "./route-registry.js";
import { FINDING_STATE_GLOSSARY } from "./words/glossary.js";
import { activeAttackWords, CASE_STATUS_WORDS } from "./words/status.js";
import { footWords } from "./words/verdict.js";

const PANEL_STATE_LABELS: Readonly<Record<string, string>> = Object.fromEntries(
  Object.entries(FINDING_STATE_GLOSSARY).map(([k, v]) => [k, v.term]),
);

// tables stack on a phone. The labels are read by position from the header row's every cell, th and td alike: an empty
// corner cell over the row headings keeps its slot, so the labels after it stay over their own columns. Only the
// table's own head and body rows count: a table drawn inside a cell labels its own cells with its own headings.
export const TABLE_LABELS_JS = `(function (doc) {
  var labelTables = function () {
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
  };
  labelTables();
  // A live update brings new rows: the scripts that swap them in label them again.
  doc.wardenLabelTables = labelTables;
})(document);
`;

// A link into a closed fold opens it: Health keeps its older detail in one, and many links point into it.
export const FOLD_TARGET_JS = `(function (doc) {
  function shut(el) { return el && el.parentElement ? el.parentElement.closest('details:not([open])') : null; }
  function reveal() {
    var id = (location.hash || '').slice(1);
    var target = id ? doc.getElementById(id) : null;
    var fold = shut(target);
    if (!fold) return;
    for (; fold; fold = shut(fold)) fold.open = true;
    target.scrollIntoView();
  }
  reveal();
  if (typeof window !== 'undefined') window.addEventListener('hashchange', reveal);
})(document);
`;

// Now under attack: after 20 s with no input while a plan waits for its signature, the banner's one action gets a ring.
// It shows once and stays, and nothing on the page moves. A hidden tab is not idle time.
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
  var within = function (el, top) {
    for (var p = el; p; p = p.parentNode) if (p === top) return true;
    return false;
  };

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
    // The age inside a sentence is in whole words, as the server writes it (words/verdict.ts longAgo).
    var longWords = function (ms) {
      var s = Math.max(0, Math.floor(ms / 1000));
      var m = Math.floor(s / 60);
      var h = Math.floor(m / 60);
      var n = s < 60 ? [s, ' second'] : m < 60 ? [m, ' minute'] : h < 48 ? [h, ' hour'] : [Math.floor(h / 24), ' day'];
      return n[0] + n[1] + (n[0] === 1 ? '' : 's');
    };
    var stamp = function (el, name) {
      var t = Date.parse(el.getAttribute(name) || '');
      return isFinite(t) ? t : null;
    };
    var ask = doc.wardenAsk || function (url, init, read) { return fetch(url, init).then(read); };
    var stale = false;
    // The connection: when the last good answer came, and whether answers have stopped (the poll below decides).
    var goodAt = Date.now();
    var lost = false;
    var tickClocks = function () {
      // While the connection is lost the page shows the last answer, so its clock and ages stand at that moment. A
      // deadline (data-left, data-until) runs on: the time to sign does not wait for the connection.
      var real = Date.now();
      var now = lost ? goodAt : real;
      var d = new Date(now);
      doc.querySelectorAll('[data-clock]').forEach(function (el) {
        var words = two(d.getUTCHours()) + ':' + two(d.getUTCMinutes()) + ' UTC';
        if (el.textContent !== words) el.textContent = words;
      });
      doc.querySelectorAll('[data-ago]').forEach(function (el) {
        var t = stamp(el, 'data-ago');
        if (t === null) return;
        // A coarse age (the rail's one line) keeps its largest unit: "3 h ago", not "3 h 57 min ago".
        var words = el.hasAttribute('data-long') ? longWords(now - t) : spanWords(now - t);
        if (el.hasAttribute('data-coarse')) words = words.split(' ').slice(0, 2).join(' ');
        el.textContent = words + ' ago';
      });
      doc.querySelectorAll('[data-for]').forEach(function (el) {
        var t = stamp(el, 'data-for');
        if (t !== null) el.textContent = spanWords(now - t);
      });
      doc.querySelectorAll('[data-left]').forEach(function (el) {
        var t = stamp(el, 'data-left');
        if (t !== null) el.textContent = spanWords(Math.max(0, t - real));
      });
      doc.querySelectorAll('[data-until]').forEach(function (el) {
        var t = stamp(el, 'data-until');
        if (t !== null) el.textContent = t > real ? 'in ' + spanWords(t - real) : 'lapsed';
      });
      var beat = doc.querySelector('[data-beat]');
      var last = doc.querySelector('[data-hb=event]');
      if (beat && last) {
        var at = stamp(last, 'data-ago');
        beat.className = 'beat' + (stale || lost ? ' stale' : (at === null || now - at > 600000 ? ' quiet' : ''));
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

    var CLOCKS = ['data-clock', 'data-ago', 'data-for', 'data-left', 'data-until'];
    // A copy without the text that changes by the second, so the same facts compare equal.
    // An age counts from a time that moves with every event, so that time goes too: setClocks carries it over.
    var AGE_TIMES = ['data-ago', 'datetime', 'title'];
    var still = function (el) {
      var copy = doc.importNode(el, true);
      CLOCKS.forEach(function (name) {
        var blank = function (n) {
          n.textContent = '';
          if (name === 'data-ago') AGE_TIMES.forEach(function (a) { n.removeAttribute(a); });
        };
        copy.querySelectorAll('[' + name + ']').forEach(blank);
        if (copy.hasAttribute(name)) blank(copy);
      });
      return copy;
    };
    var setClocks = function (old, fresh) {
      var times = fresh.querySelectorAll('[data-ago]');
      old.querySelectorAll('[data-ago]').forEach(function (el, i) {
        AGE_TIMES.forEach(function (a) {
          if (times[i] && times[i].hasAttribute(a)) el.setAttribute(a, times[i].getAttribute(a));
        });
      });
    };
    // What the server last sent for each section: the page's own nodes change (clocks, new marks, table labels).
    var served = {};
    var remember = function (root) {
      served = {};
      root.querySelectorAll('[data-sect]').forEach(function (el) { served[el.getAttribute('data-sect')] = still(el).outerHTML; });
    };
    var alertOf = function (root) {
      var a = root.querySelector('[role=alert]');
      return a ? still(a.querySelector('.band-head') || a).textContent.trim() : '';
    };
    var alarm = '';
    if (liveRoot) { remember(liveRoot); alarm = alertOf(liveRoot); }

    var placeOf = function (el) {
      var place = el.closest('[data-key]') || el.closest('[data-sect]');
      return place ? place.getAttribute('data-key') || place.getAttribute('data-sect') : '';
    };
    var foldsIn = function (top, place) {
      return Array.from(top.querySelectorAll('details')).filter(function (d) { return placeOf(d) === place; });
    };
    // A control's name: the item or section it is in, what it is, where it leads and what it says.
    var nameOf = function (el) {
      var said = el.tagName === 'DETAILS' ? el.querySelector('summary') : el;
      return [placeOf(el), el.tagName, el.id || '', el.getAttribute('href') || '', said ? still(said).textContent.trim() : ''].join('|');
    };
    var FOCUSABLE = ['a', 'button', 'summary', 'input', 'select', 'textarea'];
    var named = function (top, tags, name) {
      var out = [];
      tags.forEach(function (tag) {
        top.querySelectorAll(tag).forEach(function (el) { if (nameOf(el) === name) out.push(el); });
      });
      return out;
    };
    // Where the reader is: the focused control and each open disclosure, by name and by position among equals.
    var hold = function (top) {
      var note = function (el, tags) {
        var name = nameOf(el);
        var same = named(top, tags, name);
        var folds = foldsIn(top, placeOf(el));
        return { name: name, tags: tags, at: same.indexOf(el), of: same.length, place: placeOf(el), fold: folds.indexOf(el), folds: folds.length };
      };
      var active = doc.activeElement;
      var inside = !!active && active !== doc.body && within(active, top);
      var sect = inside ? active.closest('[data-sect]') : null;
      var open = [];
      top.querySelectorAll('details').forEach(function (d) { if (d.hasAttribute('open')) open.push(note(d, ['details'])); });
      return { active: inside ? active : null, focus: inside ? note(active, FOCUSABLE) : null, sect: sect ? sect.getAttribute('data-sect') : '', open: open };
    };
    var find = function (top, n) {
      var same = named(top, n.tags, n.name);
      return n.at >= 0 && same.length === n.of ? same[n.at] : null;
    };
    var restore = function (top, held) {
      held.open.forEach(function (n) {
        // A fold whose own words changed is the one in the same place, while its item has as many folds as before.
        var folds = foldsIn(top, n.place);
        var d = find(top, n) || (folds.length === n.folds ? folds[n.fold] : null);
        if (d) d.setAttribute('open', '');
      });
      if (!held.active) return;
      // The sign button and the docked chat are moved, not redrawn, and moving a node drops its focus.
      var to = within(held.active, top) ? held.active : find(top, held.focus);
      if (!to) {
        // The control is gone: its section's heading is the nearest honest place, never a different control.
        var home = top;
        top.querySelectorAll('[data-sect]').forEach(function (s) { if (s.getAttribute('data-sect') === held.sect) home = s; });
        to = home.querySelector('h1') || home.querySelector('h2') || home.querySelector('h3') || home;
        if (!to.hasAttribute('tabindex')) to.setAttribute('tabindex', '-1');
      }
      if (to !== doc.activeElement) to.focus({ preventScroll: true });
    };
    // A redrawn section is not news in itself. What is new is said once, in data-attack-updates.
    var hush = function (top) {
      if (top.getAttribute('role') === 'alert') top.removeAttribute('role');
      top.removeAttribute('aria-live');
      top.querySelectorAll('[role=alert]').forEach(function (el) { el.removeAttribute('role'); });
      top.querySelectorAll('[aria-live]').forEach(function (el) { el.removeAttribute('aria-live'); });
    };
    var relabel = function () { if (doc.wardenLabelTables) doc.wardenLabelTables(); };

    // True once the page shows sections drawn from a record. A page of a record that could not be read is shown, and
    // then asked for again.
    var swap = function (markup, wantsRecord) {
      var parsed = new DOMParser().parseFromString(markup, 'text/html');
      var fresh = parsed.querySelector('[data-live-root]');
      if (!fresh) return false;
      var drawn = fresh.hasAttribute('data-version') || (version === '' && !wantsRecord);
      var alarmNow = alertOf(fresh);
      if (attackUpdates) {
        var previous = attackIds(liveRoot);
        var added = attackIds(fresh).filter(function (id) { return previous.indexOf(id) < 0; });
        if (added.length) {
          attackUpdates.textContent = added.length === 1 ? 'A new attack is in progress.' : added.length + ' new attacks are in progress.';
        } else if (alarmNow !== '' && alarmNow !== alarm) attackUpdates.textContent = alarmNow;
      }
      alarm = alarmNow;
      var have = {};
      liveRoot.querySelectorAll('[data-sect]').forEach(function (el) { have[el.getAttribute('data-sect')] = el; });
      var next = [].slice.call(fresh.querySelectorAll('[data-sect]'));
      var same = next.length === Object.keys(have).length && next.every(function (s) { return have[s.getAttribute('data-sect')]; });
      if (!same) {
        // The page's shape changed (a state with other sections): the whole root is replaced.
        var whole = doc.importNode(fresh, true);
        var heldAll = hold(liveRoot);
        hush(whole);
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
        remember(fresh);
        markNew(liveRoot);
        restore(liveRoot, heldAll);
        relabel();
        return drawn;
      }
      next.forEach(function (s) {
        var sect = s.getAttribute('data-sect');
        var old = have[sect];
        var plain = still(s).outerHTML;
        if (served[sect] === plain) { setClocks(old, s); return; }
        var held = hold(old);
        var copy = doc.importNode(s, true);
        hush(copy);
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
        served[sect] = plain;
        markNew(copy);
        restore(copy, held);
      });
      relabel();
      return drawn;
    };

    // True only once the page shows the new sections. After a failure the etag is dropped, so the next poll gets a
    // whole answer and asks again: at once the first time, then less often, up to a minute.
    var refreshing = false;
    var refreshMisses = 0;
    var retryAt = 0;
    var refresh = function (wantsRecord) {
      if (refreshing || Date.now() < retryAt) { etag = ''; return Promise.resolve(false); }
      refreshing = true;
      // Eight seconds, so a slow page of sections is not taken for a lost connection (LOST_MS).
      return ask('/now/live?page=' + encodeURIComponent(page), { credentials: 'same-origin', cache: 'no-store', headers: { accept: 'text/html' } }, function (r) { return r.ok ? r.text() : null; }, 8000)
        .then(function (t) {
          var done = false;
          if (t) { keepReading(function () { done = swap(t, wantsRecord); }); paintMark(); tickClocks(); }
          return done;
        })
        .catch(function () { return false; })
        .then(function (done) {
          refreshing = false;
          if (done) { refreshMisses = 0; retryAt = 0; return true; }
          refreshMisses += 1;
          retryAt = refreshMisses < 2 ? 0 : Date.now() + Math.min(60000, 2500 * Math.pow(2, refreshMisses - 1));
          etag = '';
          return false;
        });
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
    var staleWords = '';
    var setStale = function (on, words) {
      stale = on;
      staleWords = words || '';
      paintMark();
    };
    var paintMark = function () {
      var on = stale || lost;
      var head = doc.querySelector('[data-livehead]');
      if (!head) return;
      var mark = head.querySelector('.stale-mark');
      if (on && !mark) {
        mark = doc.createElement('span');
        mark.className = 'stale-mark';
        head.insertBefore(mark, head.firstChild);
      } else if (!on && mark) {
        head.removeChild(mark);
      }
      if (on) mark.textContent = lost ? 'Stale' : staleWords;
      head.className = head.className.replace(/\s*\bstale\b/, '') + (lost ? ' stale' : '');
    };

    var CASE_HEX = /^[0-9a-f]{64}$/;

    // The foot of the menu: an open attack on its own line, then Warden's one state in the words the server gave.
    var ATTACK_WORDS = ${JSON.stringify([activeAttackWords(1), activeAttackWords(2)])};
    var railAttack = doc.querySelector('[data-rail-attack]');
    var railStatus = doc.querySelector('[data-rail-status]');
    var LOOKS = { action_needed: 'failing', not_yet_watching: 'waiting', working_with_gaps: 'look', working: 'watching' };
    // How bad each look is. An old record may only make it worse.
    var RANK = { watching: 0, waiting: 0, look: 1, unknown: 2, failing: 3 };
    var UNKNOWN_WORDS = ${JSON.stringify(footWords("unknown"))};
    // The record was read but is old, or its lane is not current. What it says about an attack still stands.
    var behind = function (s) { return s.live !== true && !s.reason; };
    // RECORD_STALE_MS (model/record-time.ts) in seconds. A quiet install is behind for part of every hour; only past
    // this, or with its lane stopped, is that worth a warning.
    var RECORD_STALE_S = 4320;
    var degraded = function (s) {
      var lane = s.lane || {};
      return lane.state === 'stalled' || lane.incomplete === true || (typeof s.snapshot_age_s === 'number' && s.snapshot_age_s > RECORD_STALE_S);
    };
    var put = function (el, words) { if (el.textContent !== words) el.textContent = words; };
    var ACT_HREF = /^\/(?:[A-Za-z0-9#][\w\/.?=&%#-]*)?$/;
    // Only a page of this console.
    var goesTo = function (v) {
      var act = v.act || {};
      return typeof act.label === 'string' && typeof act.href === 'string' && ACT_HREF.test(act.href) ? act : null;
    };
    // Health's own line about Warden: every state that the page hears of, the good ones too.
    var paintHealth = function (v) {
      var line = doc.querySelector('[data-health-state]');
      if (!line || typeof v.lead !== 'string' || typeof v.state !== 'string') return;
      var act = goesTo(v);
      var said = v.summary + ' ' + (act ? act.href : '');
      // Written only when something changed: a rewritten line is read out again.
      if (line.getAttribute('data-health-said') === said) return;
      var lead = doc.createElement('b');
      lead.textContent = v.lead;
      line.textContent = '';
      line.appendChild(lead);
      if (v.rest) line.appendChild(doc.createTextNode(' ' + v.rest));
      if (act) {
        var link = doc.createElement('a');
        link.setAttribute('href', act.href);
        link.textContent = act.label;
        line.appendChild(doc.createTextNode(' '));
        line.appendChild(link);
      }
      line.setAttribute('data-health-said', said);
      line.setAttribute('data-health-state', v.state);
      line.setAttribute('data-shell-state', v.state);
      line.setAttribute('data-shell-verdict', v.kind);
      line.setAttribute('data-verdict-label', v.label);
      var part = line.parentNode;
      if (part && part.getAttribute && part.getAttribute('data-verdict')) part.setAttribute('data-verdict', v.kind);
    };
    // The red box of a page, in the words and with the link that the server gives for the state it answers now.
    var paintAlert = function (v) {
      var box = doc.querySelector('[data-warden-alert]');
      if (!box) return;
      var bad = v.kind === 'action_needed';
      box.hidden = !bad;
      if (!bad || typeof v.lead !== 'string' || typeof v.state !== 'string') return;
      var words = box.querySelector('p');
      if (!words) {
        words = doc.createElement('p');
        box.appendChild(words);
      }
      var rest = [v.rest, v.state === 'not-watching' ? box.getAttribute('data-quiet') : ''].filter(Boolean).join(' ');
      box.setAttribute('data-warden-alert', v.state);
      // Written only when something changed: a rewritten box is read out again.
      if (words.textContent !== v.lead + (rest === '' ? '' : ' ' + rest)) {
        var lead = doc.createElement('b');
        lead.textContent = v.lead;
        words.textContent = '';
        words.appendChild(lead);
        if (rest !== '') words.appendChild(doc.createTextNode(' ' + rest));
      }
      var act = goesTo(v);
      var link = box.querySelector('a');
      if (!act) {
        if (link) box.removeChild(link);
        return;
      }
      if (!link) {
        link = doc.createElement('a');
        link.className = 'button';
        box.appendChild(link);
      }
      put(link, act.label);
      if (link.getAttribute('href') !== act.href) link.setAttribute('href', act.href);
    };
    var paintRail = function (s) {
      var late = behind(s);
      var read = s.live === true || late;
      // A record that is gone or could not be read says nothing new about an attack. An attack that an old record no
      // longer holds stays in the foot until a current one agrees.
      if (railAttack && read) {
        var open = (Array.isArray(s.cases) ? s.cases : []).filter(function (c) {
          return c && c.status === 'active_attack' && typeof c.case_id === 'string' && CASE_HEX.test(c.case_id);
        });
        if (open.length) {
          put(railAttack, ATTACK_WORDS[open.length > 1 ? 1 : 0].replace(/\d+/, open.length));
          railAttack.setAttribute('href', '/c/' + open[0].case_id);
          railAttack.removeAttribute('aria-hidden');
          railAttack.hidden = false;
        } else if (!late) {
          put(railAttack, '');
          railAttack.removeAttribute('href');
          railAttack.setAttribute('aria-hidden', 'true');
          railAttack.hidden = true;
        }
      }
      var v = s.verdict;
      if (!v || typeof v.label !== 'string' || !Object.prototype.hasOwnProperty.call(LOOKS, v.kind)) return;
      var look = v.label === UNKNOWN_WORDS ? 'unknown' : LOOKS[v.kind];
      var drawn = railStatus ? (/\bhealth-(\w+)/.exec(railStatus.className) || [])[1] : '';
      // A record that is behind may raise the state, never lower it. Without a record a red state stays as well.
      if (v.kind !== 'action_needed' && (late ? RANK[look] <= (RANK[drawn] || 0) : !read && drawn === 'failing')) return;
      if (railStatus) {
        put(railStatus, v.label);
        railStatus.className = 'pill health health-' + look;
      }
      paintAlert(v);
      paintHealth(v);
    };

    var paintStrip = function (s) {
      if (!strip) return;
      var word = strip.querySelector('b');
      var text = strip.querySelector('[data-attack-text]');
      var link = strip.querySelector('[data-attack-link]');
      if (!word || !text || !link) return;
      var hide = function () {
        word.textContent = '';
        text.textContent = '';
        link.textContent = '';
        if (link.removeAttribute) link.removeAttribute('href');
        if (strip.setAttribute) strip.setAttribute('aria-hidden', 'true');
        strip.hidden = true;
      };
      // Written only when something changed: a rewritten alert is read out again.
      var show = function (cls, role, said, line, go, href) {
        if (!strip.hidden && strip.className === cls && word.textContent === said && text.textContent === line && link.getAttribute('href') === href) return;
        strip.className = cls;
        if (strip.setAttribute) strip.setAttribute('role', role);
        if (strip.removeAttribute) strip.removeAttribute('aria-hidden');
        word.textContent = said;
        nameText(text, line);
        link.textContent = go;
        if (link.setAttribute) link.setAttribute('href', href);
        strip.hidden = false;
      };
      var late = behind(s);
      if (s.live !== true && !late) {
        if (s.reason !== 'unread') { hide(); return; }
        // The server's own words (html.ts attackStripHtml), so a page drawn unread is not announced again.
        show('attack-strip strip-unread', 'status', 'Could not read the agent', 'The live record did not answer; that does not mean your accounts are quiet. Open Health for the latest check.', 'Health', '/install#health');
        return;
      }
      var active = (Array.isArray(s.cases) ? s.cases : []).filter(function (c) {
        return c && c.status === 'active_attack' && typeof c.case_id === 'string' && CASE_HEX.test(c.case_id);
      });
      // The page about one case (html.ts data-attack-case) already says that case: the strip names another, or hides.
      var own = doc.body ? doc.body.getAttribute('data-attack-case') : null;
      var others = active.filter(function (c) { return c.case_id !== own; });
      if (others.length === 0) {
        // As in the foot: an old record without the attack does not take the attack off the page.
        if (late && active.length === 0 && !strip.hidden && strip.className === 'attack-strip') return;
        if (late && active.length === 0 && degraded(s)) {
          show('attack-strip strip-unread', 'status', 'The live record is behind', 'New activity may be missing here. Open Health for the latest check.', 'Health', '/install#health');
        } else hide();
        return;
      }
      var line = typeof others[0].headline === 'string' ? others[0].headline : '';
      if (late) line = (line === '' ? '' : line + ' ') + 'The live record is behind.';
      show('attack-strip', 'alert', ${JSON.stringify(CASE_STATUS_WORDS.active_attack)} + (active.length > 1 ? ' (' + active.length + ' cases)' : ''), line, 'Open the case', '/c/' + others[0].case_id);
    };

    // One answer from /live.json, whoever fetched it. Returns a promise when the page's sections need a refetch.
    var apply = function (s) {
      if (!s || typeof s !== 'object') return null;
      paintStrip(s);
      paintRail(s);
      var late = behind(s);
      if (s.live !== true && !late) {
        if (s.reason !== 'none') { setStale(true, 'Stale: could not read the agent'); return null; }
        // The source went away: a page drawn live is now wrong, and the honest page for it is a fresh one.
        if (liveRoot && version !== '') location.reload();
        return null;
      }
      setStale(late, 'Stale: the live record is behind');
      // A page drawn while the agent was not running, or could not be read, is redrawn whole once it answers.
      if (!late && liveRoot && version === '') { location.reload(); return null; }
      var hb = s.heartbeat || {};
      var ev = doc.querySelector('[data-hb=event]');
      if (ev && typeof hb.last_event_at === 'string' && isFinite(Date.parse(hb.last_event_at))) ev.setAttribute('data-ago', hb.last_event_at);
      var rd = doc.querySelector('[data-hb=read]');
      if (rd && typeof hb.last_full_read_at === 'string' && isFinite(Date.parse(hb.last_full_read_at))) rd.setAttribute('data-ago', hb.last_full_read_at);
      var c = s.counters || {};
      setCount('/cases', (c.active || 0) + (c.suspected || 0));
      // The page counts more than the live record holds: critical findings and signed records that wait. The server
      // sends that number with the state; the record's own rows stand in only where it did not.
      setCount('/needs', s.verdict && typeof s.verdict.needs_you === 'number' ? s.verdict.needs_you : c.needs_you);
      tickClocks();
      if (liveRoot && typeof s.version === 'string' && s.version !== version) {
        var want = s.version;
        return refresh(true).then(function (done) { if (done) version = want; });
      }
      return null;
    };

    // Another poller on the page (the case page, a plan, the chat) says what it heard as 'wardensec:live'; while
    // those answers arrive this one does not fetch, so a page polls /live.json once however many panels it carries.
    doc.addEventListener('wardensec:live', function (e) {
      if (mine || !e || !e.detail) return;
      heard = Date.now();
      answered();
      apply(e.detail);
    });

    // ---- the connection ------------------------------------------------------------------------------------------
    // Two polls in a row without an answer, or 10 s waiting for one, and the page says it is showing old data. A
    // session that ended says so instead, with the way back in. The first good answer clears either.
    var LOST_MS = 10000;
    var misses = 0;
    var asked = 0;
    var replied = false;
    var shownAt = goodAt;
    var signedOut = false;
    var header = doc.querySelector('.pagehead');
    var note = null;
    var utc = function (ms) {
      var d = new Date(ms);
      return two(d.getUTCHours()) + ':' + two(d.getUTCMinutes()) + ':' + two(d.getUTCSeconds()) + ' UTC';
    };
    // The strip is drawn empty with the page, so a screen reader announces the words when they arrive.
    if (header && header.parentNode) {
      note = doc.createElement('p');
      note.className = 'connection-strip';
      note.setAttribute('role', 'status');
      note.setAttribute('data-connection', '');
      note.hidden = true;
      header.parentNode.insertBefore(note, header.nextElementSibling);
    }
    var paintConnection = function () {
      if (doc.documentElement && doc.documentElement.setAttribute) {
        if (lost) doc.documentElement.setAttribute('data-disconnected', '');
        else doc.documentElement.removeAttribute('data-disconnected');
      }
      paintMark();
      tickClocks();
      if (!note) return;
      note.hidden = !lost;
      note.textContent = !lost ? '' : signedOut ? 'You are signed out. ' : 'Connection lost. Showing data from ' + utc(goodAt) + '. Retrying.';
      if (!lost || !signedOut) return;
      // Any page of the console starts the sign-in, and this one is where it comes back to.
      var link = doc.createElement('a');
      link.setAttribute('href', location.pathname + (location.search || ''));
      link.textContent = 'Sign in again.';
      note.appendChild(link);
    };
    var answered = function () {
      misses = 0;
      goodAt = Date.now();
      if (!lost) return;
      lost = false;
      signedOut = false;
      paintConnection();
    };
    var lose = function (ended) {
      if (lost && (signedOut || !ended)) return;
      lost = true;
      signedOut = ended;
      paintConnection();
    };
    // An ended session is a redirect to the sign-in page, which the poll's fetch may not follow: it fails exactly as a
    // dropped network does. Asked not to follow, the same address answers with the redirect itself.
    var probe = function () {
      if (signedOut || offline()) return;
      fetch('/live.json', { credentials: 'same-origin', cache: 'no-store', redirect: 'manual', headers: { accept: 'application/json' } })
        .then(function (r) {
          if (lost && (r.type === 'opaqueredirect' || r.status === 401 || r.status === 403)) lose(true);
        })
        .catch(function () {});
    };
    var offline = function () { return typeof navigator !== 'undefined' && navigator.onLine === false; };
    var missed = function (status) {
      misses += 1;
      if (status === 401 || status === 403) { lose(true); return; }
      if (misses < 2 && Date.now() - Math.max(goodAt, shownAt) < LOST_MS && !offline()) { setTimeout(pollLive, 1000); return; }
      lose(false);
      if (status === 0) probe();
    };

    var pollLive = function () {
      if (busy || doc.hidden || Date.now() - heard < 4000) return;
      busy = true;
      asked = Date.now();
      replied = false;
      var headers = { accept: 'application/json' };
      if (etag) headers['if-none-match'] = etag;
      (doc.wardenPollLive || fetch)('/live.json', { credentials: 'same-origin', cache: 'no-store', headers: headers })
        .then(function (r) {
          replied = true;
          // The shared reader (live-poll.ts) repeats its last answer for a few seconds: with no network that is not one.
          if (offline()) { missed(0); return null; }
          if (r.status !== 304 && !r.ok) { missed(r.status); return null; }
          answered();
          if (r.status === 304) return null;
          var e = r.headers && r.headers.get ? r.headers.get('etag') : null;
          etag = e || '';
          return r.json();
        })
        .then(function (s) {
          if (!lost) pulse();
          if (!s || typeof s !== 'object') return null;
          mine = true;
          try { doc.dispatchEvent(new CustomEvent('wardensec:live', { detail: s })); } catch (err) {}
          mine = false;
          return apply(s);
        })
        .catch(function () { if (!replied) missed(0); })
        .then(function () { busy = false; });
    };

    tickClocks();
    setInterval(function () {
      // A request that never answers holds the poll: ten seconds of that is a lost connection too.
      if (busy && !doc.hidden && !lost && Date.now() - asked >= LOST_MS) lose(false);
      tickClocks();
    }, 1000);
    setInterval(pollLive, 2500);
    // A hidden tab does not poll, so the time it was hidden is not time without an answer.
    doc.addEventListener('visibilitychange', function () { if (!doc.hidden) { asked = shownAt = Date.now(); pollLive(); } });
    if (doc.defaultView && doc.defaultView.addEventListener) {
      doc.defaultView.addEventListener('offline', function () { misses = 1; missed(0); });
      doc.defaultView.addEventListener('online', function () { pollLive(); });
    }

    // Now's own state (A3.1 "Live"): GET /api/now every 15 s, from the same computation as the page. The state can
    // move while the live source's version does not (the last complete read grows too old, or no source is
    // wired at all), so when its key moves the sections are fetched and swapped as above.
    var nowKey = liveRoot ? liveRoot.getAttribute('data-now') : null;
    var defendKey = liveRoot ? liveRoot.getAttribute('data-defend-key') : null;
    if (nowKey !== null) {
      setInterval(function () {
        if (doc.hidden) return;
        var limit = typeof AbortSignal === 'function' && AbortSignal.timeout ? AbortSignal.timeout(10000) : undefined;
        fetch('/api/now', { credentials: 'same-origin', cache: 'no-store', headers: { accept: 'application/json' }, signal: limit })
          .then(function (r) { return r.ok ? r.json() : null; })
          .then(function (n) {
            if (!n || typeof n.key !== 'string') return null;
            var defend = typeof n.defend === 'string' ? n.defend : null;
            if (n.key === nowKey && defend === defendKey) return null;
            return refresh(false).then(function (done) { if (done) { nowKey = n.key; defendKey = defend; } });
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
    if (focusIt !== false) { list.setAttribute('data-moved', ''); row.focus(); }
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
    nameText(h, row.getAttribute('data-title') || (title ? title.textContent || '' : ''));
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
      nameText(wp, whyText);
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
      var fw = doc.createElement('span');
      nameText(fw, fixText);
      fp.appendChild(fw);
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
        nameText(dd, pair[1]);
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
      list.setAttribute('data-moved', '');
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
    // Arrows, Home and End belong to the control that has focus, unless that is the list, its panel or the page.
    var on = doc.activeElement;
    var ours = !on || on === doc.body || on.id === 'main' || within(on, list) || (panel && within(on, panel));
    if (!ours && (k.indexOf('Arrow') === 0 || k === 'Home' || k === 'End')) return;
    if (k === 'j' || k === 'ArrowDown') { e.preventDefault(); step(1); }
    else if (k === 'k' || k === 'ArrowUp') { e.preventDefault(); step(-1); }
    else if (k === 'Home') { e.preventDefault(); moveTo(0); }
    else if (k === 'End') { e.preventDefault(); moveTo(rows.length - 1); }
    else if (k === 'ArrowRight') { e.preventDefault(); togglePanel(true); }
    else if (k === 'ArrowLeft' || k === 'Escape') { e.preventDefault(); togglePanel(false); }
  });
})();` +
  TABLE_LABELS_JS +
  FOLD_TARGET_JS +
  NOW_COACH_JS +
  CASE_JS;

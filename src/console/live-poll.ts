// Plan panels can run before the shell script. Install the shared reader before either script runs.
// A refused or failed read backs off to a minute and keeps its place when the tab is shown again: the firewall counts
// every request from one address, so asking a refusal faster would hold a whole office out.
export const LIVE_POLL_JS = `(function (doc) {
  var last = null, saved = null, busy = false, refused = false, until = 0, interval = 2000;
  // Every panel waits on the one request, so a request that hangs ends after ms, its body included.
  function ask(url, init, read, ms) {
    if (typeof AbortController !== 'function') return fetch(url, init).then(read);
    var stop = new AbortController();
    var timer = setTimeout(function () { stop.abort(); }, ms || 10000);
    init.signal = stop.signal;
    return fetch(url, init).then(read).then(function (v) { clearTimeout(timer); return v; }, function (e) { clearTimeout(timer); throw e; });
  }
  doc.wardenAsk = ask;
  function settle(ok, next) {
    refused = !ok;
    interval = next;
    until = Date.now() + next;
    busy = false;
  }
  function slower(most) { return Math.min(most, interval * 2); }
  function update() {
    var headers = { accept: 'application/json' };
    if (saved && saved.tag) headers['if-none-match'] = saved.tag;
    return ask('/live.json', { credentials: 'same-origin', cache: 'no-store', headers: headers }, function (r) {
      if (r.status === 304 && saved) {
        settle(true, slower(10000));
        return saved;
      }
      saved = null;
      if (!r.ok) {
        var wait = Number(r.headers.get('retry-after')) * 1000;
        settle(false, wait > 0 ? Math.min(60000, Math.max(interval * 2, wait)) : slower(60000));
        return { status: r.status, tag: null, body: null };
      }
      var tag = r.headers.get('etag');
      return r.json().then(function (body) {
        settle(true, tag ? 2000 : slower(10000));
        saved = { status: r.status, tag: tag, body: body };
        return saved;
      });
    }).catch(function (e) {
      settle(false, slower(60000));
      throw e;
    });
  }
  doc.wardenPollLive = function (_url, init) {
    if (!busy && (!last || Date.now() >= until)) {
      busy = true;
      last = update();
    }
    return last.then(function (r) {
      var status = r.tag && r.tag === init.headers['if-none-match'] ? 304 : r.status;
      return { status: status, ok: status === 200, headers: { get: function () { return r.tag; } },
        json: function () { return Promise.resolve(r.body); } };
    });
  };
  doc.addEventListener('visibilitychange', function () { if (!doc.hidden && !refused) until = 0; });
})(document);`;

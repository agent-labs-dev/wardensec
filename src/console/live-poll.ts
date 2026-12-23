// Plan panels can run before the shell script. Install the shared reader before either script runs.
export const LIVE_POLL_JS = `(function (doc) {
  var pending = null, saved = null, until = 0, interval = 2000;
  function update() {
    var headers = { accept: 'application/json' };
    if (saved && saved.tag) headers['if-none-match'] = saved.tag;
    return fetch('/live.json', { credentials: 'same-origin', cache: 'no-store', headers: headers }).then(function (r) {
      if (r.status === 304 && saved) {
        interval = Math.min(10000, interval * 2);
        return saved;
      }
      saved = null;
      interval = 2000;
      if (!r.ok) return { status: r.status, tag: null, body: null };
      var tag = r.headers.get('etag');
      return r.json().then(function (body) { return { status: r.status, tag: tag, body: body }; });
    }).then(function (record) {
      saved = record;
      until = Date.now() + interval;
      return record;
    }).finally(function () { pending = null; });
  }
  doc.wardenPollLive = function (_url, init) {
    if (!pending && (!saved || Date.now() >= until)) pending = update();
    return (pending || Promise.resolve(saved)).then(function (r) {
      var status = r.tag && r.tag === init.headers['if-none-match'] ? 304 : r.status;
      return { status: status, ok: status === 200, headers: { get: function () { return r.tag; } },
        json: function () { return Promise.resolve(r.body); } };
    });
  };
  doc.addEventListener('visibilitychange', function () { if (!doc.hidden) until = 0; });
})(document);`;

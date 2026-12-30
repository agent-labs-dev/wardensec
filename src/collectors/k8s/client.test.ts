import { writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { makeTempDir } from "../../testing/__fixtures__/temp.js";
import { FakeTransport } from "./__fixtures__/cluster.js";
import {
  assertReadablePath,
  buildQuery,
  decodeResponse,
  InClusterTransport,
  K8sApiError,
  K8sByteBudgetError,
  K8sPathError,
  listAll,
  MIN_PAGE_LIMIT,
} from "./client.js";
import { ByteBudget } from "./types.js";

describe("assertReadablePath", () => {
  it("accepts the read set", () => {
    for (const p of ["/api/v1/pods", "/apis/apps/v1/deployments", "/apis", "/api", "/metrics", "/version", "/readyz"]) {
      expect(() => assertReadablePath(p)).not.toThrow();
    }
  });

  it("refuses secrets, subresources, token requests and malformed paths before any I/O", () => {
    const refused = [
      "/api/v1/secrets",
      "/api/v1/namespaces/kube-system/secrets",
      "/api/v1/namespaces/a/pods/b/exec",
      "/api/v1/namespaces/a/pods/b/log",
      "/api/v1/namespaces/a/pods/b/portforward",
      "/api/v1/nodes/n/proxy",
      "/api/v1/namespaces/a/serviceaccounts/s/token",
      "/apis/authentication.k8s.io/v1/tokenreviews",
      "/api/v1/SECRETS",
      "/healthz",
      "/api/v1/pods?watch=true",
      "api/v1/pods",
      "/api/../etc",
      "/api//v1/pods",
    ];
    for (const p of refused) expect(() => assertReadablePath(p), p).toThrow(K8sPathError);
  });
});

const JSON_TYPE = { "content-type": "application/json" };
const TEXT_TYPE = { "content-type": "text/plain" };

describe("buildQuery / decodeResponse", () => {
  it.each([
    [{ "retry-after": "2" }, 2_000],
    [{ "retry-after": "Thu, 24 Dec 2026 10:00:05 GMT", date: "Thu, 24 Dec 2026 10:00:00 GMT" }, 5_000],
    [{ "retry-after": "Thu, 24 Dec 2026 10:00:05 GMT" }, 7_000],
    [{ "retry-after": "Thu, 24 Dec 2026 10:00:05 GMT", date: "not a date" }, 7_000],
    [{ "retry-after": "Thursday, 24-Dec-26 10:00:05 GMT" }, 7_000],
    [{ "retry-after": "Thu Dec 24 10:00:05 2026" }, 7_000],
    [{ "retry-after": "Thu, 24 Dec 2026 09:00:00 GMT" }, 0],
    [{ "retry-after": "1000000" }, 1_000_000_000],
    [{ "retry-after": "9".repeat(400) }, Number.MAX_SAFE_INTEGER],
    [{ "retry-after": "-5" }, undefined],
    [{ "retry-after": "soon" }, undefined],
    [{}, undefined],
  ])("reads the wait %j asks for as %s", (headers, wait) => {
    const now = Date.parse("2026-12-24T09:59:58Z");
    expect(decodeResponse(429, headers, Buffer.from("{}"), now).retry_after_ms).toBe(wait);
  });

  it("sorts and encodes query parameters", () => {
    expect(buildQuery(undefined)).toBe("");
    expect(buildQuery({})).toBe("");
    expect(buildQuery({ limit: "500", continue: "a b" })).toBe("?continue=a%20b&limit=500");
  });

  it("parses JSON bodies, keeps text only for 2xx text responses, tolerates malformed JSON", () => {
    const j = decodeResponse(200, JSON_TYPE, Buffer.from('{"items":[]}'));
    expect(j.body).toEqual({ items: [] });
    expect(j.text).toBeUndefined();
    expect(j.sha256).toMatch(/^[0-9a-f]{64}$/);
    const t = decodeResponse(200, TEXT_TYPE, Buffer.from("a_total 1\n"));
    expect(t.text).toBe("a_total 1\n");
    expect(t.body).toBeUndefined();
    const bad = decodeResponse(500, TEXT_TYPE, Buffer.from("upstream error"));
    expect(bad.text).toBeUndefined();
    const broken = decodeResponse(200, JSON_TYPE, Buffer.from("{oops"));
    expect(broken.body).toBeUndefined();
  });
});

describe("listAll", () => {
  const items = Array.from({ length: 5 }, (_, i) => ({ metadata: { name: `p${i}` } }));

  it("drains limit/continue pages to exhaustion and streams every page", async () => {
    const t = new FakeTransport().set("/api/v1/pods", items);
    const pages: number[] = [];
    const out = await listAll(t, "/api/v1/pods", { limit: 2, onPage: (p) => void pages.push(p.items.length) });
    expect(out).toMatchObject({ pages: 3, items: 5, api_calls: 3, exhausted: true });
    expect(pages).toEqual([2, 2, 1]);
    expect(t.queriesFor("/api/v1/pods")).toEqual(["?limit=2", "?continue=c2&limit=2", "?continue=c4&limit=2"]);
  });

  it("ends unexhausted on an expired continue token (410)", async () => {
    const t = new FakeTransport().set("/api/v1/pods", items).fault("/api/v1/pods", { expireContinue: true });
    const out = await listAll(t, "/api/v1/pods", { limit: 2, onPage: () => true });
    expect(out).toMatchObject({ pages: 1, items: 2, api_calls: 2, exhausted: false });
  });

  it("stops when a page consumer declines the next page", async () => {
    const t = new FakeTransport().set("/api/v1/pods", items);
    const out = await listAll(t, "/api/v1/pods", { limit: 2, onPage: () => false });
    expect(out).toMatchObject({ pages: 1, exhausted: false });
  });

  it("returns a K8sApiError with the status on 403 and 404, keeping the call counted", async () => {
    const t = new FakeTransport().set("/api/v1/pods", items).fault("/api/v1/pods", { status: 403 });
    const denied = await listAll(t, "/api/v1/pods", { onPage: () => true });
    expect(denied.error).toBeInstanceOf(K8sApiError);
    expect(denied).toMatchObject({ exhausted: false, api_calls: 1, pages: 0, error: { status: 403 } });
    const missing = await listAll(new FakeTransport(), "/api/v1/pods", { onPage: () => true });
    expect(missing.error?.status).toBe(404);
  });

  it("keeps the pages received before a mid-list failure", async () => {
    const t = new FakeTransport().set("/api/v1/pods", items);
    let n = 0;
    t.get = (path, query, opts) => {
      n += 1;
      if (n >= 2) return Promise.resolve({ status: 500, bytes: 0, sha256: "0".repeat(64), body: undefined });
      return FakeTransport.prototype.get.call(t, path, query, opts);
    };
    const out = await listAll(t, "/api/v1/pods", { limit: 2, clock: waits().clock, onPage: () => true });
    expect(out).toMatchObject({ pages: 1, items: 2, api_calls: 5, exhausted: false, error: { status: 500 } });
  });

  function waits() {
    const slept: number[] = [];
    const clock = { sleep: (ms: number) => Promise.resolve(void slept.push(ms)) };
    return { slept, clock };
  }
  // Fails the first `times` calls with `status`, then answers as the fixture does.
  function failing(times: number, status: number, retry_after_ms?: number) {
    const t = new FakeTransport().set("/api/v1/pods", items);
    let n = 0;
    t.get = (path, query, opts) => {
      n += 1;
      if (n > times) return FakeTransport.prototype.get.call(t, path, query, opts);
      const wait = retry_after_ms === undefined ? {} : { retry_after_ms };
      return Promise.resolve({ status, bytes: 0, sha256: "0".repeat(64), body: undefined, ...wait });
    };
    return t;
  }

  it.each([429, 500, 502, 503, 504])("asks again after a passing %i and drains the list", async (status) => {
    const { slept, clock } = waits();
    const out = await listAll(failing(2, status), "/api/v1/pods", { clock, onPage: () => true });
    expect(out).toMatchObject({ pages: 1, items: 5, api_calls: 3, exhausted: true });
    expect(out.error).toBeUndefined();
    expect(slept).toHaveLength(2);
  });

  it("gives up after four attempts, and never asks again after a refusal", async () => {
    const { slept, clock } = waits();
    const down = await listAll(failing(99, 503), "/api/v1/pods", { clock, onPage: () => true });
    expect(down).toMatchObject({ api_calls: 4, exhausted: false, error: { status: 503 } });
    expect(slept).toHaveLength(3);
    const denied = await listAll(failing(99, 403), "/api/v1/pods", { clock, onPage: () => true });
    expect(denied).toMatchObject({ api_calls: 1, error: { status: 403 } });
  });

  it("waits at least as long as Retry-After asks, and stops when it asks for too long", async () => {
    const { slept, clock } = waits();
    await listAll(failing(1, 429, 3_000), "/api/v1/pods", { clock, onPage: () => true });
    expect(slept[0]).toBeGreaterThanOrEqual(3_000);
    const out = await listAll(failing(1, 429, 60_000), "/api/v1/pods", { clock, onPage: () => true });
    expect(out).toMatchObject({ api_calls: 1, error: { status: 429 } });
    expect(slept).toHaveLength(1);
  });

  it("does not ask again when the server asks for seven digits of seconds, or for longer than the read has left", async () => {
    const { slept, clock } = waits();
    const wait = decodeResponse(429, { "retry-after": "1000000" }, Buffer.from("{}")).retry_after_ms;
    const days = await listAll(failing(1, 429, wait), "/api/v1/pods", { clock, onPage: () => true });
    expect(days).toMatchObject({ api_calls: 1, error: { status: 429 } });
    const remainingMs = () => 2_000;
    const late = await listAll(failing(1, 429, 3_000), "/api/v1/pods", { clock, remainingMs, onPage: () => true });
    expect(late).toMatchObject({ api_calls: 1, error: { status: 429 } });
    expect(slept).toEqual([]);
    const soon = await listAll(failing(1, 429, 1_000), "/api/v1/pods", { clock, remainingMs, onPage: () => true });
    expect(soon).toMatchObject({ api_calls: 2, exhausted: true });
  });

  it("counts every request it issued when a retried page is oversized, and when the last one never answers", async () => {
    const { clock } = waits();
    const t = failing(1, 429);
    const retried = t.get;
    let asked = 0;
    t.get = async (path, query, opts) => {
      asked += 1;
      const res = await retried(path, query, opts);
      if (asked === 2) throw new K8sByteBudgetError(path);
      return res;
    };
    const out = await listAll(t, "/api/v1/pods", { clock, onPage: () => true });
    expect(asked).toBe(3);
    expect(out).toMatchObject({ api_calls: 3, exhausted: true });

    let issued = 0;
    const broken = failing(1, 429);
    const first = broken.get;
    broken.get = (path, query, opts) => {
      if (issued === 0) return first(path, query, opts);
      opts?.onDispatch?.();
      return Promise.reject(new Error("socket hang up"));
    };
    const onRequest = () => {
      issued += 1;
    };
    await expect(listAll(broken, "/api/v1/pods", { clock, onRequest, onPage: () => true })).rejects.toThrow("hang up");
    expect(issued).toBe(2);
  });

  it("ends the wait at once when the signal aborts, whatever the reason given", async () => {
    const stop = new AbortController();
    const read = listAll(failing(99, 429, 9_000), "/api/v1/pods", { signal: stop.signal, onPage: () => true });
    setTimeout(() => stop.abort(new RangeError("wall")), 5);
    await expect(read).rejects.toMatchObject({ name: "AbortError" });
  });

  it("sends nothing once its signal has aborted, and counts no request that never left", async () => {
    const t = new FakeTransport().set("/api/v1/pods", items);
    let issued = 0;
    const onRequest = () => {
      issued += 1;
    };
    const signal = AbortSignal.abort(new RangeError("wall"));
    await expect(listAll(t, "/api/v1/pods", { signal, onRequest, onPage: () => true })).rejects.toMatchObject({
      name: "AbortError",
    });
    expect(t.calls).toEqual([]);
    t.get = () => Promise.reject(new Error("no token"));
    await expect(listAll(t, "/api/v1/pods", { onRequest, onPage: () => true })).rejects.toThrow("no token");
    expect(issued).toBe(0);
  });

  // Each item weighs `each` bytes; a page past the cap it is read under fails as the real transports do.
  function weighing(count: number, each: number) {
    const t = new FakeTransport().set(
      "/api/v1/pods",
      Array.from({ length: count }, (_, i) => ({ metadata: { name: `p${i}` } })),
    );
    const caps: number[] = [];
    t.get = async (path, query, opts) => {
      const res = await FakeTransport.prototype.get.call(t, path, query, opts);
      const bytes = (res.body as { items: unknown[] }).items.length * each;
      caps.push(opts?.maxBytes ?? Number.POSITIVE_INFINITY);
      if (bytes > (opts?.maxBytes ?? Number.POSITIVE_INFINITY)) throw new K8sByteBudgetError(path);
      return { ...res, bytes };
    };
    return { t, caps };
  }
  const MiB = 1024 * 1024;

  it("caps each response at 64 MiB whatever the budget left, and halves an oversized page until it fits", async () => {
    const { t, caps } = weighing(300, MiB);
    const seen: string[] = [];
    const charged: number[] = [];
    const out = await listAll(t, "/api/v1/pods", {
      maxBytes: 200 * MiB,
      budget: new ByteBudget(1024 * MiB),
      onBytes: (bytes) => void charged.push(bytes / MiB),
      onPage: (p) => {
        expect(p.limit).toBe(62);
        for (const i of p.items) seen.push((i as { metadata: { name: string } }).metadata.name);
        return true;
      },
    });
    expect(new Set(caps)).toEqual(new Set([64 * MiB]));
    expect(t.calls.map((c) => c.query.limit)).toEqual(["500", "250", "125", "62", "62", "62", "62", "62"]);
    // The three pages read up to the cap and dropped count beside the five kept.
    expect(charged).toEqual([64, 64, 64, 62, 62, 62, 62, 52]);
    expect(out).toMatchObject({ pages: 5, items: 300, api_calls: 8, bytes: (300 + 3 * 64) * MiB, exhausted: true });
    expect(new Set(seen).size).toBe(300);
  });

  it("stops at the smallest page, and at once when the budget is what ran out", async () => {
    const huge = weighing(50, 10 * MiB);
    await expect(listAll(huge.t, "/api/v1/pods", { onPage: () => true })).rejects.toBeInstanceOf(K8sByteBudgetError);
    expect(huge.t.calls.at(-1)?.query.limit).toBe(String(MIN_PAGE_LIMIT));
    const spent = weighing(50, MiB);
    const read = listAll(spent.t, "/api/v1/pods", { budget: new ByteBudget(5 * MiB), onPage: () => true });
    await expect(read).rejects.toBeInstanceOf(K8sByteBudgetError);
    expect(spent.caps).toEqual([5 * MiB]);
  });

  it("asks for no more oversized pages than the budget pays for", async () => {
    const { t, caps } = weighing(500, MiB);
    const budget = new ByteBudget(150 * MiB);
    const read = listAll(t, "/api/v1/pods", { budget, onPage: () => true });
    await expect(read).rejects.toBeInstanceOf(K8sByteBudgetError);
    expect(caps).toEqual([64 * MiB, 64 * MiB, 22 * MiB]);
    expect(budget).toMatchObject({ used: 150 * MiB, spent: true });
  });

  it("charges every answer once, those asked for again included, and stops when the budget is spent", async () => {
    const { slept, clock } = waits();
    const refusing = (each: number, budget: number) => {
      const caps: number[] = [];
      const charged: number[] = [];
      const t = new FakeTransport();
      t.get = (path, _query, opts) => {
        const cap = opts?.maxBytes ?? Number.POSITIVE_INFINITY;
        caps.push(cap);
        if (each > cap) return Promise.reject(new K8sByteBudgetError(path));
        return Promise.resolve({ status: 503, bytes: each, sha256: "0".repeat(64), body: undefined });
      };
      const read = listAll(t, "/api/v1/pods", {
        clock,
        budget: new ByteBudget(budget),
        onBytes: (bytes) => void charged.push(bytes),
        onPage: () => true,
      });
      return { read, caps, charged };
    };
    const enough = refusing(24, 1_000);
    expect(await enough.read).toMatchObject({ api_calls: 4, bytes: 96, exhausted: false, error: { status: 503 } });
    expect(enough.charged).toEqual([24, 24, 24, 24]);
    expect(enough.caps).toEqual([1_000, 976, 952, 928]);

    const short = refusing(24, 64);
    await expect(short.read).rejects.toBeInstanceOf(K8sByteBudgetError);
    expect(short.caps).toEqual([64, 40, 16]);
    expect(short.charged).toEqual([24, 24, 16]);

    // Nothing is left to ask again with, so nothing waits to.
    slept.length = 0;
    const spent = refusing(24, 24);
    await expect(spent.read).rejects.toBeInstanceOf(K8sByteBudgetError);
    expect(spent.caps).toEqual([24]);
    expect(slept).toEqual([]);
  });

  // Side by side on one budget, each answer weighing `each` bytes and taking a turn of the event loop to arrive.
  function sideBySide(reads: number, each: number, limit: number) {
    const budget = new ByteBudget(limit);
    const caps: number[] = [];
    let out = 0;
    let taken = 0;
    let most = 0;
    const get: FakeTransport["get"] = async (path, _query, opts) => {
      const cap = opts?.maxBytes ?? Number.POSITIVE_INFINITY;
      caps.push(cap);
      out += cap;
      most = Math.max(most, taken + out);
      await new Promise((resolve) => setImmediate(resolve));
      out -= cap;
      taken += Math.min(each, cap);
      if (each > cap) throw new K8sByteBudgetError(path);
      return { status: 200, bytes: each, sha256: "0".repeat(64), body: { items: [{}] } };
    };
    const read = async (maxBytes: number) => {
      const t = new FakeTransport();
      t.get = get;
      const list = listAll(t, "/api/v1/pods", { budget, maxBytes, onPage: () => true });
      return await list.then(
        (r) => r.exhausted,
        (e: Error) => e.name,
      );
    };
    const all = (cap: number) => Promise.all(Array.from({ length: reads }, () => read(cap)));
    return { budget, caps, all, seen: () => ({ taken, most }) };
  }

  it("never lets requests side by side take more than their budget, and hands back what each leaves", async () => {
    // Four that fit only because the first ones return what they did not use.
    const fits = sideBySide(4, 250, 1_000);
    expect(await fits.all(1_000)).toEqual([true, true, true, true]);
    expect(fits.caps).toEqual([1_000, 750, 500, 250]);
    expect(fits.seen()).toEqual({ taken: 1_000, most: 1_000 });

    // The third is cut at the 200 bytes left, and nothing is sent for the fourth.
    const short = sideBySide(4, 400, 1_000);
    expect(await short.all(1_000)).toEqual([true, true, "K8sByteBudgetError", "K8sByteBudgetError"]);
    expect(short.caps).toEqual([1_000, 600, 200]);
    expect(short.seen()).toEqual({ taken: 1_000, most: 1_000 });
    expect(short.budget).toMatchObject({ used: 1_000, spent: true, exhausted: false });

    // Room for every hold: all four leave at once.
    const wide = sideBySide(4, 250, 4_000);
    const reads = wide.all(1_000);
    await Promise.resolve();
    expect(wide.caps).toEqual([1_000, 1_000, 1_000, 1_000]);
    expect(await reads).toEqual([true, true, true, true]);
    expect(wide.seen()).toEqual({ taken: 1_000, most: 4_000 });
  });

  it("ends a wait for the shared budget at the abort, and leaves the budget whole for the reads after it", async () => {
    const budget = new ByteBudget(100);
    expect(await budget.reserve(100)).toBe(100);
    const stop = new AbortController();
    const t = new FakeTransport().set("/api/v1/pods", items);
    const waiting = listAll(t, "/api/v1/pods", { budget, signal: stop.signal, onPage: () => true });
    const next = budget.reserve(60);
    stop.abort();
    await expect(waiting).rejects.toMatchObject({ name: "AbortError" });
    expect(t.calls).toEqual([]);
    budget.settle(100, 10);
    expect(await next).toBe(60);
    expect(await budget.reserve(30)).toBe(30);
  });

  it("counts what arrived of an answer that broke off, and hands back the rest", async () => {
    const budget = new ByteBudget(1_000);
    const charged: number[] = [];
    const t = new FakeTransport();
    t.get = (_path, _query, opts) => {
      opts?.onData?.(300);
      opts?.onData?.(100);
      return Promise.reject(new Error("socket hang up"));
    };
    const onBytes = (bytes: number) => void charged.push(bytes);
    await expect(listAll(t, "/api/v1/pods", { budget, onBytes, onPage: () => true })).rejects.toThrow("socket hang up");
    expect(charged).toEqual([400]);
    expect(budget.used).toBe(400);
    expect(await budget.reserve(1_000)).toBe(600);
  });

  it("never calls a list whole when a page's own count contradicts its end", async () => {
    const answering = (...bodies: unknown[]) => {
      const t = new FakeTransport();
      let n = 0;
      t.get = () => Promise.resolve({ status: 200, bytes: 10, sha256: "0".repeat(64), body: bodies[n++] });
      return listAll(t, "/api/v1/pods", { onPage: () => true });
    };
    const first = { metadata: { continue: "c1", remainingItemCount: 1 }, items: [{}] };
    const last = (remainingItemCount: unknown, cont?: string) => ({
      metadata: { remainingItemCount, ...(cont === undefined ? {} : { continue: cont }) },
      items: [],
    });
    for (const body of [last(1), last(1, "")]) {
      const error = { status: 200, reason: "MissingContinue" };
      expect(await answering(body)).toMatchObject({ pages: 1, items: 0, exhausted: false, error });
      expect(await answering(first, body)).toMatchObject({ pages: 2, items: 1, exhausted: false, error });
    }
    for (const count of [-1, 1.5, "1", null]) {
      const error = { status: 200, reason: "MalformedList" };
      expect(await answering(last(count))).toMatchObject({ pages: 0, exhausted: false, error });
      expect(await answering(first, last(count))).toMatchObject({ pages: 1, exhausted: false, error });
    }
    const whole = await answering(first, last(0));
    expect(whole).toMatchObject({ pages: 2, items: 1, exhausted: true });
    expect(whole.error).toBeUndefined();
  });

  it("refuses an answer without a list on any page, and accepts an empty one", async () => {
    const answering = (...bodies: unknown[]) => {
      const t = new FakeTransport();
      let n = 0;
      t.get = () => Promise.resolve({ status: 200, bytes: 10, sha256: "0".repeat(64), body: bodies[n++] });
      return listAll(t, "/api/v1/pods", { onPage: () => true });
    };
    const first = { metadata: { continue: "c1" }, items: [{}] };
    for (const body of [{}, { metadata: {} }, { items: null }]) {
      const alone = await answering(body);
      expect(alone).toMatchObject({ pages: 0, items: 0, exhausted: false, error: { reason: "MalformedList" } });
      const later = await answering(first, body);
      expect(later).toMatchObject({ pages: 1, items: 1, exhausted: false, error: { reason: "MalformedList" } });
    }
    const empty = await answering({ items: [] });
    expect(empty).toMatchObject({ pages: 1, items: 0, exhausted: true });
    expect(empty.error).toBeUndefined();
  });

  // Answers each list call with the next token given, then with no token.
  function tokens(...answers: string[]) {
    const t = new FakeTransport();
    let n = 0;
    t.get = (path, query) => {
      t.calls.push({ path, query: { ...query } });
      const token = answers[n++];
      const body = { metadata: token === undefined ? {} : { continue: token }, items: [{}] };
      return Promise.resolve({ status: 200, bytes: 10, sha256: "0".repeat(64), body });
    };
    return t;
  }

  it("ends unexhausted with an error when the server returns the continue token just sent", async () => {
    const t = tokens("c1", "c1", "c1", "c1");
    const pages: number[] = [];
    const out = await listAll(t, "/api/v1/pods", { onPage: (p) => void pages.push(p.page) });
    expect(out).toMatchObject({ pages: 2, items: 2, api_calls: 2, bytes: 20, exhausted: false });
    expect(out.error).toBeInstanceOf(K8sApiError);
    expect(out.error).toMatchObject({ status: 200, path: "/api/v1/pods", reason: "RepeatedContinue" });
    expect(pages).toEqual([1, 2]);
  });

  it("reads on past an earlier continue token that returns", async () => {
    const out = await listAll(tokens("A", "B", "A"), "/api/v1/pods", { onPage: () => true });
    expect(out).toMatchObject({ pages: 4, exhausted: true });
    expect(out.error).toBeUndefined();
  });
});

describe("InClusterTransport", () => {
  it("needs the in-cluster environment", async () => {
    await expect(InClusterTransport.fromEnv({}, tmpdir())).rejects.toThrow(/not in cluster/);
  });

  it("says a request left only once it holds the token, and sends none after an abort", async () => {
    const dir = makeTempDir("warden-sa-");
    const tokenFile = join(dir, "token");
    const t = new InClusterTransport({ host: "127.0.0.1", port: 1, ca: Buffer.alloc(0), tokenFile });
    let sent = 0;
    const onDispatch = () => {
      sent += 1;
    };
    await expect(t.get("/api/v1/pods", undefined, { onDispatch })).rejects.toMatchObject({ code: "ENOENT" });
    expect(sent).toBe(0);
    writeFileSync(tokenFile, "projected-token");
    const stop = new AbortController();
    const aborted = t.get("/api/v1/pods", undefined, { onDispatch, signal: stop.signal });
    stop.abort(new RangeError("wall"));
    await expect(aborted).rejects.toMatchObject({ name: "AbortError" });
    expect(sent).toBe(0);
    await expect(t.get("/api/v1/pods", undefined, { onDispatch })).rejects.toMatchObject({ code: "ECONNREFUSED" });
    expect(sent).toBe(1);
  });

  it("refuses a secrets path before touching the network or the token", async () => {
    const dir = makeTempDir("warden-sa-");
    writeFileSync(join(dir, "token"), "projected-token");
    const t = new InClusterTransport({
      host: "127.0.0.1",
      port: 1,
      ca: Buffer.alloc(0),
      tokenFile: join(dir, "token"),
    });
    await expect(t.get("/api/v1/namespaces/wardensec/secrets")).rejects.toBeInstanceOf(K8sPathError);
    await expect(t.get("/api/v1/pods/x/exec")).rejects.toBeInstanceOf(K8sPathError);
  });
});

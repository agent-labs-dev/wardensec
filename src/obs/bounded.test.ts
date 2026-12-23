import { describe, expect, it } from "vitest";
import type { z } from "zod";
import { Sev } from "../model/primitives.js";
import { STEP_NAMES } from "../run/budgets.js";
import {
  cellTiming,
  diedRun,
  baseDraft as draft0,
  iso,
  largeDraft,
  lcg,
  scopeVector,
  span,
  T0,
  ulid,
} from "./__fixtures__/telemetry.js";
import { bounded, CAPS, isoMs, ORDERS, SPAN_KEPT_KINDS } from "./bounded.js";
import { ALARM_TOKENS, LABEL_DOMAINS, REGION_LABELS } from "./labels.js";
import { buildTelemetry, RunTelemetry, type RunTelemetryDraft, type Span } from "./telemetry.js";

// Bounded builders (.1, closes AB M1 and CT T13). Every bounded field of `RunTelemetry`, fed its cap plus one, keeps
// the stated order and records the elided count, and schema validation never fails on length. The expected orders below
// are written out here from the design's words, not taken from ORDERS.

const SEV_RANK = (s: string) => Sev.options.indexOf(s as Sev);

function shuffled<T>(items: readonly T[], seed: number): T[] {
  const out = [...items];
  const rnd = lcg(seed);
  for (let i = out.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1));
    [out[i], out[j]] = [out[j] as T, out[i] as T];
  }
  return out;
}

function lengthIssues(value: unknown): string[] {
  const r = RunTelemetry.safeParse(value);
  if (r.success) return [];
  return r.error.issues.filter((i) => i.code === "too_big" || i.code === "too_small").map((i) => i.path.join("."));
}

describe("bounded()", () => {
  const byNumber = (a: number, b: number) => a - b;

  it("keeps the first cap items in the stated order and counts the rest", () => {
    const r = bounded([5, 3, 9, 1, 7], 3, byNumber);
    expect(r.items).toEqual([1, 3, 5]);
    expect(r.elided).toBe(2);
  });

  it("never mutates its input", () => {
    const input = Object.freeze([3, 2, 1]);
    const r = bounded(input, 2, byNumber);
    expect(input).toEqual([3, 2, 1]);
    expect(r.items).not.toBe(input);
  });

  it("keeps arrival order when the order is null, and elides from the tail", () => {
    const r = bounded(["c", "a", "b"], 2, null);
    expect(r.items).toEqual(["c", "a"]);
    expect(r.elided).toBe(1);
  });

  it("returns everything and zero elided at or under the cap", () => {
    expect(bounded([2, 1], 2, byNumber)).toEqual({ items: [1, 2], elided: 0 });
    expect(bounded([], 0, byNumber)).toEqual({ items: [], elided: 0 });
    expect(bounded([1, 2], 0, null)).toEqual({ items: [], elided: 2 });
  });

  it("is stable: equal items keep their arrival order", () => {
    const rows = [
      { k: 1, id: "a" },
      { k: 0, id: "b" },
      { k: 1, id: "c" },
      { k: 0, id: "d" },
    ];
    const r = bounded(rows, 3, (x, y) => x.k - y.k);
    expect(r.items.map((x) => x.id)).toEqual(["b", "d", "a"]);
  });

  it("refuses a cap that is not a non-negative safe integer", () => {
    for (const cap of [-1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53]) {
      expect(() => bounded([1], cap, null)).toThrow(RangeError);
    }
  });

  it("never elides an item the keep rule protects, even past the cap", () => {
    const r = bounded(
      [1, 2, 3, 4, 5, 6],
      2,
      (a, b) => b - a,
      (n) => n % 2 === 0,
    );
    expect(r.items).toEqual([6, 4, 2]);
    expect(r.elided).toBe(3);
  });

  it("fills the room the kept items leave with the best of the rest", () => {
    const r = bounded(
      [1, 2, 3, 4, 5, 6],
      4,
      (a, b) => b - a,
      (n) => n === 1,
    );
    expect(r.items).toEqual([6, 5, 4, 1]);
    expect(r.elided).toBe(2);
  });
});

describe("isoMs", () => {
  it("compares times by instant, not by text", () => {
    // As text, ".5Z" sorts before "Z"; as time it is half a second later.
    expect(isoMs("2026-10-01T00:00:00.5Z")).toBeGreaterThan(isoMs("2026-10-01T00:00:00Z"));
  });

  it("puts an unreadable time last", () => {
    expect(isoMs("not a time")).toBe(Number.POSITIVE_INFINITY);
  });
});

describe("the stated orders", () => {
  it("slowest: duration descending, ties by start then key", () => {
    const a = cellTiming(1, 500);
    const b = cellTiming(2, 900);
    const c = { ...cellTiming(3, 500), start_ms: 0 };
    expect([a, b, c].sort(ORDERS.slowest)).toEqual([b, c, a]);
  });

  it("self_codes: band from critical down, then the oldest since first", () => {
    const rows = [
      { code: "RUN_STOPPED", band: "low", since: iso(T0), first_this_run: false },
      { code: "RUN_STOPPED", band: "critical", since: iso(T0 + 500), first_this_run: false },
      { code: "RUN_STOPPED", band: "critical", since: iso(T0), first_this_run: true },
      { code: "RUN_STOPPED", band: "high", since: iso(T0 - 1), first_this_run: false },
    ] as const;
    expect([...rows].sort(ORDERS.self_codes)).toEqual([rows[2], rows[1], rows[3], rows[0]]);
  });

  it("self_codes: since is compared as an instant, whatever its fraction", () => {
    const whole = { code: "RUN_STOPPED", band: "medium", since: "2026-10-01T00:00:00Z", first_this_run: false };
    const half = { ...whole, since: "2026-10-01T00:00:00.5Z" };
    expect([half, whole].sort(ORDERS.self_codes)).toEqual([whole, half]);
    const died = [
      { ...diedRun(0), started: "2026-10-01T00:00:00.5Z" },
      { ...diedRun(1), started: "2026-10-01T00:00:00Z" },
    ];
    expect([...died].sort(ORDERS.died).map((d) => d.started)).toEqual([
      "2026-10-01T00:00:00Z",
      "2026-10-01T00:00:00.5Z",
    ]);
  });

  it("alarms: the alarm table's token order", () => {
    const rows = [...ALARM_TOKENS].reverse().map((alarm) => ({ alarm, state: "OK" as const, since: null }));
    expect([...rows].sort(ORDERS.alarms).map((r) => r.alarm)).toEqual([...ALARM_TOKENS]);
  });

  it("died: by started, oldest first", () => {
    const rows = [diedRun(0), diedRun(5), diedRun(2)];
    expect([...rows].sort(ORDERS.died).map((r) => r.run_id)).toEqual([ulid(1005), ulid(1002), ulid(1000)]);
  });

  it("spans: the run, steps, phases, planner calls and summaries first, then the longest", () => {
    const cellLong = span(10, "cell", 9_000);
    const cellShort = span(11, "cell", 10);
    const persist = span(12, "persist_object", 5_000);
    const step = span(1, "step", 1);
    const laterLongerStep = span(2, "step", 50);
    const run = span(0, "run", 1);
    const sorted = [cellShort, laterLongerStep, persist, step, cellLong, run].sort(ORDERS.spans);
    expect(sorted).toEqual([run, step, laterLongerStep, cellLong, persist, cellShort]);
    expect(SPAN_KEPT_KINDS).toEqual(["run", "step", "phase", "planner_call", "collector_summary"]);
  });
});

// ---- Every bounded field, fed its cap plus one ----

interface FieldCase {
  // The field's path in the schema, `[]` marking an array element.
  path: string;
  cap: (scopeSize: number) => number;
  // cap + 1 items, in an order that is not already the stated one.
  feed: (n: number) => unknown[];
  set: (d: RunTelemetryDraft, items: unknown[]) => void;
  get: (t: RunTelemetry) => unknown[];
  elided: (t: RunTelemetry) => number | undefined;
  // The stated order, written from the design.
  order: ((a: never, b: never) => number) | "arrival";
  // False while the field's closed domain is pending: its items cannot be valid, but never fail on length.
  valid: boolean;
}

const desc = (f: (x: never) => number) => (a: never, b: never) => f(b) - f(a);
const asc = (f: (x: never) => number) => (a: never, b: never) => f(a) - f(b);
const SCOPE_SIZE = 40;

const CASES: FieldCase[] = [
  {
    path: "steps",
    cap: () => CAPS.steps,
    feed: (n) =>
      Array.from({ length: n }, (_, i) => ({
        step: STEP_NAMES[i % STEP_NAMES.length],
        span_id: (i + 1).toString(16).padStart(16, "0"),
        start_ms: i,
        duration_ms: 1,
        wall_ms: null,
        outcome: "ok",
        heap_peak_mb: 1,
        rss_peak_mb: 1,
      })),
    set: (d, items) => {
      d.steps = items as RunTelemetryDraft["steps"];
    },
    get: (t) => t.steps,
    elided: (t) => t.steps_elided,
    order: "arrival",
    valid: true,
  },
  {
    path: "steps[].ops",
    cap: () => CAPS.ops,
    feed: (n) => Array.from({ length: n }, (_, i) => ({ budget: "pending", used: i, limit: 10 })),
    set: (d, items) => {
      d.steps = [
        {
          step: "boot",
          span_id: "00000000000000aa",
          start_ms: 0,
          duration_ms: 1,
          wall_ms: 1,
          outcome: "ok",
          heap_peak_mb: 1,
          rss_peak_mb: 1,
          ops: items as never,
        },
      ];
    },
    get: (t) => t.steps[0]?.ops ?? [],
    elided: (t) => t.steps[0]?.ops_elided,
    order: "arrival",
    valid: false,
  },
  {
    path: "collect.buckets",
    cap: () => CAPS.buckets,
    feed: (n) =>
      Array.from({ length: n }, (_, i) => ({
        service: LABEL_DOMAINS.service[i % LABEL_DOMAINS.service.length],
        waited_ms: i,
        throttles: 0,
        min_rate_hits: 0,
      })),
    set: (d, items) => {
      d.collect.buckets = items as never;
    },
    get: (t) => t.collect.buckets,
    elided: (t) => t.collect.buckets_elided,
    order: "arrival",
    valid: true,
  },
  {
    path: "collect.by_scope",
    cap: (s) => s,
    feed: (n) => {
      const rnd = lcg(3);
      const rows = Array.from({ length: n }, (_, i) =>
        scopeVector(
          i % 7,
          i % 3 === 2 ? null : (REGION_LABELS[i % 11] ?? "global"),
          i % 3 === 2 ? `c-${i}` : null,
          rnd,
        ),
      );
      return shuffled(rows, 5);
    },
    set: (d, items) => {
      d.collect.by_scope = items as never;
    },
    get: (t) => t.collect.by_scope,
    elided: (t) => t.collect.by_scope_elided,
    order: ((
      a: { account: string; region: string | null; cluster: string | null },
      b: { account: string; region: string | null; cluster: string | null },
    ) => {
      const key = (r: typeof a) => [r.account, r.region ?? "\u{10FFFF}", r.cluster ?? "\u{10FFFF}"].join("\u0000");
      return key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0;
    }) as never,
    valid: true,
  },
  {
    path: "collect.slowest",
    cap: () => CAPS.slowest,
    feed: (n) =>
      shuffled(
        Array.from({ length: n }, (_, i) => cellTiming(i, 1000 + i * 13)),
        9,
      ),
    set: (d, items) => {
      d.collect.slowest = items as never;
    },
    get: (t) => t.collect.slowest,
    elided: (t) => t.collect.slowest_elided,
    order: desc((x: { duration_ms: number }) => x.duration_ms),
    valid: true,
  },
  {
    path: "collect.families",
    cap: () => CAPS.families,
    feed: (n) => Array.from({ length: n }, (_, i) => ({ family: "tamper", outcome: "ok", names_not_drained: i })),
    set: (d, items) => {
      d.collect.families = items as never;
    },
    get: (t) => t.collect.families,
    elided: (t) => t.collect.families_elided,
    order: "arrival",
    valid: true,
  },
  {
    path: "intel.calls",
    cap: () => CAPS.calls,
    feed: (n) =>
      Array.from({ length: n }, (_, i) => ({
        status: "ok",
        latency_ms: i,
        tokens_in: 1,
        tokens_out: 1,
        usd_reported_micros: 1,
        usd_list_micros: null,
        accepted: true,
      })),
    set: (d, items) => {
      d.intel.calls = items as never;
    },
    get: (t) => t.intel.calls,
    elided: (t) => t.intel.calls_elided,
    order: "arrival",
    valid: false,
  },
  {
    path: "intel.claims",
    cap: () => CAPS.claims,
    feed: (n) => Array.from({ length: n }, (_, i) => ({ by: "t4", status: "rejected", n: i })),
    set: (d, items) => {
      d.intel.claims = items as never;
    },
    get: (t) => t.intel.claims,
    elided: (t) => t.intel.claims_elided,
    order: "arrival",
    valid: true,
  },
  {
    path: "intel.canary.hits",
    cap: () => CAPS.canary_hits,
    feed: (n) => Array.from({ length: n }, (_, i) => ({ subject: "lane", kind: `k${i}` })),
    set: (d, items) => {
      d.intel.canary.hits = items as never;
    },
    get: (t) => t.intel.canary.hits,
    elided: (t) => t.intel.canary.hits_elided,
    order: "arrival",
    valid: true,
  },
  {
    path: "self_codes",
    cap: () => CAPS.self_codes,
    feed: (n) =>
      shuffled(
        Array.from({ length: n }, (_, i) => ({
          code: "RUN_STOPPED",
          // Below high, so the cap applies to all of them.
          band: (["info", "low", "medium"] as const)[i % 3],
          since: iso(T0 + i * 1000),
          first_this_run: false,
        })),
        13,
      ),
    set: (d, items) => {
      d.self_codes = items as never;
    },
    get: (t) => t.self_codes,
    elided: (t) => t.self_codes_elided,
    order: ((a: { band: string; since: string }, b: { band: string; since: string }) =>
      SEV_RANK(b.band) - SEV_RANK(a.band) || Date.parse(a.since) - Date.parse(b.since)) as never,
    valid: true,
  },
  {
    path: "alarms",
    cap: () => CAPS.alarms,
    feed: (n) =>
      shuffled(
        Array.from({ length: n }, (_, i) => ({
          alarm: ALARM_TOKENS[i % ALARM_TOKENS.length],
          state: "OK",
          since: iso(T0 + i),
        })),
        17,
      ),
    set: (d, items) => {
      d.alarms = items as never;
    },
    get: (t) => t.alarms,
    elided: (t) => t.alarms_elided,
    order: ((a: { alarm: string; since: string }, b: { alarm: string; since: string }) =>
      ALARM_TOKENS.indexOf(a.alarm as never) - ALARM_TOKENS.indexOf(b.alarm as never) ||
      Date.parse(a.since) - Date.parse(b.since)) as never,
    valid: true,
  },
  {
    path: "delivery_prev.webhooks",
    cap: () => CAPS.webhooks,
    feed: (n) => Array.from({ length: n }, (_, i) => (i % 2 === 0 ? "delivered" : "failed")),
    set: (d, items) => {
      d.delivery_prev = { run_id: ulid(3), email: "skipped", webhooks: items as never };
    },
    get: (t) => t.delivery_prev?.webhooks ?? [],
    elided: (t) => t.delivery_prev?.webhooks_elided,
    order: "arrival",
    valid: true,
  },
  {
    path: "exports_prev",
    cap: () => CAPS.exports_prev,
    feed: (n) =>
      Array.from({ length: n }, (_, i) => ({
        sink: "files",
        status: "ok",
        records: i,
        refused: 0,
        backlog_records: 0,
        last_at: null,
      })),
    set: (d, items) => {
      d.exports_prev = items as never;
    },
    get: (t) => t.exports_prev,
    elided: (t) => t.exports_prev_elided,
    order: "arrival",
    valid: true,
  },
  {
    path: "died",
    cap: () => CAPS.died,
    feed: (n) =>
      shuffled(
        Array.from({ length: n }, (_, i) => diedRun(i)),
        19,
      ),
    set: (d, items) => {
      d.died = items as never;
    },
    get: (t) => t.died,
    elided: (t) => t.died_elided,
    order: asc((x: { started: string }) => Date.parse(x.started)),
    valid: true,
  },
  {
    path: "spans",
    cap: () => CAPS.spans,
    feed: (n) => {
      // Later steps run longer, so start order and duration order disagree among the kept kinds.
      const kept: Span[] = [span(0, "run", 5), ...STEP_NAMES.map((_, i) => span(1 + i, "step", 3 + i))];
      const rest = Array.from({ length: n - kept.length }, (_, i) =>
        span(100 + i, i % 5 === 0 ? "persist_object" : "cell", 10 + ((i * 7919) % 100_000)),
      );
      return shuffled([...kept, ...rest], 23);
    },
    set: (d, items) => {
      d.spans = items as never;
    },
    get: (t) => t.spans,
    elided: (t) => t.spans_elided,
    order: ((a: Span, b: Span) => {
      const rank = (s: Span) => {
        const r = ["run", "step", "phase", "planner_call", "collector_summary"].indexOf(s.kind);
        return r === -1 ? 5 : r;
      };
      return rank(a) - rank(b) || (rank(a) < 5 ? a.start_ms - b.start_ms : b.dur_ms - a.dur_ms);
    }) as never,
    valid: true,
  },
];

describe("every bounded field, fed its cap plus one", () => {
  for (const c of CASES) {
    it(`${c.path}: keeps the stated order, records one elided, and never fails on length`, () => {
      const d = draft0();
      const cap = c.cap(SCOPE_SIZE);
      const fed = c.feed(cap + 1);
      expect(fed).toHaveLength(cap + 1);
      c.set(d, fed);
      const t = buildTelemetry(d, { scopeSize: SCOPE_SIZE });
      const expected =
        c.order === "arrival"
          ? fed.slice(0, cap)
          : [...fed].sort(c.order as (a: unknown, b: unknown) => number).slice(0, cap);
      expect(c.get(t)).toEqual(expected);
      expect(c.elided(t)).toBe(1);
      expect(lengthIssues(t)).toEqual([]);
      if (c.valid) expect(RunTelemetry.safeParse(t).success).toBe(true);
    });

    it(`${c.path}: at its cap, nothing is elided`, () => {
      const d = draft0();
      const cap = c.cap(SCOPE_SIZE);
      c.set(d, c.feed(cap + 1).slice(0, cap));
      const t = buildTelemetry(d, { scopeSize: SCOPE_SIZE });
      expect(c.get(t)).toHaveLength(cap);
      const e = c.elided(t);
      expect(e === undefined || e === 0).toBe(true);
    });
  }

  it("every array the schema caps is a bounded field here, or is sized by a closed domain", () => {
    // A histogram's counts are one per bucket of its fixed set.
    const capped = cappedArrays(RunTelemetry).filter((p) => !/^estate\.(ttd|ttr)\.[a-z]+\.c$/.test(p));
    // Arrays whose length is fixed by a closed domain, so no producer can overflow them.
    const DOMAIN_SIZED = new Set([
      "steps[].error.frames", // errorInfo keeps at most FRAMES_MAX frames
      "collect.by_scope[].status_by_collector", // exactly one slot per collector
      "integrity.witness.open", // one row per band and class
      "slo.levels", // one row per SLO and window
      "health.checks", // one row per Health check
      "health_integrity.checks",
    ]);
    const covered = new Set(CASES.map((c) => c.path));
    for (const p of capped) expect(covered.has(p) || DOMAIN_SIZED.has(p), p).toBe(true);
    // And the design's uncapped arrays with a stated cap are covered too.
    for (const p of ["collect.by_scope", "self_codes"]) expect(covered.has(p)).toBe(true);
  });
});

describe("the elided counts", () => {
  it("are present at zero for the five fields the design names, and absent for the others when nothing was cut", () => {
    const t = buildTelemetry(draft0(), { scopeSize: 0 });
    expect(t.collect.by_scope_elided).toBe(0);
    expect(t.collect.slowest_elided).toBe(0);
    expect(t.self_codes_elided).toBe(0);
    expect(t.died_elided).toBe(0);
    expect(t.spans_elided).toBe(0);
    for (const k of ["steps_elided", "alarms_elided", "exports_prev_elided"]) expect(Object.hasOwn(t, k)).toBe(false);
    expect(Object.hasOwn(t.collect, "buckets_elided")).toBe(false);
    expect(Object.hasOwn(t.intel, "calls_elided")).toBe(false);
    expect(RunTelemetry.safeParse(t).success).toBe(true);
  });

  it("critical and high self codes are never elided, even past the cap (B6)", () => {
    const d = draft0();
    const n = CAPS.self_codes + 10;
    d.self_codes = Array.from({ length: n }, (_, i) => ({
      code: "RUN_STOPPED" as const,
      band: i % 2 === 0 ? ("critical" as const) : ("high" as const),
      since: iso(T0 + i),
      first_this_run: false,
    }));
    d.self_codes.push({ code: "RUN_STOPPED", band: "low", since: iso(T0), first_this_run: false });
    const t = buildTelemetry(d, { scopeSize: 0 });
    expect(t.self_codes).toHaveLength(n);
    expect(t.self_codes.every((r) => r.band === "critical" || r.band === "high")).toBe(true);
    expect(t.self_codes_elided).toBe(1);
    expect(RunTelemetry.safeParse(t).success).toBe(true);
  });

  it("the reference estate at every cap builds a valid record with nothing elided", () => {
    const { draft, scopeSize } = largeDraft();
    const t = buildTelemetry(draft, { scopeSize });
    expect(t.collect.by_scope).toHaveLength(scopeSize);
    expect(t.spans).toHaveLength(CAPS.spans);
    expect(t.collect.by_scope_elided + t.spans_elided + t.died_elided + t.self_codes_elided).toBe(0);
    expect(RunTelemetry.safeParse(t).success).toBe(true);
  });

  it("does not change the draft it was given", () => {
    const { draft } = largeDraft({ accounts: 3, regions: 2, clusters: 1 });
    const before = JSON.stringify(draft);
    buildTelemetry(draft, { scopeSize: 1 });
    expect(JSON.stringify(draft)).toBe(before);
  });

  it("refuses a scope size that is not a count", () => {
    expect(() => buildTelemetry(draft0(), { scopeSize: -1 })).toThrow(RangeError);
  });
});

// ---- A walk over the zod schema, collecting every array with a maximum length ----

interface Def {
  type: string;
  shape?: Record<string, { _zod: { def: Def } }>;
  element?: { _zod: { def: Def } };
  innerType?: { _zod: { def: Def } };
  options?: { _zod: { def: Def } }[];
  checks?: { _zod: { def: { check: string } } }[];
}

function cappedArrays(schema: z.ZodType): string[] {
  const out: string[] = [];
  const walk = (def: Def, path: string) => {
    switch (def.type) {
      case "object":
        for (const [k, v] of Object.entries(def.shape ?? {})) walk(v._zod.def, path === "" ? k : `${path}.${k}`);
        return;
      case "optional":
      case "nullable":
        if (def.innerType) walk(def.innerType._zod.def, path);
        return;
      case "union":
        for (const o of def.options ?? []) walk(o._zod.def, path);
        return;
      case "array":
        if ((def.checks ?? []).some((c) => ["max_length", "length_equals"].includes(c._zod.def.check))) out.push(path);
        if (def.element) walk(def.element._zod.def, `${path}[]`);
        return;
      default:
        return;
    }
  };
  walk((schema as unknown as { _zod: { def: Def } })._zod.def, "");
  return out;
}

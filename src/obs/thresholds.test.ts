import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { RUN_LATE_GRACE_S } from "../plane/constants.js";
import { isSelfCode, SELF_CODE_CHANNELS, SELF_CODES, type SelfCode, selfCodeSpec } from "../rules/selfcodes/index.js";
import { CLOCK_SKEW_LIMIT_MS } from "../time/trusted.js";
import { NEVER_ORACLE_SAFE_CODES } from "./contract.js";
import { ALARM_TOKENS, HEALTH_CHECK_IDS, LABEL_DOMAINS } from "./labels.js";
import {
  asPct,
  COVERAGE_ALARM_MAX_PERIODS,
  COVERAGE_ALARM_PERIOD_S,
  coverageEvaluationPeriods,
  isNoticeCode,
  NOTICE_CODES,
  PENDING_OBS_CODES,
  THRESHOLD_IDS,
  THRESHOLD_UNITS,
  THRESHOLDS,
  type ThresholdId,
  threshold,
  thresholdValue,
} from "./thresholds.js";

// One threshold table (.6, closes CT T14). Every number that decides a check, a self code, an alarm or a service level
// is declared once, with the one channel that announces it. This file holds the table to the design's numbers, to the
// consumers that exist today, and to the two rules of 3.6.6: one number per condition and one owning channel per
// condition.

const ROOT = fileURLToPath(new URL("../../", import.meta.url));

// Every number in the table, typed from the design's text, not from the code. A row added to the table must be added
// here with the sentence it comes from.
const DESIGN_VALUES: Record<ThresholdId, number> = {
  // 3.6.2 cadence.full: fail at interval + 45 min (RUN_LATE_GRACE_S); attention at interval + 15 min, or boot delay
  // over 10 min twice in 7 days.
  "cadence.full.fail_grace": 2700,
  "cadence.full.attention_grace": 900,
  "cadence.full.boot_delay": 600,
  "cadence.full.boot_delay_repeats": 2,
  "cadence.full.boot_delay_window": 7 * 86_400,
  // 3.6.2 cadence.log: none finished within 90 min (shared with LOG_RUN_OVERDUE). cadence.orders: 15 min.
  "cadence.log.late": 90 * 60,
  "cadence.orders.late": 15 * 60,
  // 3.6.2 run.died: fail at two died runs in 24 h, attention at one.
  "run.died.fail": 2,
  "run.died.attention": 1,
  "run.died.window": 86_400,
  // 3.6.2 coverage.reads: fail below 0.90 or more than half of one account or region not OK; attention below 0.98.
  "coverage.reads.fail": 0.9,
  "coverage.reads.attention": 0.98,
  "coverage.reads.concentration": 0.5,
  // 3.6.2 coverage.families: unobserved in 3 consecutive full runs.
  "coverage.families.streak": 3,
  // 3.6.2 freshness.trail: fail over 60 min, attention over 20 min.
  "freshness.trail.fail": 3600,
  "freshness.trail.attention": 1200,
  // 3.6.2 steps.budget and memory, 3.18 STEP_NEAR_WALL and MEMORY_NEAR_LIMIT.
  "steps.budget.near": 0.8,
  "memory.fail": 0.95,
  "memory.attention": 0.85,
  "near_limit.repeats": 2,
  "near_limit.runs": 3,
  // 3.6.2 defend.sweep: no healthy tick in 10 min.
  "defend.sweep.silence": 600,
  // 3.6.1 rule 4 and 3.6.2 witness.fresh: a statement older than 20 min; witness.checks: UNREAD twice.
  "witness.fresh.max_age": 1200,
  "witness.checks.unread_repeats": 2,
  // 3.6.2 model.spend and 3.18 SPEND_DAY_HIGH: over 80 % of the day cap; reported and list cost differ by over 20 %.
  "model.spend.day_cap": 0.8,
  "model.spend.cost_drift": 0.2,
  // 3.6.2 export.lag and 3.18 EXPORT_STALLED: a backlog older than two intervals. EXPORT_FAILING: medium after 3 runs.
  "export.lag.intervals": 2,
  "export.failing.escalate_runs": 3,
  // 3.6.2 alarms.pager: INSUFFICIENT_DATA past its first day.
  "alarms.pager.insufficient_after": 86_400,
  // 3.6.2 obs.telemetry: no telemetry object 10 min after ingestion. 3.18 TELEMETRY_MISSING: medium after 3 runs, or
  // two after-lists missing in a row.
  "obs.telemetry.ingest_grace": 600,
  "obs.telemetry.escalate_runs": 3,
  "obs.telemetry.after_lists_missing": 2,
  // 3.6.2 obs.scrape and 3.18 METRICS_UNSCRAPED: not scraped for 2 hours; medium after 6 h.
  "obs.scrape.silence": 7200,
  "obs.scrape.escalate": 6 * 3600,
  // 3.6.2 obs.projection: older than 30 min.
  "obs.projection.max_age": 1800,
  // 3.6.1 rule 3: local and AWS time differ by more than 120 s.
  "clock.skew": 120,
  // 3.6.3 service level targets.
  "slo.completeness.target": 0.97,
  "slo.cadence.target": 0.99,
  "slo.freshness.target": 0.98,
  "slo.coverage.target": 0.95,
  "slo.duration.target": 0.95,
  "slo.witness.target": 0.99,
  "slo.delivery.target": 0.99,
  // 3.6.3 duration: under two thirds of activeDeadlineSeconds. delivery: delivered within 30 min.
  "slo.duration.deadline_share": 2 / 3,
  "slo.delivery.within": 1800,
  // 3.6.3 burn: at least two bad events in 7 days and both burn rates over 2.
  "slo.burn.min_events": 2,
  "slo.burn.rate": 2,
  // 3.7.2 alarm rules.
  "alarm.self_critical_new": 1,
  "alarm.obs_block_missing": 1,
  "alarm.runs_incomplete": 2,
  "alarm.notice_new": 1,
  // principle 6: a new delivery failure pages.
  "alarm.undelivered_new": 1,
};

// The topic each alarm the table feeds goes to (3.7.2; for wardensec-witness-silent).
const DESIGN_ALARM_TOPIC: Record<string, "pager" | "notice"> = {
  self_critical_new: "pager",
  obs_block_missing: "notice",
  runs_incomplete: "notice",
  coverage_low: "notice",
  notice_new: "notice",
  undelivered_new: "pager",
  witness_silent: "pager",
};

// One self code for a crashed run.
const DESIGN_NOTICE_CODES = [
  "STEP_NEAR_WALL",
  "MEMORY_NEAR_LIMIT",
  "RUN_STOPPED",
  "TELEMETRY_MISSING",
  "COUNTERS_BROKEN",
  "ANALYTICS_GAP",
  "EXPORT_FAILING",
  "EXPORT_STALLED",
  "METRICS_UNSCRAPED",
  "OBS_ENDPOINT_DOWN",
  "NOTICE_UNSUBSCRIBED",
  "SPEND_DAY_HIGH",
  "SLO_BURN",
  "OBS_METRICS_FORWARDED",
  // The cadence codes.
  "TICK_SKIPPED",
  "SWEEP_OVERRUN",
];

// The checks of 3.6.2 whose rule states a number. Every other check is decided by a state, a code or a chain.
const CHECKS_WITH_NUMBERS = [
  "cadence.full",
  "cadence.log",
  "cadence.orders",
  "run.died",
  "coverage.reads",
  "coverage.families",
  "freshness.trail",
  "steps.budget",
  "memory",
  "defend.sweep",
  "witness.fresh",
  "witness.checks",
  "model.spend",
  "export.lag",
  "alarms.pager",
  "obs.telemetry",
  "obs.scrape",
  "obs.projection",
];

const sorted = (xs: Iterable<string>) => [...xs].sort();

describe("the threshold table", () => {
  it("holds every number the design states, and no other", () => {
    expect(sorted(THRESHOLD_IDS)).toEqual(sorted(Object.keys(DESIGN_VALUES)));
    for (const t of THRESHOLDS) expect([t.id, t.value]).toEqual([t.id, DESIGN_VALUES[t.id]]);
  });

  it("declares each condition once, under a unique dotted id", () => {
    const ids = THRESHOLDS.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) expect(id).toMatch(/^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$/);
    for (const id of THRESHOLD_IDS) expect(threshold(id).id).toBe(id);
  });

  it("is frozen, so no consumer can change a number at runtime", () => {
    expect(Object.isFrozen(THRESHOLDS)).toBe(true);
    for (const t of THRESHOLDS) {
      expect(Object.isFrozen(t)).toBe(true);
      expect(Object.isFrozen(t.feeds)).toBe(true);
      expect(Object.isFrozen(t.feeds.checks)).toBe(true);
      expect(Object.isFrozen(t.feeds.codes)).toBe(true);
      expect(Object.isFrozen(t.feeds.alarms)).toBe(true);
    }
  });

  it("gives every number a unit it fits", () => {
    for (const t of THRESHOLDS) {
      expect(THRESHOLD_UNITS).toContain(t.unit);
      expect(Number.isFinite(t.value)).toBe(true);
      expect(t.value).toBeGreaterThan(0);
      if (t.unit === "s" || t.unit === "count") expect(Number.isInteger(t.value)).toBe(true);
      if (t.unit === "pct") expect(Number.isInteger(t.value) && t.value <= 100).toBe(true);
    }
    // A share of a whole is at most one; the burn rate is the only ratio of two ratios.
    for (const t of THRESHOLDS.filter((x) => x.unit === "ratio" && x.id !== "slo.burn.rate")) {
      expect(t.value).toBeLessThanOrEqual(1);
    }
  });

  it("feeds only consumers that exist in their closed lists", () => {
    const checks = new Set<string>(HEALTH_CHECK_IDS);
    const alarms = new Set<string>(ALARM_TOKENS);
    const slos = new Set<string>(LABEL_DOMAINS.slo);
    const pending = new Set<string>(PENDING_OBS_CODES);
    for (const t of THRESHOLDS) {
      const f = t.feeds;
      for (const c of f.checks) expect(checks.has(c), `${t.id} feeds check ${c}`).toBe(true);
      for (const a of f.alarms) expect(alarms.has(a), `${t.id} feeds alarm ${a}`).toBe(true);
      for (const c of f.codes) expect(isSelfCode(c) || pending.has(c), `${t.id} feeds code ${c}`).toBe(true);
      if (f.slo !== undefined) expect(slos.has(f.slo)).toBe(true);
      for (const list of [f.checks, f.codes, f.alarms]) expect(new Set(list).size).toBe(list.length);
      const consumers = f.checks.length + f.codes.length + f.alarms.length + (f.slo === undefined ? 0 : 1);
      expect(consumers, `${t.id} feeds nothing`).toBeGreaterThan(0);
    }
  });

  it("covers every check whose rule states a number", () => {
    const fed = new Set(THRESHOLDS.flatMap((t) => t.feeds.checks));
    expect(sorted(fed)).toEqual(sorted(CHECKS_WITH_NUMBERS));
  });

  it("returns values by id", () => {
    expect(thresholdValue("cadence.log.late")).toBe(5400);
    expect(() => threshold("no.such" as ThresholdId)).toThrow(/no threshold/);
  });
});

describe("one owning channel per condition", () => {
  it("names one channel per threshold", () => {
    for (const t of THRESHOLDS) expect(SELF_CODE_CHANNELS).toContain(t.owner);
  });

  it("agrees with the channel each fed self code declares", () => {
    for (const t of THRESHOLDS) {
      for (const c of t.feeds.codes) {
        if (!isSelfCode(c)) continue;
        const declared = selfCodeSpec(c).channel;
        if (declared !== undefined) expect(declared, `${t.id} owner vs ${c}`).toBe(t.owner);
      }
    }
  });

  it("gives one code one owner across every threshold that feeds it", () => {
    const ownerOf = new Map<string, string>();
    for (const t of THRESHOLDS) {
      for (const c of t.feeds.codes) {
        const seen = ownerOf.get(c);
        if (seen !== undefined) expect(t.owner, `${c} has two owning channels`).toBe(seen);
        ownerOf.set(c, t.owner);
      }
    }
  });

  it("sends a notice code's thresholds to the notice", () => {
    for (const t of THRESHOLDS) {
      if (t.feeds.codes.some((c) => isNoticeCode(c))) expect(t.owner, t.id).toBe("notice");
    }
  });

  it("feeds each alarm from exactly one number, owned by the alarm's topic", () => {
    const feeders = new Map<string, string[]>();
    for (const t of THRESHOLDS) for (const a of t.feeds.alarms) feeders.set(a, [...(feeders.get(a) ?? []), t.id]);
    for (const [alarm, ids] of feeders) {
      expect(ids, `${alarm} is fed by ${ids.join(", ")}`).toHaveLength(1);
      expect(Object.hasOwn(DESIGN_ALARM_TOPIC, alarm), `${alarm} has no design topic`).toBe(true);
      expect(threshold(ids[0] as ThresholdId).owner, alarm).toBe(DESIGN_ALARM_TOPIC[alarm]);
    }
    // The five alarms observability adds all take their trigger from the table.
    for (const a of [
      "self_critical_new",
      "obs_block_missing",
      "runs_incomplete",
      "coverage_low",
      "notice_new",
      "undelivered_new",
    ]) {
      expect(feeders.has(a), a).toBe(true);
    }
  });

  it("never lets a self code and an alarm announce the same trigger", () => {
    for (const t of THRESHOLDS) {
      expect(t.feeds.codes.length === 0 || t.feeds.alarms.length === 0, t.id).toBe(true);
    }
  });
});

describe("service levels", () => {
  it("has exactly one target per service level, a ratio below one", () => {
    for (const slo of LABEL_DOMAINS.slo) {
      const targets = THRESHOLDS.filter((t) => t.id === `slo.${slo}.target`);
      expect(targets, slo).toHaveLength(1);
      const t = targets[0];
      expect(t?.unit).toBe("ratio");
      expect(t?.feeds.slo).toBe(slo);
      expect(t?.value).toBeLessThan(1);
    }
    const targetIds = THRESHOLD_IDS.filter((id) => id.endsWith(".target"));
    expect(targetIds).toHaveLength(LABEL_DOMAINS.slo.length);
  });

  it("burns only through SLO_BURN, announced by the notice", () => {
    for (const id of ["slo.burn.min_events", "slo.burn.rate"] as const) {
      expect(threshold(id).feeds.codes).toEqual(["SLO_BURN"]);
      expect(threshold(id).owner).toBe("notice");
    }
  });
});

describe("shared numbers", () => {
  it("takes the late grace from the plane constants, the number the Witness reads", () => {
    expect(RUN_LATE_GRACE_S).toBe(2700);
    expect(thresholdValue("cadence.full.fail_grace")).toBe(RUN_LATE_GRACE_S);
    expect(threshold("cadence.full.fail_grace").unit).toBe("s");
    // The attention margin sits inside the grace, so a run is late for attention before it fails.
    expect(thresholdValue("cadence.full.attention_grace")).toBeLessThan(RUN_LATE_GRACE_S);
  });

  it("agrees with the clock-skew bound the trusted-time module raises CLOCK_SKEW on", () => {
    expect(thresholdValue("clock.skew") * 1000).toBe(CLOCK_SKEW_LIMIT_MS);
    expect(threshold("clock.skew").feeds.codes).toEqual(["CLOCK_SKEW"]);
  });

  it("states the coverage alarm's percent as the same condition as the check's ratio", () => {
    // The ledger carries floor(100 x ok / wanted) and the alarm fires below asPct; the check fails below the ratio.
    const pct = asPct("coverage.reads.fail");
    expect(pct).toBe(90);
    for (let wanted = 1; wanted <= 400; wanted++) {
      for (let ok = 0; ok <= wanted; ok++) {
        const byRatio = ok / wanted < thresholdValue("coverage.reads.fail");
        const byPct = Math.floor((100 * ok) / wanted) < pct;
        if (byRatio !== byPct) expect({ ok, wanted, byRatio, byPct }).toBeNull();
      }
    }
    expect(() => asPct("cadence.log.late")).toThrow(/not a ratio/);
    expect(() => asPct("slo.duration.deadline_share")).toThrow(/whole percent/);
  });

  it("keeps the late grace out of every other source file", () => {
    // A consumer imports RUN_LATE_GRACE_S; a second copy of the number is how two consumers come to disagree.
    const own = new Set(["src/plane/constants.ts"]);
    const hits: string[] = [];
    const walk = (dir: string) => {
      for (const e of readdirSync(dir, { withFileTypes: true })) {
        const p = join(dir, e.name);
        if (e.isDirectory()) {
          if (e.name !== "node_modules" && e.name !== "__fixtures__") walk(p);
          continue;
        }
        if (!/\.(ts|mts|js|ya?ml|json)$/.test(e.name) || /\.test\.ts$/.test(e.name)) continue;
        const rel = relative(ROOT, p).split("\\").join("/");
        if (own.has(rel)) continue;
        // the verifier's pinned address lists are data, and an IPv6 group of 2700 is an address, not the grace.
        if (rel === "src/verifier/data/aws-ranges.json" || rel === "src/verifier/data/shared-egress.json") continue;
        if (/(?<![\w.])2_?700(?![\w.])/.test(readFileSync(p, "utf8"))) hits.push(rel);
      }
    };
    for (const dir of ["src", "tools", "infra"]) walk(join(ROOT, dir));
    expect(hits).toEqual([]);
  });

  it("keeps the plane constants free of imports, so the Witness bundle can carry them", () => {
    const text = readFileSync(join(ROOT, "src/plane/constants.ts"), "utf8");
    expect(text).not.toMatch(/^\s*import\b/m);
    expect(text).not.toMatch(/\brequire\(/);
    expect(text).not.toMatch(/\bimport\(/);
  });
});

describe("NOTICE_CODES", () => {
  it("is the design's closed list, with RUN_STOPPED for a crashed run", () => {
    expect(sorted(NOTICE_CODES)).toEqual(sorted(DESIGN_NOTICE_CODES));
    expect(Object.isFrozen(NOTICE_CODES)).toBe(true);
    expect(new Set(NOTICE_CODES).size).toBe(NOTICE_CODES.length);
  });

  it("counts RUN_STOPPED, and the retired died-run code exists nowhere", () => {
    expect(isNoticeCode("RUN_STOPPED")).toBe(true);
    const retired = ["RUN", "DIED"].join("_");
    expect(isNoticeCode(retired)).toBe(false);
    expect(Object.hasOwn(SELF_CODES, retired)).toBe(false);
    expect(PENDING_OBS_CODES as readonly string[]).not.toContain(retired);
  });

  it("names only registered or pending observability codes", () => {
    const pending = new Set<string>(PENDING_OBS_CODES);
    for (const c of NOTICE_CODES) expect(isSelfCode(c) || pending.has(c), c).toBe(true);
  });

  it("holds no code a detection can move, so notice_new stays oracle-safe", () => {
    for (const c of NOTICE_CODES) expect(NEVER_ORACLE_SAFE_CODES).not.toContain(c);
  });

  it("holds no critical code: a critical one is counted by self_critical_new and paged", () => {
    for (const c of NOTICE_CODES) {
      if (!isSelfCode(c)) continue;
      expect(selfCodeSpec(c).band[1], c).not.toBe("critical");
    }
  });

  it("agrees with the channel a registered notice code declares", () => {
    for (const c of NOTICE_CODES) {
      if (!isSelfCode(c)) continue;
      const declared = selfCodeSpec(c as SelfCode).channel;
      if (declared !== undefined) expect(declared, c).toBe("notice");
    }
  });

  it("answers only for exact members", () => {
    for (const s of ["", "run_stopped", " RUN_STOPPED", "RUN_STOPPED ", "__proto__", "constructor", "toString"]) {
      expect(isNoticeCode(s)).toBe(false);
    }
    expect(isNoticeCode(undefined)).toBe(false);
    expect(isNoticeCode(7)).toBe(false);
  });
});

describe("pending observability codes", () => {
  it("lists only codes not yet registered: the slice that registers one removes it here", () => {
    for (const c of PENDING_OBS_CODES) {
      expect(isSelfCode(c), `${c} is registered now; remove it from PENDING_OBS_CODES`).toBe(false);
      expect(c).toMatch(/^[A-Z][A-Z0-9_]{0,63}$/);
    }
  });

  it("lists only codes the table or NOTICE_CODES names", () => {
    const named = new Set<string>([...NOTICE_CODES, ...THRESHOLDS.flatMap((t) => t.feeds.codes)]);
    for (const c of PENDING_OBS_CODES) expect(named.has(c), c).toBe(true);
  });
});

describe("the coverage alarm's evaluation periods (observability 3.7.2)", () => {
  it("spans the signed interval plus the late grace, in whole hourly periods", () => {
    expect(COVERAGE_ALARM_PERIOD_S).toBe(3600);
    expect(RUN_LATE_GRACE_S).toBe(45 * 60);
    expect(coverageEvaluationPeriods(3600)).toBe(2);
    expect(coverageEvaluationPeriods(86_400)).toBe(25);
    expect(coverageEvaluationPeriods(1)).toBe(1);
    expect(coverageEvaluationPeriods(3600 - RUN_LATE_GRACE_S)).toBe(1);
    expect(coverageEvaluationPeriods(3601 - RUN_LATE_GRACE_S)).toBe(2);
  });

  it("holds at 168 periods, CloudWatch's ceiling for an hourly alarm", () => {
    expect(COVERAGE_ALARM_MAX_PERIODS).toBe(168);
    expect(coverageEvaluationPeriods(167 * 3600 - RUN_LATE_GRACE_S)).toBe(167);
    expect(coverageEvaluationPeriods(7 * 86_400)).toBe(168);
    expect(coverageEvaluationPeriods(30 * 86_400)).toBe(168);
  });

  it("refuses an interval that is not a positive number", () => {
    for (const bad of [0, -1, -3600, Number.NaN, Number.POSITIVE_INFINITY])
      expect(() => coverageEvaluationPeriods(bad), String(bad)).toThrow(RangeError);
  });
});

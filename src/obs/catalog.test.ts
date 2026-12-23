import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import obsSeriesFile from "../authority/kernel/data/obs-series.json" with { type: "json" };
import {
  BUCKETS,
  CATALOG,
  effectiveKeys,
  familyTotals,
  MAX_SIGNED_SCOPE,
  METRIC_FAMILIES,
  metricDef,
  NO_OPT_INS,
  type ObsLabelsChoice,
  OPT_IN_CEILINGS,
  OPT_IN_MODES,
  type OptInMode,
  optInExtra,
  REFERENCE_SCOPE,
  renderMetricsDoc,
  renderObsSeries,
  type ScopeSizes,
  SERIES_CEILINGS,
  seriesCount,
  validTuplesOf,
} from "./catalog.js";
import {
  BOUND_MAX,
  createLabels,
  isLabelKey,
  LABEL_DOMAINS,
  OPT_IN_KEYS,
  type OptIn,
  REGION_LABELS,
  ROUTE_CAPS,
} from "./labels.js";
import { promName } from "./names.js";

// Valid tuples, family totals and ceilings (.3 and 3.3.4). Every number here is a Prometheus series count at one
// scrape: one series per valid tuple, and for a histogram one per bucket plus `+Inf`, `_sum` and `_count`.

const METRICS_DOC = fileURLToPath(new URL("../../docs/reference/METRICS.md", import.meta.url));

const CHOICE: Record<OptInMode, ObsLabelsChoice> = {
  scope_account: { scope: "account", rules: false, orders: false },
  scope_account_region: { scope: "account_region", rules: false, orders: false },
  rules: { scope: "none", rules: true, orders: false },
  orders: { scope: "none", rules: false, orders: true },
};

// The kernel's computation, written from the JSON alone: a family's base series, plus the opt-in terms with each
// scope size first capped to what the label factory can bind.
type SeriesFile = typeof obsSeriesFile;
function kernelWorstCase(file: SeriesFile, sizes: ScopeSizes, mode: OptInMode): number {
  const caps = file.caps as Record<string, number>;
  const size = (v: string): number => Math.min((sizes as unknown as Record<string, number>)[v] ?? 0, caps[v] ?? 0);
  let total = 0;
  for (const t of file.opt_ins[mode].terms) total += t.per.reduce((acc: number, v: string) => acc * size(v), t.coef);
  return total;
}

describe("valid tuples", () => {
  it("gives every label key of every metric a closed domain", () => {
    for (const m of CATALOG) for (const k of m.labels) expect(isLabelKey(k), `${m.otel} ${k}`).toBe(true);
  });

  it("declares the opt-in of every metric that carries an opt-in key, and route caps for exactly the components", () => {
    const optInKeys = new Set<string>(Object.values(OPT_IN_KEYS).flat());
    for (const m of CATALOG) {
      const carried = m.labels.filter((k) => optInKeys.has(k));
      if (carried.length > 0) expect(m.optIn, m.otel).toBeDefined();
      for (const k of carried) expect(OPT_IN_KEYS[m.optIn as OptIn] as readonly string[], m.otel).toContain(k);
    }
    expect(Object.keys(ROUTE_CAPS).sort()).toEqual([...LABEL_DOMAINS.component].sort());
  });

  it("enumerates tuples of the metric's arity whose members its label factory would admit", () => {
    const labels = createLabels({
      accounts: ["000000000000", "000000000001"],
      clusters: ["c-0"],
      rule_ids: ["V-000"],
      orders: ["000000000000"],
      build: { version: "0.0.0", release: "r0", digest: `sha256:${"0".repeat(64)}` },
    });
    const small: ScopeSizes = { accounts: 2, regions: 3, clusters: 1, rules: 1, orders: 1 };
    for (const m of CATALOG) {
      if (m.labels.includes("route")) continue; // routes are each component's own table, checked below
      for (const t of validTuplesOf(m, small)) {
        expect(t.length).toBe(m.labels.length);
        t.forEach((v, i) => {
          expect(labels.admits(m.labels[i] as never, v), `${m.otel} ${v}`).toBe(true);
        });
      }
    }
  });

  it("counts a pending (empty) domain as its one possible value, other", () => {
    const calls = metricDef("wardensec.model.calls");
    expect(LABEL_DOMAINS.broker_status).toEqual([]);
    expect(calls && seriesCount(calls, REFERENCE_SCOPE, NO_OPT_INS)).toBe(1);
  });

  it("keeps the defend chain out of the liveness chain gauge", () => {
    const chain = metricDef("wardensec.chain_ok");
    expect(chain && seriesCount(chain, REFERENCE_SCOPE, NO_OPT_INS)).toBe(3);
  });

  it("bounds http routes by each component's own route table", () => {
    const http = metricDef("wardensec.http.requests");
    const caps = Object.values(ROUTE_CAPS).reduce((a, b) => a + b, 0);
    expect(http && seriesCount(http, MAX_SIGNED_SCOPE, NO_OPT_INS)).toBe(caps * 4);
  });

  it("binds no more routes than the component's cap, and folds the rest to other", () => {
    const routes = Array.from({ length: ROUTE_CAPS.console + 5 }, (_, i) => `/r${i}`);
    const console_ = createLabels({ component: "console", routes });
    expect(console_.members("route")).toHaveLength(ROUTE_CAPS.console);
    expect(console_.dropped.route).toBe(5);
    expect(console_.lv.route(`/r${ROUTE_CAPS.console}`)).toBe(console_.lv.other);
    const unnamed = createLabels({ routes });
    expect(unnamed.members("route")).toHaveLength(Math.min(...Object.values(ROUTE_CAPS)));
  });

  it("counts a histogram as its buckets plus +Inf, _sum and _count per tuple", () => {
    const lat = metricDef("wardensec.model.latency");
    expect(lat && seriesCount(lat, REFERENCE_SCOPE, NO_OPT_INS)).toBe(BUCKETS.lat_s.length + 3);
    const ttd = metricDef("wardensec.time_to_detect");
    expect(ttd && seriesCount(ttd, REFERENCE_SCOPE, NO_OPT_INS)).toBe(5 * (BUCKETS.ttx_s.length + 3));
  });

  it("sums opt-in keys away when the opt-in is off, and drops a metric whose every key is opt-in", () => {
    const cell = metricDef("wardensec.scope.cell_ok");
    const orders = metricDef("wardensec.standing_order.matches");
    if (cell === undefined || orders === undefined) throw new Error("catalog entries missing");
    expect(effectiveKeys(cell, NO_OPT_INS)).toBeNull();
    expect(effectiveKeys(cell, CHOICE.scope_account)).toEqual(["account"]);
    expect(effectiveKeys(cell, CHOICE.scope_account_region)).toEqual(["account", "region"]);
    expect(seriesCount(cell, REFERENCE_SCOPE, CHOICE.scope_account)).toBe(400);
    expect(seriesCount(cell, REFERENCE_SCOPE, CHOICE.scope_account_region)).toBe(400 * 30);
    expect(effectiveKeys(orders, NO_OPT_INS)).toEqual(["mode"]);
    expect(seriesCount(orders, REFERENCE_SCOPE, NO_OPT_INS)).toBe(2);
    expect(seriesCount(orders, REFERENCE_SCOPE, CHOICE.orders)).toBe(2 * (REFERENCE_SCOPE.orders ?? 0));
  });

  it("caps scope sizes at what the label factory can bind", () => {
    const cell = metricDef("wardensec.scope.cell_ok");
    const huge: ScopeSizes = { accounts: BOUND_MAX * 3, regions: 999, clusters: 0 };
    expect(cell && seriesCount(cell, huge, CHOICE.scope_account_region)).toBe(BOUND_MAX * REGION_LABELS.length);
  });
});

describe("family totals and ceilings", () => {
  it("does not depend on the scope without opt-ins", () => {
    expect(familyTotals(MAX_SIGNED_SCOPE, NO_OPT_INS)).toEqual(familyTotals(REFERENCE_SCOPE, NO_OPT_INS));
  });

  for (const [name, scope] of [
    ["the maximum signed scope", MAX_SIGNED_SCOPE],
    ["the 400-account reference scope", REFERENCE_SCOPE],
  ] as const) {
    it(`keeps every family under its ceiling at ${name}`, () => {
      const totals = familyTotals(scope, NO_OPT_INS);
      for (const f of METRIC_FAMILIES) {
        expect(totals[f], f).toBeGreaterThan(0);
        expect(totals[f], f).toBeLessThanOrEqual(SERIES_CEILINGS[f]);
      }
    });
  }

  it("states the design's ceilings", () => {
    expect(SERIES_CEILINGS).toEqual({ liveness: 200, process: 40, detail: 2150, estate: 300, defend: 250 });
    expect(OPT_IN_CEILINGS).toEqual({ scope_account: 6000, scope_account_region: 20000, rules: 1500, orders: 200 });
  });

  it("keeps every opt-in under its ceiling at the 400-account reference scope", () => {
    expect(REFERENCE_SCOPE).toMatchObject({ accounts: 400, regions: 30, clusters: 20 });
    for (const mode of OPT_IN_MODES) {
      const extra = optInExtra(mode, REFERENCE_SCOPE);
      expect(extra, mode).toBeGreaterThan(0);
      expect(extra, mode).toBeLessThanOrEqual(OPT_IN_CEILINGS[mode]);
    }
  });

  it("puts every opt-in over its ceiling at the maximum signed scope, which the kernel refuses (obs_cardinality)", () => {
    for (const mode of OPT_IN_MODES) {
      expect(optInExtra(mode, MAX_SIGNED_SCOPE), mode).toBeGreaterThan(OPT_IN_CEILINGS[mode]);
    }
  });

  it("measures an opt-in as the series it adds over no opt-ins", () => {
    for (const mode of OPT_IN_MODES) {
      const on = familyTotals(REFERENCE_SCOPE, CHOICE[mode]);
      const off = familyTotals(REFERENCE_SCOPE, NO_OPT_INS);
      const added = METRIC_FAMILIES.reduce((acc, f) => acc + on[f] - off[f], 0);
      expect(added, mode).toBe(optInExtra(mode, REFERENCE_SCOPE));
    }
  });
});

describe("obs-series.json", () => {
  it("equals a fresh render", () => {
    expect(obsSeriesFile).toEqual(renderObsSeries());
  });

  it("states each family's total and ceiling", () => {
    const totals = familyTotals(REFERENCE_SCOPE, NO_OPT_INS);
    for (const f of METRIC_FAMILIES) {
      expect(obsSeriesFile.families[f]).toEqual({ series: totals[f], ceiling: SERIES_CEILINGS[f] });
    }
  });

  it("lets the kernel compute every opt-in's worst case from the file alone", () => {
    const scopes: ScopeSizes[] = [
      REFERENCE_SCOPE,
      MAX_SIGNED_SCOPE,
      { accounts: 1, regions: 1, clusters: 0, rules: 0, orders: 0 },
      { accounts: 37, regions: 12, clusters: 5, rules: 61, orders: 7 },
      { accounts: BOUND_MAX + 1, regions: 50, clusters: 3, rules: 2, orders: 40 },
    ];
    for (const s of scopes) {
      for (const mode of OPT_IN_MODES) {
        expect(kernelWorstCase(obsSeriesFile, s, mode), `${mode} ${JSON.stringify(s)}`).toBe(optInExtra(mode, s));
        expect(obsSeriesFile.opt_ins[mode].ceiling).toBe(OPT_IN_CEILINGS[mode]);
      }
    }
  });
});

describe("docs/reference/METRICS.md", () => {
  it("equals a fresh render", () => {
    expect(readFileSync(METRICS_DOC, "utf8")).toBe(renderMetricsDoc());
  });

  it("distinguishes reserved settings from active metrics controls", () => {
    const doc = renderMetricsDoc();
    expect(doc).toContain(
      "`observe.endpoint` and `observe.labels` are reserved. This release does not use either setting.",
    );
    expect(doc).toContain("## Reserved labels");
    expect(doc).not.toMatch(/turns it on|unless approvers signed|opt-in/i);
  });

  it("names every metric by its Prometheus name and prints every family's exact total", () => {
    const doc = renderMetricsDoc();
    expect(doc).not.toMatch(/\b(?:tools|src)\//);
    for (const m of CATALOG) expect(doc).toContain(`\`${promName(m)}\``);
    const totals = familyTotals(REFERENCE_SCOPE, NO_OPT_INS);
    for (const f of METRIC_FAMILIES) {
      expect(doc).toContain(
        `| \`${f}\` | ${totals[f].toLocaleString("en-US")} | ${SERIES_CEILINGS[f].toLocaleString("en-US")} |`,
      );
    }
  });
});

// the contain timeline's figures go through this catalogue, with closed labels only, in the defend family that is never
// default-visible; drills are a member of their label, so they stay apart.
describe("the contain timeline's metrics", () => {
  it("are histograms of seconds in the defend family, labeled by act_source alone", () => {
    for (const otel of [
      "wardensec.defend.detect_to_plan",
      "wardensec.defend.sign_to_now_tranche",
      "wardensec.defend.time_to_contain",
    ]) {
      const m = CATALOG.find((x) => x.otel === otel);
      expect(m, otel).toMatchObject({ kind: "histogram", unit: "s", family: "defend", labels: ["act_source"] });
      expect(m?.oracleSafe).toBe(false);
    }
    expect(LABEL_DOMAINS.act_source).toContain("drill");
  });
});

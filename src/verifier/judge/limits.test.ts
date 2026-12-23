import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { MAX_FOLLOW_SPAN_S, MAX_FOLLOW_TARGETS, MAX_STEPS } from "../plan/records.js";
import { CAP_IDS, DEFAULT_LIMITS, DEFEND_HARD_LIMITS, effectiveLimits } from "./limits.js";

// Signed caps move only between their minimum and their ceiling; unknown caps are refused.

describe("Defend hard limits", () => {
  it("publishes the verifier's defaults and ceilings in the architecture guide", () => {
    const doc = readFileSync(new URL("../../../docs/architecture.md", import.meta.url), "utf8").split("\n");
    const caps = DEFEND_HARD_LIMITS.caps;
    const rows = [
      ["Live items across the estate", caps.live_items],
      ["Live items in one account", caps.live_items_per_account],
      ["Principals one plan can contain", caps.plan_principals_contained],
      ["Targets one plan can follow", caps.plan_follow_targets],
    ] as const;
    for (const [label, { default: defaultValue, ceiling }] of rows) {
      expect(doc.filter((line) => line.startsWith(`| ${label} |`))).toEqual([
        `| ${label} | ${defaultValue} | ${ceiling} |`,
      ]);
    }
  });

  it("holds the design's defaults and ceilings", () => {
    const c = DEFEND_HARD_LIMITS.caps;
    expect([c.live_acts.default, c.live_acts.ceiling, c.live_critical_acts.ceiling]).toEqual([10, 25, 5]);
    expect([c.live_acts_per_target.default, c.live_acts_per_target.ceiling]).toEqual([1, 1]);
    // The all-orders backstop's ceiling is 100 so managed templates can hold a swarm (STANDING-ORDERS-BUILD.md, U6);
    // its default stays 20.
    expect([c.order_firings_per_hour.ceiling, c.order_firings_per_day.ceiling, c.all_firings_per_hour.ceiling]).toEqual(
      [3, 10, 100],
    );
    expect(c.all_firings_per_hour.default).toBe(60);
    expect(DEFEND_HARD_LIMITS.quorum).toEqual({ standard: 1, critical: 2 });
    for (const id of CAP_IDS) expect(c[id].default).toBeLessThanOrEqual(c[id].ceiling);
  });

  // The plan rows, the live-item rows, the keeper's daily plan budget and the managed templates' rows.
  it("holds B1.7's plan rows, live-item rows, plans per keeper per day and the template rows", () => {
    const c = DEFEND_HARD_LIMITS.caps;
    const rows = {
      plan_steps: [40, 60],
      plan_principals_contained: [25, 40],
      plan_isolations: [6, 10],
      plan_addresses_blocked: [25, 50],
      plan_critical_steps: [6, 10],
      plan_accounts_touched: [6, 10],
      plan_unheld_items: [10, 20],
      plan_follow_targets: [25, 60],
      plan_follow_window_s: [2 * 3600, 6 * 3600],
      live_items: [40, 100],
      live_items_per_account: [25, 40],
      plans_per_keeper_per_day: [6, 12],
      template_offspring_firings_per_hour: [30, 60],
      template_caller_firings_per_hour: [6, 6],
      order_live_items_per_account: [40, 100],
    } as const;
    for (const [id, [d, ceiling]] of Object.entries(rows)) {
      expect([id, c[id as keyof typeof rows].default, c[id as keyof typeof rows].ceiling]).toEqual([id, d, ceiling]);
    }
    // The record reader's own maxima are the ceilings, so no signed setting can admit a plan the reader refuses.
    expect([c.plan_steps.ceiling, c.plan_follow_targets.ceiling, c.plan_follow_window_s.ceiling]).toEqual([
      MAX_STEPS,
      MAX_FOLLOW_TARGETS,
      MAX_FOLLOW_SPAN_S,
    ]);
  });

  it("lets defend.settings lower a plan row, raise it no further than its ceiling", () => {
    const r = effectiveLimits({ plan_follow_targets: 5, plans_per_keeper_per_day: 12, live_items: 100 });
    expect(r.ok && [r.limits.plan_follow_targets, r.limits.plans_per_keeper_per_day, r.limits.live_items]).toEqual([
      5, 12, 100,
    ]);
    expect(effectiveLimits({ plan_follow_targets: 61 })).toEqual({ ok: false, key: "plan_follow_targets" });
    expect(effectiveLimits({ plans_per_keeper_per_day: 13 })).toEqual({ ok: false, key: "plans_per_keeper_per_day" });
    expect(effectiveLimits({ plan_follow_window_s: 6 * 3600 + 1 })).toEqual({ ok: false, key: "plan_follow_window_s" });
    expect(effectiveLimits({ plan_follow_window_s: 60 })).toEqual({ ok: false, key: "plan_follow_window_s" });
    expect(effectiveLimits({ live_items_per_account: 0 })).toEqual({ ok: false, key: "live_items_per_account" });
  });

  it("admits a signed value within its bounds and refuses anything else", () => {
    expect(effectiveLimits(undefined)).toEqual({ ok: true, limits: DEFAULT_LIMITS });
    const r = effectiveLimits({ live_acts: 25, manual_acts_per_hour: 1 });
    expect(r.ok && [r.limits.live_acts, r.limits.manual_acts_per_hour, r.limits.plans_per_day]).toEqual([25, 1, 200]);
    expect(effectiveLimits({ live_acts: 26 })).toEqual({ ok: false, key: "live_acts" });
    expect(effectiveLimits({ live_acts_per_target: 2 })).toEqual({ ok: false, key: "live_acts_per_target" });
    expect(effectiveLimits({ live_acts: 0 })).toEqual({ ok: false, key: "live_acts" });
    expect(effectiveLimits({ live_acts: 2.5 })).toEqual({ ok: false, key: "live_acts" });
    expect(effectiveLimits({ reverts: 1 })).toEqual({ ok: false, key: "limits" });
    expect(effectiveLimits([] as never)).toEqual({ ok: false, key: "limits" });
  });
});

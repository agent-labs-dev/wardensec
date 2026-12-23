import { describe, expect, it } from "vitest";
import { inventory } from "../../footprint/__fixtures__/uninstall.js";
import { demoFootprint } from "../__fixtures__/demo-estate.js";
import { COST_KIND_PURPOSE, ECS_ENDPOINT_PURPOSE } from "../words/proactive.js";
import { fixedWords, homeCosts, inventoryLines, linesFixed, money, spendWords } from "./costs.js";

// (item 6): the install's monthly estimate from the same PRICES the Footprint page uses, model spend today against each
// ceiling, and a month estimate from the last 7 days, all computed here in code.

describe("what Warden costs", () => {
  it("takes the install's fixed figure from the inventory the Footprint page prices, ahead of the live source's", () => {
    const fp = demoFootprint(2.1);
    const c = homeCosts({ inventory: { usd_month_fixed: 61.37 }, footprint: fp });
    expect(c.fixed).toEqual({ usd: 61.37, from: "inventory" });
    const live = homeCosts({ inventory: null, footprint: fp });
    // With no inventory the install is priced from the live lines, the release's templates, to the cent.
    expect(live.fixed).toEqual({ usd: linesFixed(fp), from: "templates" });
    expect(homeCosts({ inventory: null, footprint: null }).fixed).toBeNull();
  });

  it("does not price an install from a live record that carries only agent spend", () => {
    const live = { ...demoFootprint(1), lines: [], usd_month_fixed: 0 };
    expect(homeCosts({ inventory: null, footprint: live }).fixed).toBeNull();
    expect(homeCosts({ inventory: { usd_month_fixed: 0 }, footprint: live }).fixed).toEqual({
      usd: 0,
      from: "inventory",
    });
  });

  it("puts model spend today against each ceiling, as a whole percentage", () => {
    const fp = demoFootprint(3);
    const c = homeCosts({ inventory: null, footprint: fp });
    expect(c.spend).toEqual([
      { ceiling: "day", today: 3, limit: 15, pct: 20 },
      // While a case is open the ceiling is the day's cap plus the attack reserve: $15 + $30.
      { ceiling: "attack", today: 3, limit: 45, pct: 7 },
    ]);
    const zero = homeCosts({ inventory: null, footprint: { ...fp, models: { ...fp.models, ceiling_day_usd: 0 } } });
    expect(zero.spend[0]?.pct).toBe(100);
  });

  it("estimates the month from the last 7 days in code, never from the source's own estimate", () => {
    const fp = demoFootprint(1);
    const days = [1, 2, 3, 4, 5, 6, 7];
    const c = homeCosts({
      inventory: { usd_month_fixed: 50 },
      footprint: { ...fp, models: { ...fp.models, month_estimate_usd: 9999, last_7_days_usd: days } },
    });
    expect(c.month).toEqual({ usd: 121.6, days: 7, sum: 28 });
    expect(c.total).toBeCloseTo(50 + 121.6, 6);
    const none = homeCosts({
      inventory: { usd_month_fixed: 50 },
      footprint: { ...fp, models: { ...fp.models, last_7_days_usd: [] } },
    });
    expect(none.month).toBeNull();
    // Without a month estimate the total is the fixed part alone and says so; it never borrows the source's figure.
    expect(none.total).toBeNull();
  });

  it("formats money one way, to the cent, on every page", () => {
    expect(money(344.45)).toBe("$344.45");
    expect(money(363)).toBe("$363.00");
    expect(money(1204.5)).toBe("$1,204.50");
    expect(money(0.405)).toBe("$0.41");
  });

  it("totals the install as the sum of the lines it shows, so the table adds up to its own figure", () => {
    const fp = demoFootprint(1);
    const shown = fp.lines.filter((l) => l.usd_month !== null).map((l) => Math.round((l.usd_month ?? 0) * 100));
    expect(Math.round(linesFixed(fp) * 100)).toBe(shown.reduce((a, b) => a + b, 0));
    // A source that prices no line keeps its own total.
    const bare = { ...fp, lines: fp.lines.map((l) => ({ ...l, usd_month: null })), usd_month_fixed: 12.5 };
    expect(linesFixed(bare)).toBe(12.5);
  });

  it("says where the fixed figure comes from in the same words on Now and Footprint", () => {
    expect(fixedWords({ usd: 344.45, from: "templates" })).toBe(
      "$344.45 for the install at list price, estimated from the release's templates until the first full scan counts every resource.",
    );
    expect(fixedWords({ usd: 61.37, from: "inventory" })).toContain("from the resources the last full scan counted");
    const fp = demoFootprint(3.86);
    // While a case is open the day's ceiling is the cap plus the attack reserve ($15 + $30), as the run adds them.
    expect(spendWords(fp.models)).toBe(
      "AI today: $3.86 of the $15.00 daily cap. While a case is open, up to $45.00 a day.",
    );
  });
});

describe("the private endpoints' line", () => {
  const ecs = inventory({ ecs: true, members: false });
  // The same endpoints read as an EKS install's: no row comes from the wardensec-ecs stack.
  const eks = {
    ...ecs,
    rows: ecs.rows.map((r) => ({
      ...r,
      origin: r.origin.replace("wardensec-ecs", "wardensec-hub") as typeof r.origin,
    })),
  };
  const purposes = (inv: typeof ecs) =>
    inventoryLines(inv)
      .filter((l) => l.id.startsWith("vpcendpoint"))
      .map((l) => l.why);
  const EKS_SENTENCE = COST_KIND_PURPOSE["AWS::EC2::VPCEndpoint"];

  it("names the endpoints an ECS install's own network holds, and keeps the EKS sentence", () => {
    expect(purposes(ecs)).toContain(ECS_ENDPOINT_PURPOSE);
    expect(purposes(ecs)).not.toContain(EKS_SENTENCE);
    expect(ECS_ENDPOINT_PURPOSE).not.toContain("EKS");
    expect(purposes(eks)).toContain(EKS_SENTENCE);
    expect(purposes(eks)).not.toContain(ECS_ENDPOINT_PURPOSE);
    expect(purposes(inventory({ members: false }))).not.toContain(ECS_ENDPOINT_PURPOSE);
  });
});

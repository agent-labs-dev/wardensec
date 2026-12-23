import { describe, expect, it } from "vitest";
import { type BudgetInput, OUTLIER_FACTOR, PER_RESOURCE_MAX, planReads, RUN_MAX } from "./budget.js";

// The package bounds, filled fairly so hosts an attacker controls blind only themselves.

const host = (resource: string, reported: number, over: Partial<BudgetInput> = {}): BudgetInput => ({
  resource,
  reported,
  ...over,
});

describe("bounds", () => {
  it("are the design's numbers", () => {
    expect(PER_RESOURCE_MAX).toBe(20_000);
    expect(RUN_MAX).toBe(2_000_000);
    expect(OUTLIER_FACTOR).toBe(4);
  });

  it("caps one resource at 20,000 packages and marks it partial with a count", () => {
    const plan = planReads([host("i-big", 25_000), host("i-small", 300)]);
    const big = plan.resources.find((r) => r.resource === "i-big");
    expect(big).toMatchObject({ admitted: 20_000, excess: 5_000, partial: true });
    expect(plan.resources.find((r) => r.resource === "i-small")).toMatchObject({ admitted: 300, partial: false });
    expect(plan.rows_admitted).toBe(20_300);
    expect(plan.rows_excess).toBe(5_000);
    expect(plan.partial).toBe(true);
  });

  it("caps the run and counts the excess, never dropping it silently", () => {
    const hosts = Array.from({ length: 120 }, (_, i) => host(`i-${String(i).padStart(3, "0")}`, 19_000));
    const plan = planReads(hosts);
    expect(plan.rows_admitted).toBe(RUN_MAX);
    expect(plan.rows_excess).toBe(120 * 19_000 - RUN_MAX);
    expect(plan.resources.reduce((s, r) => s + r.admitted + r.excess, 0)).toBe(120 * 19_000);
  });

  it("is not partial when everything fits", () => {
    const plan = planReads([host("a", 10), host("b", 20)]);
    expect(plan.partial).toBe(false);
    expect(plan.rows_excess).toBe(0);
  });
});

describe("fairness", () => {
  const normal = Array.from({ length: 200 }, (_, i) =>
    host(`n-${String(i).padStart(3, "0")}`, 400, { family: "ami-a" }),
  );
  const flooders = Array.from({ length: 20 }, (_, i) =>
    host(`f-${String(i).padStart(2, "0")}`, 1_000_000, { family: "ami-a" }),
  );

  it("twenty flooding hosts in a shared image family cannot blind the rest", () => {
    const plan = planReads([...flooders, ...normal], { runMax: 100_000 });
    for (const r of plan.resources.filter((x) => x.resource.startsWith("n-"))) {
      expect(r).toMatchObject({ admitted: 400, partial: false, outlier: false });
    }
    const f = plan.resources.filter((x) => x.resource.startsWith("f-"));
    expect(f.every((x) => x.outlier && x.partial)).toBe(true);
    expect(plan.rows_admitted).toBe(100_000);
    // Outliers are read last and named.
    expect(plan.outliers).toEqual(flooders.map((h) => h.resource));
    const order = plan.resources.map((r) => r.resource);
    expect(order.indexOf("f-00")).toBeGreaterThan(order.indexOf("n-199"));
  });

  it("without a family to compare against, an equal share still protects every host below it", () => {
    const plan = planReads(
      [...flooders.map((h) => ({ ...h, family: undefined })), ...normal.map((h) => ({ ...h, family: undefined }))],
      {
        runMax: 100_000,
      },
    );
    for (const r of plan.resources.filter((x) => x.resource.startsWith("n-"))) expect(r.admitted).toBe(400);
    const shares = plan.resources.filter((x) => x.resource.startsWith("f-")).map((x) => x.admitted);
    expect(Math.max(...shares) - Math.min(...shares)).toBeLessThanOrEqual(1);
    expect(plan.rows_admitted).toBe(100_000);
  });

  it("reads the previous run's internet-facing and powerful resources first", () => {
    const plan = planReads([host("a", 5_000), host("b", 5_000), host("z-exposed", 5_000, { priority: true })], {
      runMax: 6_000,
    });
    expect(plan.resources[0]?.resource).toBe("z-exposed");
    expect(plan.resources[0]).toMatchObject({ admitted: 5_000, partial: false });
    expect(plan.resources.filter((r) => !r.partial).length).toBe(1);
  });

  it("charges a shared content hash once", () => {
    const shared = Array.from({ length: 50 }, (_, i) => host(`s-${i}`, 1_000, { content_hash: "h1" }));
    const plan = planReads([...shared, host("other", 1_000)], { runMax: 2_000 });
    expect(plan.rows_admitted).toBe(2_000);
    expect(plan.resources.every((r) => !r.partial)).toBe(true);
  });

  it("does not call a host an outlier against a family of one", () => {
    const plan = planReads([host("solo", 10_000, { family: "ami-x" })]);
    expect(plan.outliers).toEqual([]);
  });

  it("is deterministic regardless of input order", () => {
    const input = [...flooders, ...normal, host("p", 7_000, { priority: true })];
    const a = planReads(input, { runMax: 50_000 });
    const b = planReads([...input].reverse(), { runMax: 50_000 });
    expect(JSON.stringify(a)).toBe(JSON.stringify(b));
  });
});

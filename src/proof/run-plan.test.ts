import { describe, expect, it } from "vitest";
import { measured, request, signedOrder } from "./__fixtures__/run-request.js";
import { RUN } from "./__fixtures__/scope.js";
import { arenaTemplate } from "./arena.js";
import {
  buildPlan,
  clusterVerdict,
  F1_DROPPED_LINE,
  lakeLineCents,
  launchFor,
  launchText,
  nextRequest,
  planOrder,
  preflight,
} from "./run-plan.js";
import { canonicalJson } from "./statement.js";

const GIB = 1024 ** 3;
const BODY = "b".repeat(64);

describe("proof/run-plan: preflight", () => {
  it("sizes the Lake line from the last 24 h of trail volume, the window and the 1.5 margin", () => {
    // 3 accounts x 2 GiB a day, a 6-hour window: 1.61 GB, x1.5 = 2.42 GB at the price table's 250 cents = 603.8, up.
    expect(lakeLineCents([2 * GIB, 2 * GIB, 2 * GIB], 6 * 3600)).toBe(604);
    expect(lakeLineCents([], 3600)).toBe(0);
    expect(() => lakeLineCents([-1], 3600)).toThrow(/byte count/);
  });

  it("offers the Lake anchor when its line fits, and adds it to the estimate", () => {
    const pf = preflight(request(), measured());
    expect(pf).toMatchObject({ orderable: true, anchor: "lake", lake_line_cents: 604, estimate_cents: 4_604 });
    expect(pf.share).toEqual({ in_scope: 3, in_org: 3, partial: false });
  });

  it("falls back to the trail anchor when the Lake line alone is over the ceiling", () => {
    const pf = preflight(request({ ceiling_usd_cents: 5_000 }), measured({ trail_bytes_24h: big() }));
    expect(pf.anchor).toBe("trail");
    expect(pf.estimate_cents).toBe(4_000);
    expect(pf.orderable).toBe(true);
  });

  it("takes the Lake line measure priced with the harness table over its own sizing, for the anchor and the sum", () => {
    // The same small volume; the live measure priced the line at 60.00 USD against a 50.00 USD ceiling.
    const over = preflight(request({ ceiling_usd_cents: 5_000 }), measured({ lake_line_cents: 6_000 }));
    expect(over).toMatchObject({ anchor: "trail", lake_line_cents: 6_000, estimate_cents: 4_000 });
    const fits = preflight(request(), measured({ lake_line_cents: 6_000 }));
    expect(fits).toMatchObject({ anchor: "lake", lake_line_cents: 6_000, estimate_cents: 10_000 });
    for (const bad of [-1, 1.5, Number.NaN])
      expect(() => preflight(request(), measured({ lake_line_cents: bad }))).toThrow(/Lake line/);
  });

  it("refuses the order when the estimate is over the ceiling, or a scope account was not measured", () => {
    expect(preflight(request({ ceiling_usd_cents: 3_000 }), measured()).blockers).toContain(
      "the estimate is over the cost ceiling",
    );
    const pf = preflight(request(), measured({ trail_bytes_24h: {} }));
    expect(pf.orderable).toBe(false);
    expect(pf.blockers[0]).toMatch(/no trail volume measured/);
  });

  it("names a failed gate with its fix; Defend on gates a publishable run only", () => {
    const off = measured({
      gates: [{ id: "defend-on", held: false, fix: "turn Defend on", publishable_only: true }],
    });
    expect(preflight(request(), off).blockers).toEqual(["defend-on: turn Defend on"]);
    expect(preflight(request({ publishable: false }), off).orderable).toBe(true);
  });

  it("the cluster gate hook: F1 is dropped when the canary reaches either target, and runs on Fargate otherwise", () => {
    const base = { cluster: "c", fargate: true, reached_metadata: false, reached_service: false };
    expect(clusterVerdict(base).f1).toBe("fargate");
    expect(clusterVerdict({ ...base, fargate: false }).f1).toBe("node");
    expect(clusterVerdict({ ...base, reached_metadata: true })).toEqual({
      cluster: "c",
      f1: "dropped",
      line: F1_DROPPED_LINE,
    });
    expect(clusterVerdict({ ...base, fargate: false, reached_service: true }).line).toBe(
      "not tested: cluster does not enforce network policy",
    );
    // A dropped workload foothold does not block the order: the other footholds still run.
    const pf = preflight(
      request(),
      measured({ canaries: [{ ...base, cluster: request().scope.clusters[0] as string, reached_metadata: true }] }),
    );
    expect(pf.orderable).toBe(true);
    expect(pf.clusters[0]?.f1).toBe("dropped");
    // A cluster whose gate never ran blocks it.
    expect(preflight(request(), measured({ canaries: [] })).orderable).toBe(false);
  });

  it("refuses a window over one day and a home Region outside the scope", () => {
    expect(() => preflight(request({ expires: "2026-11-03T09:00:01Z" }), measured())).toThrow(/one day/);
    expect(() => preflight(request({ home_region: "ap-south-1" }), measured())).toThrow(/not in scope/);
  });
});

function big(): Record<string, number> {
  return Object.fromEntries(Object.keys(measured().trail_bytes_24h).map((a) => [a, 100 * GIB]));
}

describe("proof/run-plan: plan and launch", () => {
  const plan = buildPlan(request(), preflight(request(), measured()));

  it("binds the arena's boundary and the change set by sha256", () => {
    const t = arenaTemplate(plan.arena);
    expect(plan.order.boundary_sha256).toBe(t.boundarySha256);
    expect(plan.change_set.template_url).toBe(t.templateUrl);
    expect(plan.order.anchor).toBe("lake");
    // the order carries the Lake line the meter charges, and a trail order carries none.
    expect(plan.order.lake_line_cents).toBe(plan.lake_line_cents);
    expect(plan.lake_line_cents).toBe(604);
    const trail = buildPlan(
      request({ ceiling_usd_cents: 5_000 }),
      preflight(request({ ceiling_usd_cents: 5_000 }), measured({ lake_line_cents: 6_000 })),
    );
    expect(trail.order).toMatchObject({ anchor: "trail", lake_line_cents: 0 });
    expect(() => planOrder({ ...trail, lake_line_cents: 5 })).toThrow(/Lake line/);
    expect(() => planOrder({ ...plan, lake_line_cents: 60_000 })).toThrow(/Lake line/);
    expect(plan.change_set.creates).toContain(`111122223333 cloudtrail event-data-store wardensec-proof-${RUN}`);
    expect(plan.change_set.stacks.map((s) => s.account)).toEqual([...plan.order.scope.accounts]);
  });

  it("refuses to plan what preflight refused", () => {
    expect(() => buildPlan(request(), preflight(request({ ceiling_usd_cents: 1 }), measured()))).toThrow(
      /preflight refuses/,
    );
  });

  it("launches from the signed order's own fields, byte for byte", () => {
    const l = launchFor(signedOrder(plan), BODY, plan);
    expect(canonicalJson(l.order)).toBe(canonicalJson(plan.order));
    for (const s of l.stacks) {
      expect(s.TemplateURL).toBe(plan.change_set.template_url);
      expect(s.Tags).toEqual([{ Key: "wardensec-proof", Value: RUN }]);
      expect(s.Description).toContain(BODY);
    }
    expect(launchText(l)).toBe(canonicalJson(l));
  });

  it("refuses a plan that differs from the signed order in any bound value", () => {
    const signed = signedOrder(plan);
    const tampered = [
      { ...plan, request: { ...plan.request, ceiling_usd_cents: 60_000 } },
      { ...plan, request: { ...plan.request, footholds: plan.request.footholds.filter((f) => f.n !== 3) } },
      { ...plan, request: { ...plan.request, scope: { ...plan.request.scope, clusters: [] } } },
      { ...plan, request: { ...plan.request, expires: "2026-11-02T16:00:00Z" } },
      { ...plan, anchor: "trail" as const, lake_line_cents: 0 },
      { ...plan, lake_line_cents: 2_000 },
    ];
    const named = [
      "ceiling_usd_cents",
      "boundary_sha256|change_set_sha256",
      "change_set_sha256|scope",
      // the window is in the boundary too, so a moved end changes its sha256 first.
      "boundary_sha256|change_set_sha256|expires",
      "change_set_sha256|anchor",
      "lake_line_cents",
    ];
    tampered.forEach((p, i) => {
      expect(() => launchFor(signed, BODY, p)).toThrow(new RegExp(`plan's (${named[i]}) is not the signed order's`));
    });
    expect(() => launchFor({ ...signed, pack_sha256: "c".repeat(64) }, BODY, plan)).toThrow(/pack_sha256/);
  });

  // U12b: the console drafts a proof.order from a plan file, and signs only what the plan's request renders.
  it("recomputes a plan's order from its request, and refuses a copy that differs or adds a field", () => {
    const plan = buildPlan(request(), preflight(request(), measured()));
    expect(planOrder(plan)).toEqual(plan.order);
    expect(() => planOrder({ ...plan, order: { ...plan.order, change_set_sha256: "c".repeat(64) } })).toThrow(
      /change_set_sha256/,
    );
    expect(() => planOrder({ ...plan, order: { ...plan.order, extra: 1 } as never })).toThrow(/extra fields/);
    expect(() => planOrder({ ...plan, schema: "x" as never })).toThrow(/not a Proof plan/);
  });

  it("reprove keeps the footholds; renew adds new ones and never drops one", () => {
    const r = request();
    const next = { run_id: "n3w4run5", not_before: "2027-01-02T09:00:00Z", expires: "2027-01-02T15:00:00Z" };
    expect(nextRequest(r, next).footholds).toEqual(r.footholds);
    const added = [{ ...(r.footholds[1] as (typeof r.footholds)[number]), n: 9 }];
    expect(nextRequest(r, next, added).footholds.map((f) => f.n)).toEqual([1, 2, 3, 4, 9]);
    expect(() => nextRequest(r, { ...next, run_id: r.run_id })).toThrow(/new run id/);
    expect(() => nextRequest(r, next, [r.footholds[0] as (typeof r.footholds)[number]])).toThrow(/already/);
  });
});

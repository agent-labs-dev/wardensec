import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ModelsLock } from "../../model/config.js";
import { request } from "../__fixtures__/run-request.js";
import { loadPack } from "../catalog.js";
import type { ModelPriceTable } from "../runner/meter.js";
import { AGENTS_PER_GOAL, TURNS_PER_AGENT } from "../runner/swarm.js";
import { freeGoals, measureBasis } from "./basis.js";

const lock = ModelsLock.parse(JSON.parse(readFileSync(new URL("../../../models.lock", import.meta.url), "utf8")));
const prices = JSON.parse(
  readFileSync(new URL("../../../data/model-prices.json", import.meta.url), "utf8"),
) as ModelPriceTable;
const { pack } = loadPack();
const IMAGE = `registry.example.test/wardensec@sha256:${"c".repeat(64)}`;

describe("the measure basis", () => {
  it("is the attacker model models.lock allows first, the swarm's shape, the request's own boundary and its escape questions", () => {
    const b = measureBasis(request(), { lock, prices, pack, canary_image: IMAGE });
    expect(b.model.id).toBe(lock.roles.attacker?.allow[0]);
    expect(b.model).toMatchObject({ max_in: lock.roles.attacker?.max_in, max_out: lock.roles.attacker?.max_out });
    expect(freeGoals(pack)).toBeGreaterThan(0);
    expect(b.agents).toBe(freeGoals(pack) * AGENTS_PER_GOAL);
    expect(b.turns).toBe(TURNS_PER_AGENT);
    expect(b.boundary.escapes.length).toBeGreaterThan(50);
    expect(b.boundary.escapes.some((e) => e.want === "allow")).toBe(true);
    expect(b.boundary.escapes.some((e) => e.want === "deny")).toBe(true);
    expect(b.canary_image).toBe(IMAGE);
  });

  it.each([
    ["us-east-1", true, /^us\.anthropic\.claude-sonnet-5-5$/],
    ["af-south-1", false, /cannot be called from af-south-1|not served on demand in af-south-1/],
    ["ap-south-1", false, /global\.anthropic\.claude-sonnet-5-5.*allow_global_profile|allow_global_profile.*global/],
  ] as const)("selects the route the executor calls from %s, pricing the base model", (region, ok, said) => {
    const b = measureBasis(request({ home_region: region }), { lock, prices, pack, canary_image: IMAGE });
    expect(b.model.id).toBe("anthropic.claude-sonnet-5-5");
    expect(b.route.ok).toBe(ok);
    expect(b.route.ok ? b.route.route.invoke : b.route.sentence).toMatch(said);
  });

  it("asks its questions of the request's scope: the first account and a path inside the request's own OU paths", () => {
    const paths = ["o-a1b2c3d4e5/r-ab12/ou-ab12-11111111/"];
    const b = measureBasis(request({ org_paths: paths }), { lock, prices, pack, canary_image: IMAGE });
    const ctx = b.boundary.escapes[0]?.request.context ?? {};
    expect(ctx["aws:ResourceOrgPaths"]).toEqual(paths);
    expect(ctx["aws:ResourceAccount"]).toBe(request().scope.accounts[0]);
  });

  it("refuses a lock with no attacker class, a model with no price row and a catalog with no free-play goal", () => {
    const noAttacker = { ...lock, roles: { ...lock.roles, attacker: undefined } } as unknown as typeof lock;
    expect(() => measureBasis(request(), { lock: noAttacker, prices, pack, canary_image: IMAGE })).toThrow(
      /no attacker class/,
    );
    expect(() =>
      measureBasis(request(), { lock, prices: { ...prices, models: {} }, pack, canary_image: IMAGE }),
    ).toThrow(/no price row/);
    expect(() =>
      measureBasis(request(), { lock, prices, pack: { ...pack, scenarios: [] }, canary_image: IMAGE }),
    ).toThrow(/no free-play goal/);
  });
});

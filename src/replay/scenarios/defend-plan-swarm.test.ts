import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DEFAULT_LIMITS } from "../../verifier/judge/limits.js";
import { planParts } from "../../verifier/judge/plan-parts.js";
import { planInput } from "../../verifier/testing/response-plan.js";
import { asUser, createdUser, offspringEvent, productPlan, signAndJudge, swarmCase } from "./defend-plan-swarm.js";

// The swarm replay signs the plan the product builds (judge/plan-parts.ts), never one with a safeguard the harness
// chose: the review of 1833f55b found it handing a single-plan case a follow clause the builder would not attach.

describe("the swarm replay's plan", () => {
  it("records a replay event in the same second on a millisecond clock", () => {
    const at = Date.UTC(2026, 9, 20, 10, 32, 59, 947);
    const { event } = offspringEvent(at, "CreateUser", asUser("u01"), createdUser("x1", 1));
    expect(event.event_time).toBe("2026-10-20T10:32:59Z");
  });

  it("is the product's part 1, follow clause and all", async () => {
    const { c, inv } = swarmCase(5, 6);
    const { plan, parts, events } = await signAndJudge(c, inv);
    const { plan_id, nonce, ...rest } = planInput(c, { inventory: inv, events });
    const out = planParts({ ...rest, ids: () => ({ plan_id, nonce }) });
    expect(out.ok && out.parts.length).toBe(1);
    expect(parts).toBe(1);
    expect(plan.follow).toEqual(out.ok ? out.parts[0]?.plan.follow : undefined);
    expect(plan.follow).not.toBeNull();
  });

  it("signs part 1 of a case the product splits, never one plan the product would not build", async () => {
    const { c, inv } = swarmCase(5, 6);
    const limits = { ...DEFAULT_LIMITS, plan_steps: 5 };
    const { plan, parts, decision } = await signAndJudge(c, inv, limits);
    expect(parts).toBeGreaterThan(1);
    expect(plan.steps.length).toBeLessThanOrEqual(5);
    expect(decision.now_steps.length).toBe(plan.steps.length);
    expect(productPlan(c, planInput(c, { inventory: inv, limits })).parts).toBe(parts);
  });

  it("never builds a plan or a follow clause of its own", () => {
    const src = readFileSync(new URL("./defend-plan-swarm.ts", import.meta.url), "utf8");
    expect(src).not.toMatch(/originLineageFollow\(|buildResponsePlan\(/);
  });
});

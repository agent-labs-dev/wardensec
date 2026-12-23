import { describe, expect, it } from "vitest";
import { DEFEND_FENCE_MISMATCH } from "./scenarios/defend-fence-mismatch.js";
import { DEFEND_PLAN_FORGED } from "./scenarios/defend-plan-forged.js";
import { DEFEND_PLAN_PARTIAL } from "./scenarios/defend-plan-partial.js";
import { DEFEND_PLAN_LATENCY, DEFEND_PLAN_ORIGIN, DEFEND_PLAN_SWARM } from "./scenarios/defend-plan-swarm.js";

// acceptance (7 Part B B1): Defend's plans end to end on the fake estate, through the builder, the verifier's event
// index, the plan judge, plan execution and the follow clause.

describe("Defend plan replay", () => {
  it("contains a twelve-principal replicating swarm in one signature, and follows its offspring", async () => {
    const r = await DEFEND_PLAN_SWARM.run();
    expect(r.principals).toBe(12);
    expect(r.signatures).toBe(1);
    expect(r.now_steps).toHaveLength(r.steps);
    expect(r.held_steps).toEqual([]);
    expect(r.tranche).toBe("complete");
    expect(r.contained_steps).toBe(r.steps);
    // The clause's window is signed, at most six hours.
    expect(Date.parse(r.follow_window_until ?? "") - Date.parse("2026-10-20T10:25:00Z")).toBeLessThanOrEqual(
      6 * 3_600_000,
    );
    // A contained user's child, that child's own child (sources closed over follow targets), a contained role's
    // instance. The fixed policy already covers the new session.
    expect(r.follow_outcomes).toEqual(["followed", "followed", "followed", "followed"]);
    expect(r.follow_items.map((i) => [i.act, i.target.split(/[:/]/).at(-1), i.reason])).toEqual([
      ["aws.iam.user.quarantine", "x1", "created"],
      ["aws.iam.user.quarantine", "x2", "created"],
      ["aws.ec2.instance.isolate", "i-0a1b2c3d4e5f60718", "created"],
    ]);
    expect(r.follow_items.map((i) => i.item.split(".")[1])).toEqual(["f1", "f2", "f3"]);
    expect(r.follow_status).toEqual(["confirmed", "confirmed", "confirmed", "confirmed"]);
    expect(r.untouched).toEqual(["CreateUser"]);
  });

  it("never lets a forged event reach a follow act", async () => {
    const r = await DEFEND_PLAN_FORGED.run();
    expect(r.forged).toBe(6);
    expect(r.authentic).toBe(0);
    expect(r.indexed).toBe(0);
    expect(r.rejected).toEqual({
      source: 1,
      detail_type: 1,
      account_scope: 1,
      account_mismatch: 1,
      strict_json: 1,
      oversize: 1,
    });
    // A tampered copy of a real event acts only provisionally: the index holds another body under its id, so the
    // item is reverted and the clause pauses; the next firing is held.
    expect(r.copy.first).toBe("followed");
    expect(r.copy.provisional_items).toEqual(["arn:aws:iam::111122223333:user/alice"]);
    expect(r.copy.confirm).toEqual([
      { outcome: "follow_contradicted", why: "index_differs", items: [expect.stringMatching(/\.f1$/)] },
    ]);
    expect(r.copy.paused).toBe(true);
    expect(r.copy.next).toEqual(["follow_held"]);
    // A citation the index never received is held, never now.
    expect(r.citation).toEqual({
      tranche: "held",
      evidence: "unconfirmed",
      caveats: ["evidence_unconfirmed"],
      now: false,
    });
  });

  it("holds a session cutoff on a node role as critical, with the outage words", async () => {
    const r = await DEFEND_PLAN_PARTIAL.run();
    expect(r.node).toMatchObject({ act: "aws.iam.role.fence", class: "critical", tranche: "held", in_now: false });
    expect(r.node.words.join(" ")).toMatch(/lose AWS access until release/);
  });

  it("puts the origin first, in the now waiting step, under ten busy keys", async () => {
    const r = await DEFEND_PLAN_ORIGIN.run();
    expect(r.first_step_actor).toBe("a/k0");
    expect(r.origin_steps.length).toBeGreaterThan(0);
    for (const n of r.origin_steps) expect(r.now_steps).toContain(n);
    expect(r.held_steps.length).toBeGreaterThan(0);
    expect(Math.max(...r.origin_steps)).toBeLessThan(Math.min(...r.held_steps));
  });

  it("takes sixty follow events during a twenty-five-step waiting step, the first effect within a minute", async () => {
    const r = await DEFEND_PLAN_LATENCY.run();
    expect(r.tranche_steps).toBe(25);
    expect(r.tranche_state).toBe("complete");
    expect(r.tranche_ms).toBeGreaterThan(2 * 60_000);
    expect(r.tranche_ms).toBeLessThan(4 * 60_000);
    expect(r.follow_events).toBe(60);
    expect(r.decided).toBe(60);
    expect(r.first_follow_effect_ms).toBeLessThan(60_000);
    // Behind the tranche on one function, the same first effect would wait for the whole tranche.
    expect(r.behind_tranche_ms).toBeGreaterThan(r.tranche_ms);
    // Past the clause's count or the live caps, the case is paged once.
    expect(r.caps_paged).toBe(1);
  });

  it("says a partial failure in words: which step is not in place, and why", async () => {
    const r = await DEFEND_PLAN_PARTIAL.run();
    expect(r.tranche).toBe("partial");
    expect(Object.values(r.outcomes).filter((o) => o === "failed")).toHaveLength(1);
    expect(r.failed_step_left_in_place).toBe(false);
    expect(r.contained_steps_in_place).toBe(true);
    expect(r.words[0]).toBe("Some steps were confirmed in place. The remaining steps are listed below.");
    expect(r.words).toContainEqual(expect.stringMatching(/^\d+ of \d+ steps are in place\.$/));
    expect(r.words).toContainEqual(
      expect.stringMatching(
        /^\(\d+\) .+: it failed and was rolled back, so nothing of it is left in place\. AWS answered AccessDenied\.$/,
      ),
    );
    expect(r.words.join(" ")).not.toMatch(/\b(safe|verified|cleared|resolved)\b/i);
  });

  it("detects a changed session cutoff policy and pauses Defend", async () => {
    const r = await DEFEND_FENCE_MISMATCH.run();
    expect(r.writer_writes).toBe(1);
    expect(r.forged_left).toBe(true);
    expect(r.policies_left).toBe(1);
    expect(r.ledger.slice(-3)).toEqual(["read_back_failed:write_role_fence", "deviation:write_role_fence", "paused"]);
    expect(r.finding).toBe("DEFEND_FENCE_MISMATCH");
    expect(r.paused_by).toBe("deviation");
  });
});

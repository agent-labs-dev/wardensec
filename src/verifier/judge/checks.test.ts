import { describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { REFUSAL_CODES } from "../actions/table.js";
import { actHash } from "../challenge.js";
import { actBody, HUB, INSTANCE, keeper, passkey, request, roster, signAct } from "../testing/judge.js";
import { ACT_CHECKS, type ActContext, judgeAct } from "./checks.js";

// (principle 3). Freshness, replay, enablement, license and fold health refuse new acts; nothing that stops new action
// stops a renewal.

const MIN = 60_000;
const LM = Date.UTC(2026, 9, 9, 12, 2, 0);
const NOW = { early: LM + 2 * MIN, late: LM + 2 * MIN + 2000 };
const a = passkey("k_alice");
const r = roster([keeper("k_alice", [a])]);

function stored(body: Record<string, Json>): string {
  return request(body, [signAct(a, canon(body))]);
}
const renewBody = (): Record<string, Json> => {
  const b = actBody();
  return {
    ...b,
    intent: "renew",
    act_ref: "7".repeat(64),
    plan: { ...(b.plan as Record<string, Json>), intent: "renew" },
  };
};
function ctx(o: Partial<ActContext> = {}, body = actBody()): ActContext {
  return {
    stored: stored(body),
    last_modified_ms: LM,
    now: NOW,
    env: { instance_id: INSTANCE, hub_account_id: HUB },
    license: () => ({ state: "valid", features: ["defend"] }),
    enablement: { state: "enabled", classes: ["standard", "critical"], paused: false },
    replay: { verdict_exists: () => false, decided: () => false },
    fold: { state: "healthy", tampered: false },
    roster: r,
    confirmations: [],
    cancelled: false,
    live_act: null,
    ...o,
  };
}

describe("ACT_CHECKS", () => {
  it("is checks 1 to 8 in order, each refusal a closed code", () => {
    expect(ACT_CHECKS.map((c) => c.n)).toEqual([1, 2, 3, 4, 5, 6, 7, 8]);
    expect(ACT_CHECKS.map((c) => c.id)).toEqual([
      "license",
      "enablement",
      "schema",
      "freshness",
      "replay",
      "fold",
      "signatures",
      "quorum",
    ]);
    for (const c of ACT_CHECKS) for (const why of c.refusals) expect(REFUSAL_CODES).toContain(why);
  });

  // At launch no incident suggests a target, so the solo keeper's new standard act passes on the keeper's confirmation
  // once the 15-minute hold has run (a hold that began in time outlives the act's own 15 minutes).
  it("passes a valid standard act", () => {
    expect(judgeAct(ctx()).outcome).toBe("pending_quorum");
    const confirmations = [{ keeper_id: "k_alice", credential_id: a.cred.credential_id, at_ms: LM }];
    expect(judgeAct(ctx({ confirmations })).outcome).toBe("held");
    const after = { early: LM + 15 * MIN, late: LM + 15 * MIN + 2000 };
    const counted = new Map([[a.cred.credential_id, 1]]);
    expect(judgeAct(ctx({ confirmations, now: after, counted }))).toMatchObject({
      outcome: "passed",
      matches_suggestion: false,
    });
  });
});

describe("checks 1 and 2: license and enablement", () => {
  it("refuses a new act unlicensed, and admits a renewal within the grace", () => {
    const expired = () => ({
      state: "expired" as const,
      features: ["defend"],
      license: {
        license_id: "l",
        kid: "k",
        plan: "p",
        hub_account_id: HUB,
        issued_at: "2025-10-01T00:00:00Z",
        not_before: "2025-10-01T00:00:00Z",
        expires_at: "2026-10-09T00:00:00Z",
      },
    });
    expect(judgeAct(ctx({ license: expired }))).toMatchObject({ outcome: "refused", check: 1, why: "unlicensed" });
    expect(judgeAct(ctx({ license: expired }, renewBody())).outcome).toBe("passed");
  });

  // Principle 4: an early revert undoes an act and never reads the license (license.ts LICENSE_FREE_OPS),
  // so an expired license cannot hold a containment in place until its expiry.
  it("passes check 1 for a revert under any license, and never reads the license for it", () => {
    const b = renewBody();
    const revert = { ...b, intent: "revert", plan: { ...(b.plan as Record<string, Json>), intent: "revert" } };
    const reader = vi.fn(() => ({ state: "unlicensed" as const }));
    // Past check 1 (this unsigned-for-quorum revert stops later, at its own critical quorum).
    expect(judgeAct(ctx({ license: reader }, revert))).not.toMatchObject({ check: 1 });
    expect(reader).not.toHaveBeenCalled();
    // The same reader still refuses a new act.
    expect(judgeAct(ctx({ license: reader }))).toMatchObject({ check: 1, why: "unlicensed" });
  });

  it("checks enablement for new acts and lets undo and renewal pass while disabled, paused or class off", () => {
    const cases = [
      [{ state: "off", classes: ["standard"], paused: false }, "disabled"],
      [{ state: "disabled", classes: ["standard"], paused: false }, "disabled"],
      [{ state: "enabled", classes: ["standard"], paused: true }, "paused"],
      [{ state: "enabled", classes: ["critical"], paused: false }, "class_disabled"],
    ] as const;
    for (const [enablement, why] of cases) {
      expect(judgeAct(ctx({ enablement }))).toMatchObject({ check: 2, why });
      const b = renewBody();
      const undo = {
        ...b,
        intent: "revert",
        class: "critical",
        plan: { ...(b.plan as Record<string, Json>), intent: "revert", class: "critical" },
      };
      if (enablement.state === "off") {
        expect(judgeAct(ctx({ enablement }, undo))).toMatchObject({ check: 2, why: "disabled" });
        expect(judgeAct(ctx({ enablement }, b))).toMatchObject({ check: 2, why: "disabled" });
      } else {
        expect(judgeAct(ctx({ enablement }, b)).outcome).toBe("passed");
        expect(judgeAct(ctx({ enablement }, undo)).outcome).toBe("pending_quorum");
      }
    }
  });

  it("judges an unparsable request as a new act, then refuses it as schema", () => {
    const bad = { ...ctx(), stored: "{}" };
    expect(judgeAct(bad)).toMatchObject({ check: 3, why: "schema", act_hash: null });
    expect(judgeAct({ ...bad, license: () => ({ state: "unlicensed" }) })).toMatchObject({ check: 1 });
  });
});

describe("check 3 to 6", () => {
  it("refuses a body for another install or hub", () => {
    expect(judgeAct(ctx({ env: { instance_id: "other", hub_account_id: HUB } }))).toMatchObject({ why: "schema" });
    expect(judgeAct(ctx({ env: { instance_id: INSTANCE, hub_account_id: "444455556666" } }))).toMatchObject({
      why: "schema",
    });
  });

  it("refuses a request stored before its own time, after not_after, or judged after not_after", () => {
    const created = Date.UTC(2026, 9, 9, 12, 1, 0);
    const notAfter = Date.UTC(2026, 9, 9, 12, 15, 0);
    // Past check 4, the act waits for its confirmation.
    expect(judgeAct(ctx({ last_modified_ms: created - 300_000 })).outcome).toBe("pending_quorum");
    expect(judgeAct(ctx({ last_modified_ms: created - 301_000 }))).toMatchObject({ check: 4, why: "future" });
    expect(judgeAct(ctx({ last_modified_ms: notAfter + 1000 }))).toMatchObject({ why: "expired" });
    expect(judgeAct(ctx({ now: { early: notAfter - 1000, late: notAfter + 1000 } }))).toMatchObject({ why: "expired" });
    // An act that already waited is judged past not_after by check 8, which names what it waited for.
    const counted = new Map([[a.cred.credential_id, 1]]);
    expect(judgeAct(ctx({ now: { early: notAfter, late: notAfter + 1000 }, counted }))).toMatchObject({
      check: 8,
      why: "second_keeper_missing",
    });
  });

  it("refuses a replay by verdict key or by the decided index alone", () => {
    const h = actHash(canon(actBody()));
    expect(judgeAct(ctx({ replay: { verdict_exists: (x) => x === h, decided: () => false } }))).toMatchObject({
      check: 5,
      why: "replay",
    });
    expect(judgeAct(ctx({ replay: { verdict_exists: () => false, decided: (x) => x === h } }))).toMatchObject({
      why: "replay",
    });
  });

  it("refuses new acts on a broken, rolled-back or tampered ledger, and renews with the last good roster", () => {
    for (const [fold, why] of [
      [{ state: "ledger_broken", tampered: false }, "ledger_broken"],
      [{ state: "anchor_rollback", tampered: false }, "anchor_rollback"],
      [{ state: "healthy", tampered: true }, "tampered"],
    ] as const) {
      expect(judgeAct(ctx({ fold }))).toMatchObject({ check: 6, why });
      expect(judgeAct(ctx({ fold }, renewBody())).outcome).toBe("passed");
    }
  });
});

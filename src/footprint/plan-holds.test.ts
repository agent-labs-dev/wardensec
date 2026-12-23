import { describe, expect, it, vi } from "vitest";
import { formatUtcSeconds } from "../authority/kernel/clock.js";
import { fold } from "../authority/kernel/fold.js";
import { ACCOUNT, DAY, iso, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { defendTestLicense } from "../testing/license-keys.js";
import { hashOf, makePlan, PlanWorld, T0 } from "../verifier/testing/plan-world.js";
import { defendHeldCount, planHolds } from "./plan-holds.js";

vi.mock("../authority/kernel/data/license-keys.json", async () =>
  (await import("../testing/license-keys.js")).testLicenseKeyModule(),
);

it("requires independently absent stacks and exclusively preparation approvals before inferring no holds", async () => {
  const ledger = new Ledger();
  const key = newKey(keeperId(1));
  ledger.genesis([key], undefined, { license: defendTestLicense(ACCOUNT, ledger.t - DAY) });
  const record = ledger.put(
    "defend.enable",
    key.keeper,
    {
      classes: ["identity"],
      scope: { accounts: [ACCOUNT], clusters: [] },
      hold: [{ account_id: ACCOUNT, mode: "account" }],
      release_keyset_sha256: "b".repeat(64),
      settings: {},
      defend_deployment: {
        v: 1,
        stage: "prepare",
        plan_id: "b".repeat(64),
        release_sha256: "a".repeat(64),
        expires: iso(ledger.t + 7 * DAY),
        deployment_intents_sha256: "c".repeat(64),
      },
    },
    { key },
  );
  ledger.wait(3 * DAY + 600_000);
  const folded = fold(
    ledger.input({ trust: { models: [], release: { release_sha256: "a".repeat(64), kernel_sha256: "b".repeat(64) } } }),
    ledger.now(),
  );
  const prep = folded.decisions.find((d) => d.body_sha256 === record.body_sha256);
  if (prep?.status !== "applied" || !prep.defend_preparation_expires_ms) throw Error("missing preparation");
  const absent = { "wardensec-defend": null, "wardensec-member-defend": null };
  const denied = () => Promise.reject(new Error("holds denied"));
  const state = {
    ...folded,
    defend: { ...folded.defend, on: { by: record.body_sha256 } as NonNullable<typeof folded.defend.on> },
  };
  for (const held of [folded, state]) {
    await expect(planHolds(held, null, denied, absent)).resolves.toEqual({ on: false, live_items: 0 });
    await expect(planHolds(held, null, () => Promise.resolve(0), absent)).resolves.toEqual({
      on: false,
      live_items: 0,
    });
    await expect(planHolds(held, null, () => Promise.resolve(null), absent)).resolves.toBeNull();
    await expect(planHolds(held, null, denied, { "wardensec-defend": null })).rejects.toThrow("holds denied");
    await expect(planHolds(held, null, denied, { ...absent, "wardensec-defend": "present" })).rejects.toThrow(
      "holds denied",
    );
    await expect(planHolds(held, null, () => Promise.resolve(1), absent)).resolves.toMatchObject({ live_items: 1 });
    const { defend_preparation_expires_ms: expires, ...legacy } = prep;
    for (const prior of [
      legacy,
      { ...legacy, defend_activation_expires_ms: expires },
      { ...prep, defend_activation_expires_ms: expires },
    ])
      await expect(planHolds({ ...held, decisions: [prior, prep] }, null, denied, absent)).rejects.toThrow(
        "holds denied",
      );
    await expect(
      planHolds({ ...held, defend: { ...held.defend, off_by: "d".repeat(64) } }, null, denied, absent),
    ).rejects.toThrow("holds denied");
  }
});

// A plan tranche taken and not yet done is held as a live item is: the verifier's recovery may still start its next
// step (verifier/plan/execute.ts recoverPlans), so the uninstall and its console page refuse while one is open.
describe("what Defend holds, for the uninstall", () => {
  it("can treat a refused holds read as empty only with exact stack absence and no prior enablement", async () => {
    const ledger = new Ledger();
    ledger.genesis([newKey(keeperId(1))]);
    const state = fold(ledger.input(), ledger.now());
    const absent = { "wardensec-defend": null, "wardensec-member-defend": null };
    const fail = () => Promise.reject(new Error("holds unread"));
    await expect(planHolds(state, null, fail, absent)).resolves.toEqual({ on: false, live_items: 0 });
    // An unread stack identity blocks.
    await expect(planHolds(state, null, fail, { "wardensec-defend": null })).rejects.toThrow("holds unread");
    await expect(
      planHolds(state, null, fail, {
        "wardensec-defend": "arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-defend/id",
        "wardensec-member-defend": null,
      }),
    ).rejects.toThrow("holds unread");
    await expect(
      planHolds(state, null, fail, {
        ...absent,
        "wardensec-defend-cluster-blue":
          "arn:aws:cloudformation:us-east-1:111122223333:stack/wardensec-defend-cluster-blue/00000000-0000-0000-0000-000000000001",
      }),
    ).rejects.toThrow("holds unread");
    // Prior signed enable (either currently on, previously turned off, or effective at genesis) blocks.
    const wasEnabled = { ...state, defend: { ...state.defend, off_by: "a".repeat(64) } };
    await expect(planHolds(wasEnabled, null, fail, absent)).rejects.toThrow("holds unread");
    const signedOn = {
      ...state,
      defend: { ...state.defend, on: { by: "b".repeat(64) } as unknown as typeof state.defend.on },
    };
    await expect(planHolds(signedOn, null, fail, absent)).rejects.toThrow("holds unread");
    const genesisOn = {
      ...state,
      genesis_defend: { classes: ["identity"], effective: true } as unknown as typeof state.genesis_defend,
    };
    await expect(planHolds(genesisOn, null, fail, absent)).rejects.toThrow("holds unread");
  });
  it("counts a tranche taken and not done, until its plan_done", async () => {
    const w = new PlanWorld();
    expect(await defendHeldCount(w.store())).toBe(0);
    const plan = makePlan([{}]);
    const L = await w.ledger();
    const at = formatUtcSeconds(T0);
    const taken = await L.append({
      kind: "plan_accepted",
      act_hash: hashOf(plan),
      drill: false,
      expires_at: plan.expires_at,
      plan: { plan_id: plan.plan_id, case_id: plan.case_id, tranche: "now", steps: [1], apply_at: at },
    });
    expect(taken).toMatchObject({ ok: true });
    expect(await defendHeldCount(w.store())).toBe(1);
    const done = await (await w.ledger()).append({
      kind: "plan_done",
      act_hash: hashOf(plan),
      drill: false,
      done: { tranche: "now", state: "failed", contained: 0, steps: 1 },
    });
    expect(done).toMatchObject({ ok: true });
    expect(await defendHeldCount(w.store())).toBe(0);
  });
});

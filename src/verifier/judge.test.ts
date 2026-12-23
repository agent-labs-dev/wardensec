import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { signingNeed } from "../console/signing-need.js";
import { announceHold, cancels, countedOf, type HoldPorts, holdGate, judgeCancel } from "./hold.js";
import { type ActContext, judgeAct } from "./judge/checks.js";
import { type CountedSig, judgeQuorum, type QuorumInput, type Roster } from "./judge/quorum.js";
import {
  actBody,
  HUB,
  INSTANCE,
  keeper,
  passkey,
  request,
  roster,
  signAct,
  type TestKey,
  withClass,
} from "./testing/judge.js";

// The solo holds through the judge. Past the per-keeper cap, a standard act needs a second keeper's confirmation, or
// with one keeper the keeper's own and a 15-minute hold; an early revert holds 30 minutes; every new standard act takes
// the 15-minute solo-keeper hold; the longest row wins; a held act is announced, waits a settle minute and runs only if no Defend cancel by
// any keeper's key names it.

const S = 1000;
const MIN = 60 * S;
const LM = Date.UTC(2026, 9, 9, 12, 2, 0);
/** A keeper id in the kernel alphabet: the HOLD mail names its signers. */
const KA = "k_01J9ZK4A1B2C3D4E5F6G7H8J9K";
const NOW = { early: LM + 2 * MIN, late: LM + 2 * MIN + 2 * S };

function ctx(stored: string, r: Roster, o: Partial<ActContext> = {}): ActContext {
  return {
    stored,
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

function signed(body: Record<string, Json>, keys: readonly TestKey[]): string {
  const c14n = canon(body);
  return request(
    body,
    keys.map((k) => signAct(k, c14n)),
  );
}

const confirmOf = (k: TestKey, at = LM + MIN) => ({
  keeper_id: k.keeper,
  credential_id: k.cred.credential_id,
  at_ms: at,
});

const sig = (k: TestKey): CountedSig => ({
  keeper_id: k.keeper,
  credential_id: k.cred.credential_id,
  kind: "webauthn",
  key_class: k.cred.key_class,
  counter: 1,
  mark: { last_counter: 1, last_counter_at: LM },
});

/** A new standard act, as check 8 sees it. */
function standardAct(o: Partial<QuorumInput> & Pick<QuorumInput, "signers">): QuorumInput {
  return {
    cls: "standard",
    plan_cls: "standard",
    intent: "apply",
    drill: false,
    terminal_required: false,
    box_s: 900,
    not_after_ms: LM + 13 * MIN,
    last_modified_ms: LM,
    confirmations: [],
    cancelled: false,
    live_act: null,
    now: NOW,
    ...o,
  };
}

describe("the per-keeper cap", () => {
  it("within the cap, a new standard act still takes the solo-keeper hold: never one signature at once", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    expect(judgeQuorum(standardAct({ signers: [sig(a)] }), r).outcome).toBe("pending_quorum");
    expect(judgeQuorum(standardAct({ signers: [sig(a)], past_cap: false }), r).outcome).toBe("pending_quorum");
    expect(judgeQuorum(standardAct({ signers: [sig(a)], confirmations: [confirmOf(a)] }), r)).toMatchObject({
      outcome: "held",
      hold_s: 900,
    });
  });

  it("past the cap with one keeper: the keeper's confirmation, then the 15-minute past_cap hold", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    const base = { signers: [sig(a)], past_cap: true };
    expect(judgeQuorum(standardAct(base), r)).toEqual({ outcome: "pending_quorum", until_ms: LM + 13 * MIN });
    const conf = [confirmOf(a)];
    expect(judgeQuorum(standardAct({ ...base, confirmations: conf }), r)).toEqual({
      outcome: "held",
      until_ms: LM + 16 * MIN,
      hold_s: 900,
    });
    const after = { early: LM + 16 * MIN, late: LM + 16 * MIN };
    expect(judgeQuorum(standardAct({ ...base, confirmations: conf, now: after }), r)).toMatchObject({
      outcome: "met",
      solo: true,
    });
    expect(judgeQuorum(standardAct({ ...base, confirmations: conf, cancelled: true }), r)).toEqual({
      outcome: "refused",
      why: "cancelled",
    });
    // Never confirmed by its `not_after`: refused as a missing second keeper, never run.
    const late = { early: LM + 14 * MIN, late: LM + 14 * MIN };
    expect(judgeQuorum(standardAct({ ...base, now: late }), r)).toEqual({
      outcome: "refused",
      why: "second_keeper_missing",
    });
  });

  it("past the cap with two keepers: a second keeper's confirmation, no hold; one's own is not enough", () => {
    const a = passkey("k_alice");
    const b = passkey("k_bob");
    const r = roster([keeper("k_alice", [a]), keeper("k_bob", [b])]);
    const base = { signers: [sig(a)], past_cap: true };
    expect(judgeQuorum(standardAct({ ...base, confirmations: [confirmOf(a)] }), r).outcome).toBe("pending_quorum");
    expect(judgeQuorum(standardAct({ ...base, confirmations: [confirmOf(b)] }), r)).toMatchObject({
      outcome: "met",
      keepers: ["k_alice", "k_bob"],
      solo: false,
    });
  });

  it("confirms a new standard act at the defend_critical floor: a key below it does not count", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])], { "assurance.key_floor.defend_critical": "device_bound" });
    const out = judgeQuorum(standardAct({ signers: [sig(a)], past_cap: true, confirmations: [confirmOf(a)] }), r);
    expect(out.outcome).toBe("pending_quorum");
  });

  it("is read only for a new standard act", () => {
    const a = passkey("k_alice");
    const b = passkey("k_bob");
    const r = roster([keeper("k_alice", [a]), keeper("k_bob", [b])]);
    // A critical act is judged as critical whatever the cap says.
    const crit = { cls: "critical" as const, plan_cls: "critical" as const, signers: [sig(a)], past_cap: true };
    expect(judgeQuorum(standardAct({ ...crit, confirmations: [confirmOf(b)] }), r).outcome).toBe("met");
    // A standard renewal never waits for the cap.
    const renew = { intent: "renew" as const, signers: [sig(a)], past_cap: true };
    expect(judgeQuorum(standardAct(renew), r).outcome).toBe("met");
  });

  it("says who must sign on the review page with the same rule", () => {
    const a = { cls: "standard" as const, intent: "apply" as const, past_cap: true };
    expect(signingNeed(a, 1)).toEqual({ keepers: 1, confirmation: true, hold_s: 900, why: "solo_keeper" });
    expect(signingNeed(a, 2)).toEqual({ keepers: 2, confirmation: true, hold_s: 0, why: "solo_keeper" });
    expect(signingNeed({ ...a, past_cap: false }, 1).why).toBe("solo_keeper");
  });

  it("says who must sign an undo or a renewal with the kernel's hold rows: one approver waits 30 minutes to undo", () => {
    const undo = { cls: "critical" as const, intent: "revert" as const };
    expect(signingNeed(undo, 1)).toEqual({ keepers: 1, confirmation: true, hold_s: 1800, why: "critical" });
    expect(signingNeed(undo, 2)).toEqual({ keepers: 2, confirmation: true, hold_s: 0, why: "critical" });
    // A renewal keeps the act's class: standard is one signature; critical needs a second reading, and no wait.
    expect(signingNeed({ cls: "standard", intent: "renew" }, 1)).toMatchObject({ keepers: 1, confirmation: false });
    expect(signingNeed({ cls: "critical", intent: "renew" }, 1)).toEqual({
      keepers: 1,
      confirmation: true,
      hold_s: 0,
      why: "critical",
    });
    expect(signingNeed({ cls: "critical", intent: "renew" }, 2).keepers).toBe(2);
  });

  it("reaches check 8 from the sweep's listing, by the keeper who signed", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    const asked: string[] = [];
    const out = judgeAct(
      ctx(signed(actBody(), [a]), r, {
        confirmations: [confirmOf(a)],
        keeper_cap_spent: (k) => {
          asked.push(k);
          return true;
        },
      }),
    );
    expect(asked).toEqual(["k_alice"]);
    // Every new standard act also takes the solo-keeper hold: both rows are 15 minutes, and the longer one stands.
    expect(out).toMatchObject({ outcome: "held", until_ms: LM + 16 * MIN, hold_s: 900 });
  });
});

describe("the solo holds through judgeAct", () => {
  it("unmatched target with one keeper: held 15 minutes after the confirmation, with the counters to persist", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    const out = judgeAct(ctx(signed(actBody(), [a]), r, { confirmations: [confirmOf(a)] }));
    expect(out).toMatchObject({ outcome: "held", until_ms: LM + 16 * MIN, hold_s: 900 });
    if (out.outcome === "held") expect(out.signers.map((s) => s.counter)).toEqual([1]);
  });

  it("an early revert with one keeper holds 30 minutes; a critical renewal none", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    const revert = withClass({ ...actBody(), intent: "revert", act_ref: "7".repeat(64) }, "critical");
    (revert as Record<string, Json>).plan = { ...(revert.plan as Record<string, Json>), intent: "revert" };
    expect(judgeAct(ctx(signed(revert, [a]), r, { confirmations: [confirmOf(a, LM)] }))).toMatchObject({
      outcome: "held",
      until_ms: LM + 30 * MIN,
      hold_s: 1800,
    });
    const renew = withClass({ ...actBody(), intent: "renew", act_ref: "7".repeat(64) }, "critical");
    (renew as Record<string, Json>).plan = { ...(renew.plan as Record<string, Json>), intent: "renew" };
    const live = { cls: "critical" as const, started_ms: LM - 60 * MIN, last_bridge_ms: LM - 60 * MIN };
    expect(judgeAct(ctx(signed(renew, [a]), r, { confirmations: [confirmOf(a, LM)], live_act: live }))).toMatchObject({
      outcome: "passed",
      solo: true,
    });
  });

  it("announce, settle, cancel: a held act runs only after its notice and settle minute, unless a keeper cancels", async () => {
    const a = passkey(KA);
    const r = roster([keeper(KA, [a])]);
    const body = actBody();
    const stored = signed(body, [a]);
    const conf = [confirmOf(a)];
    const first = judgeAct(ctx(stored, r, { confirmations: conf }));
    if (first.outcome !== "held" || first.hold_s === undefined) throw new Error("expected a held act");

    const sent: string[] = [];
    const store = new Map<string, string>();
    const ports: HoldPorts = {
      topic: { publish: async (subject) => void sent.push(subject) },
      store: {
        read: async () => ({ state: "absent" as const }),
        scan: async () => ({ keys: [], tampered: [] }),
        putOnce: async (k, t) => {
          await Promise.resolve();
          if (store.has(k)) return "exists";
          store.set(k, t);
          return "written";
        },
      },
      mail: { console_origin: "https://console.wd.example.test" },
    };
    const ann = await announceHold(ports, {
      body_c14n: canon(body),
      act_hash: first.act_hash,
      signers: first.signers,
      until_ms: first.until_ms,
      hold_s: first.hold_s,
      now: NOW,
    });
    if (ann.state !== "announced") throw new Error("expected the hold announced");
    expect(sent).toEqual([`Warden HOLD ${first.act_hash.slice(0, 12)}`]);

    // Check 8 passes at the hold's end; the gate still waits its settle minute, then runs.
    const end = { early: LM + 16 * MIN, late: LM + 16 * MIN };
    const counted = countedOf(ann.record);
    expect(judgeAct(ctx(stored, r, { confirmations: conf, now: end, counted })).outcome).toBe("passed");
    const gate = (now: { early: number; late: number }, cancelled: boolean) =>
      holdGate({ act_hash: first.act_hash, record: ann.record, not_after_ms: LM + 13 * MIN, now, cancelled });
    expect(gate(end, false)).toBe("wait");
    // The notice went out a minute after the confirmation (the sweep's wake), so the hold runs 15 minutes from the
    // notice: the keeper always has the whole hold to cancel (item 1).
    expect(ann.record.hold_until).toBe("2026-10-09T12:19:02Z");
    expect(gate({ early: LM + 17 * MIN + 2 * S + 59 * S, late: LM + 18 * MIN }, false)).toBe("wait");
    const settled = { early: LM + 18 * MIN + 2 * S, late: LM + 18 * MIN + 2 * S };
    expect(gate(settled, false)).toBe("execute");

    // A cancel signed with the keeper's key during the hold stops it, at check 8 and at the gate.
    const cancelBody = {
      v: 1,
      ctx: "wardensec.defend.v1",
      kind: "defend.cancel",
      instance_id: INSTANCE,
      hub_account_id: HUB,
      created: "2026-10-09T12:05:00Z",
      not_after: "2026-10-09T12:20:00Z",
      nonce: "Q2FuY2VsTm9uY2VBQUFBQUFB",
      note: "Not me.",
      act_hash: first.act_hash,
    };
    const v = judgeCancel({
      stored: canon({ body: cancelBody, sig: signAct(a, canon(cancelBody)) }),
      last_modified_ms: LM + 5 * MIN,
      env: { instance_id: INSTANCE, hub_account_id: HUB },
      roster: r,
      waiting: (h) => h === first.act_hash,
    });
    const cancelled = cancels([v], first.act_hash);
    expect(cancelled).toBe(true);
    expect(judgeAct(ctx(stored, r, { confirmations: conf, now: settled, counted, cancelled }))).toMatchObject({
      outcome: "refused",
      check: 8,
      why: "cancelled",
    });
    expect(gate(settled, cancelled)).toBe("cancelled");
  });
});

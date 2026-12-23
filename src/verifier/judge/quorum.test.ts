import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { signingNeed } from "../../console/signing-need.js";
import { actHash } from "../challenge.js";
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
  terminalKey,
  withClass,
} from "../testing/judge.js";
import { type ActContext, judgeAct } from "./checks.js";
import { BRIDGE_HORIZON_S, judgeQuorum, type QuorumInput, type Roster, verifyTerminalPasteSig } from "./quorum.js";

// (principle 2). Two keys of one keeper count once; a critical act without its second rendering never passes (a
// confirmation by default, a terminal signature under `second_path: terminal`); a confirmation counts as its keeper's
// signature; `min(2, K)`; with one keeper the hold runs; frozen keys count only for renew; the bridge once per 24
// hours; early revert is always critical.

const S = 1000;
const MIN = 60 * S;
const H = 60 * MIN;
const LM = Date.UTC(2026, 9, 9, 12, 2, 0);
const NOW = { early: LM + 2 * MIN, late: LM + 2 * MIN + 2 * S };
const NOT_AFTER = Date.UTC(2026, 9, 9, 12, 45, 0);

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

function two(): { a: TestKey; a2: TestKey; b: TestKey; r: Roster } {
  const a = passkey("k_alice");
  const a2 = passkey("k_alice");
  const b = passkey("k_bob");
  return { a, a2, b, r: roster([keeper("k_alice", [a, a2]), keeper("k_bob", [b])]) };
}

describe("check 7: signatures", () => {
  // Changes these tests' end state, not their subject: at launch no incident suggests a target, so a new standard act
  // signed by one keeper counts at check 7 and then waits at check 8 for its second keeper or confirmation.
  // `pending_quorum` below means "check 7 counted every signature".
  it("accepts a standard act signed by one keeper's passkey", () => {
    const { a, r } = two();
    const out = judgeAct(ctx(signed(actBody(), [a]), r));
    expect(out.outcome).toBe("pending_quorum");
    if (out.outcome === "pending_quorum") {
      expect(out.signers.map((x) => x.keeper_id)).toEqual(["k_alice"]);
      expect(out.signers[0]?.mark.last_counter).toBe(1);
      expect(out.act_hash).toBe(actHash(canon(actBody())));
    }
  });

  it("refuses an assertion over the untagged authority challenge, another origin, or a changed body", () => {
    const { a, r } = two();
    const body = actBody();
    const c14n = canon(body);
    for (const sig of [
      signAct(a, c14n, { untagged: true }),
      signAct(a, c14n, { origin: "https://evil.example.test" }),
      signAct(a, c14n, { tag: "WDDC" }),
      signAct(a, canon({ ...body, note: "Another note." })),
      signAct(a, c14n, { flags: 0x01 }),
    ]) {
      expect(judgeAct(ctx(request(body, [sig]), r))).toMatchObject({ outcome: "refused", check: 7, why: "signature" });
    }
  });

  it("refuses a credential no confirmed keeper holds, a revoked one, and a key below the signed floor", () => {
    const { a, r } = two();
    const stranger = passkey("k_mallory");
    expect(judgeAct(ctx(signed(actBody(), [stranger]), r))).toMatchObject({ why: "not_keeper" });
    const pending = roster([keeper("k_alice", [a], "pending_confirm")]);
    expect(judgeAct(ctx(signed(actBody(), [a]), pending))).toMatchObject({ why: "not_keeper" });
    const revoked = passkey("k_alice", { state: "revoked" });
    expect(judgeAct(ctx(signed(actBody(), [revoked]), roster([keeper("k_alice", [revoked])])))).toMatchObject({
      why: "not_keeper",
    });
    const floored = roster([keeper("k_alice", [a])], { "assurance.key_floor.defend": "device_bound" });
    expect(judgeAct(ctx(signed(actBody(), [a]), floored))).toMatchObject({ check: 7, why: "not_keeper" });
    const hw = passkey("k_alice", { key_class: "device_bound" });
    const hwRoster = roster([keeper("k_alice", [hw])], { "assurance.key_floor.defend": "device_bound" });
    expect(judgeAct(ctx(signed(actBody(), [hw]), hwRoster)).outcome).toBe("pending_quorum");
  });

  it("refuses a backup-eligible flag that changed since enrolment", () => {
    const hw = passkey("k_alice", { key_class: "device_bound" });
    const r = roster([keeper("k_alice", [hw])]);
    const c14n = canon(actBody());
    const sig = signAct(hw, c14n, { flags: 0x01 | 0x04 | 0x08 });
    expect(judgeAct(ctx(request(actBody(), [sig]), r))).toMatchObject({ why: "key_class_changed" });
  });

  it("names a clone against the higher of the two ledgers' counters, and a second tab as a plain refusal", () => {
    const hw = passkey("k_alice", { key_class: "device_bound", mark: { last_counter: 5, last_counter_at: LM - H } });
    const base = roster([keeper("k_alice", [hw])]);
    const c14n = canon(actBody());
    expect(judgeAct(ctx(request(actBody(), [signAct(hw, c14n, { counter: 6 })]), base)).outcome).toBe("pending_quorum");
    // The Defend ledger saw 9: 6 is now a regression on a body drafted after that mark landed.
    const defend = {
      ...base,
      defend_marks: new Map([[hw.cred.credential_id, { last_counter: 9, last_counter_at: LM - H }]]),
    };
    expect(judgeAct(ctx(request(actBody(), [signAct(hw, c14n, { counter: 6 })]), defend))).toMatchObject({
      why: "counter_regression",
    });
    // Drafted before the mark landed: another tab, refused without naming a clone.
    const late = {
      ...base,
      defend_marks: new Map([[hw.cred.credential_id, { last_counter: 9, last_counter_at: LM }]]),
    };
    expect(judgeAct(ctx(request(actBody(), [signAct(hw, c14n, { counter: 6 })]), late))).toMatchObject({
      why: "signature",
    });
    // A synced key reporting lower is a copy by design.
    const synced = passkey("k_alice", { mark: { last_counter: 5, last_counter_at: LM - H } });
    const sr = roster([keeper("k_alice", [synced])]);
    expect(judgeAct(ctx(request(actBody(), [signAct(synced, c14n, { counter: 2 })]), sr)).outcome).toBe(
      "pending_quorum",
    );
  });

  it("verifies a terminal signature: namespace, application, flags, the exact bytes", () => {
    const t = terminalKey("k_alice");
    const r = roster([keeper("k_alice", [t])]);
    const c14n = canon(actBody());
    const sig = signAct(t, c14n);
    const check = { tag: "WDD1" as const, body_c14n: c14n, created_ms: LM - MIN, last_modified_ms: LM };
    expect(verifyTerminalPasteSig(check, sig, t.cred, r)).toMatchObject({ ok: true, counter: 1 });
    expect(judgeAct(ctx(request(actBody(), [sig]), r)).outcome).toBe("pending_quorum");
    for (const sig of [
      signAct(t, c14n, { namespace: "wardensec-release" }),
      signAct(t, c14n, { flags: 0x01 }),
      signAct(t, c14n, { flags: 0x05 | 0x08 }),
      signAct(t, canon({ ...actBody(), note: "Another note." })),
    ]) {
      expect(judgeAct(ctx(request(actBody(), [sig]), r))).toMatchObject({ why: "signature" });
    }
    const other = terminalKey("k_alice", {}, "ssh:wardensec-other");
    const ro = roster([keeper("k_alice", [other])]);
    expect(judgeAct(ctx(request(actBody(), [signAct(other, c14n)]), ro))).toMatchObject({ why: "signature" });
  });
});

describe("check 8: quorum", () => {
  it("counts two keys of one keeper once", () => {
    const { a, a2, r } = two();
    const body = withClass(actBody(), "critical");
    const out = judgeAct(ctx(signed(body, [a, a2]), r, { confirmations: [confirmOf(a)] }));
    expect(out).toMatchObject({ outcome: "pending_quorum", until_ms: NOT_AFTER });
  });

  it("never passes a critical act without its second rendering, and passes it with a second keeper's confirmation", () => {
    const { a, b, r } = two();
    const body = withClass(actBody(), "critical");
    expect(judgeAct(ctx(signed(body, [a, b]), r))).toMatchObject({ outcome: "pending_quorum" });
    const ok = judgeAct(ctx(signed(body, [a]), r, { confirmations: [confirmOf(b)] }));
    expect(ok).toMatchObject({ outcome: "passed", solo: false, bridge: false });
    if (ok.outcome === "passed") expect([...ok.keepers].sort()).toEqual(["k_alice", "k_bob"]);
  });

  // A critical act waits and is judged again on every sweep. A later signature by the same non-synced key
  // moves the merged mark past the act's own counter; the counter this act counted at first sight (ActContext.counted,
  // persisted with the pending verdict) is accepted again, and nothing else is.
  it("keeps a waiting act's counted signature through a later signature by the same key", () => {
    const hw = passkey("k_alice", { key_class: "device_bound", mark: { last_counter: 5, last_counter_at: LM - H } });
    const b = passkey("k_bob");
    const base = roster([keeper("k_alice", [hw]), keeper("k_bob", [b])]);
    const body = withClass(actBody(), "critical");
    const stored = request(body, [signAct(hw, canon(body), { counter: 10 })]);
    const first = judgeAct(ctx(stored, base));
    if (first.outcome !== "pending_quorum") throw new Error(`expected pending_quorum, got ${first.outcome}`);
    expect(first.signers.map((x) => x.counter)).toEqual([10]);
    // Alice then signs a standard act Y (counter 11) and its mark is persisted after X's LastModified.
    const moved = {
      ...base,
      defend_marks: new Map([[hw.cred.credential_id, { last_counter: 11, last_counter_at: LM + MIN }]]),
    };
    const counted = new Map([[hw.cred.credential_id, 10]]);
    const again = judgeAct(ctx(stored, moved, { confirmations: [confirmOf(b, LM + 2 * MIN)], counted }));
    if (again.outcome !== "passed") throw new Error(`expected passed, got ${again.outcome}`);
    expect(again.solo).toBe(false);
    // The persisted mark never goes back.
    expect(again.signers[0]?.mark).toEqual({ last_counter: 11, last_counter_at: LM + MIN });
    // Without the first-sight record, or with another counter recorded, the same bytes stay refused.
    expect(judgeAct(ctx(stored, moved, { confirmations: [confirmOf(b, LM + 2 * MIN)] }))).toMatchObject({
      why: "signature",
    });
    const other = new Map([[hw.cred.credential_id, 9]]);
    expect(judgeAct(ctx(stored, moved, { counted: other }))).toMatchObject({ why: "signature" });
  });

  it("does not count a confirmation by a stranger, or under a credential of another keeper", () => {
    const { a, b, r } = two();
    const body = withClass(actBody(), "critical");
    const stranger = passkey("k_mallory");
    expect(judgeAct(ctx(signed(body, [a]), r, { confirmations: [confirmOf(stranger)] })).outcome).toBe(
      "pending_quorum",
    );
    const forged = { keeper_id: "k_bob", credential_id: a.cred.credential_id, at_ms: LM };
    expect(judgeAct(ctx(signed(body, [a]), r, { confirmations: [forged] })).outcome).toBe("pending_quorum");
    expect(b).toBeDefined();
  });

  // (item 6): the words exist only after the act is stored, so a confirmation stored before its act cannot be one, and
  // one stored after the act's not_after never counts.
  it("counts a confirmation only between its act's storing and its not_after", () => {
    const { a, b, r } = two();
    const body = withClass(actBody(), "critical");
    const early = judgeAct(ctx(signed(body, [a]), r, { confirmations: [confirmOf(b, LM - S)] }));
    expect(early.outcome).toBe("pending_quorum");
    const late = judgeAct(ctx(signed(body, [a]), r, { confirmations: [confirmOf(b, NOT_AFTER + S)] }));
    expect(late.outcome).toBe("pending_quorum");
    expect(judgeAct(ctx(signed(body, [a]), r, { confirmations: [confirmOf(b, LM)] })).outcome).toBe("passed");
  });

  it("under second_path terminal, refuses a plan that does not ask for the terminal and requires an sshsig", () => {
    const a = passkey("k_alice");
    const t = terminalKey("k_alice");
    const b = passkey("k_bob");
    const r = roster([keeper("k_alice", [a, t]), keeper("k_bob", [b])], { "assurance.second_path": "terminal" });
    const body = withClass(actBody(), "critical");
    expect(judgeAct(ctx(signed(body, [a]), r, { confirmations: [confirmOf(b)] }))).toMatchObject({
      outcome: "refused",
      check: 8,
      why: "terminal_required",
    });
    const tbody = { ...body, plan: { ...(body.plan as Record<string, Json>), terminal_required: true } };
    expect(judgeAct(ctx(signed(tbody, [a]), r, { confirmations: [confirmOf(b)] })).outcome).toBe("pending_quorum");
    expect(judgeAct(ctx(signed(tbody, [t, b]), r)).outcome).toBe("passed");
  });

  it("with one keeper, a critical act passes on the act and its confirmation after the hold, unless canceled", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    const body = withClass(actBody(), "critical");
    const stored = signed(body, [a]);
    expect(judgeAct(ctx(stored, r)).outcome).toBe("pending_quorum");
    const conf = [confirmOf(a, LM + MIN)];
    expect(judgeAct(ctx(stored, r, { confirmations: conf }))).toMatchObject({
      outcome: "held",
      until_ms: LM + 16 * MIN,
    });
    const after = { early: LM + 16 * MIN, late: LM + 16 * MIN };
    expect(judgeAct(ctx(stored, r, { confirmations: conf, now: after }))).toMatchObject({
      outcome: "passed",
      solo: true,
    });
    expect(judgeAct(ctx(stored, r, { confirmations: conf, now: after, cancelled: true }))).toMatchObject({
      outcome: "refused",
      why: "cancelled",
    });
    // The signed hold, and a drill that skips it.
    const short = roster([keeper("k_alice", [a])], { "assurance.critical_hold": 300 });
    expect(judgeAct(ctx(stored, short, { confirmations: conf }))).toMatchObject({ until_ms: LM + 6 * MIN });
    const drill = signed({ ...body, drill: true }, [a]);
    expect(judgeAct(ctx(drill, r, { confirmations: conf })).outcome).toBe("passed");
  });

  it("with two keepers, one keeper signing both the act and the confirmation is not enough", () => {
    const { a, r } = two();
    const body = withClass(actBody(), "critical");
    expect(judgeAct(ctx(signed(body, [a]), r, { confirmations: [confirmOf(a)] })).outcome).toBe("pending_quorum");
  });

  it("counts frozen keys only for renew", () => {
    const a = passkey("k_alice", { state: "frozen" });
    const b = passkey("k_bob");
    const r = roster([keeper("k_alice", [a]), keeper("k_bob", [b])]);
    expect(judgeAct(ctx(signed(actBody(), [a]), r))).toMatchObject({ check: 7, why: "frozen" });
    const renew: Record<string, Json> = { ...actBody(), intent: "renew", act_ref: "7".repeat(64) };
    (renew as Record<string, Json>).plan = { ...(renew.plan as Record<string, Json>), intent: "renew" };
    expect(judgeAct(ctx(signed(renew, [a]), r)).outcome).toBe("passed");
    // A frozen confirmation counts for a critical renewal only.
    const crit = withClass(renew, "critical");
    const live = { cls: "critical" as const, started_ms: LM - H, last_bridge_ms: LM - H };
    expect(judgeAct(ctx(signed(crit, [b]), r, { confirmations: [confirmOf(a)], live_act: live })).outcome).toBe(
      "passed",
    );
    const apply = withClass(actBody(), "critical");
    expect(judgeAct(ctx(signed(apply, [b]), r, { confirmations: [confirmOf(a)] })).outcome).toBe("pending_quorum");
  });

  it("refuses an early revert that is not critical, and a renewal below the live act's class", () => {
    const { a, b, r } = two();
    const revert: Record<string, Json> = { ...actBody(), intent: "revert", act_ref: "7".repeat(64) };
    (revert as Record<string, Json>).plan = { ...(revert.plan as Record<string, Json>), intent: "revert" };
    expect(judgeAct(ctx(signed(revert, [a]), r))).toMatchObject({ check: 8, why: "class_mismatch" });
    const crit = withClass(revert, "critical");
    expect(judgeAct(ctx(signed(crit, [a]), r)).outcome).toBe("pending_quorum");
    expect(judgeAct(ctx(signed(crit, [a]), r, { confirmations: [confirmOf(b)] })).outcome).toBe("passed");
    const renew: Record<string, Json> = { ...actBody(), intent: "renew", act_ref: "7".repeat(64) };
    (renew as Record<string, Json>).plan = { ...(renew.plan as Record<string, Json>), intent: "renew" };
    const live = { cls: "critical" as const, started_ms: LM - H, last_bridge_ms: null };
    expect(judgeAct(ctx(signed(renew, [a]), r, { live_act: live }))).toMatchObject({ why: "class_mismatch" });
    // The body's class and its plan's must agree.
    const split = { ...actBody(), class: "critical" };
    expect(judgeAct(ctx(signed(split, [a]), r, { confirmations: [confirmOf(b)] }))).toMatchObject({
      why: "class_mismatch",
    });
  });

  it("an early revert with one keeper waits 30 minutes", () => {
    const a = passkey("k_alice");
    const r = roster([keeper("k_alice", [a])]);
    const revert = withClass({ ...actBody(), intent: "revert", act_ref: "7".repeat(64) }, "critical");
    (revert as Record<string, Json>).plan = { ...(revert.plan as Record<string, Json>), intent: "revert" };
    expect(judgeAct(ctx(signed(revert, [a]), r, { confirmations: [confirmOf(a, LM)] }))).toMatchObject({
      outcome: "held",
      until_ms: LM + 30 * MIN,
    });
  });
});

describe("the bridge", () => {
  const { a, r } = two();
  const base: QuorumInput = {
    cls: "critical",
    plan_cls: "critical",
    intent: "renew",
    drill: false,
    terminal_required: false,
    box_s: 4 * 3600,
    not_after_ms: NOT_AFTER,
    last_modified_ms: LM,
    signers: [
      {
        keeper_id: "k_alice",
        credential_id: a.cred.credential_id,
        kind: "webauthn",
        counter: 1,
        key_class: "synced",
        mark: a.cred.mark,
      },
    ],
    confirmations: [],
    cancelled: false,
    live_act: { cls: "critical", started_ms: NOW.early - 10 * H, last_bridge_ms: null },
    now: NOW,
  };

  it("lets one keeper renew a critical act once per 24 hours, for at most 4 hours, never past 72 hours", () => {
    expect(judgeQuorum(base, r)).toMatchObject({ outcome: "met", bridge: true });
    const recent = {
      ...base,
      live_act: { cls: "critical" as const, started_ms: NOW.early - 30 * H, last_bridge_ms: NOW.early - 23 * H },
    };
    expect(judgeQuorum(recent, r).outcome).toBe("pending_quorum");
    const day = {
      ...base,
      live_act: { cls: "critical" as const, started_ms: NOW.early - 30 * H, last_bridge_ms: NOW.early - 24 * H },
    };
    expect(judgeQuorum(day, r)).toMatchObject({ bridge: true });
    expect(judgeQuorum({ ...base, box_s: 4 * 3600 + 1 }, r).outcome).toBe("pending_quorum");
    const old = NOW.late + 4 * H - BRIDGE_HORIZON_S * 1000;
    expect(
      judgeQuorum({ ...base, live_act: { cls: "critical", started_ms: old, last_bridge_ms: null } }, r),
    ).toMatchObject({
      bridge: true,
    });
    expect(
      judgeQuorum({ ...base, live_act: { cls: "critical", started_ms: old - 1, last_bridge_ms: null } }, r).outcome,
    ).toBe("pending_quorum");
  });

  it("is never a path to a new act or an early revert", () => {
    expect(judgeQuorum({ ...base, intent: "apply" }, r).outcome).toBe("pending_quorum");
    expect(judgeQuorum({ ...base, intent: "revert" }, r).outcome).toBe("pending_quorum");
    expect(judgeQuorum({ ...base, live_act: null }, r).outcome).toBe("pending_quorum");
  });
});

// This release has no investigation agent, so no open incident suggests any target: every new standard act is a one-off on an
// unsuggested target. It is judged at the `defend_critical` key floor and needs `min(2, K)` keepers with a confirmation
// counting as its keeper's signature; with one keeper the keeper's own confirmation and the 15-minute
// `defend.act.solo_keeper` hold. A renewal or a revert names a live act, never a new target. An act that runs out
// waiting for its second keeper is refused `second_keeper_missing`.
describe("a one-off act whose target no open incident suggests", () => {
  const STD_NOT_AFTER = Date.UTC(2026, 9, 9, 12, 15, 0);
  const one = () => {
    const a = passkey("k_alice");
    return { a, r: roster([keeper("k_alice", [a])]) };
  };

  it("with two keepers, waits for the second keeper and passes on that keeper's confirmation", () => {
    const { a, b, r } = two();
    const stored = signed(actBody(), [a]);
    expect(judgeAct(ctx(stored, r))).toMatchObject({ outcome: "pending_quorum", until_ms: STD_NOT_AFTER });
    const out = judgeAct(ctx(stored, r, { confirmations: [confirmOf(b)] }));
    expect(out).toMatchObject({ outcome: "passed", solo: false });
    if (out.outcome === "passed") expect([...out.keepers].sort()).toEqual(["k_alice", "k_bob"]);
  });

  it("never counts one keeper twice: two keys, or the act and its own confirmation, while a second keeper exists", () => {
    const { a, a2, r } = two();
    expect(judgeAct(ctx(signed(actBody(), [a, a2]), r)).outcome).toBe("pending_quorum");
    expect(judgeAct(ctx(signed(actBody(), [a]), r, { confirmations: [confirmOf(a)] })).outcome).toBe("pending_quorum");
  });

  it("with one keeper, needs the keeper's confirmation and then holds 15 minutes, cancellable", () => {
    const { a, r } = one();
    const stored = signed(actBody(), [a]);
    expect(judgeAct(ctx(stored, r)).outcome).toBe("pending_quorum");
    const conf = [confirmOf(a, LM + MIN)];
    expect(judgeAct(ctx(stored, r, { confirmations: conf }))).toMatchObject({
      outcome: "held",
      until_ms: LM + 16 * MIN,
    });
    // The hold is the standard act's hold row, not the signed critical hold.
    const short = roster(r.keepers, { "assurance.critical_hold": 300 });
    expect(judgeAct(ctx(stored, short, { confirmations: conf }))).toMatchObject({ until_ms: LM + 16 * MIN });
    // The hold outlives a standard act's 15-minute life: a held act that already waited is judged by its hold.
    const after = { early: LM + 16 * MIN, late: LM + 16 * MIN + 2 * S };
    const counted = new Map([[a.cred.credential_id, 1]]);
    expect(judgeAct(ctx(stored, r, { confirmations: conf, now: after, counted }))).toMatchObject({
      outcome: "passed",
      solo: true,
    });
    expect(judgeAct(ctx(stored, r, { confirmations: conf, now: after, counted, cancelled: true }))).toMatchObject({
      outcome: "refused",
      check: 8,
      why: "cancelled",
    });
    const drill = signed({ ...actBody(), drill: true }, [a]);
    expect(judgeAct(ctx(drill, r, { confirmations: conf })).outcome).toBe("passed");
  });

  it("refuses a solo hold judged past not_after more than one sweep window after the hold ended", () => {
    const { a, r } = one();
    const stored = signed(actBody(), [a]);
    const conf = [confirmOf(a, LM + MIN)];
    const counted = new Map([[a.cred.credential_id, 1]]);
    // Within one sweep window of the hold's end: still met.
    const edge = { early: LM + 21 * MIN - S, late: LM + 21 * MIN };
    expect(judgeAct(ctx(stored, r, { confirmations: conf, now: edge, counted })).outcome).toBe("passed");
    // Two days later (the schedule was off): no fresh signature, so it is expired.
    const days = { early: LM + 2 * 24 * 60 * MIN, late: LM + 2 * 24 * 60 * MIN + S };
    expect(judgeAct(ctx(stored, r, { confirmations: conf, now: days, counted }))).toMatchObject({
      outcome: "refused",
      check: 8,
      why: "expired",
    });
    const justPast = { early: LM + 21 * MIN, late: LM + 21 * MIN + S };
    expect(judgeAct(ctx(stored, r, { confirmations: conf, now: justPast, counted }))).toMatchObject({
      outcome: "refused",
      why: "expired",
    });
  });

  it("refuses second_keeper_missing when the act runs out waiting, and expired when it was never seen in time", () => {
    const { a, b, r } = two();
    const stored = signed(actBody(), [a]);
    const late = { early: STD_NOT_AFTER + S, late: STD_NOT_AFTER + 3 * S };
    const counted = new Map([[a.cred.credential_id, 1]]);
    expect(judgeAct(ctx(stored, r, { now: late, counted }))).toMatchObject({
      outcome: "refused",
      check: 8,
      why: "second_keeper_missing",
    });
    // A confirmation that lands after the act's life does not rescue it.
    const tooLate = [confirmOf(b, STD_NOT_AFTER + S)];
    expect(judgeAct(ctx(stored, r, { now: late, counted, confirmations: tooLate }))).toMatchObject({
      why: "second_keeper_missing",
    });
    // Met in time, judged late with two keepers: no hold to honour, so it is expired.
    expect(judgeAct(ctx(stored, r, { now: late, counted, confirmations: [confirmOf(b)] }))).toMatchObject({
      check: 8,
      why: "expired",
    });
    // First sight after not_after: the freshness check refuses it.
    expect(judgeAct(ctx(stored, r, { now: late }))).toMatchObject({ check: 4, why: "expired" });
    // A critical act that runs out short is expired, not a missing second keeper.
    const crit = signed(withClass(actBody(), "critical"), [a]);
    const critLate = { early: NOT_AFTER + S, late: NOT_AFTER + 3 * S };
    expect(judgeAct(ctx(crit, r, { now: critLate, counted }))).toMatchObject({ check: 8, why: "expired" });
  });

  it("is judged at the defend_critical key floor", () => {
    const a = passkey("k_alice");
    const b = passkey("k_bob", { key_class: "device_bound" });
    const r = roster([keeper("k_alice", [a]), keeper("k_bob", [b])], {
      "assurance.key_floor.defend_critical": "device_bound",
    });
    expect(judgeAct(ctx(signed(actBody(), [a]), r))).toMatchObject({ check: 7, why: "not_keeper" });
    // Below the floor, a confirmation does not count either; the census is at the floor, so k_bob alone is K = 1.
    const stored = signed(actBody(), [b]);
    expect(judgeAct(ctx(stored, r, { confirmations: [confirmOf(a)] })).outcome).toBe("pending_quorum");
    expect(judgeAct(ctx(stored, r, { confirmations: [confirmOf(b)] })).outcome).toBe("held");
  });

  it("leaves a standard renewal to one keeper: it names a live act, not a new target", () => {
    const { a, r } = two();
    const renew: Record<string, Json> = { ...actBody(), intent: "renew", act_ref: "7".repeat(64) };
    (renew as Record<string, Json>).plan = { ...(renew.plan as Record<string, Json>), intent: "renew" };
    const live = { cls: "standard" as const, started_ms: LM - H, last_bridge_ms: null };
    expect(judgeAct(ctx(signed(renew, [a]), r, { live_act: live }))).toMatchObject({
      outcome: "passed",
    });
  });

  it("judgeQuorum: a matching suggestion keeps one keeper for a standard act", () => {
    const { a, r } = two();
    const base: QuorumInput = {
      cls: "standard",
      plan_cls: "standard",
      intent: "apply",
      drill: false,
      terminal_required: false,
      box_s: 900,
      not_after_ms: STD_NOT_AFTER,
      last_modified_ms: LM,
      signers: [
        {
          keeper_id: a.keeper,
          credential_id: a.cred.credential_id,
          kind: "webauthn",
          key_class: "synced",
          counter: 1,
          mark: { last_counter: 1, last_counter_at: LM },
        },
      ],
      confirmations: [],
      cancelled: false,
      live_act: null,
      now: NOW,
    };
    expect(judgeQuorum(base, r).outcome).toBe("pending_quorum");
    // A renewal names a live act, not a new target: no solo-keeper hold.
    expect(judgeQuorum({ ...base, intent: "renew" }, r).outcome).not.toBe("pending_quorum");
  });

  it("says who must sign, for the review page", () => {
    expect(signingNeed({ cls: "standard", intent: "apply" }, 2)).toEqual({
      keepers: 2,
      confirmation: true,
      hold_s: 0,
      why: "solo_keeper",
    });
    expect(signingNeed({ cls: "standard", intent: "apply" }, 1)).toEqual({
      keepers: 1,
      confirmation: true,
      hold_s: 15 * 60,
      why: "solo_keeper",
    });
    expect(signingNeed({ cls: "critical", intent: "apply" }, 3)).toMatchObject({
      keepers: 2,
      confirmation: true,
      why: "critical",
    });
  });
});

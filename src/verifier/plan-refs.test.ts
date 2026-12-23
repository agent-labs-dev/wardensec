import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { body } from "../testing/defend-authority.js";
import { DEFAULT_LIMITS } from "./judge/limits.js";
import type { Roster } from "./judge/quorum.js";
import type { DefendEntry, LedgerState } from "./ledger.js";
import type { DefendTarget } from "./parse.js";
import type { ResponsePlan } from "./plan/records.js";
import {
  answerApply,
  answerRef,
  REF_ANSWER_LIFE_S,
  type RefAsk,
  refAnswerStale,
  refBinding,
  type SeenItem,
} from "./plan-refs.js";

type Obj = Record<string, Json>;
const T0 = Date.parse("2026-11-06T00:00:00Z");
const HASH = "a".repeat(64);
const ID = "01JC0000000000000000000001";
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

const roster = (terminal = false): Roster =>
  ({
    keepers: [],
    read: (k: string) => (k === "assurance.second_path" && terminal ? "terminal" : null),
  }) as unknown as Roster;

/** One accepted act (critical or standard) whose box ends at `end`, live or not. */
function ledger(cls: "standard" | "critical", live: boolean, end = T0 + 3_600_000) {
  const b = body(T0, { cls });
  const items = (b.plan as Obj).items as Obj[];
  const accepted = {
    seq: 0,
    kind: "accepted",
    act_hash: HASH,
    at: iso(T0),
    expires_at: iso(end),
    request: { body: b },
  };
  const active = new Map(
    live
      ? items.map((it, n) => [
          `${HASH.slice(0, 12)}.${n}`,
          {
            act12: HASH.slice(0, 12),
            item: n,
            action: String(it.action),
            target_sha256: "0".repeat(64),
            class: cls,
            expires_at: iso(end),
          },
        ])
      : [],
  );
  const state = { tip: null, active, paused: null, decided: new Set([HASH]) } as unknown as LedgerState;
  return { b, items, led: { state, entries: [accepted as unknown as DefendEntry], plan: () => undefined } };
}

const ask = (intent: RefAsk["intent"], items: readonly Json[], act_ref: string | null = HASH): RefAsk => ({
  kind: "ref",
  id: ID,
  intent,
  act_ref,
  request_sha256: "b".repeat(64),
  items: items.map((x) => ({
    action: (x as Obj).action ?? null,
    target: (x as Obj).target ?? null,
    time_box_s: (x as Obj).time_box_s ?? null,
  })),
});
const ctx = (now = T0 + 60_000, terminal = false) => ({
  now_ms: now,
  build: "c".repeat(64),
  roster: roster(terminal),
  limits: DEFAULT_LIMITS,
});

describe("the verifier's answer to an undo or renew request", () => {
  it("answers an undo of a live act as critical, with the act's own bound items and the approver's statement", () => {
    const { led, items } = ledger("standard", true);
    const a = answerRef(ask("revert", items), led, ctx());
    expect(a.ok).toBe(true);
    if (!a.ok) return;
    expect(a.plan).toMatchObject({
      intent: "revert",
      class: "critical",
      evidence_check: "keeper_statement",
      plan_id: ID,
    });
    expect(canon(a.plan.items as Json)).toBe(canon(items));
    expect(a.ref).toMatchObject({ act_ref: HASH, intent: "revert", steps: [] });
  });

  it("keeps a renewal at the live act's class: a statement never raises it, and a critical act stays critical", () => {
    const std = ledger("standard", true);
    const r1 = answerRef(ask("renew", std.items), std.led, ctx());
    expect(r1.ok && r1.plan.class).toBe("standard");
    const crit = ledger("critical", true);
    const r2 = answerRef(ask("renew", crit.items), crit.led, ctx(T0 + 60_000, true));
    expect(r2.ok && [r2.plan.class, r2.plan.terminal_required]).toEqual(["critical", true]);
  });

  it("refuses what is not the act's, what names nothing, an apply, and an act no longer live", () => {
    const { led, items } = ledger("standard", true);
    const other = { ...(items[0] as Obj), time_box_s: 61 };
    expect(answerRef(ask("renew", [other]), led, ctx())).toEqual({ ok: false, why: "plan_mismatch" });
    expect(answerRef(ask("renew", items, "f".repeat(64)), led, ctx())).toEqual({ ok: false, why: "bad_ref" });
    expect(answerRef(ask("apply", items, null), led, ctx())).toEqual({ ok: false, why: "not_allowed" });
    // Ended at its box end, or before it (undone): two different answers.
    const ended = ledger("standard", false, T0 + 30_000);
    expect(answerRef(ask("renew", ended.items), ended.led, ctx())).toEqual({ ok: false, why: "act_ended" });
    const undone = ledger("standard", false);
    expect(answerRef(ask("revert", undone.items), undone.led, ctx())).toEqual({ ok: false, why: "act_reverted" });
  });

  it("refuses a renewal that would hold the act past the renewal lifetime", () => {
    const { led, items } = ledger("standard", true);
    const late = T0 + DEFAULT_LIMITS.renewal_lifetime_s * 1000;
    expect(answerRef(ask("renew", items), led, ctx(late))).toEqual({ ok: false, why: "renewal_cap" });
    // An undo is never capped.
    expect(answerRef(ask("revert", items), led, ctx(late)).ok).toBe(true);
  });
});

describe("a signed undo or renew is bound to the answer", () => {
  const { led, items } = ledger("standard", true);
  const a = answerRef(ask("revert", items), led, ctx());
  if (!a.ok) throw new Error("no answer");
  const signed = { intent: "revert", act_ref: HASH, plan: a.plan, created: iso(T0 + 120_000) } as Obj;
  const stored = { plan: canon(a.plan), ref: canon(a.ref) };

  it("passes the answer byte for byte, for its own ref and intent", () => {
    expect(refBinding(signed, stored, null)).toBeNull();
  });

  it("refuses a plan the verifier did not write, or wrote for another ref or intent", () => {
    expect(refBinding(signed, { ...stored, plan: null }, null)).toBe("plan_unknown");
    expect(refBinding({ ...signed, plan: { ...a.plan, class: "standard" } }, stored, null)).toBe("plan_unknown");
    expect(refBinding({ ...signed, act_ref: "f".repeat(64) }, stored, null)).toBe("plan_unknown");
    expect(refBinding({ ...signed, intent: "renew" }, stored, null)).toBe("plan_unknown");
  });

  it("refuses an answer signed more than its life after it was written", () => {
    const late = iso(T0 + 60_000 + REF_ANSWER_LIFE_S * 1000 + 1000);
    expect(refBinding({ ...signed, created: late }, stored, null)).toBe("plan_unknown");
    expect(refBinding({ ...signed, created: undefined } as unknown as Obj, stored, null)).toBe("plan_unknown");
    expect(refAnswerStale(iso(T0), T0 + REF_ANSWER_LIFE_S * 1000)).toBe(false);
    expect(refAnswerStale(iso(T0), T0 + REF_ANSWER_LIFE_S * 1000 + 1000)).toBe(true);
  });

  it("refuses a plan act that would cover a step that went live after the answer", () => {
    const ref = canon({ ...a.ref, steps: [0, 1] } as Json);
    expect(refBinding(signed, { ...stored, ref }, [0, 1])).toBeNull();
    expect(refBinding(signed, { ...stored, ref }, [0, 1, 2])).toBe("bad_ref");
  });
});

const PLAN = "d".repeat(64);
const P12 = PLAN.slice(0, 12);

/** A signed plan of two steps (boxes 600 s and 1800 s); `live` lists the steps in effect, each box ending at `end`. */
function planLedger(live: readonly number[], end: number) {
  const item = ((body(T0).plan as Obj).items as Obj[])[0] as Obj;
  const step = (n: number, box: number) => ({
    n,
    act: item.action,
    target: item.target,
    time_box_s: box,
    binding: item.binding ?? {},
    effective: item.effective ?? {},
  });
  const plan = { steps: [step(1, 600), step(2, 1800)] } as unknown as ResponsePlan;
  const row = (n: number) => [
    `${P12}.${n}`,
    {
      act12: P12,
      item: n,
      action: String(item.action),
      target_sha256: "0".repeat(64),
      class: "standard",
      expires_at: iso(end),
    },
  ];
  const state = { tip: null, active: new Map(live.map(row) as never), paused: null, decided: new Set([PLAN]) };
  const entries = [
    // The signing window, far ahead: never a box end.
    { seq: 0, kind: "plan_accepted", act_hash: PLAN, at: iso(T0), expires_at: iso(T0 + 10 * 3_600_000) },
    { seq: 1, kind: "plan_cursor", act_hash: PLAN, at: iso(T0), expires_at: iso(end) },
  ] as unknown as DefendEntry[];
  return { item, led: { state: state as unknown as LedgerState, entries, plan: () => plan } };
}

const planAsk = (intent: RefAsk["intent"], item: Obj, box: number) =>
  ask(intent, [{ action: item.action ?? null, target: item.target ?? null, time_box_s: box }], PLAN);

describe("the verifier's answer for a plan", () => {
  it("answers with the live step of the longest box and records every live step", () => {
    const { item, led } = planLedger([1, 2], T0 + 3_600_000);
    const a = answerRef(planAsk("renew", item, 1800), led, ctx());
    expect(a.ok).toBe(true);
    if (!a.ok) return;
    expect(a.plan).toMatchObject({ intent: "renew", class: "standard" });
    expect((a.plan.items as Obj[]).map((i) => i.time_box_s)).toEqual([1800]);
    expect(a.ref).toMatchObject({ act_ref: PLAN, steps: [1, 2] });
    expect(answerRef(planAsk("renew", item, 600), led, ctx())).toEqual({ ok: false, why: "plan_mismatch" });
  });

  it("tells a plan that ran to its box end from one undone, whatever its signing window", () => {
    const ended = planLedger([], T0 + 30_000);
    expect(answerRef(planAsk("renew", ended.item, 1800), ended.led, ctx())).toEqual({ ok: false, why: "act_ended" });
    const undone = planLedger([], T0 + 3_600_000);
    expect(answerRef(planAsk("renew", undone.item, 1800), undone.led, ctx())).toEqual({
      ok: false,
      why: "act_reverted",
    });
  });

  it("refuses a plan renewal past the renewal lifetime, never a plan undo", () => {
    const { item, led } = planLedger([1, 2], T0 + 3_600_000);
    const late = T0 + DEFAULT_LIMITS.renewal_lifetime_s * 1000;
    expect(answerRef(planAsk("renew", item, 1800), led, ctx(late))).toEqual({ ok: false, why: "renewal_cap" });
    expect(answerRef(planAsk("revert", item, 1800), led, ctx(late)).ok).toBe(true);
  });
});

// a finding page's one action. The verifier answered every one `not_allowed` and said nothing else; it now builds
// it with the plan builder over the target it pinned live, and a refusal names its code and the request's field.
describe("the verifier's answer to a one-action request", () => {
  const ROLE_ARN = "arn:aws:iam::444455556666:role/wd-c2-defend-target";
  const asked = { cloud: "aws", account: "444455556666", region: "global", type: "iam.role", arn: ROLE_ARN };
  const pinned = { ...asked, unique_id: "AROAEXAMPLETARGET0001" } as unknown as DefendTarget;
  const seen = (): SeenItem[] => [
    {
      ok: true,
      target: pinned,
      observed: {
        identity: "AROAEXAMPLETARGET0001",
        prior: { attached: [], boundary: null },
        blast: {},
        caveats: [],
        partial: true,
      },
    },
  ];
  const evidence = { kind: "finding", rule_id: "V-003", subjects: [ROLE_ARN] };
  const one = (item: Obj, s: SeenItem[] = seen()) => {
    const a: RefAsk = { ...ask("apply", [item], null), evidence };
    return answerApply(a, s, ledger("standard", false).led, {
      ...ctx(),
      signed: { crown_jewel_accounts: [], raise_class: [] },
      protected_ids: new Set<string>(),
    });
  };
  const quarantine = { action: "aws.iam.role.quarantine", target: asked, time_box_s: 3600 };

  it("plans the quarantine of a role a non-deployer created: pinned, bound, and read back by the plan reader", () => {
    const a = one(quarantine);
    expect(a.ok, JSON.stringify(a)).toBe(true);
    if (!a.ok) return;
    expect(a.plan).toMatchObject({ intent: "apply", plan_id: ID, evidence_check: "finding_named", class: "critical" });
    const item = (a.plan.items as Obj[])[0] as Obj;
    expect(item.target).toMatchObject({ arn: ROLE_ARN, unique_id: "AROAEXAMPLETARGET0001" });
    expect((item.binding as Obj).target_identity).toBe("AROAEXAMPLETARGET0001");
    expect(((item.binding as Obj).forward as Obj[]).map((s) => s.op)).toContain("attach_role_policy");
    expect(a.ref).toMatchObject({ intent: "apply", act_ref: null, plan_id: ID });
    // The undo and renew answerer still never answers a new act.
    expect(answerRef(ask("apply", [quarantine], null), ledger("standard", false).led, ctx())).toEqual({
      ok: false,
      why: "not_allowed",
    });
  });

  it("names the field: a target of another kind, and a time box outside one minute to the action's longest", () => {
    expect(one({ ...quarantine, target: { ...asked, type: "iam.user" } })).toEqual({
      ok: false,
      why: "not_allowed",
      field: "target",
    });
    expect(one({ ...quarantine, time_box_s: 59 })).toEqual({ ok: false, why: "not_allowed", field: "time_box_s" });
    expect(one({ ...quarantine, time_box_s: 25 * 3600 })).toEqual({
      ok: false,
      why: "not_allowed",
      field: "time_box_s",
    });
    expect(one({ ...quarantine, action: "aws.iam.role.nothing" })).toEqual({
      ok: false,
      why: "not_allowed",
      field: "action",
    });
  });

  it("refuses a target that is gone or protected, and an act it does not observe, each by its own code", () => {
    expect(one(quarantine, [{ ok: false, why: "gone" }])).toEqual({
      ok: false,
      why: "target_identity_changed",
      field: "target",
    });
    expect(one(quarantine, [{ ok: false, why: "unobservable" }])).toEqual({
      ok: false,
      why: "not_allowed",
      field: "action",
    });
    const a: RefAsk = { ...ask("apply", [quarantine], null), evidence };
    const guarded = answerApply(a, seen(), ledger("standard", false).led, {
      ...ctx(),
      signed: { crown_jewel_accounts: [], raise_class: [] },
      protected_ids: new Set(["AROAEXAMPLETARGET0001"]),
    });
    expect(guarded).toEqual({ ok: false, why: "protected_target", field: "target" });
  });

  it("binds the act signed from it: the answer byte for byte, with no ref, at the answer's class", () => {
    const a = one(quarantine);
    if (!a.ok) throw new Error("no answer");
    const signed = { intent: "apply", plan: a.plan, class: a.plan.class, created: iso(T0 + 120_000) } as Obj;
    const stored = { plan: canon(a.plan), ref: canon(a.ref) };
    expect(refBinding(signed, stored, null)).toBeNull();
    const items = (a.plan.items as Obj[]).map((i) => ({ ...i, target: { ...(i.target as Obj), unique_id: "AROAX" } }));
    expect(refBinding({ ...signed, plan: { ...a.plan, items } }, stored, null)).toBe("plan_unknown");
    expect(refBinding({ ...signed, plan: { ...a.plan, class: "standard" } }, stored, null)).toBe("plan_unknown");
    expect(refBinding({ ...signed, act_ref: HASH }, stored, null)).toBe("plan_unknown");
    expect(refBinding(signed, { ...stored, ref: canon({ ...a.ref, class: "standard" }) }, null)).toBe("plan_unknown");
    expect(refBinding(signed, { ...stored, ref: null }, null)).toBe("plan_unknown");
  });
});

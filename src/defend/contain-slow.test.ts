import { describe, expect, it } from "vitest";
import type { AccountId } from "../model/index.js";
import { type DefendEntry, type EntryDraft, sealEntry } from "../verifier/ledger.js";
import { CONTAIN_NOW_LIMIT_MS, containSlow, inFlightPlans } from "./contain-slow.js";

// (WIRING-AUDIT-2): CONTAIN_SLOW over the signed plans whose now tranche the verifier took and has not brought to rest,
// read from the undo ledger as the verifier sealed it.

const HUB = "111111111111" as AccountId;
const PLAN = "a".repeat(64);
const TAKEN = Date.parse("2026-10-19T12:00:00Z");
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
const FORWARD = [
  {
    i: 0,
    op: "attach_role_policy",
    account: "444455556666",
    region: "global",
    resource_arn: "arn:aws:iam::444455556666:role/app",
    params: {},
  },
];

function ledger(drafts: readonly (EntryDraft & { readonly at?: number })[]): DefendEntry[] {
  const out: DefendEntry[] = [];
  for (const { at, ...d } of drafts) {
    out.push(
      sealEntry(d, out.at(-1) ?? null, {
        verifier_build: "b".repeat(64),
        at: iso(at ?? TAKEN),
        authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 1, seq: 0 },
      }),
    );
  }
  return out;
}

const accepted = (o: { drill?: boolean } = {}): EntryDraft => ({
  kind: "plan_accepted",
  act_hash: PLAN,
  drill: o.drill ?? false,
  expires_at: iso(TAKEN + 15 * 60_000),
  plan: {
    plan_id: "01JABCDEFGHJKMNPQRSTVWXYZ0",
    case_id: "c".repeat(64),
    tranche: "now",
    steps: [1, 2],
    apply_at: iso(TAKEN),
  },
});
const cursor = (n: number): EntryDraft => ({
  kind: "plan_cursor",
  act_hash: PLAN,
  expires_at: iso(TAKEN + 3_600_000),
  cursor: {
    tranche: "now",
    n,
    act: "aws.iam.role.quarantine",
    target_sha256: "f".repeat(64),
    class: "standard",
    forward: FORWARD,
  },
});
const outcome = (n: number, o: string, extra: Record<string, unknown> = {}): EntryDraft => ({
  kind: "plan_step_outcome",
  act_hash: PLAN,
  step: { n, outcome: o, ...extra },
});

describe("CONTAIN_SLOW from the undo ledger", () => {
  it("raises a plan whose now tranche is not at rest five minutes after it was taken, naming the step still running", () => {
    const entries = ledger([accepted(), cursor(1), outcome(1, "applied", { throttle_ms: 4000 }), cursor(2)]);
    const plans = inFlightPlans(entries);
    expect(plans).toEqual([
      {
        plan12: PLAN.slice(0, 12),
        signed_ms: TAKEN,
        now_in_effect_ms: null,
        drill: false,
        step: { n: 2, why: "running" },
        throttle_ms: 4000,
      },
    ]);
    expect(containSlow(plans, TAKEN + CONTAIN_NOW_LIMIT_MS, HUB)).toEqual([]);
    const s = containSlow(plans, TAKEN + CONTAIN_NOW_LIMIT_MS + 60_000, HUB);
    expect(s).toEqual([
      {
        code: "CONTAIN_SLOW",
        account: HUB,
        subject: `plan.${PLAN.slice(0, 12)}`,
        facts: { waited_s: 360, step: 2, why: "running", throttle_s: 4 },
      },
    ]);
  });

  it("says a step waits on a live-item cap, and raises nothing once the tranche is at rest, nor for a drill", () => {
    const capped = ledger([
      accepted(),
      cursor(1),
      outcome(1, "applied"),
      outcome(2, "held_cap", { why: "live_items" }),
    ]);
    expect(inFlightPlans(capped)[0]?.step).toEqual({ n: 2, why: "waiting_cap" });
    const done = ledger([
      accepted(),
      cursor(1),
      outcome(1, "applied"),
      outcome(2, "expired"),
      { kind: "plan_done", act_hash: PLAN, done: { tranche: "now", state: "partial", contained: 1, steps: 2 } },
    ]);
    expect(inFlightPlans(done)).toEqual([]);
    const drill = inFlightPlans(ledger([accepted({ drill: true })]));
    expect(containSlow(drill, TAKEN + 3_600_000, HUB)).toEqual([]);
  });
});

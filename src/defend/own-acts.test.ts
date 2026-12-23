import { describe, expect, it } from "vitest";
import { defendLedger } from "../cli/__fixtures__/defend-ledger.js";
import type { EventRecord } from "../model/index.js";
import { roleKey } from "../normalise/lineage.js";
import { keyed } from "../rules/__fixtures__/deployment.js";
import { event } from "../rules/__fixtures__/estate.js";
import { signedSessionOf } from "../rules/shared/defend-acts.js";
import { keyedDefendSessions } from "../run/defend-own.js";
import { PLAN_ACCOUNT, signedPlan } from "./__fixtures__/signed-plan.js";
import { signedActSessions } from "./own-acts.js";

// What the undo ledger proves about the act role's sessions: only a signed act's write-ahead record names one, and a
// key the ledger records for two acts proves neither.

type Obj = Record<string, unknown>;
const ACCOUNT = "444455556666";
const ACT_ROLE = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Act`;

async function signedAndUndone() {
  const w = await defendLedger();
  await w.revert();
  return w.entries() as unknown as Obj[];
}

describe("the act role's sessions of signed acts", () => {
  it("names each key the ledger recorded for the signed act and its undo, with that session's life", async () => {
    const sessions = signedActSessions((await signedAndUndone()) as never);
    expect(sessions.map((s) => s.access_key_id)).toEqual([
      "ASIA0000000000000001",
      "ASIA0000000000000002",
      "ASIA0000000000000003",
      "ASIA0000000000000004",
    ]);
    expect(new Set(sessions.map((s) => s.source))).toEqual(new Set(["manual"]));
    // STS gave the session fifteen minutes; the run allows a minute of clock difference either side.
    const first = sessions[0];
    expect(new Date(first?.to_ms ?? 0).toISOString()).toBe("2026-10-09T12:16:00.000Z");
    expect(new Date(first?.from_ms ?? 0).toISOString()).toBe("2026-10-09T12:01:00.000Z");
  });

  it("names none without the act's signed beginning", async () => {
    const entries = (await signedAndUndone()).filter((e) => e.kind !== "accepted");
    expect(signedActSessions(entries as never)).toEqual([]);
  });

  it("names none for a drill", async () => {
    const w = await defendLedger({ drill: true });
    const entries = w.entries() as unknown as Obj[];
    // A drill records no call; one written under its hash would still prove nothing.
    const intent = (await signedAndUndone()).find((e) => e.kind === "intent") as Obj;
    expect(signedActSessions([...entries, { ...intent, act_hash: w.act_hash }] as never)).toEqual([]);
  });

  it("names no session for a key the ledger records under two acts", async () => {
    const entries = await signedAndUndone();
    const intent = entries.find((e) => e.kind === "intent") as Obj;
    const other = { ...intent, act_hash: "f".repeat(64) };
    const accepted = { ...(entries.find((e) => e.kind === "accepted") as Obj), act_hash: "f".repeat(64) };
    // The first act's own record of the key again, after the second's: still no proof.
    const keys = signedActSessions([...entries, accepted, other, intent] as never).map((s) => s.access_key_id);
    expect(keys).not.toContain("ASIA0000000000000001");
    expect(keys).toContain("ASIA0000000000000002");
  });

  it("holds a call to the session's account", async () => {
    const sessions = keyedDefendSessions(signedActSessions((await signedAndUndone()) as never), keyed);
    const tag = (account: string): EventRecord => {
      const e = event({
        time: "2026-10-09T12:02:01Z",
        account,
        name: "TagRole",
        session_issuer_h: keyed(ACT_ROLE),
        access_key_h: keyed("ASIA0000000000000001"),
        type: "AssumedRole",
      });
      e.lineage = { role_h: keyed(roleKey(ACCOUNT, "ci-deployer")) };
      return e;
    };
    expect(signedSessionOf(tag(ACCOUNT), sessions)?.act12).toBe(sessions[0]?.act12);
    expect(signedSessionOf(tag("210987654321"), sessions)).toBeUndefined();
  });

  it("holds a call on a resource that is not a principal to the resource the record names", () => {
    // A bucket's public access block, as a signed act's session recorded it, and the call as CloudTrail lists it.
    const bucket = "arn:aws:s3:::payments-exports";
    const [session] = keyedDefendSessions(
      [
        {
          act12: "a".repeat(12),
          mode: "act",
          source: "manual",
          role_arn: ACT_ROLE,
          access_key_id: "ASIA0000000000000201",
          account: ACCOUNT,
          apis: ["s3:PutBucketPublicAccessBlock"],
          resources: [bucket],
          from_ms: Date.parse("2026-10-09T12:01:00Z"),
          to_ms: Date.parse("2026-10-09T12:16:00Z"),
        },
      ],
      keyed,
    );
    const block = (arn: string): EventRecord =>
      event({
        time: "2026-10-09T12:02:00Z",
        account: ACCOUNT,
        source: "s3.amazonaws.com",
        name: "PutBucketPublicAccessBlock",
        session_issuer_h: keyed(ACT_ROLE),
        access_key_h: keyed("ASIA0000000000000201"),
        type: "AssumedRole",
        resource_h: keyed(arn),
      });
    expect(signedSessionOf(block(bucket), session === undefined ? [] : [session])?.act12).toBe("a".repeat(12));
    expect(signedSessionOf(block("arn:aws:s3:::payroll"), session === undefined ? [] : [session])).toBeUndefined();
  });

  it("names nothing for an act this run's recompute disproved, though the verifier recorded it accepted", async () => {
    const entries = await signedAndUndone();
    const act12 = String(entries.find((e) => e.kind === "accepted")?.act_hash).slice(0, 12);
    expect(signedActSessions(entries as never, { disproven: new Set([act12]) })).toEqual([]);
    expect(signedActSessions(entries as never, { disproven: new Set(["0".repeat(12)]) })).toHaveLength(4);
  });
});

describe("the act role's sessions of a signed response plan", () => {
  const PLAN_ROLE = `arn:aws:iam::${PLAN_ACCOUNT}:role/r1`;

  it("names each key the plan's steps and their box-end undo were made with, under the plan's hash", async () => {
    const w = await signedPlan();
    const sessions = signedActSessions(w.entries() as never);
    expect(sessions.map((s) => [s.mode, s.source, s.access_key_id, s.apis.join(" "), s.resources.join(" ")])).toEqual([
      ["act", "plan", "ASIA0000000000000001", "iam:AttachRolePolicy", PLAN_ROLE],
      ["act", "plan", "ASIA0000000000000002", "iam:TagRole", PLAN_ROLE],
      ["revert", "plan", "ASIA0000000000000003", "iam:UntagRole", PLAN_ROLE],
      ["revert", "plan", "ASIA0000000000000004", "iam:DetachRolePolicy", PLAN_ROLE],
    ]);
    expect(new Set(sessions.map((s) => s.act12))).toEqual(new Set([w.plan_hash.slice(0, 12)]));
  });

  it("names none without the plan's accepted signatures, or for a drill", async () => {
    const entries = (await signedPlan()).entries() as unknown as Obj[];
    expect(signedActSessions(entries.filter((e) => e.kind !== "plan_accepted") as never)).toEqual([]);
    const drill = entries.map((e) => (e.kind === "plan_accepted" ? { ...e, drill: true } : e));
    expect(signedActSessions(drill as never)).toEqual([]);
    const unstated = entries.map((e) => (e.kind === "plan_accepted" ? { ...e, drill: undefined } : e));
    expect(signedActSessions(unstated as never)).toEqual([]);
  });

  it("names a follow item's session only once a firing of the plan's follow clause derived that item", async () => {
    const w = await signedPlan();
    const entries = w.entries() as unknown as Obj[];
    const first = entries.find((e) => e.kind === "intent") as Obj;
    const bob = `arn:aws:iam::${PLAN_ACCOUNT}:user/bob`;
    const call = first.call as Obj;
    const follow = {
      ...first,
      at: "2026-10-21T12:05:00Z",
      call: {
        ...call,
        item: 101,
        op: "attach_user_policy",
        resource_arn: bob,
        session: { ...(call.session as Obj), access_key_id: "ASIA0000000000000101", expires: "2026-10-21T12:20:00Z" },
      },
    };
    const fired = (n: number) => ({
      kind: "follow_fired",
      act_hash: w.plan_hash,
      at: "2026-10-21T12:04:59Z",
      follow: { outcome: "followed", n: 1, first_k: n, items: [{ action: "aws.iam.user.quarantine" }] },
    });
    const keys = (xs: Obj[]) => signedActSessions(xs as never).map((s) => s.access_key_id);
    expect(keys([...entries, fired(1), follow])).toContain("ASIA0000000000000101");
    // No firing, a firing that derived another item, or the firing written after the call: not the plan's own.
    expect(keys([...entries, follow])).not.toContain("ASIA0000000000000101");
    expect(keys([...entries, fired(2), follow])).not.toContain("ASIA0000000000000101");
    expect(keys([...entries, follow, fired(1)])).not.toContain("ASIA0000000000000101");
  });
});

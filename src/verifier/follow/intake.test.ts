import { describe, expect, it } from "vitest";
import { type AuthenticEvent, authenticEvent } from "../intake/authentic.js";
import { envelope } from "../intake/testing.js";
import type { Follow } from "../plan/records.js";
import {
  admitEvents,
  CONFIRM_LOOKUP_AFTER_MS,
  CONFIRM_NOT_FOUND_AFTER_MS,
  confirmFirings,
  type FollowConfirmPorts,
  type FollowFiring,
  newFollowState,
  withTargets,
} from "./intake.js";

// acceptance: firings are admitted once per event within the clause's count, held while the clause is paused,
// provisional until the verifier's own index or LookupEvents confirms them, and a contradiction reverts that firing's
// items and pauses the clause.

const A = "111122223333";
const PLAN = "ab".repeat(32);
const MALLORY = `arn:aws:iam::${A}:user/mallory`;
const KEY = "AKIAAAAAAAAAAAAAAAA1";
const T0 = Date.parse("2026-10-22T10:00:00Z");
const id = (n: number): string => `0a1b2c3d-4e5f-4a6b-8c7d-${n.toString(16).padStart(12, "0")}`;

const CLAUSE: Follow = {
  until: "2026-10-22T16:00:00Z",
  max_targets: 3,
  sources: { access_key_ids: [], principal_arns: [MALLORY], issuer_role_arns: [] },
  acts: ["aws.iam.user.quarantine", "aws.iam.access_key.deactivate", "aws.iam.role.fence"],
};
const VIEW = { plan_hash: PLAN, from_ms: T0 - 3_600_000, estate_accounts: new Set([A]), fenced: [] };

function event(n: number, over: Record<string, unknown> = {}, at = T0 + n * 1000): AuthenticEvent {
  const r = authenticEvent(
    JSON.stringify(
      envelope(
        {},
        {
          eventID: id(n),
          eventName: "CreateUser",
          eventTime: new Date(at).toISOString().replace(/\.\d{3}Z$/, "Z"),
          userIdentity: { type: "IAMUser", arn: MALLORY, accountId: A, accessKeyId: KEY },
          ...over,
        },
      ),
    ),
    { accounts: new Set([A]) },
  );
  if (!r.ok) throw new Error(r.reason);
  return r.event;
}

function ports(over: Partial<{ index: string; lookup: unknown }> = {}): FollowConfirmPorts & { asked: string[] } {
  const asked: string[] = [];
  return {
    asked,
    index: (f) => {
      asked.push(`index ${f.event_id}`);
      return Promise.resolve((over.index ?? "absent") as "held");
    },
    lookup: (f) => {
      asked.push(`lookup ${f.event_id}`);
      return Promise.resolve((over.lookup ?? "unread") as "unread");
    },
  };
}

describe("admitting firings", () => {
  it("admits a matching event once, numbering follow items from 1, provisional", () => {
    const s0 = newFollowState(CLAUSE, VIEW);
    const r = admitEvents(s0, [
      event(1),
      event(1),
      event(2, { userIdentity: { type: "IAMUser", arn: `arn:aws:iam::${A}:user/alice`, accountId: A } }),
    ]);
    expect(r.decisions).toEqual([{ outcome: "followed", ref: `${A}:${id(1)}`, n: 1 }]);
    expect(r.state.firings.map((f) => [f.n, f.status, f.items])).toEqual([[1, "provisional", []]]);
    // Redelivered later: still once.
    expect(admitEvents(r.state, [event(1)]).decisions).toEqual([]);
  });

  it("stops at max_targets with follow_cap, paging once, and admits nothing past it", () => {
    let s = newFollowState(CLAUSE, VIEW);
    const r = admitEvents(s, [event(1), event(2), event(3), event(4), event(5)]);
    s = r.state;
    expect(r.decisions.map((d) => d.outcome)).toEqual(["followed", "followed", "followed", "follow_cap", "follow_cap"]);
    expect(r.decisions.filter((d) => d.outcome === "follow_cap").map((d) => d.page)).toEqual([true, false]);
    expect(s.firings).toHaveLength(3);
    expect(s.capped).toBe(true);
  });

  it("counts follow items, not firings, against max_targets: a launch of two instances takes two", () => {
    const s0 = admitEvents(newFollowState(CLAUSE, VIEW), [event(1)]).state;
    const two = { ...s0, firings: s0.firings.map((f) => ({ ...f, items: ["a.f1", "a.f2"] })) };
    expect(admitEvents(two, [event(2), event(3)]).decisions.map((d) => d.outcome)).toEqual(["followed", "follow_cap"]);
  });

  it("holds every firing while the clause is paused, and acts on none", () => {
    const s = { ...newFollowState(CLAUSE, VIEW), paused: true };
    const r = admitEvents(s, [event(1)]);
    expect(r.decisions).toEqual([{ outcome: "follow_held", ref: `${A}:${id(1)}` }]);
    expect(r.state.firings).toEqual([]);
    expect(admitEvents(r.state, [event(1)]).decisions).toEqual([]);
  });

  it("closes sources over follow targets: a key the swarm minted is a source of the next firing", () => {
    const minted = "AKIAAAAAAAAAAAAAAAA9";
    const byMinted = event(7, {
      userIdentity: { type: "IAMUser", arn: `arn:aws:iam::${A}:user/new1`, accountId: A, accessKeyId: minted },
    });
    let s = newFollowState(CLAUSE, VIEW);
    expect(admitEvents(s, [byMinted]).decisions).toEqual([]);
    s = withTargets(s, { access_key_ids: [minted], principal_arns: [`arn:aws:iam::${A}:user/new1`] });
    expect(admitEvents(s, [byMinted]).decisions.map((d) => d.outcome)).toEqual(["followed"]);
    expect(s.scope.created_users.has(`arn:aws:iam::${A}:user/new1`)).toBe(true);
  });

  it("re-fences on a session into a fenced role, which the plan named", () => {
    const role = `arn:aws:iam::${A}:role/ci`;
    const s = newFollowState(CLAUSE, { ...VIEW, fenced: [role] });
    const e = event(8, {
      eventName: "AssumeRole",
      userIdentity: { type: "AWSService", invokedBy: "ec2.amazonaws.com" },
      responseElements: {
        assumedRoleUser: { arn: `arn:aws:sts::${A}:assumed-role/ci/i-0abc`, assumedRoleId: "AROAX:i" },
      },
    });
    const r = admitEvents(s, [e]);
    expect(r.decisions.map((d) => d.outcome)).toEqual(["followed"]);
    expect(r.state.firings[0]?.kind).toBe("session_into_fenced");
  });
});

describe("confirming a provisional firing", () => {
  const admitted = (n = 1) => admitEvents(newFollowState(CLAUSE, VIEW), [event(n)]).state;
  const at = (n: number) => T0 + n * 1000;

  it("confirms by the verifier's own index, with the same hash", async () => {
    const r = await confirmFirings(admitted(), ports({ index: "held" }), at(1) + 30_000);
    expect(r.state.firings[0]?.status).toBe("confirmed");
    expect(r.decisions).toEqual([]);
  });

  it("contradicts a firing the index holds with another hash: reverts its items and pauses the clause", async () => {
    // The items the plan assigned the firing are the ones reverted.
    const s = admitted();
    const derived = { ...s, firings: s.firings.map((f) => ({ ...f, items: [`${PLAN.slice(0, 12)}.f1`] })) };
    const r = await confirmFirings(derived, ports({ index: "different" }), at(1) + 30_000);
    expect(r.state.firings[0]?.status).toBe("contradicted");
    expect(r.state.paused).toBe(true);
    expect(r.decisions).toEqual([
      {
        outcome: "follow_contradicted",
        ref: `${A}:${id(1)}`,
        n: 1,
        items: [`${PLAN.slice(0, 12)}.f1`],
        why: "index_differs",
      },
    ]);
    // Paused: the next matching event is held.
    expect(admitEvents(r.state, [event(2)]).decisions.map((d) => d.outcome)).toEqual(["follow_held"]);
  });

  it("asks LookupEvents only once the index has had time, and confirms on the same record", async () => {
    const p = ports({
      lookup: {
        event_name: "CreateUser",
        event_time: new Date(at(1)).toISOString().replace(/\.\d{3}Z$/, "Z"),
        identity: { access_key_id: KEY, arn: MALLORY, issuer_arn: null },
      },
    });
    const early = await confirmFirings(admitted(), p, at(1) + CONFIRM_LOOKUP_AFTER_MS - 1);
    expect(p.asked).toEqual([`index ${id(1)}`]);
    expect(early.state.firings[0]?.status).toBe("provisional");
    const later = await confirmFirings(admitted(), p, at(1) + CONFIRM_LOOKUP_AFTER_MS);
    expect(later.state.firings[0]?.status).toBe("confirmed");
  });

  it("contradicts on a LookupEvents record that names another caller, name or time", async () => {
    for (const lookup of [
      {
        event_name: "CreateRole",
        event_time: new Date(at(1)).toISOString().replace(/\.\d{3}Z$/, "Z"),
        identity: { access_key_id: KEY, arn: MALLORY, issuer_arn: null },
      },
      {
        event_name: "CreateUser",
        event_time: new Date(at(1)).toISOString().replace(/\.\d{3}Z$/, "Z"),
        identity: { access_key_id: null, arn: `arn:aws:iam::${A}:user/alice`, issuer_arn: null },
      },
      {
        event_name: "CreateUser",
        event_time: "2026-10-22T09:00:00Z",
        identity: { access_key_id: KEY, arn: MALLORY, issuer_arn: null },
      },
    ]) {
      const r = await confirmFirings(admitted(), ports({ lookup }), at(1) + CONFIRM_LOOKUP_AFTER_MS);
      expect(r.decisions[0], JSON.stringify(lookup)).toMatchObject({
        outcome: "follow_contradicted",
        why: "lookup_differs",
      });
    }
  });

  it("contradicts an event CloudTrail never recorded once its delivery bound has passed, and waits before it", async () => {
    const before = await confirmFirings(
      admitted(),
      ports({ lookup: "not_found" }),
      at(1) + CONFIRM_NOT_FOUND_AFTER_MS - 1,
    );
    expect(before.state.firings[0]?.status).toBe("provisional");
    const after = await confirmFirings(admitted(), ports({ lookup: "not_found" }), at(1) + CONFIRM_NOT_FOUND_AFTER_MS);
    expect(after.decisions[0]).toMatchObject({ outcome: "follow_contradicted", why: "not_recorded" });
  });

  it("stays provisional while neither can be read: an unread answer is never a contradiction", async () => {
    const r = await confirmFirings(admitted(), ports({ index: "unread", lookup: "unread" }), at(1) + 3_600_000);
    expect(r.state.firings[0]?.status).toBe("provisional");
    expect(r.state.paused).toBe(false);
    const thrown: FollowConfirmPorts = {
      index: () => Promise.reject(new Error("x")),
      lookup: () => Promise.reject(new Error("y")),
    };
    const t = await confirmFirings(admitted(), thrown, at(1) + 3_600_000);
    expect(t.state.firings[0]?.status).toBe("provisional");
  });

  it("leaves a confirmed or contradicted firing alone", async () => {
    const s = admitted();
    const done = { ...s, firings: s.firings.map((f): FollowFiring => ({ ...f, status: "confirmed" })) };
    const p = ports({ index: "different" });
    const r = await confirmFirings(done, p, at(1) + 30_000);
    expect(p.asked).toEqual([]);
    expect(r.state).toBe(done);
  });
});

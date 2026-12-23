import { describe, expect, it } from "vitest";
import { type AuthenticEvent, authenticEvent } from "../intake/authentic.js";
import { envelope } from "../intake/testing.js";
import { DEFAULT_LIMITS } from "../judge/limits.js";
import { liveTargetHash } from "../ledger.js";
import type { DefendTarget } from "../parse.js";
import type { Follow } from "../plan/records.js";
import { actOnFiring, eventSlotKey, type FollowActPorts } from "./act.js";
import { admitEvents, type FollowState, newFollowState } from "./intake.js";

// acceptance: one firing becomes follow items `plan12.f<k>` once per event, within the clause's count and the live
// caps, each classed from live facts (critical held and mailed, never taken).

const A = "111122223333";
const PLAN = "cd".repeat(32);
const MALLORY = `arn:aws:iam::${A}:user/mallory`;
const FENCED = `arn:aws:iam::${A}:role/ci`;
const T0 = Date.parse("2026-10-22T10:00:00Z");
const NOW = T0 + 60_000;
const id = (n: number): string => `0a1b2c3d-4e5f-4a6b-8c7d-${n.toString(16).padStart(12, "0")}`;

const CLAUSE: Follow = {
  until: "2026-10-22T16:00:00Z",
  max_targets: 3,
  sources: { access_key_ids: [], principal_arns: [MALLORY], issuer_role_arns: [] },
  acts: [
    "aws.iam.user.quarantine",
    "aws.iam.role.quarantine",
    "aws.iam.access_key.deactivate",
    "aws.ec2.instance.isolate",
    "aws.iam.role.fence",
  ],
};
const VIEW = { plan_hash: PLAN, from_ms: T0 - 3_600_000, estate_accounts: new Set([A]), fenced: [FENCED] };

function ev(n: number, eventName: string, responseElements: unknown, identity?: unknown): AuthenticEvent {
  const r = authenticEvent(
    JSON.stringify(
      envelope(
        {},
        {
          eventID: id(n),
          eventName,
          eventTime: new Date(T0 + n * 1000).toISOString().replace(/\.\d{3}Z$/, "Z"),
          userIdentity: identity ?? {
            type: "IAMUser",
            arn: MALLORY,
            accountId: A,
            accessKeyId: "AKIAAAAAAAAAAAAAAAA1",
          },
          responseElements,
        },
      ),
    ),
    { accounts: new Set([A]) },
  );
  if (!r.ok) throw new Error(r.reason);
  return r.event;
}
const user = (n: number, name: string) =>
  ev(n, "CreateUser", { user: { arn: `arn:aws:iam::${A}:user/${name}`, userId: `AIDAAAAAAAAAAAAAAAA${n}` } });
const instances = (n: number, ids: string[]) =>
  ev(n, "RunInstances", { instancesSet: { items: ids.map((instanceId) => ({ instanceId })) } });

function ports(over: Partial<FollowActPorts> = {}): FollowActPorts & { slots: Set<string> } {
  const slots = new Set<string>();
  return {
    slots,
    claimEvent: (key) => {
      if (slots.has(key)) return Promise.resolve("taken");
      slots.add(key);
      return Promise.resolve("claimed");
    },
    resolveKeyOwner: (account, userName) =>
      Promise.resolve({ arn: `arn:aws:iam::${account}:user/${userName}`, unique_id: "AIDAAAAAAAAAAAAAAAAZZ" }),
    resolvePrincipal: (arn) =>
      Promise.resolve({
        cloud: "aws",
        account: A,
        region: "global",
        type: arn.includes(":role/") ? "iam.role" : "iam.user",
        arn,
        unique_id: arn.includes(":role/") ? "AROAAAAAAAAAAAAAAAAAA" : "AIDAAAAAAAAAAAAAAAAAB",
      } as DefendTarget),
    liveFacts: () => Promise.resolve({ consumers: 0, asg_member: false, crown_jewel: false }),
    live: () => [],
    contained: () => true,
    heldByPlan: () => false,
    limits: DEFAULT_LIMITS,
    ...over,
  };
}

function admitted(...events: AuthenticEvent[]): FollowState {
  return admitEvents(newFollowState(CLAUSE, VIEW), events).state;
}

describe("acting on a firing", () => {
  it("takes a created user as follow item plan12.f1, standard, and closes the sources over it", async () => {
    const e = user(1, "new1");
    const r = await actOnFiring(admitted(e), e, ports(), NOW);
    expect(r.result).toMatchObject({ outcome: "followed", page: false });
    expect(r.result.items).toEqual([
      expect.objectContaining({
        item: `${PLAN.slice(0, 12)}.f1`,
        k: 1,
        act: "aws.iam.user.quarantine",
        class: "standard",
      }),
    ]);
    expect(r.state.firings[0]?.items).toEqual([`${PLAN.slice(0, 12)}.f1`]);
    expect(r.state.scope.sources.principal_arns.has(`arn:aws:iam::${A}:user/new1`)).toBe(true);
  });

  it("acts once per event: the event's slot is claimed first, and a second run takes nothing", async () => {
    const e = user(1, "new1");
    const p = ports();
    await actOnFiring(admitted(e), e, p, NOW);
    expect([...p.slots]).toEqual([eventSlotKey(id(1))]);
    expect(eventSlotKey(id(1))).toBe(`defend/slots/event/${id(1)}.json`);
    const again = await actOnFiring(admitted(e), e, p, NOW);
    expect(again.result).toEqual({
      outcome: "skipped",
      why: "slot_taken",
      items: [],
      held: [],
      tasks: [],
      page: false,
    });
    const failing = ports({ claimEvent: () => Promise.resolve("failed") });
    expect((await actOnFiring(admitted(e), e, failing, NOW)).result.why).toBe("slot_failed");
  });

  it("holds and mails a target live facts make critical, and never takes it", async () => {
    const e = instances(1, ["i-0123456789abcdef0", "i-0fedcba9876543210"]);
    const p = ports({
      liveFacts: (t) =>
        Promise.resolve(
          String(t.arn).endsWith("ef0")
            ? { consumers: 0, asg_member: true, crown_jewel: false }
            : { consumers: 0, asg_member: false, crown_jewel: false },
        ),
    });
    const r = await actOnFiring(admitted(e), e, p, NOW);
    expect(r.result.items.map((i) => i.target.instance_id)).toEqual(["i-0fedcba9876543210"]);
    expect(r.result.held.map((i) => [i.target?.instance_id, i.class])).toEqual([["i-0123456789abcdef0", "critical"]]);
    // Unread facts are critical too.
    const unread = await actOnFiring(admitted(e), e, ports({ liveFacts: () => Promise.resolve(null) }), NOW);
    expect(unread.result).toMatchObject({ outcome: "follow_held", items: [] });
    expect(unread.result.held).toHaveLength(2);
  });

  it("counts items against max_targets and stops at the count with follow_cap", async () => {
    const e1 = instances(1, ["i-00000000000000001", "i-00000000000000002"]);
    const e2 = instances(2, ["i-00000000000000003", "i-00000000000000004"]);
    let s = admitted(e1, e2);
    const p = ports();
    const r1 = await actOnFiring(s, e1, p, NOW);
    s = r1.state;
    const r2 = await actOnFiring(s, e2, p, NOW);
    expect(r2.result.items.map((i) => i.item)).toEqual([`${PLAN.slice(0, 12)}.f3`]);
    expect(r2.result).toMatchObject({ outcome: "follow_cap", page: true });
  });

  it("counts a live ledger hash against a follow target while a distinct target still fits", async () => {
    const e = user(1, "new1");
    const first = await actOnFiring(admitted(e), e, ports(), NOW);
    const t = first.result.items[0]?.target;
    if (!t) throw new Error("expected a follow target");
    const live = () => [{ account: A, targets: [liveTargetHash(t)] }];
    const repeat = await actOnFiring(admitted(e), e, ports({ live }), NOW);
    expect(repeat.result).toMatchObject({ outcome: "follow_cap", items: [], page: true });
    const other = user(2, "new2");
    expect((await actOnFiring(admitted(other), other, ports({ live }), NOW)).result.outcome).toBe("followed");
  });

  it("stops at the live caps the same way", async () => {
    const e = user(1, "new1");
    const full = Array.from({ length: DEFAULT_LIMITS.live_items }, (_, i) => ({ account: A, targets: [`t${i}`] }));
    const r = await actOnFiring(admitted(e), e, ports({ live: () => full }), NOW);
    expect(r.result).toMatchObject({ outcome: "follow_cap", items: [], page: true });
  });

  it("resolves a minted key's owner from the user name AWS returned, and deactivates the key", async () => {
    const e = ev(1, "CreateAccessKey", { accessKey: { accessKeyId: "AKIAAAAAAAAAAAAAAAA9", userName: "new1" } });
    const r = await actOnFiring(admitted(e), e, ports(), NOW);
    expect(r.result.items[0]).toMatchObject({
      act: "aws.iam.access_key.deactivate",
      target: { type: "iam.access_key", key_id: "AKIAAAAAAAAAAAAAAAA9", arn: `arn:aws:iam::${A}:user/new1` },
    });
    expect(r.state.scope.sources.access_key_ids.has("AKIAAAAAAAAAAAAAAAA9")).toBe(true); // An owner that cannot be read: the key is held and mailed by its id, never taken.
    const unread = await actOnFiring(admitted(e), e, ports({ resolveKeyOwner: () => Promise.resolve("unread") }), NOW);
    expect(unread.result).toMatchObject({ outcome: "follow_held", items: [] });
    expect(unread.result.held).toEqual([
      expect.objectContaining({
        target: null,
        key: { account: A, key_id: "AKIAAAAAAAAAAAAAAAA9", user_name: "new1" },
        why: "unread",
      }),
    ]);
  });

  it("for a trigger with no act row, contains the creating source when it is not contained yet, and opens the task", async () => {
    const e = ev(1, "CreateOpenIDConnectProvider", {
      openIDConnectProviderArn: `arn:aws:iam::${A}:oidc-provider/x.example.com`,
    });
    const already = await actOnFiring(admitted(e), e, ports(), NOW);
    expect(already.result.items).toEqual([]);
    expect(already.result.tasks.map((t) => t.code)).toEqual(["delete_attacker_created"]);
    expect(already.result.tasks[0]?.words).toContain(`arn:aws:iam::${A}:oidc-provider/x.example.com`);
    const loose = await actOnFiring(admitted(e), e, ports({ contained: () => false }), NOW);
    expect(loose.result.items).toEqual([
      expect.objectContaining({
        act: "aws.iam.user.quarantine",
        reason: "source",
        target: expect.objectContaining({ arn: MALLORY }),
      }),
    ]);
  });

  // The creating source and a re-fence went straight to take, with no class from live facts, so a
  // principal the plan held for a keeper (a crown-jewel account, consumers named) was contained unsigned.
  it("holds a creating source whose live facts are critical, or cannot be read, and never takes it", async () => {
    const e = ev(1, "CreateOpenIDConnectProvider", {
      openIDConnectProviderArn: `arn:aws:iam::${A}:oidc-provider/x.example.com`,
    });
    for (const facts of [
      { consumers: 1, asg_member: false, crown_jewel: false },
      { consumers: 0, asg_member: false, crown_jewel: true },
    ]) {
      const r = await actOnFiring(
        admitted(e),
        e,
        ports({ contained: () => false, liveFacts: () => Promise.resolve(facts) }),
        NOW,
      );
      expect(r.result).toMatchObject({ outcome: "follow_held", items: [] });
      expect(r.result.held).toEqual([
        expect.objectContaining({
          act: "aws.iam.user.quarantine",
          reason: "source",
          class: "critical",
          why: "live_facts",
          target: expect.objectContaining({ arn: MALLORY }),
        }),
      ]);
    }
    const unread = await actOnFiring(
      admitted(e),
      e,
      ports({ contained: () => false, liveFacts: () => Promise.resolve(null) }),
      NOW,
    );
    expect(unread.result).toMatchObject({ outcome: "follow_held", items: [] });
    expect(unread.result.held).toEqual([expect.objectContaining({ reason: "source", why: "unread" })]);
    // A principal that cannot be read is held by its ARN, never dropped.
    const gone = await actOnFiring(
      admitted(e),
      e,
      ports({ contained: () => false, resolvePrincipal: () => Promise.resolve("unread") }),
      NOW,
    );
    expect(gone.result).toMatchObject({ outcome: "follow_held", items: [] });
    expect(gone.result.held).toEqual([
      expect.objectContaining({ target: null, principal: MALLORY, reason: "source", why: "unread" }),
    ]);
  });

  it("never takes a source held for a keeper", async () => {
    const e = ev(1, "CreateOpenIDConnectProvider", {
      openIDConnectProviderArn: `arn:aws:iam::${A}:oidc-provider/x.example.com`,
    });
    const r = await actOnFiring(
      admitted(e),
      e,
      ports({ contained: () => false, heldByPlan: (id) => id.includes("AIDAAAAAAAAAAAAAAAAAB") }),
      NOW,
    );
    expect(r.result).toMatchObject({ outcome: "follow_held", items: [] });
    expect(r.result.held).toEqual([expect.objectContaining({ reason: "source", class: "critical", why: "plan_held" })]);
  });

  it("new sessions on a role under the fixed cutoff need no second attachment", async () => {
    const e = ev(
      1,
      "AssumeRole",
      { assumedRoleUser: { arn: `arn:aws:sts::${A}:assumed-role/ci/i-0abc`, assumedRoleId: "AROAX:i" } },
      {
        type: "AWSService",
        invokedBy: "ec2.amazonaws.com",
      },
    );
    const r = await actOnFiring(admitted(e), e, ports(), NOW);
    expect(r.result.items).toEqual([]);
    expect(r.result.held).toEqual([]);
  });

  it("acts only with the acts the keeper signed into the clause", async () => {
    const e = instances(1, ["i-00000000000000001"]);
    const s = admitEvents(newFollowState({ ...CLAUSE, acts: ["aws.iam.user.quarantine"] }, VIEW), [e]).state;
    const r = await actOnFiring(s, e, ports(), NOW);
    expect(r.result.items).toEqual([]);
    expect(r.result.tasks.map((t) => [t.code, t.resource.id])).toEqual([
      ["delete_attacker_created", `arn:aws:ec2:us-east-1:${A}:instance/i-00000000000000001`],
    ]);
  });

  it("acts on nothing for a firing that is not admitted, or a contradicted one", async () => {
    const e = user(1, "new1");
    const s = newFollowState(CLAUSE, VIEW);
    expect((await actOnFiring(s, e, ports(), NOW)).result.why).toBe("not_admitted");
    const c = admitted(e);
    const contradicted = { ...c, firings: c.firings.map((f) => ({ ...f, status: "contradicted" as const })) };
    expect((await actOnFiring(contradicted, e, ports(), NOW)).result.why).toBe("not_admitted");
  });
});

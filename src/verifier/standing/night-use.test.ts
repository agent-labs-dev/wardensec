import { describe, expect, it } from "vitest";
import { UseIndex } from "../../lane/use-index.js";
import {
  ACCT,
  at,
  createAccessKey,
  event,
  type Raw,
  role,
  user,
  uuid,
} from "../../rules/clauses/__fixtures__/trail.js";
import { writeIndex } from "../intake/event-index.js";
import { MemoryLane, MemoryStore } from "../intake/testing.js";
import { delivered, envelope, indexOf, MemorySlots, NOW, nightCtx, order, SCOPE, T0 } from "./__fixtures__/night.js";
import { type IamLastUse, liveUseOf, readIamLastUse, readLiveUse, withIamLastUse } from "./night-use.js";
import { evaluateNightWatch } from "./night-watch.js";

/** Alice at the console without MFA: a person (an access-key call by an IAM user is a program, src/rules/clauses/creator.ts). */
const alice = (): Raw => ({
  ...user("alice", "ASIAEXAMPLE0000000A1"),
  sessionContext: { attributes: { mfaAuthenticated: "false" } },
});

// Each offspring must be unused at the firing, checked live from the lane's events (no successful call by the new key,
// no AssumeRole of the new role by anyone but its creator since it was made), never from the hourly inventory; and a
// lane record counts only when the verifier's own index vouches for it.

const NEW_KEY = "AKIAEXAMPLE000000077"; // what createAccessKey's response mints
const ALICE = `arn:aws:iam::${ACCT}:user/alice`;

const mint = createAccessKey(alice(), "bob", { eventTime: at(0), eventID: uuid() });
/** bob's new key, used once, 20 seconds after it was made. */
const useOnce = event({
  userIdentity: user("bob", NEW_KEY),
  eventName: "ListUsers",
  eventTime: at(20),
  eventID: uuid(),
});
const quiet = event({ userIdentity: user("carol", "AKIAEXAMPLE000000055"), eventTime: at(10), eventID: uuid() });

function judge(lane: readonly Raw[], indexed: readonly Raw[] = lane) {
  const live = liveUseOf(lane.map(envelope), indexOf(indexed.map(envelope)), SCOPE, T0, ALICE);
  return evaluateNightWatch(delivered(mint), [], nightCtx(order(), { used: live.used }), new MemorySlots());
}

const keyHold = (d: Awaited<ReturnType<typeof judge>>) =>
  d.outcome === "ignore" ? d.why : [...d.fire.map(() => "fire"), ...d.held.map((h) => h.hold)][0];

/** IAM reporting no last use for any key or role. */
const NEVER_USED: IamLastUse = { accessKey: async () => "never", role: async () => "never" };

describe("a key used once is never frozen", () => {
  it("freezes the new key when the lane shows nothing used it", async () => {
    const d = await judge([mint, quiet]);
    expect(d.outcome).toBe("fire");
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(d.fire.map((t) => t.target)).toEqual([expect.objectContaining({ kind: "access_key", key_id: NEW_KEY })]);
  });

  it("holds it once one successful call used it", async () => {
    const d = await judge([mint, quiet, useOnce]);
    expect(keyHold(d)).toBe("target_used");
    if (d.outcome === "ignore") throw new Error(d.why);
    expect(d.fire).toEqual([]);
  });

  it("a failed call is not a use; a call before the key was made is not either", async () => {
    const denied = { ...useOnce, eventID: uuid(), errorCode: "AccessDenied" };
    expect(keyHold(await judge([mint, denied]))).toBe("fire");
    const earlier = { ...useOnce, eventID: uuid(), eventTime: at(-30) };
    const live = liveUseOf(
      [mint, earlier].map(envelope),
      indexOf([mint, earlier].map(envelope)),
      SCOPE,
      T0 - 60_000,
      ALICE,
    );
    expect(live.used({ kind: "access_key", account: ACCT, key_id: NEW_KEY, user_name: "bob" }, T0)).toBe(false);
  });

  it("keeps the original hashes on retry and still counts a later witnessed use", () => {
    const required = indexOf([envelope(mint)]);
    const later = [mint, useOnce].map(envelope);
    const key = { kind: "access_key" as const, account: ACCT, key_id: NEW_KEY, user_name: "bob" };
    expect(liveUseOf(later, indexOf(later), SCOPE, T0, ALICE, required).used(key, T0)).toBe(true);
    const changed = [envelope({ ...mint, requestID: uuid() })];
    for (const lane of [changed, []]) {
      const live = liveUseOf(lane, indexOf(lane), SCOPE, T0, ALICE, required);
      expect(live.complete).toBe(false);
      expect(live.used(key, T0)).toBeNull();
    }
  });

  it("a lane that drops the use, or rewrites it, makes night watch hold, never freeze", async () => {
    // The index holds the use; the lane does not: the read is incomplete and nothing can be said.
    expect(keyHold(await judge([mint, quiet], [mint, quiet, useOnce]))).toBe("use_unknown");
    // The lane's copy of the use names another key: its bytes are not the index's, so it is not counted, and the
    // indexed use is missing from what was proved.
    const rewritten = { ...useOnce, userIdentity: user("bob", "AKIAEXAMPLE000000099") };
    const live = liveUseOf(
      [mint, quiet, rewritten].map(envelope),
      indexOf([mint, quiet, useOnce].map(envelope)),
      SCOPE,
      T0,
      ALICE,
    );
    expect(live.complete).toBe(false);
    expect(live.used({ kind: "access_key", account: ACCT, key_id: NEW_KEY, user_name: "bob" }, T0)).toBeNull();
  });

  it("a lane record the index never saw cannot make a used key look unused, nor an unused one used", async () => {
    // An invented use, unindexed: ignored, so the key still reads unused from what was proved.
    expect(keyHold(await judge([mint, quiet, useOnce], [mint, quiet]))).toBe("fire");
  });
});

describe("a new role is used when anyone but its creator assumes it", () => {
  const ROLE = `arn:aws:iam::${ACCT}:role/new-role`;
  const target = { kind: "role" as const, account: ACCT, arn: ROLE, unique_id: "AROAEXAMPLE0000000077" };
  const assume = (by: Raw, key: string, s: number) =>
    event({
      userIdentity: by,
      eventSource: "sts.amazonaws.com",
      eventName: "AssumeRole",
      eventTime: at(s),
      eventID: uuid(),
      requestParameters: { roleArn: ROLE, roleSessionName: "s" },
      responseElements: { credentials: { accessKeyId: key } },
    });
  const sessionCall = (key: string, s: number) => {
    const r = role("new-role");
    return event({
      userIdentity: { ...r, accessKeyId: key },
      eventName: "ListRoles",
      eventTime: at(s),
      eventID: uuid(),
    });
  };

  it("the creator assuming it, and its own session's calls, are not a use", () => {
    const records = [assume(alice(), "ASIAEXAMPLE000000101", 5), sessionCall("ASIAEXAMPLE000000101", 8)];
    const live = liveUseOf(records.map(envelope), indexOf(records.map(envelope)), SCOPE, T0, ALICE);
    expect(live.used(target, T0)).toBe(false);
  });

  it("someone else assuming it, or a session the lane shows no assume for, is", () => {
    const other = [assume(user("mallory"), "ASIAEXAMPLE000000102", 5)];
    expect(liveUseOf(other.map(envelope), indexOf(other.map(envelope)), SCOPE, T0, ALICE).used(target, T0)).toBe(true);
    const orphan = [sessionCall("ASIAEXAMPLE000000103", 8)];
    expect(liveUseOf(orphan.map(envelope), indexOf(orphan.map(envelope)), SCOPE, T0, ALICE).used(target, T0)).toBe(
      true,
    );
  });

  it("a user is used by any call it makes, a login profile by a successful console sign-in", () => {
    const u = new UseIndex();
    u.add(event({ userIdentity: user("newbie", "AKIAEXAMPLE000000201"), eventTime: at(3) }));
    expect(u.used({ kind: "user", arn: `arn:aws:iam::${ACCT}:user/newbie` }, T0, ALICE)).toBe(true);
    const signIn = (result: string) =>
      event({
        userIdentity: { type: "IAMUser", arn: `arn:aws:iam::${ACCT}:user/pw`, accountId: ACCT },
        eventSource: "signin.amazonaws.com",
        eventName: "ConsoleLogin",
        eventTime: at(4),
        responseElements: { ConsoleLogin: result },
      });
    const failed = new UseIndex();
    failed.add(signIn("Failure"));
    expect(failed.used({ kind: "login_profile", account: ACCT, user_name: "pw" }, T0, ALICE)).toBe(false);
    u.add(signIn("Success"));
    expect(u.used({ kind: "login_profile", account: ACCT, user_name: "pw" }, T0, ALICE)).toBe(true);
  });
});

describe("the live read, from the intake's index and the lane's objects", () => {
  it("reads both stores and answers per target; a store it cannot read says nothing", async () => {
    const store = new MemoryStore();
    const lane = new MemoryLane();
    const bodies = [mint, quiet, useOnce].map(envelope);
    expect(await writeIndex(store, T0 + 30_000, [...indexOf(bodies).values()])).not.toBeNull();
    lane.putEvents(T0 + 40_000, bodies);
    const key = { kind: "access_key" as const, account: ACCT, key_id: NEW_KEY, user_name: "bob" };
    const live = await readLiveUse({ store, lane, scope: SCOPE, iam: NEVER_USED }, T0, NOW, ALICE, [key]);
    expect(live.complete).toBe(true);
    expect(live.used(key, T0)).toBe(true);
    // A use asked about from before the read began cannot be answered.
    expect(live.used(key, T0 - 1)).toBeNull();
    lane.failGet = true;
    expect(
      (await readLiveUse({ store, lane, scope: SCOPE, iam: NEVER_USED }, T0, NOW, ALICE, [key])).used(key, T0),
    ).toBeNull();
    lane.failGet = false;
    store.failList = true;
    expect(
      (await readLiveUse({ store, lane, scope: SCOPE, iam: NEVER_USED }, T0, NOW, ALICE, [key])).used(key, T0),
    ).toBeNull();
  });
});

describe("IAM's own last use covers the calls the lane does not carry", () => {
  const key = { kind: "access_key" as const, account: ACCT, key_id: NEW_KEY, user_name: "bob" };
  const newRole = { kind: "role" as const, account: ACCT, arn: `arn:aws:iam::${ACCT}:role/fresh`, unique_id: "AROAX" };
  // bob's new key pulls an image: an ECR call the intake does not forward, so neither the lane nor the index has it.
  const pull = event({
    userIdentity: user("bob", NEW_KEY),
    eventSource: "ecr.amazonaws.com",
    eventName: "BatchGetImage",
    eventTime: at(20),
    eventID: uuid(),
  });

  async function judgeWith(iam: IamLastUse) {
    const lane = [mint, quiet];
    const live = liveUseOf(lane.map(envelope), indexOf(lane.map(envelope)), SCOPE, T0, ALICE);
    expect(live.used(key, T0)).toBe(false);
    const used = withIamLastUse(live, await readIamLastUse(iam, [key, newRole])).used;
    return evaluateNightWatch(delivered(mint), [], nightCtx(order(), { used }), new MemorySlots());
  }

  it("holds a key the lane shows unused when IAM records it used (a use through an API the lane does not forward)", async () => {
    expect(pull.eventName).toBe("BatchGetImage");
    const d = await judgeWith({ accessKey: async () => T0 + 20_000, role: async () => "never" });
    expect(keyHold(d)).toBe("target_used");
  });

  it("holds when IAM cannot be read, and freezes only when IAM and the lane both say unused", async () => {
    const down = await judgeWith({
      accessKey: () => Promise.reject(new Error("throttled")),
      role: async () => "never",
    });
    expect(keyHold(down)).toBe("use_unknown");
    expect((await judgeWith(NEVER_USED)).outcome).toBe("fire");
  });

  it("answers a role from RoleLastUsed and leaves users and login profiles to the lane", async () => {
    const live = { complete: true, used: () => false as const };
    const last = await readIamLastUse({ accessKey: async () => "never", role: async () => T0 + 5_000 }, [newRole]);
    const u = withIamLastUse(live, last);
    expect(u.used(newRole, T0)).toBe(true);
    expect(u.used({ kind: "user", account: ACCT, arn: ALICE, unique_id: "AIDAX" }, T0)).toBe(false);
    // A key IAM was never asked about is unknown.
    expect(u.used(key, T0)).toBeNull();
  });
});

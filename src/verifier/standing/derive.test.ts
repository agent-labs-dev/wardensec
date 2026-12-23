import { describe, expect, it } from "vitest";
import { createAccessKey, event, INSTANCE, instanceCall, role, user } from "../../rules/clauses/__fixtures__/trail.js";
import { TITLES as V003_TITLES } from "../../rules/core/V-003.js";
import { TITLES as V004_TITLES } from "../../rules/core/V-004.js";
import { TITLES as V017A_TITLES } from "../../rules/core/V-017a.js";
import { DEFEND_ACTIONS } from "../actions/table.js";
import {
  BINDERS,
  bindingAllowed,
  DEACTIVATE,
  derive,
  loginProfileOf,
  REWITNESS_BINDERS,
  ROLE_QUARANTINE,
  ruleKey,
  USER_QUARANTINE,
} from "./derive.js";

// Binders name a target only from fields AWS wrote about who called or ids AWS generated, each REWITNESS row allows a
// closed set of binder → action pairs.

const ACCT = "111122223333";
const KEY_USER = "AIDAEXAMPLE000000ALICE";

function aliceIdentity() {
  return { ...user("alice"), principalId: KEY_USER };
}

function createUser(over: Record<string, unknown> = {}) {
  return event({
    eventName: "CreateUser",
    readOnly: false,
    requestParameters: { userName: "planted-name" },
    responseElements: {
      user: { userName: "eve", userId: "AIDAEXAMPLE00000000EVE", arn: `arn:aws:iam::${ACCT}:user/eve`, path: "/" },
    },
    ...over,
  });
}

describe("binders", () => {
  it("caller.access_key names the caller's long-term key, same account only", () => {
    expect(derive("caller.access_key", event({ userIdentity: aliceIdentity() }))).toEqual({
      ok: true,
      action: DEACTIVATE,
      target: {
        kind: "access_key",
        account: ACCT,
        key_id: "AKIAEXAMPLE000000001",
        user_name: "alice",
        owner: { arn: `arn:aws:iam::${ACCT}:user/alice`, unique_id: KEY_USER },
      },
    });
    // The owner's unique id is what the workload hold keys on; without it the key is not named.
    const { principalId: _, ...anonymous } = aliceIdentity() as Record<string, unknown>;
    expect(derive("caller.access_key", event({ userIdentity: anonymous }))).toEqual({ ok: false, why: "malformed" });
    const session = event({ userIdentity: { ...aliceIdentity(), accessKeyId: "ASIAEXAMPLE000000001" } });
    expect(derive("caller.access_key", session)).toEqual({ ok: false, why: "not_long_term_key" });
    const foreign = event({ userIdentity: user("alice", "AKIAEXAMPLE000000001", "444455556666") });
    expect(derive("caller.access_key", foreign)).toEqual({ ok: false, why: "cross_account" });
    expect(derive("caller.access_key", event({ userIdentity: role("x") }))).toEqual({ ok: false, why: "not_iam_user" });
  });

  it("caller.user names the caller with its unique id", () => {
    expect(derive("caller.user", event({ userIdentity: aliceIdentity() }))).toEqual({
      ok: true,
      action: USER_QUARANTINE,
      target: { kind: "user", account: ACCT, arn: `arn:aws:iam::${ACCT}:user/alice`, unique_id: KEY_USER },
    });
    const pathed = { ...aliceIdentity(), arn: `arn:aws:iam::${ACCT}:user/team/ops/alice` };
    expect(derive("caller.user", event({ userIdentity: pathed }))).toMatchObject({ ok: true });
    const lying = { ...aliceIdentity(), arn: "arn:aws:iam::444455556666:user/alice" };
    expect(derive("caller.user", event({ userIdentity: lying }))).toEqual({ ok: false, why: "malformed" });
  });

  it("caller.role names the session's issuing role, never the session or another account's role", () => {
    expect(derive("caller.role", instanceCall("203.0.113.9"))).toEqual({
      ok: true,
      action: ROLE_QUARANTINE,
      target: {
        kind: "role",
        account: ACCT,
        arn: `arn:aws:iam::${ACCT}:role/web-node`,
        unique_id: "AROAEXAMPLE0000000001",
      },
    });
    const foreign = role("web-node", INSTANCE, "444455556666");
    expect(derive("caller.role", event({ userIdentity: foreign }))).toEqual({ ok: false, why: "cross_account" });
    const userIssued = role("web-node");
    (userIssued.sessionContext as { sessionIssuer: { type: string } }).sessionIssuer.type = "User";
    expect(derive("caller.role", event({ userIdentity: userIssued }))).toEqual({ ok: false, why: "not_role_session" });
    expect(derive("caller.role", event({ userIdentity: aliceIdentity() }))).toEqual({
      ok: false,
      why: "not_role_session",
    });
  });

  it("event.created_key names the minted key from the response, never from the request", () => {
    const raw = createAccessKey(user("alice"), "bob");
    expect(derive("event.created_key", raw)).toEqual({
      ok: true,
      action: DEACTIVATE,
      target: { kind: "access_key", account: ACCT, key_id: "AKIAEXAMPLE000000077", user_name: "bob" },
    });
    expect(derive("event.created_key", createAccessKey(user("alice"), "bob", { errorCode: "LimitExceeded" }))).toEqual({
      ok: false,
      why: "event_failed",
    });
    expect(derive("event.created_key", event({}))).toEqual({ ok: false, why: "wrong_event" });
    const bad = createAccessKey(user("alice"), "bob", { responseElements: { accessKey: { accessKeyId: "x" } } });
    expect(derive("event.created_key", bad)).toEqual({ ok: false, why: "malformed" });
  });

  it("event.created_user names the created user from the response and refuses a mismatched name", () => {
    expect(derive("event.created_user", createUser())).toEqual({
      ok: true,
      action: USER_QUARANTINE,
      target: {
        kind: "user",
        account: ACCT,
        arn: `arn:aws:iam::${ACCT}:user/eve`,
        unique_id: "AIDAEXAMPLE00000000EVE",
      },
    });
    const mismatch = createUser({
      responseElements: {
        user: { userName: "mallory", userId: "AIDAEXAMPLE00000000EVE", arn: `arn:aws:iam::${ACCT}:user/eve` },
      },
    });
    expect(derive("event.created_user", mismatch)).toEqual({ ok: false, why: "malformed" });
  });

  // Night watch's offspring binders.
  it("event.created_role names the created role from the response, never another account's or a mismatched name", () => {
    const createRole = (over: Record<string, unknown> = {}) =>
      event({
        eventName: "CreateRole",
        readOnly: false,
        requestParameters: { roleName: "forged" },
        responseElements: {
          role: { arn: `arn:aws:iam::${ACCT}:role/backdoor`, roleId: "AROAEXAMPLE0000000077", roleName: "backdoor" },
        },
        ...over,
      });
    expect(derive("event.created_role", createRole())).toEqual({
      ok: true,
      action: ROLE_QUARANTINE,
      target: {
        kind: "role",
        account: ACCT,
        arn: `arn:aws:iam::${ACCT}:role/backdoor`,
        unique_id: "AROAEXAMPLE0000000077",
      },
    });
    const elsewhere = createRole({
      responseElements: {
        role: { arn: "arn:aws:iam::444455556666:role/backdoor", roleId: "AROAEXAMPLE0000000077", roleName: "backdoor" },
      },
    });
    expect(derive("event.created_role", elsewhere)).toEqual({ ok: false, why: "malformed" });
    const renamed = createRole({
      responseElements: {
        role: { arn: `arn:aws:iam::${ACCT}:role/backdoor`, roleId: "AROAEXAMPLE0000000077", roleName: "other" },
      },
    });
    expect(derive("event.created_role", renamed)).toEqual({ ok: false, why: "malformed" });
    expect(derive("event.created_role", createRole({ errorCode: "EntityAlreadyExists" }))).toEqual({
      ok: false,
      why: "event_failed",
    });
    expect(derive("event.created_role", createUser())).toEqual({ ok: false, why: "wrong_event" });
  });

  it("event.created_login_profile names a user by name only, so derive never makes it a target", () => {
    const profile = (userName: unknown) =>
      event({
        eventName: "CreateLoginProfile",
        readOnly: false,
        requestParameters: { userName: "forged" },
        responseElements: { loginProfile: { userName, passwordResetRequired: true } },
      });
    expect(derive("event.created_login_profile", profile("eve"))).toEqual({ ok: false, why: "name_only" });
    // The user AWS's response gave a password: read for selectFresh (template-binders.ts), never acted on alone.
    expect(loginProfileOf(profile("eve"))).toEqual({
      ok: true,
      target: { kind: "login_profile", account: ACCT, user_name: "eve" },
    });
    expect(loginProfileOf(profile("e/ve")).ok).toBe(false);
    expect(loginProfileOf(profile(null)).ok).toBe(false);
    expect(loginProfileOf({ ...profile("eve"), errorCode: "EntityAlreadyExists" })).toEqual({
      ok: false,
      why: "event_failed",
    });
    expect(loginProfileOf(event({ eventName: "UpdateLoginProfile" })).ok).toBe(false);
  });

  it("never throws, whatever the record", () => {
    for (const raw of [null, undefined, 3, "x", [], {}, event({ recipientAccountId: "x" }), { userIdentity: [] }]) {
      for (const b of BINDERS) expect(derive(b, raw).ok).toBe(false);
    }
  });
});

describe("REWITNESS rows and their binders", () => {
  it("name the rules' own titles", () => {
    expect(Object.keys(REWITNESS_BINDERS).sort()).toEqual(
      [
        ruleKey("V-003", V003_TITLES.chain),
        ruleKey("V-004", V004_TITLES.cross_user),
        ruleKey("V-017a", V017A_TITLES.INSTANCE_CREDS_OFF_HOST),
        ruleKey("V-017a", V017A_TITLES.KNOWN_BAD_CALLER),
      ].sort(),
    );
  });

  it("allow exactly the design's binder → action pairs", () => {
    const offHost = ruleKey("V-017a", V017A_TITLES.INSTANCE_CREDS_OFF_HOST);
    expect(bindingAllowed(offHost, "caller.role", ROLE_QUARANTINE)).toBe(true);
    expect(bindingAllowed(offHost, "caller.access_key", DEACTIVATE)).toBe(false);
    expect(bindingAllowed(offHost, "caller.role", DEACTIVATE)).toBe(false);
    const mint = ruleKey("V-004", V004_TITLES.cross_user);
    expect(bindingAllowed(mint, "event.created_key", DEACTIVATE)).toBe(true);
    expect(bindingAllowed(mint, "event.created_user", USER_QUARANTINE)).toBe(false);
    const chain = ruleKey("V-003", V003_TITLES.chain);
    expect(bindingAllowed(chain, "event.created_user", USER_QUARANTINE)).toBe(true);
    expect(bindingAllowed("V-001::Anything", "caller.user", USER_QUARANTINE)).toBe(false);
    expect(bindingAllowed("__proto__", "caller.user", USER_QUARANTINE)).toBe(false);
    expect(bindingAllowed("V-045::Ember touched", "caller.user", USER_QUARANTINE)).toBe(false);
    // Night watch's offspring binders belong to no general order's row.
    for (const rule of Object.keys(REWITNESS_BINDERS)) {
      expect(bindingAllowed(rule, "event.created_role", ROLE_QUARANTINE)).toBe(false);
      expect(bindingAllowed(rule, "event.created_login_profile", USER_QUARANTINE)).toBe(false);
    }
  });

  it("act only through catalog actions", () => {
    const ids = DEFEND_ACTIONS.map((a) => a.id as string);
    for (const a of [DEACTIVATE, USER_QUARANTINE, ROLE_QUARANTINE]) expect(ids).toContain(a);
  });
});

import { describe, expect, it } from "vitest";
import { role, user } from "../../rules/clauses/__fixtures__/trail.js";
import { DEFEND_ACTIONS } from "../actions/table.js";
import {
  attachUserPolicy,
  createAccessKey,
  createRole,
  createUser,
  loginProfile,
  mallory,
  putRolePolicy,
  READ_DOCUMENT,
} from "./__fixtures__/templates.js";
import { BINDERS, DEACTIVATE, ROLE_QUARANTINE, USER_QUARANTINE } from "./derive.js";
import {
  BINDER_REACH,
  type Creation,
  creationOf,
  FRESH_MAX_S,
  NAMED_BINDERS,
  ROLE_FENCE,
  selectFresh,
  TEMPLATE_BINDER_ACTIONS,
  templateBindingAllowed,
  USER_FENCE,
} from "./template-binders.js";

// A managed template pairs each binder only with actions on its own kind of target, and an existing caller only with
// a key deactivation or a fence; a name acts only on a user the same origin made within the freshness window, as the
// intake index proves it.

describe("managed template binders", () => {
  it("pair each binder only with actions on its own kind of target, from the catalogue", () => {
    const targetOf = (id: string) => DEFEND_ACTIONS.find((a) => a.id === id)?.target;
    const kindOf: Record<string, string> = {
      "caller.access_key": "iam.access_key",
      "caller.user": "iam.user",
      "caller.role": "iam.role",
      "event.created_key": "iam.access_key",
      "event.created_user": "iam.user",
      "event.created_role": "iam.role",
      "event.created_login_profile": "iam.user",
      "event.named_user": "iam.user",
      "event.named_role": "iam.role",
    };
    expect(Object.keys(TEMPLATE_BINDER_ACTIONS).sort()).toEqual([...BINDERS, ...NAMED_BINDERS].sort());
    for (const [binder, actions] of Object.entries(TEMPLATE_BINDER_ACTIONS)) {
      for (const a of actions) expect([binder, targetOf(a)]).toEqual([binder, kindOf[binder]]);
    }
    expect(templateBindingAllowed("caller.role", ROLE_FENCE)).toBe(true);
    expect(templateBindingAllowed("caller.user", USER_FENCE)).toBe(true);
    // An existing caller is met only with a key deactivation or a fence, never a quarantine.
    expect(TEMPLATE_BINDER_ACTIONS["caller.user"]).toEqual([USER_FENCE]);
    expect(TEMPLATE_BINDER_ACTIONS["caller.role"]).toEqual([ROLE_FENCE]);
    expect(templateBindingAllowed("caller.user", USER_QUARANTINE)).toBe(false);
    expect(templateBindingAllowed("caller.role", ROLE_QUARANTINE)).toBe(false);
    // An offspring or a named target is never fenced, only quarantined; a key is only deactivated.
    expect(templateBindingAllowed("event.created_role", ROLE_FENCE)).toBe(false);
    expect(templateBindingAllowed("event.named_user", USER_FENCE)).toBe(false);
    expect(templateBindingAllowed("caller.access_key", USER_QUARANTINE)).toBe(false);
    expect(templateBindingAllowed("__proto__", DEACTIVATE)).toBe(false);
    expect(templateBindingAllowed("caller.role", "aws.iam.role.delete")).toBe(false);
  });
});

describe("what each binder reaches", () => {
  it("is a table row, never read from a binder's name", () => {
    expect(Object.keys(BINDER_REACH).sort()).toEqual(Object.keys(TEMPLATE_BINDER_ACTIONS).sort());
    expect(BINDER_REACH).toEqual({
      "caller.access_key": "caller",
      "caller.user": "caller",
      "caller.role": "caller",
      "event.created_key": "offspring",
      "event.created_user": "offspring",
      "event.created_role": "offspring",
      "event.created_login_profile": "fresh",
      "event.named_user": "fresh",
      "event.named_role": "fresh",
    });
  });
});

describe("the freshness gate", () => {
  const creations = (...records: Record<string, unknown>[]): Creation[] =>
    records.flatMap((r) => {
      const c = creationOf(r);
      return c === null ? [] : [c];
    });
  const WINDOW = 900;

  it("holds a name that picks an existing user: a console password on a user nothing in the index made", () => {
    // Nothing in the index made alice: she is older than the firing, so she is held.
    const made = creations(createUser(mallory(), "eve", { eventTime: "2026-10-20T01:58:00Z" }));
    const alice = loginProfile(mallory(), "CreateLoginProfile", "alice");
    expect(selectFresh("event.created_login_profile", alice, made, WINDOW)).toEqual({
      ok: false,
      why: "not_offspring",
    });
    expect(selectFresh("event.created_login_profile", alice, [], WINDOW)).toEqual({ ok: false, why: "not_offspring" });
  });

  it("names a fresh grantee and refuses an unproved one", () => {
    const made = creations(createUser(mallory(), "eve", { eventTime: "2026-10-20T01:56:00Z" }));
    for (const [binder, raw] of [
      ["event.named_user", attachUserPolicy(mallory(), "eve", "AdministratorAccess")],
      ["event.named_role", putRolePolicy(mallory(), "app", READ_DOCUMENT)],
    ] as const) {
      expect(selectFresh(binder, raw, made, WINDOW).ok).toBe(binder === "event.named_user");
      expect(selectFresh(binder, raw, [], WINDOW)).toEqual({ ok: false, why: "not_offspring" });
    }
  });

  it("selects a user the same origin made within the window, by AWS's own ids", () => {
    const eve = createUser(mallory(), "eve", { eventTime: "2026-10-20T01:56:00Z" });
    const made = creations(eve, createRole(mallory(), "backdoor", -600));
    expect(
      selectFresh("event.created_login_profile", loginProfile(mallory(), "CreateLoginProfile", "eve"), made, WINDOW),
    ).toEqual({
      ok: true,
      target: {
        kind: "user",
        account: "111122223333",
        arn: "arn:aws:iam::111122223333:user/eve",
        unique_id: "AIDAEXAMPLEEVE0000000",
      },
      action: USER_QUARANTINE,
    });
    // One role's sessions are one origin: a second session of the same role made it.
    const bySession = creations(createUser(role("intruder"), "relay", { eventTime: "2026-10-20T01:59:00Z" }));
    const other = { ...role("intruder"), arn: "arn:aws:sts::111122223333:assumed-role/intruder/second" };
    expect(
      selectFresh("event.created_login_profile", loginProfile(other, "CreateLoginProfile", "relay"), bySession, WINDOW),
    ).toMatchObject({ ok: true });
  });

  it("holds a user another origin made, one made outside the window or after the call, and a name made twice", () => {
    const door = loginProfile(mallory(), "CreateLoginProfile", "eve");
    const B = "event.created_login_profile";
    const byOther = creations(createUser(user("helpdesk"), "eve"));
    expect(selectFresh(B, door, byOther, WINDOW)).toEqual({ ok: false, why: "not_offspring" });
    const old = creations(createUser(mallory(), "eve", { eventTime: "2026-10-20T01:44:59Z" }));
    expect(selectFresh(B, door, old, WINDOW)).toEqual({ ok: false, why: "not_offspring" });
    const later = creations(createUser(mallory(), "eve", { eventTime: "2026-10-20T02:00:01Z" }));
    expect(selectFresh(B, door, later, WINDOW)).toEqual({ ok: false, why: "not_offspring" });
    // The template's window, not the gate's maximum, decides.
    const tenMinutes = creations(createUser(mallory(), "eve", { eventTime: "2026-10-20T01:50:00Z" }));
    expect(selectFresh(B, door, tenMinutes, WINDOW).ok).toBe(true);
    expect(selectFresh(B, door, tenMinutes, 300)).toEqual({ ok: false, why: "not_offspring" });
    const twice = [...tenMinutes, { ...(tenMinutes[0] as Creation), unique_id: "AIDAEXAMPLEOTHER00000" }];
    expect(selectFresh(B, door, twice, WINDOW)).toEqual({ ok: false, why: "not_offspring" });
    // A window past the gate's own maximum is no window.
    expect(selectFresh(B, door, tenMinutes, FRESH_MAX_S + 1)).toEqual({ ok: false, why: "not_offspring" });
  });

  it("reads a creation only from a successful CreateUser or CreateRole", () => {
    expect(creationOf(createUser(mallory(), "eve"))).toMatchObject({
      kind: "user",
      name: "eve",
      origin: "arn:aws:iam::111122223333:user/mallory",
    });
    expect(creationOf(createRole(role("intruder"), "relay"))).toMatchObject({
      kind: "role",
      origin: "arn:aws:iam::111122223333:role/intruder",
    });
    expect(creationOf(createAccessKey(mallory(), "bob"))).toBeNull();
    expect(creationOf({ ...createUser(mallory(), "eve"), errorCode: "EntityAlreadyExists" })).toBeNull();
    expect(creationOf(null)).toBeNull();
  });
});

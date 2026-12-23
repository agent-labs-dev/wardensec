import { describe, expect, it } from "vitest";
import {
  attachUserPolicy,
  createAccessKey,
  event,
  INSTALL,
  INVENTORY,
  loginProfile,
  mallory,
  role,
  trailCall,
} from "./__fixtures__/templates.js";
import { decisionDigest } from "./accept.js";
import { CLAUSE_NAMES, CLAUSE_UNKNOWN, type ClauseContext, type ClauseVerdict, runClause } from "./clauses.js";

// The closed clause registry's truth tables. A record a clause cannot read never holds; a clause that cannot judge
// (CLAUSE_UNKNOWN) holds the match for a person.

type Raw = Record<string, unknown>;
const CTX: ClauseContext = { inventory: INVENTORY };
const verdict = (v: ClauseVerdict) => (v.holds ? "holds" : v.why);
const run = (name: string, raw: Raw, ctx: Partial<ClauseContext> = {}) =>
  verdict(runClause(name, raw, { ...CTX, ...ctx }));
const iam = (eventName: string, requestParameters: Raw, over: Raw = {}) =>
  event({ userIdentity: mallory(), eventName, readOnly: false, requestParameters, ...over });

describe("the registry", () => {
  it("is closed: alpha.3's four clauses, and an unknown name never holds", () => {
    expect(CLAUSE_NAMES).toEqual([
      "minted_on_another",
      "grant_admin_equivalent",
      "door_on_another_user",
      "trail_tamper",
    ]);
    expect(run("toString", createAccessKey(mallory(), "bob"))).toBe("not_applicable");
    expect(run("__proto__", createAccessKey(mallory(), "bob"))).toBe("not_applicable");
  });
});

describe("minted_on_another (V-004)", () => {
  it.each([
    ["a key on another user", createAccessKey(mallory(), "bob"), "holds"],
    ["a role minting a user's key", createAccessKey(role("ci"), "bob"), "holds"],
    ["the caller's own key", createAccessKey(mallory(), null), "own_key"],
    ["a failed mint", createAccessKey(mallory(), "bob", 0, { errorCode: "AccessDenied" }), "not_applicable"],
    ["another API", iam("CreateUser", { userName: "x" }), "not_applicable"],
  ])("%s: %s", (_, raw, want) => expect(run("minted_on_another", raw)).toBe(want));
});

describe("caller clauses", () => {
  it.each([
    ["grant_admin_equivalent", attachUserPolicy(mallory(), "ops", "AdministratorAccess")],
    ["door_on_another_user", loginProfile(mallory(), "CreateLoginProfile", "bob")],
    ["trail_tamper", trailCall(mallory(), "cloudtrail", "StopLogging", { name: "org-trail" })],
  ])("%s matches the corresponding proved event only", (name, raw) => {
    for (const clause of CLAUSE_NAMES) {
      expect(run(clause, raw, { install: INSTALL }) === "holds").toBe(name === clause);
    }
    expect(CLAUSE_UNKNOWN.has("install_unknown")).toBe(true);
  });
});

describe("the decision digest", () => {
  it("covers every request field a clause or named binder reads", () => {
    const base = trailCall(mallory(), "events", "DeleteRule", { name: "wardensec-trail" });
    for (const [k, v] of [
      ["name", "x"],
      ["trailName", "x"],
      ["rule", "x"],
      ["eventBusName", "x"],
      ["policyArn", "x"],
      ["policyDocument", "x"],
      ["setAsDefault", true],
      ["roleName", "x"],
      ["userName", "x"],
    ] as const) {
      const changed = { ...base, requestParameters: { ...(base.requestParameters as Raw), [k]: v } };
      expect(decisionDigest(changed), k).not.toBe(decisionDigest(base));
    }
  });
});

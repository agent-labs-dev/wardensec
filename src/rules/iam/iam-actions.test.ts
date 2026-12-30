import { describe, expect, it } from "vitest";
import { MINOR_KINDS, RESOURCE_KINDS } from "../../normalise/every-resource.js";
import { IAM_ACTIONS, IAM_ACTIONS_ELSEWHERE } from "./iam-actions.js";

describe("the IAM actions by the resource each is for", () => {
  const listed = [...IAM_ACTIONS.values()].flat();

  it("lists each of the 227 once under a kind, or apart from every kind", () => {
    const main = RESOURCE_KINDS.filter((kind) => kind.startsWith("iam:"));
    expect([...IAM_ACTIONS.keys()]).toEqual(expect.arrayContaining([...main, ...MINOR_KINDS]));
    for (const [kind, names] of IAM_ACTIONS) expect(new Set(names).size, kind).toBe(names.length);
    expect(IAM_ACTIONS_ELSEWHERE.filter((name) => listed.includes(name))).toEqual([]);
    expect(new Set([...listed, ...IAM_ACTIONS_ELSEWHERE]).size).toBe(227);
    for (const name of [...listed, ...IAM_ACTIONS_ELSEWHERE]) expect(name).toMatch(/^iam:[A-Z][A-Za-z0-9]+$/);
  });

  it.each([
    ["iam:PutRolePolicy", ["iam:role"]],
    ["iam:PassRole", ["iam:role"]],
    ["iam:EnableMFADevice", ["iam:user"]],
    ["iam:AddUserToGroup", ["iam:group"]],
    ["iam:SetDefaultPolicyVersion", ["iam:policy"]],
    ["iam:AddRoleToInstanceProfile", ["iam:instance-profile"]],
    ["iam:SimulatePrincipalPolicy", ["iam:role", "iam:user", "iam:group"]],
    ["iam:ListUsers", []],
  ])("%s", (action, kinds) => {
    expect([...IAM_ACTIONS].filter(([, names]) => names.includes(action)).map(([kind]) => kind)).toEqual(kinds);
  });
});

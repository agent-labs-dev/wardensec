import { describe, expect, it } from "vitest";
import { type CfnObject, type CfnValue, parseTemplate } from "./cfn.js";
import {
  asDocument,
  loadSources,
  type Obj,
  policyDocuments,
  renderings,
  type Source,
  TEMPLATE_DIRS,
} from "./policy-sources.js";
import { assignmentReachable } from "./template-rules.js";

// The renderer walks every assignment of the conditions a document reads. One that the template's Rules refuse for
// every parameter set reaches no stack, so it is not rendered; every assignment some stack can hold still is.

const statements = (doc: Obj): unknown[] => {
  const s = doc.Statement;
  return Array.isArray(s) ? s : s === undefined ? [] : [s];
};

/** A role made only when roles are made, trusting named sets or an IAM user, each statement optional. */
const template = (rule: boolean): CfnObject =>
  parseTemplate(`
Parameters:
  OperatorRoles: {Type: String, AllowedValues: [create, existing]}
  AuditorIamUser: {Type: String, Default: ""}
  OperatorPermissionSets: {Type: String, Default: ""}
${
  rule
    ? `Rules:
  OperatorTrustExplicit:
    RuleCondition: !And [!Equals [!Ref OperatorRoles, "create"], !Equals [!Ref AuditorIamUser, ""]]
    Assertions:
      - Assert: !Not [!Equals [!Ref OperatorPermissionSets, ""]]
        AssertDescription: Name the permission sets.`
    : ""
}
Conditions:
  MakeOperatorRoles: !Equals [!Ref OperatorRoles, "create"]
  UseAuditorIamUser: !Not [!Equals [!Ref AuditorIamUser, ""]]
  HasOperatorSets: !Not [!Equals [!Ref OperatorPermissionSets, ""]]
Resources:
  AuditorRole:
    Type: AWS::IAM::Role
    Condition: MakeOperatorRoles
    Properties:
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - !If [HasOperatorSets, {Effect: Allow, Principal: {AWS: "arn:aws:iam::111122223333:root"}, Action: sts:AssumeRole}, !Ref AWS::NoValue]
          - !If [UseAuditorIamUser, {Effect: Allow, Principal: {AWS: !Ref AuditorIamUser}, Action: sts:AssumeRole}, !Ref AWS::NoValue]
`);

const source = (rule: boolean): Source => ({
  name: "fixture.yaml",
  template: template(rule),
  maps: [{ refs: { AuditorIamUser: "arn:aws:iam::111122223333:user/auditor" }, getAtts: {}, conditions: {} }],
  where: "hub",
});

function counts(s: Source): number[] {
  const [doc] = policyDocuments(s);
  if (doc === undefined) throw new Error("the fixture's trust policy was not found");
  return renderings(s, doc.raw)
    .values.map((v) => asDocument(v))
    .filter((d): d is Obj => d !== null)
    .map((d) => statements(d).length);
}

describe("condition assignments the template's Rules refuse", () => {
  it("skips the empty trust only a refused parameter set gives, and renders every other assignment", () => {
    const ruled = counts(source(true));
    expect(ruled).not.toContain(0);
    // Sets only, user only, both: each a parameter set the rule allows, in each partition.
    expect(new Set(ruled)).toEqual(new Set([1, 2]));
  });

  it("still renders the empty statement list where no rule forbids it, for the validator to refuse", () => {
    expect(counts(source(false))).toContain(0);
  });

  // Review: a condition over a pseudo parameter, and one that compares with the search's own spare value, each with
  // the owning resource made and both statements' conditions false: the empty list is reachable and still renders.
  it.each([
    ["the Region differs from us-east-1", { "Fn::Not": [{ "Fn::Equals": [{ Ref: "AWS::Region" }, "us-east-1"] }] }],
    [
      "the sets are empty or equal wd-other-value",
      {
        "Fn::Or": [
          { "Fn::Equals": [{ Ref: "OperatorPermissionSets" }, ""] },
          { "Fn::Equals": [{ Ref: "OperatorPermissionSets" }, "wd-other-value"] },
        ],
      },
    ],
  ] as const)("keeps the empty statement list reachable when HasOperatorSets reads %s", (_, condition) => {
    const s = source(false);
    (s.template.Conditions as CfnObject).HasOperatorSets = condition as unknown as CfnValue;
    expect(counts(s)).toContain(0);
    expect(
      assignmentReachable(s.template, { HasOperatorSets: false, UseAuditorIamUser: false }, "MakeOperatorRoles"),
    ).toBe(true);
  });

  it("answers reachable for what it cannot decide, never skipping on doubt", () => {
    const t = template(true);
    expect(assignmentReachable(t, { HasOperatorSets: false, UseAuditorIamUser: false }, "MakeOperatorRoles")).toBe(
      false,
    );
    expect(assignmentReachable(t, { HasOperatorSets: false, UseAuditorIamUser: false })).toBe(true);
    const opaque = structuredClone(t);
    (opaque.Conditions as CfnObject).HasOperatorSets = {
      "Fn::Not": [
        { "Fn::Equals": [{ "Fn::Select": [0, { "Fn::Split": [",", { Ref: "OperatorPermissionSets" }] }] }, ""] },
      ],
    } as CfnValue;
    expect(assignmentReachable(opaque, { HasOperatorSets: false, UseAuditorIamUser: false }, "MakeOperatorRoles")).toBe(
      true,
    );
    const unknown = structuredClone(t);
    (unknown.Conditions as CfnObject).HasOperatorSets = { "Fn::Not": [{ "Fn::Equals": [{ Ref: "Nowhere" }, ""] }] };
    expect(
      assignmentReachable(unknown, { HasOperatorSets: false, UseAuditorIamUser: false }, "MakeOperatorRoles"),
    ).toBe(true);
  });

  it("leaves no shipped policy document with an empty statement list in any rendering a stack can hold", () => {
    const empty = new Set<string>();
    for (const s of loadSources(TEMPLATE_DIRS))
      for (const d of policyDocuments(s))
        for (const v of renderings(s, d.raw).values) {
          const doc = asDocument(v);
          if (doc !== null && statements(doc).length === 0) empty.add(d.where);
        }
    expect([...empty]).toEqual([]);
  });
});

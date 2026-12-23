import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplateStrict } from "../release/canon.js";
import {
  importTemplate,
  type MigrationInput,
  type MigrationStep,
  OLD_DEFEND_SPOKE,
  OLD_SPOKE,
  planMemberMigration,
  withRetain,
} from "./migrate-member.js";
import { MEMBER_DEFEND_STACK, MEMBER_STACK } from "./stackset.js";

// 5: the old spoke StackSets move into the member stacks by CloudFormation's own move: every old resource retained,
// the old instances deleted with retain, the resources imported into the member stacks and those stacks into the member
// StackSets, and only then the old StackSets removed. The read role never stops existing, so no account is ever
// unwatched. A fresh install has nothing to move.

const HUB = "111111111111";
const A = "222222222222";
const B = "333333333333";
const file = (name: string) => readFileSync(new URL(`../../infra/cloudformation/${name}`, import.meta.url));
type Doc = { Resources: Record<string, { Type: string; DeletionPolicy?: string; UpdateReplacePolicy?: string }> };
const doc = (bytes: Uint8Array | string) =>
  parseTemplateStrict(typeof bytes === "string" ? Buffer.from(bytes) : bytes) as unknown as Doc;

const spokeResources = (account: string) => [
  {
    logicalId: "Boundary",
    type: "AWS::IAM::ManagedPolicy",
    physicalId: `arn:aws:iam::${account}:policy/Wardensec-Boundary`,
  },
  {
    logicalId: "ReadExtras",
    type: "AWS::IAM::ManagedPolicy",
    physicalId: `arn:aws:iam::${account}:policy/Wardensec-ReadExtras`,
  },
  {
    logicalId: "DenySecrets",
    type: "AWS::IAM::ManagedPolicy",
    physicalId: `arn:aws:iam::${account}:policy/Wardensec-Deny-Secrets`,
  },
  {
    logicalId: "DenyDataPlane",
    type: "AWS::IAM::ManagedPolicy",
    physicalId: `arn:aws:iam::${account}:policy/Wardensec-Deny-DataPlane`,
  },
  { logicalId: "SpokeRole", type: "AWS::IAM::Role", physicalId: "Wardensec-Spoke-ReadOnly" },
];

const input = (over: Partial<MigrationInput> = {}): MigrationInput => ({
  partition: "aws",
  globalRegion: "us-east-1",
  organisation: true,
  defendAccounts: [A],
  old: [
    {
      name: OLD_SPOKE,
      kind: "stackset",
      template: file("wardensec-spoke.yaml"),
      instances: [
        {
          account: A,
          region: "eu-central-1",
          stackId: `arn:aws:cloudformation:eu-central-1:${A}:stack/s-a/1`,
          resources: spokeResources(A),
        },
        {
          account: B,
          region: "eu-central-1",
          stackId: `arn:aws:cloudformation:eu-central-1:${B}:stack/s-b/1`,
          resources: spokeResources(B),
        },
      ],
    },
  ],
  memberTemplate: file("wardensec-member.yaml"),
  memberDefendTemplate: file("wardensec-member-defend.yaml"),
  memberStackSetsExist: { [MEMBER_STACK]: false, [MEMBER_DEFEND_STACK]: false },
  parameters: {
    member: [{ ParameterKey: "GlobalRegion", ParameterValue: "us-east-1" }],
    memberDefend: [{ ParameterKey: "GlobalRegion", ParameterValue: "us-east-1" }],
  },
  ...over,
});

function steps(i: MigrationInput): readonly MigrationStep[] {
  const r = planMemberMigration(i);
  if (!r.ok) throw new Error(r.why);
  return r.steps;
}
const at = (s: readonly MigrationStep[], pred: (x: MigrationStep) => boolean) => s.findIndex(pred);

describe("the old spoke template", () => {
  it("retains nothing as released, so an uninstall that deletes its instances removes the role and policies", () => {
    for (const [id, r] of Object.entries(doc(file("wardensec-spoke.yaml")).Resources)) {
      expect([r.DeletionPolicy, r.UpdateReplacePolicy], id).toEqual([undefined, undefined]);
    }
  });

  it("is retained only at move time: the retain-old step carries the released bytes with every resource retained", () => {
    const retainOld = steps(input()).find((x) => x.kind === "retain-old" && x.name === OLD_SPOKE);
    if (retainOld?.kind !== "retain-old") throw new Error("no retain-old step for the spoke");
    expect(Object.keys(doc(retainOld.templateBody).Resources).length).toBeGreaterThan(0);
    for (const [id, r] of Object.entries(doc(retainOld.templateBody).Resources)) {
      expect([r.DeletionPolicy, r.UpdateReplacePolicy], id).toEqual(["Retain", "Retain"]);
    }
  });
});

describe("planMemberMigration", () => {
  it("has nothing to do on a fresh install", () => {
    expect(steps(input({ old: [] }))).toEqual([]);
  });

  it("retains, deletes with retain, imports, adopts, and only then removes the old StackSet", () => {
    const s = steps(input());
    const kinds = s.map((x) => `${x.kind}${"account" in x ? ` ${x.account}` : ""}`);
    expect(kinds).toEqual([
      "retain-old",
      "verify-old-current",
      "create-member-stackset",
      `delete-old-instances ${A}`,
      `delete-old-stack ${A}`,
      `import ${A}`,
      `verify-imported ${A}`,
      `adopt-into-stackset ${A}`,
      `delete-old-instances ${B}`,
      `delete-old-stack ${B}`,
      `import ${B}`,
      `verify-imported ${B}`,
      `adopt-into-stackset ${B}`,
      "delete-old-stackset",
    ]);
    const retain = s[0] as Extract<MigrationStep, { kind: "retain-old" }>;
    for (const r of Object.values(doc(retain.templateBody).Resources)) expect(r.DeletionPolicy).toBe("Retain");
    const imp = s.find((x) => x.kind === "import" && x.account === A) as Extract<MigrationStep, { kind: "import" }>;
    expect(imp).toMatchObject({ stackName: MEMBER_STACK, region: "us-east-1" });
    expect(imp.resourcesToImport).toEqual([
      {
        ResourceType: "AWS::IAM::ManagedPolicy",
        LogicalResourceId: "Boundary",
        ResourceIdentifier: { PolicyArn: `arn:aws:iam::${A}:policy/Wardensec-Boundary` },
      },
      {
        ResourceType: "AWS::IAM::ManagedPolicy",
        LogicalResourceId: "ReadExtras",
        ResourceIdentifier: { PolicyArn: `arn:aws:iam::${A}:policy/Wardensec-ReadExtras` },
      },
      {
        ResourceType: "AWS::IAM::ManagedPolicy",
        LogicalResourceId: "DenySecrets",
        ResourceIdentifier: { PolicyArn: `arn:aws:iam::${A}:policy/Wardensec-Deny-Secrets` },
      },
      {
        ResourceType: "AWS::IAM::ManagedPolicy",
        LogicalResourceId: "DenyDataPlane",
        ResourceIdentifier: { PolicyArn: `arn:aws:iam::${A}:policy/Wardensec-Deny-DataPlane` },
      },
      {
        ResourceType: "AWS::IAM::Role",
        LogicalResourceId: "SpokeRole",
        ResourceIdentifier: { RoleName: "Wardensec-Spoke-ReadOnly" },
      },
    ]);
    // The import body is the member template holding exactly the imported resources.
    expect(Object.keys(doc(imp.templateBody).Resources).sort()).toEqual([
      "Boundary",
      "DenyDataPlane",
      "DenySecrets",
      "ReadExtras",
      "SpokeRole",
    ]);
  });

  it("never deletes an old StackSet unless every instance it had was imported and verified first", () => {
    const s = steps(input());
    const last = at(s, (x) => x.kind === "delete-old-stackset");
    for (const acct of [A, B]) {
      expect(at(s, (x) => x.kind === "verify-imported" && x.account === acct)).toBeLessThan(last);
      expect(at(s, (x) => x.kind === "delete-old-instances" && x.account === acct)).toBeGreaterThan(
        at(s, (x) => x.kind === "verify-old-current"),
      );
    }
    expect(
      s
        .filter((x) => x.kind === "delete-old-instances")
        .every((x) => x.kind === "delete-old-instances" && x.retainStacks),
    ).toBe(true);
  });

  it("refuses an old resource the member template has no place for, rather than strand it", () => {
    const extra = input();
    const old = extra.old[0];
    if (old === undefined) throw new Error("fixture");
    const odd = {
      ...old,
      instances: [
        {
          ...(old.instances[0] as (typeof old.instances)[number]),
          resources: [...spokeResources(A), { logicalId: "Mystery", type: "AWS::IAM::Role", physicalId: "x" }],
        },
      ],
    };
    expect(planMemberMigration({ ...extra, old: [odd] })).toEqual({ ok: false, why: expect.stringMatching(/Mystery/) });
  });

  it("refuses an old StackSet it does not know, rather than guess where its resources go", () => {
    const old = input().old[0];
    if (old === undefined) throw new Error("fixture");
    expect(planMemberMigration(input({ old: [{ ...old, name: "wardensec-forwarder" }] }))).toEqual({
      ok: false,
      why: expect.stringMatching(/wardensec-forwarder/),
    });
  });

  // Defend's writes reach the pager through the member stack's forwarder, so the move deletes the old spoke's acted
  // rule and pager role with the old stack rather than leave them running beside it.
  it("moves the Defend spoke's IAM into the global region's member-defend stack and deletes what was retired", () => {
    const rule = (region: string) => ({
      logicalId: "ActedRule",
      type: "AWS::Events::Rule",
      physicalId: "wardensec-defend-acted",
      region,
    });
    const defendOld = {
      name: OLD_DEFEND_SPOKE,
      kind: "stackset" as const,
      template: Buffer.from(
        JSON.stringify({
          Resources: {
            DenyAll: { Type: "AWS::IAM::ManagedPolicy" },
            PagerRole: { Type: "AWS::IAM::Role" },
            ActedRule: { Type: "AWS::Events::Rule" },
          },
        }),
      ),
      instances: [
        {
          account: A,
          region: "us-east-1",
          stackId: "s-1",
          resources: [
            {
              logicalId: "DenyAll",
              type: "AWS::IAM::ManagedPolicy",
              physicalId: `arn:aws:iam::${A}:policy/wardensec/Wardensec-Defend-DenyAll`,
            },
            { logicalId: "PagerRole", type: "AWS::IAM::Role", physicalId: "Wardensec-Defend-Pager" },
            rule("us-east-1"),
          ],
        },
        { account: A, region: "eu-west-1", stackId: "s-2", resources: [rule("eu-west-1")] },
      ],
    };
    const s = steps(input({ old: [defendOld] }));
    const imports = s.filter((x): x is Extract<MigrationStep, { kind: "import" }> => x.kind === "import");
    expect(imports.map((x) => [x.stackName, x.region, x.resourcesToImport.map((r) => r.LogicalResourceId)])).toEqual([
      [MEMBER_DEFEND_STACK, "us-east-1", ["DenyAll"]],
    ]);
    // Only what moves is retained; the old stacks' deletion removes the rest in every region.
    const retain = s.find((x): x is Extract<MigrationStep, { kind: "retain-old" }> => x.kind === "retain-old");
    const kept = JSON.parse(retain?.templateBody ?? "{}").Resources as Record<string, { DeletionPolicy?: string }>;
    expect([kept.DenyAll?.DeletionPolicy, kept.PagerRole?.DeletionPolicy, kept.ActedRule?.DeletionPolicy]).toEqual([
      "Retain",
      undefined,
      undefined,
    ]);
    expect(s.filter((x) => x.kind === "delete-old-stack").map((x) => "stackId" in x && x.stackId)).toEqual([
      "s-1",
      "s-2",
    ]);
    expect(imports[0]?.parameters).toContainEqual({ ParameterKey: "DefendEnabled", ParameterValue: "yes" });
    // An account the signed record does not name keeps its Defend spoke until a keeper decides; nothing is moved.
    expect(planMemberMigration(input({ old: [defendOld], defendAccounts: [] }))).toEqual({
      ok: false,
      why: expect.stringMatching(/not in the signed defend.enable record/),
    });
  });

  it("without an organization moves a plain stack, with no StackSet step at all", () => {
    const old = input().old[0];
    if (old === undefined) throw new Error("fixture");
    const plain = {
      ...old,
      kind: "stack" as const,
      name: OLD_SPOKE,
      instances: [
        { ...(old.instances[0] as (typeof old.instances)[number]), account: HUB, resources: spokeResources(HUB) },
      ],
    };
    const s = steps(input({ organisation: false, old: [plain] }));
    expect(s.map((x) => x.kind)).toEqual([
      "retain-old",
      "verify-old-current",
      "delete-old-stack",
      "import",
      "verify-imported",
    ]);
  });
});

describe("withRetain and importTemplate", () => {
  it("adds Retain to every resource without changing anything else, and is idempotent", () => {
    const body = withRetain(Buffer.from('{"Resources":{"R":{"Type":"AWS::SQS::Queue","Properties":{"A":1}}}}'));
    expect(JSON.parse(body)).toEqual({
      Resources: {
        R: { Type: "AWS::SQS::Queue", Properties: { A: 1 }, DeletionPolicy: "Retain", UpdateReplacePolicy: "Retain" },
      },
    });
    expect(withRetain(Buffer.from(body))).toBe(body);
  });

  it("keeps only the named resources and no outputs, and refuses a kept resource that names a dropped one", () => {
    const all = ["Boundary", "DenyDataPlane", "DenySecrets", "ReadExtras", "SpokeRole"];
    const d = JSON.parse(importTemplate(file("wardensec-member.yaml"), all)) as Doc & { Outputs?: unknown };
    expect(Object.keys(d.Resources).sort()).toEqual(all);
    expect(d.Outputs).toBeUndefined();
    expect(
      Object.keys((JSON.parse(importTemplate(file("wardensec-member.yaml"), ["Boundary"])) as Doc).Resources),
    ).toEqual(["Boundary"]);
    expect(() => importTemplate(file("wardensec-member.yaml"), ["SpokeRole"])).toThrow(/SpokeRole names Boundary/);
    expect(() => importTemplate(file("wardensec-member.yaml"), ["Nowhere"])).toThrow(/Nowhere/);
  });
});

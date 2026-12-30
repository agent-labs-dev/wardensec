import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import embeddedNode from "../src/model/embedded-node.json" with { type: "json" };
import {
  CfnError,
  type CfnObject,
  type CfnValue,
  conditionReads,
  evaluateConditions,
  extractPolicyDocuments,
  findPolicyDoc,
  iamSize,
  normalise,
  orgSizeBytes,
  parseTemplate,
} from "./cfn.js";
import { asList, evaluate, type Policy, type Statement, type Values } from "./defend-iam.js";
import { DEFEND_MAP, HUB_TEMPLATE_MAP, INSTALL_VALUES, loadOrgJson, placeholderDoc, ROOT } from "./policy-docs.js";
import { SPOKE_MAP } from "./policy-maps.js";
import { renderJson } from "./render-placeholders.js";

const TEMPLATE = `
Parameters: {Names: {Type: CommaDelimitedList}}
Resources:
  R:
    Type: AWS::IAM::Role
    Properties:
      AssumeRolePolicyDocument: !Sub |
        {"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Federated":"\${Oidc}"},"Action":"sts:AssumeRoleWithWebIdentity"}]}
      Policies:
        - PolicyName: p
          PolicyDocument:
            {"Version":"2012-10-17","Statement":[{"Sid":"S","Effect":"Allow","Action":"s3:GetObject",
             "Resource": !Sub "arn:\${AWS::Partition}:s3:::\${Bucket}/\${!aws:PrincipalTag/ns}/*",
             "Condition":{"StringEquals":{"aws:SourceVpce": !If [Create, [!Ref A, !Ref B], !Ref Names]}},
             "Joined": !Join [",", [!Ref A, !GetAtt R.Arn]]}]}
`;

const MAP = {
  refs: { Oidc: "<OIDC>", Bucket: "<STATE_BUCKET>", Names: ["<VPCE_IDS>"], A: "vpce-a", B: "vpce-b" },
  getAtts: { "R.Arn": "arn:<P>:iam::<HUB_ACCT>:role/R" },
  conditions: { Create: false },
};

describe("cfn", () => {
  it("parses short-form intrinsics into canonical JSON and extracts policy documents", () => {
    const t = parseTemplate(TEMPLATE);
    const docs = extractPolicyDocuments(t);
    expect(docs.map((d) => d.path)).toEqual(["AssumeRolePolicyDocument", "Policies[0].PolicyDocument"]);
    const trust = docs[0]?.doc as { "Fn::Sub": string };
    expect(trust["Fn::Sub"]).toContain("{Oidc}");
  });

  it("normalises Sub, Ref, GetAtt, If, Join and list splicing to design placeholders", () => {
    const docs = extractPolicyDocuments(parseTemplate(TEMPLATE));
    const inline = normalise(docs[1]?.doc as never, MAP) as {
      Statement: { Resource: string; Condition: { StringEquals: { "aws:SourceVpce": string[] } }; Joined: string }[];
    };
    const st = inline.Statement[0] as (typeof inline.Statement)[number];
    expect(st.Resource).toBe(["arn:<P>:s3:::<STATE_BUCKET>/$", "{aws:PrincipalTag/ns}/*"].join(""));
    expect(st.Condition.StringEquals["aws:SourceVpce"]).toEqual(["<VPCE_IDS>"]);
    expect(st.Joined).toBe("vpce-a,arn:<P>:iam::<HUB_ACCT>:role/R");
    const trueBranch = normalise(docs[1]?.doc as never, { ...MAP, conditions: { Create: true } }) as {
      Statement: { Condition: { StringEquals: { "aws:SourceVpce": string[] } } }[];
    };
    expect(trueBranch.Statement[0]?.Condition.StringEquals["aws:SourceVpce"]).toEqual(["vpce-a", "vpce-b"]);
    const trust = JSON.parse(normalise(docs[0]?.doc as never, MAP) as string) as { Statement: unknown[] };
    expect(trust.Statement).toHaveLength(1);
  });

  it("fails loudly on an unmapped Ref, GetAtt or condition and on malformed YAML", () => {
    const docs = extractPolicyDocuments(parseTemplate(TEMPLATE));
    expect(() =>
      normalise(docs[1]?.doc as never, { ...MAP, refs: { ...MAP.refs, Bucket: undefined as never } }),
    ).toThrow(CfnError);
    expect(() => normalise(docs[1]?.doc as never, { ...MAP, getAtts: {} })).toThrow(/unmapped GetAtt/);
    expect(() => normalise(docs[1]?.doc as never, { ...MAP, conditions: {} })).toThrow(/unmapped condition/);
    expect(() => parseTemplate("Resources: [\n")).toThrow(CfnError);
    expect(() => parseTemplate("- a\n")).toThrow(/not a mapping/);
  });

  it("drops what AWS::NoValue stands for, in a list or an object, the way CloudFormation does", () => {
    const doc = {
      Statement: [{ Sid: "A" }, { "Fn::If": ["On", { Sid: "B" }, { Ref: "AWS::NoValue" }] }],
      Principal: { AWS: ["x", { "Fn::If": ["On", "y", { Ref: "AWS::NoValue" }] }] },
      Extra: { "Fn::If": ["On", "z", { Ref: "AWS::NoValue" }] },
    };
    const off = { refs: {}, getAtts: {}, conditions: { On: false } };
    expect(normalise(doc as never, off)).toEqual({ Statement: [{ Sid: "A" }], Principal: { AWS: ["x"] } });
    expect(normalise(doc as never, { ...off, conditions: { On: true } })).toEqual({
      Statement: [{ Sid: "A" }, { Sid: "B" }],
      Principal: { AWS: ["x", "y"] },
      Extra: "z",
    });
    expect(normalise({ Ref: "AWS::NoValue" } as never, off)).toBe("");
  });

  it("evaluates Select, Split and FindInMap, and a template's conditions for given parameter values", () => {
    const map = {
      refs: { Ids: ["a", "b"], Env: "dev", Region: "eu-central-1" },
      getAtts: {},
      conditions: {},
      mappings: { Accounts: { "eu-central-1": { Principal: "111111111111" } } },
      mappingDefaults: { Placeholder: "<ACCOUNT>" },
    };
    expect(normalise({ "Fn::Select": [1, { Ref: "Ids" }] }, map)).toBe("b");
    expect(normalise({ "Fn::Select": ["0", { "Fn::Split": ["-", "3f9a1c2e-1111"] }] }, map)).toBe("3f9a1c2e");
    expect(normalise({ "Fn::FindInMap": ["Accounts", { Ref: "Region" }, "Principal"] }, map)).toBe("111111111111");
    expect(normalise({ "Fn::FindInMap": ["Placeholder", "any", "key"] }, map)).toBe("<ACCOUNT>");
    expect(() => normalise({ "Fn::FindInMap": ["Accounts", "us-east-1", "Principal"] }, map)).toThrow(
      /unmapped FindInMap Accounts\.us-east-1\.Principal/,
    );
    expect(() => normalise({ "Fn::Select": [2, { Ref: "Ids" }] }, map)).toThrow(/outside its list/);
    expect(() => normalise({ "Fn::Base64": "x" }, map)).toThrow(/not supported/);
    const template = parseTemplate(
      'Conditions:\n  On: !Equals [!Ref Env, dev]\n  Off: !Not [!Condition On]\n  Both: !And [!Condition On, !Or [!Condition Off, !Equals ["a", "a"]]]\n  Loop: !Condition Loop\n',
    );
    expect(() => evaluateConditions(template, map)).toThrow(/refers to itself/);
    const { Loop: _loop, ...defs } = template.Conditions as Record<string, unknown>;
    expect(evaluateConditions({ Conditions: defs } as never, map)).toEqual({ On: true, Off: false, Both: true });
  });

  it("says what a condition READS, so a caller can tell a value it knows from one it would be guessing", () => {
    // evaluateConditions answers what a condition is worth for one set of values; this answers whether that value is
    // knowable at all. An act catalogue is built before anybody has answered a question, so it may only act on a
    // condition whose parameters it holds — one reading the region, a mapping keyed on the region, or a parameter
    // still waiting on an answer is one whose value it would be inventing.
    const template = parseTemplate(
      [
        "Conditions:",
        '  SetupOn: !Equals [!Ref SetupOpen, "yes"]',
        '  Named: !Equals [!Sub "${Prefix}-x", !Ref WantedName]',
        "  Both: !And [!Condition SetupOn, !Condition Named]",
        '  ByRegion: !Equals [!FindInMap [Delivery, !Ref "AWS::Region", Principal], service]',
        "",
      ].join("\n"),
    );
    expect([...conditionReads(template, "SetupOn").refs]).toEqual(["SetupOpen"]);
    expect([...conditionReads(template, "Both").refs].sort()).toEqual(["Prefix", "SetupOpen", "WantedName"]);
    expect(conditionReads(template, "Both").readsMapping).toBe(false);
    const region = conditionReads(template, "ByRegion");
    expect(region.readsMapping).toBe(true);
    expect([...region.refs]).toEqual(["AWS::Region"]);
    expect(() => conditionReads(template, "Nowhere")).toThrow(CfnError);
  });

  it("measures minified sizes (IAM characters, Organizations bytes)", () => {
    expect(iamSize({ a: "b" })).toBe(9);
    expect(orgSizeBytes({ a: "é" })).toBe(10);
  });
});

// ---- the member templates ----------------------------------------------------
// Rendered for one account and region, the way a stack instance would be: which resources exist where, that Defend is
// absent unless the signed record turned it on for that account, and, through the policy evaluator, that the read role
// may simulate a principal's policy and still nothing it should not.

const MEMBER = "infra/cloudformation/wardensec-member.yaml";
const MEMBER_DEFEND = "infra/cloudformation/wardensec-member-defend.yaml";
const GLOBAL = "us-east-1";
const ELSEWHERE = "eu-central-1";
const ACCT = "222222222222";
const HUB_ACCT = "111111111111";

const load = (file: string) => parseTemplate(readFileSync(join(ROOT, file), "utf8"));
const resourcesOf = (t: CfnObject): Record<string, CfnObject> => t.Resources as Record<string, CfnObject>;

/** The logical ids a stack of this template would create with these parameters, in this account and region. */
function created(t: CfnObject, region: string, account: string, refs: Record<string, string | string[]>): string[] {
  const conditions = evaluateConditions(t, {
    pseudo: { "AWS::Region": region, "AWS::AccountId": account, "AWS::Partition": "aws" },
    refs: { HubAccountId: "999999999999", ...refs },
    getAtts: {},
  });
  return Object.entries(resourcesOf(t))
    .filter(([, r]) => r.Condition === undefined || conditions[String(r.Condition)] === true)
    .map(([id]) => id)
    .sort();
}

describe("wardensec-member.yaml", () => {
  const t = load(MEMBER);
  // SbomExportAccount empty, as the release's default: no account makes the SBOM export role.
  const refs = {
    GlobalRegion: GLOBAL,
    HubAccountId: HUB_ACCT,
    HubRegion: ELSEWHERE,
    HubClusterName: "prod-1",
    RegionalAuditOnly: "no",
    ReconEnabled: "no",
    SbomExportAccount: "",
  };

  // The ECR push forwarder joins the forwarder in every account and region. This test's subject changed:
  // the forwarder and the integrity rule join every region, and the
  // forward role joins the read role in the global region.
  it("makes the read role and its four policies once per account, in the global region, and nothing Defend", () => {
    expect(created(t, GLOBAL, ACCT, refs)).toEqual([
      "Boundary",
      "DenyDataPlane",
      "DenySecrets",
      "ReadExtras",
      "SpokeRole",
      "TrailForwardBoundary",
      "TrailForwardRole",
      "TrailForwarder",
      "TrailForwarderEcr",
      "TrailIntegrity",
    ]);
    expect(created(t, ELSEWHERE, ACCT, refs)).toEqual(["TrailForwarder", "TrailForwarderEcr", "TrailIntegrity"]);
    // The hub account's read and forward roles are the hub stack's, so its member stacks hold no IAM at all; they alone
    // forward the assumptions of the hub's StackSets administration role.
    expect(created(t, GLOBAL, HUB_ACCT, refs)).toEqual([
      "TrailForwarder",
      "TrailForwarderEcr",
      "TrailIntegrity",
      "TrailStackSetAdmin",
    ]);
    // in the hub's own region the hub stack holds those rules under the same names, so the member makes none.
    expect(created(t, ELSEWHERE, HUB_ACCT, refs)).toEqual([]);
    expect(created(t, ELSEWHERE, HUB_ACCT, { ...refs, ReconEnabled: "yes" })).toEqual([]);
    expect(created(t, GLOBAL, HUB_ACCT, { ...refs, ReconEnabled: "yes" })).not.toContain("TrailRecon");
    expect(created(t, ELSEWHERE, ACCT, { ...refs, ReconEnabled: "yes" })).toEqual([
      "TrailForwarder",
      "TrailForwarderEcr",
      "TrailIntegrity",
      "TrailRecon",
    ]);
    expect(JSON.stringify([t.Parameters, t.Resources])).not.toMatch(/Defend/);
  });

  // the SBOM export role exists only in the account that administers Inspector, in the global region.
  it("makes the SBOM export role only in the account the export names, once, and nowhere else", () => {
    const named = { ...refs, SbomExportAccount: ACCT };
    expect(created(t, GLOBAL, ACCT, named)).toEqual(expect.arrayContaining(["SbomBoundary", "SbomRole"]));
    expect(created(t, ELSEWHERE, ACCT, named)).not.toContain("SbomRole");
    expect(created(t, GLOBAL, "444444444444", named)).not.toContain("SbomRole");
    expect(created(t, GLOBAL, ACCT, refs)).not.toContain("SbomRole");
  });

  it("keeps the spoke's logical ids and names, each with a deletion policy, so the live resources can be imported", () => {
    for (const id of ["Boundary", "DenyDataPlane", "DenySecrets", "ReadExtras", "SpokeRole"]) {
      expect(resourcesOf(t)[id]?.DeletionPolicy, id).toBe("Delete");
    }
    const role = resourcesOf(t).SpokeRole as CfnObject;
    expect((role.Properties as CfnObject).RoleName).toEqual({ Ref: "SpokeRoleName" });
  });

  it("allows the read role SimulatePrincipalPolicy and still denies SimulateCustomPolicy, by the evaluator", () => {
    const docs = extractPolicyDocuments(t);
    const doc = (id: string) =>
      renderJson(placeholderDoc(findPolicyDoc(docs, id), SPOKE_MAP), INSTALL_VALUES, { strict: true }) as Policy;
    const denySecrets = doc("DenySecrets");
    const offEstate = (denySecrets.Statement as Statement[]).find((s) => s.Sid === "GDenyOffEstateUse");
    const notEquals = offEstate?.Condition?.StringNotEqualsIfExists as Record<string, Values>;
    const vpce = asList(notEquals["aws:SourceVpce"])[0];
    const role = `arn:aws:iam::${INSTALL_VALUES.SPOKE_ACCT as string}:role/Wardensec-Spoke-ReadOnly`;
    const ask = (action: string) =>
      evaluate(
        {
          // SecurityAudit's grant stands in as an Allow of the action itself; the question is what the ceiling and the
          // three Warden documents leave of it.
          identity: [
            { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: action, Resource: "*" }] },
            doc("ReadExtras"),
            denySecrets,
            doc("DenyDataPlane"),
          ],
          boundary: doc("Boundary"),
        },
        {
          principal: role,
          action,
          resource: role,
          context: { "aws:SourceVpce": vpce as string, "aws:ViaAWSService": "false" },
        },
      );
    expect(ask("iam:SimulatePrincipalPolicy").verdict).toBe("allow");
    expect(ask("iam:SimulateCustomPolicy").verdict).toBe("explicit deny");
    expect(ask("iam:SimulateCustomPolicy").deniedBy.join(" ")).toMatch(/DenyCompact|B2DenyDataPlane/);
    expect(ask("secretsmanager:GetSecretValue").verdict).toBe("explicit deny");
  });

  // Lambda authorises an alias invoke on the version it resolves to.
  it("admits the three functions' versions in the boundary; the unqualified ARN, $LATEST and other functions stay out", () => {
    const docs = extractPolicyDocuments(t);
    const doc = (id: string) =>
      renderJson(placeholderDoc(findPolicyDoc(docs, id), SPOKE_MAP), INSTALL_VALUES, { strict: true }) as Policy;
    const fn = (n: string) =>
      `arn:aws:lambda:${INSTALL_VALUES.REGION as string}:${INSTALL_VALUES.HUB_ACCT as string}:function:${n}`;
    const all = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] } as Policy;
    const ask = (resource: string, identity: Policy[] = [all]) =>
      evaluate(
        { identity, boundary: doc("Boundary") },
        { principal: "arn:aws:iam::000000000000:role/x", action: "lambda:InvokeFunction", resource },
      ).verdict;
    for (const n of ["wardensec-authority-notary", "wardensec-checks", "wardensec-advisories"]) {
      expect(ask(fn(`${n}:live`)), n).toBe("allow");
      expect(ask(fn(`${n}:9`)), n).toBe("allow");
      expect(ask(fn(n)), n).not.toBe("allow");
      // $LATEST: the read roles' Deny-DataPlane denies every invoke.
      expect(ask(fn(`${n}:$LATEST`), [all, doc("DenyDataPlane")]), n).toBe("explicit deny");
    }
    expect(ask(fn("wardensec-install:9"))).not.toBe("allow");
  });
});

describe("wardensec-spoke.yaml", () => {
  const t = load("infra/cloudformation/wardensec-spoke.yaml");

  it("allows principal simulation through the standalone spoke and keeps custom simulation denied", () => {
    const docs = extractPolicyDocuments(t);
    const doc = (id: string) =>
      renderJson(placeholderDoc(findPolicyDoc(docs, id), SPOKE_MAP), INSTALL_VALUES, { strict: true }) as Policy;
    const role = `arn:aws:iam::${INSTALL_VALUES.SPOKE_ACCT}:role/Wardensec-Spoke-ReadOnly`;
    const ask = (action: string) =>
      evaluate(
        {
          identity: [
            { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: action, Resource: "*" }] },
            doc("DenyDataPlane"),
          ],
          boundary: doc("Boundary"),
        },
        { principal: role, action, resource: role },
      ).verdict;
    expect(ask("iam:SimulatePrincipalPolicy")).toBe("allow");
    expect(ask("iam:SimulateCustomPolicy")).toBe("explicit deny");
  });

  it("admits the notary's alias and versions, and denies its unqualified ARN, $LATEST and every other function", () => {
    const docs = extractPolicyDocuments(t);
    const boundary = renderJson(placeholderDoc(findPolicyDoc(docs, "Boundary"), SPOKE_MAP), INSTALL_VALUES, {
      strict: true,
    }) as Policy;
    const fn = (n: string) =>
      `arn:aws:lambda:${INSTALL_VALUES.REGION as string}:${INSTALL_VALUES.HUB_ACCT as string}:function:${n}`;
    const ask = (resource: string) =>
      evaluate(
        {
          identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }],
          boundary,
        },
        { principal: "arn:aws:iam::000000000000:role/x", action: "lambda:InvokeFunction", resource },
      ).verdict;
    const N = "wardensec-authority-notary";
    expect(ask(fn(`${N}:live`))).toBe("allow");
    expect(ask(fn(`${N}:9`))).toBe("allow");
    expect(ask(fn(N))).toBe("explicit deny");
    expect(ask(fn(`${N}:$LATEST`))).toBe("explicit deny");
    expect(ask(fn("wardensec-checks:9"))).not.toBe("allow");
  });
});

describe("wardensec-member-defend.yaml", () => {
  const t = load(MEMBER_DEFEND);
  const params = t.Parameters as Record<string, CfnObject>;
  const on = {
    Hosting: "eks",
    DefendEnabled: "yes",
    GlobalRegion: GLOBAL,
    HubAccountId: ACCT,
    InstallId: "abcdefgh",
    FencePolicyArn: "",
    MemberExecutionRoleName: "",
    HubRegion: GLOBAL,
    EstateEgressCidrs: ["198.51.100.7/32"],
    BlockSets: "no",
    ProtectedPrincipals: [""],
  };

  it("leaves legacy member Defend on while omitting the fence writer", () => {
    const ids = created(t, GLOBAL, ACCT, { ...on, HubAccountId: "999988887777" });
    expect(ids).toEqual(expect.arrayContaining(["ActRole", "ActBoundary"]));
    expect(ids).not.toContain("FenceWriterFunction");
  });

  it("takes DefendEnabled with no default, only yes or no", () => {
    expect(params.DefendEnabled?.Default).toBeUndefined();
    expect(params.DefendEnabled?.AllowedValues).toEqual(["yes", "no"]);
  });

  // The policies Defend attaches to a contained identity, by name: deleting one would detach it from every identity
  // it contains, so turning Defend off (or leaving its scope) must never take one out of the stack.
  const CONTAINMENT = ["Wardensec-Defend-DenyAll", "Wardensec-Defend-DenyAllBoundary", "Wardensec-Defend-Perimeter"];
  const resources = t.Resources as Record<string, CfnObject>;
  const containment = (ids: string[]) =>
    ids.filter((id) => CONTAINMENT.includes(String((resources[id]?.Properties as CfnObject)?.ManagedPolicyName)));

  it("creates nothing but a placeholder when the account is not in the signed record, and in the global region only the containment policies", () => {
    const off = { ...on, DefendEnabled: "no" };
    expect(created(t, ELSEWHERE, ACCT, off)).toEqual(["Anchor"]);
    expect(created(t, GLOBAL, ACCT, off)).toEqual(["DenyAll", "DenyAllBoundary", "Perimeter"]);
  });

  // A stack must hold one resource, and the placeholder is the only thing in a Region that holds nothing else.
  it("holds the placeholder exactly where the stack would otherwise hold no resource", () => {
    for (const region of [GLOBAL, ELSEWHERE, "ap-south-1"])
      for (const HubRegion of [GLOBAL, ELSEWHERE])
        for (const DefendEnabled of ["yes", "no"])
          for (const BlockSets of ["yes", "no"]) {
            const ids = created(t, region, ACCT, { ...on, HubRegion, DefendEnabled, BlockSets });
            const rest = ids.filter((id) => id !== "Anchor");
            const at = `${region} hub ${HubRegion} defend ${DefendEnabled} block sets ${BlockSets}`;
            expect(ids.length, at).toBeGreaterThan(0);
            expect(ids.includes("Anchor"), at).toBe(rest.length === 0);
          }
  });

  it("removes no containment policy when Defend turns off, so no update can release a contained identity", () => {
    expect(containment(Object.keys(resources)).sort()).toEqual(["DenyAll", "DenyAllBoundary", "Perimeter"]);
    for (const region of [GLOBAL, ELSEWHERE]) {
      const before = containment(created(t, region, ACCT, on));
      const after = containment(created(t, region, ACCT, { ...on, DefendEnabled: "no" }));
      expect(
        before.filter((id) => !after.includes(id)),
        region,
      ).toEqual([]);
    }
    expect(containment(created(t, GLOBAL, ACCT, on)).sort()).toEqual(["DenyAll", "DenyAllBoundary", "Perimeter"]);
    // Whatever the egress set, block sets or protected identities, the three stay.
    for (const v of [
      { EstateEgressCidrs: [""] },
      { BlockSets: "yes" },
      { ProtectedPrincipals: ["arn:aws:iam::1:role/x"] },
    ])
      expect(containment(created(t, GLOBAL, ACCT, { ...on, ...v, DefendEnabled: "no" })).sort()).toEqual([
        "DenyAll",
        "DenyAllBoundary",
        "Perimeter",
      ]);
  });

  it("makes the roles, the fixed policies and the perimeter once, in the global region, and only a placeholder elsewhere", () => {
    const global = created(t, GLOBAL, ACCT, on);
    expect(global).toEqual(
      [
        "ActActions1",
        "ActActions2",
        "ActActions3",
        // the perimeter and fence statements take the permission policy to a fourth part.
        "ActActions4",
        // the fence recovery statements (the revert-mode marker, its untag, the ready and recovery invokes) and the
        // function-only IAM deny take it to a fifth, which holds the access-entry restores moved out of the fourth.
        "ActActions5",
        "ActGuard",
        "ActRole",
        "DenyAll",
        "DenyAllBoundary",
        // the fence writer, its role, log, pinned version and alias.
        "FenceWriterAlias",
        // the fence writer's boundary, beside the act and Kubernetes roles' ones.
        // the fence writer's own Enforce code signing config, trusting the hub's profile.
        "FenceWriterCodeSigningConfig",
        "FenceWriterFunction",
        "FenceWriterLogGroup",
        // recovery: the alias the act role invokes only in revert mode, to remove a fence whose policy reads back
        // different from what was written; ready: the alias an act invokes first, which answers only from a writer that speaks
        // the verifier's request shape, so a verifier and a writer of different releases never write past each other.
        "FenceWriterReadyAlias",
        "FenceWriterRecoveryAlias",
        "FenceWriterRole",
        "FenceWriterVersion",
        "K8sRole",
        "Perimeter",
      ].sort(),
    );
    // Defend's writes there reach the pager through the member stack's forwarder; this stack sends nothing anywhere.
    expect(created(t, ELSEWHERE, ACCT, on)).toEqual(["Anchor"]);
    expect(created(t, ELSEWHERE, ACCT, { ...on, BlockSets: "yes" })).not.toContain("Anchor");
  });

  // review: Lambda takes code only from a bucket in the function's region, and the release bucket is in the hub's
  // region, so the writer runs there while its role is made with the rest of IAM in the global region.
  it("runs the fence writer in the hub's region, where the release bucket is, and makes its role in the global region", () => {
    const hubElsewhere = { ...on, HubRegion: ELSEWHERE };
    const writer = (ids: string[]) => ids.filter((id) => id.startsWith("FenceWriter"));
    // The administrator foundation owns the ceiling before the global role is created.
    expect(writer(created(t, GLOBAL, ACCT, hubElsewhere))).toEqual(["FenceWriterRole"]);
    expect(writer(created(t, ELSEWHERE, ACCT, hubElsewhere))).toEqual([
      "FenceWriterAlias",
      "FenceWriterCodeSigningConfig",
      "FenceWriterFunction",
      "FenceWriterLogGroup",
      "FenceWriterReadyAlias",
      "FenceWriterRecoveryAlias",
      "FenceWriterVersion",
    ]);
    expect(writer(created(t, "eu-west-1", ACCT, hubElsewhere))).toEqual([]);
    const fn = resourcesOf(t).FenceWriterFunction?.Properties as CfnObject;
    const code = fn.Code as CfnObject;
    // The writer runs the exact protected copy produced by the hub's signing profile.
    expect(code.S3Bucket).toEqual({ "Fn::Sub": `wardensec-templates-\${HubAccountId}-\${HubRegion}-\${InstallId}` });
    expect(code.S3ObjectVersion).toEqual({ Ref: "FenceWriterSignedVersion" });
    expect(code.S3Key).toEqual({ Ref: "FenceWriterSignedKey" });
    // the release's own zip is read only by the signing job, in this account, so the base stack's release bucket never
    // lets the organisation read it (there is no FenceWriterZipInOrg): every object is in-account only.
    const base = readFileSync(join(ROOT, "infra/cloudformation/wardensec-base.yaml"), "utf8");
    expect(base).not.toContain("FenceWriterZip");
    expect(base).not.toContain("wardensec-fence-writer.zip");
    expect(base).not.toContain('"aws:PrincipalOrgID"');
  });

  // block sets are opt-in; with them on, every region gets the two empty sets, and us-east-1 also the CloudFront pair.
  // Off, or with Defend off, none.
  it("makes the block sets only when they are signed on", () => {
    const sets = (region: string, refs: Record<string, string | string[]>) =>
      created(t, region, ACCT, refs).filter((id) => id.startsWith("BlockSet"));
    expect(sets(ELSEWHERE, on)).toEqual([]);
    expect(sets(ELSEWHERE, { ...on, BlockSets: "yes" })).toEqual(["BlockSetV4", "BlockSetV6"]);
    expect(sets("us-east-1", { ...on, BlockSets: "yes" })).toEqual([
      "BlockSetCloudFrontV4",
      "BlockSetCloudFrontV6",
      "BlockSetV4",
      "BlockSetV6",
    ]);
    expect(sets(ELSEWHERE, { ...on, BlockSets: "yes", DefendEnabled: "no" })).toEqual([]);
    expect(params.BlockSets?.Default).toBe("no");
  });

  it("renders a perimeter that can only deny, and leaves the egress statement out when the estate has none", () => {
    const doc = (egress: string[]) =>
      normalise(findPolicyDoc(extractPolicyDocuments(t), "Perimeter"), {
        refs: { EstateEgressCidrs: egress },
        getAtts: {},
        conditions: { HasEgress: egress.length > 0 },
      }) as unknown as { Statement: Statement[] };
    const full = doc(["198.51.100.7/32"]);
    expect(full.Statement.map((s) => s.Sid)).toEqual([
      "WardensecInstanceVpc",
      "WardensecInstanceAddress",
      "WardensecEstateEgress",
    ]);
    for (const s of full.Statement) expect([s.Effect, s.Action, s.Resource]).toEqual(["Deny", "*", "*"]);
    expect(doc([]).Statement.map((s) => s.Sid)).toEqual(["WardensecInstanceVpc", "WardensecInstanceAddress"]);
    const perimeter = { Version: "2012-10-17", Statement: full.Statement } as Policy;
    const role = `arn:aws:iam::${ACCT}:role/workload`;
    const call = (context: Record<string, string>) =>
      evaluate(
        {
          identity: [
            { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] },
            perimeter,
          ],
        },
        { principal: role, action: "s3:ListAllMyBuckets", resource: "*", context },
      ).verdict;
    expect(call({ "aws:SourceIp": "198.51.100.7", "aws:ViaAWSService": "false" })).toBe("allow");
    expect(call({ "aws:SourceIp": "203.0.113.99", "aws:ViaAWSService": "false" })).toBe("explicit deny");
    expect(call({ "aws:SourceIp": "203.0.113.99", "aws:ViaAWSService": "true" })).toBe("allow");
  });
});

// ---- hub, cluster and self-test consolidation -------------------------------

describe("the hub, cluster and self-test stacks", () => {
  it("absorbs Defend's resident-cluster pieces under DefendEnabled, and renders off exactly as without Defend", () => {
    const t = load("infra/cloudformation/wardensec-cluster.yaml");
    const refs = {
      NodeRoleArn: "",
      ExistingOidcProviderArn: "",
      ExistingPodIdentityAddon: "",
      VerifierSecurityGroupId: "sg-0123456789abcdef0",
    };
    const off = created(t, GLOBAL, ACCT, { ...refs, DefendEnabled: "no" });
    const on = created(t, GLOBAL, ACCT, { ...refs, DefendEnabled: "yes" });
    expect(on.filter((id) => !off.includes(id))).toEqual(["DefendAccessEntry"]);
    expect(off.some((id) => /Defend|Enclave/.test(id))).toBe(false);
    expect((t.Parameters as Record<string, CfnObject>).DefendEnabled?.Default).toBe("no");
    const entry = resourcesOf(t).DefendAccessEntry?.Properties as CfnObject;
    expect([entry.Type, entry.Username, entry.KubernetesGroups, entry.AccessPolicies]).toEqual([
      "STANDARD",
      "wardensec-defend:{{SessionName}}",
      ["wardensec-defend"],
      undefined,
    ]);
  });

  it("excludes Warden nodes from external load balancer registration", () => {
    const t = load("infra/cloudformation/wardensec-cluster.yaml");
    const lt = resourcesOf(t).NodeLaunchTemplate?.Properties as { LaunchTemplateData: CfnObject };
    expect(lt.LaunchTemplateData.UserData).toEqual({
      "Fn::Base64":
        '[settings.kubernetes.node-labels]\n"node.kubernetes.io/exclude-from-external-load-balancers" = "true"\n',
    });
  });

  it("defaults to two nodes and sizes the node group from that one parameter", () => {
    const t = load("infra/cloudformation/wardensec-cluster.yaml");
    const count = (t.Parameters as Record<string, CfnObject>).NodeCount;
    expect([count?.Default, count?.MinValue]).toEqual([2, 1]);
    expect(embeddedNode.nodeCount).toBe(count?.Default);
    const group = resourcesOf(t).NodeGroup?.Properties as { ScalingConfig: CfnObject };
    expect(group.ScalingConfig).toEqual({
      MinSize: { Ref: "NodeCount" },
      MaxSize: { Ref: "NodeCount" },
      DesiredSize: { Ref: "NodeCount" },
    });
  });

  it("defaults to a non-burstable instance type and keeps the type an open choice", () => {
    const t = load("infra/cloudformation/wardensec-cluster.yaml");
    const types = (t.Parameters as Record<string, CfnObject>).InstanceTypes;
    expect(types?.Type).toBe("CommaDelimitedList");
    expect(types?.Default).toBe("m5.large");
    expect(embeddedNode.instanceType).toBe(types?.Default);
    expect(
      String(types?.Default)
        .split(",")
        .filter((type) => /^t\d/.test(type.trim())),
    ).toEqual([]);
    expect([types?.AllowedValues, types?.AllowedPattern]).toEqual([undefined, undefined]);
    const group = resourcesOf(t).NodeGroup?.Properties as CfnObject;
    expect(group.InstanceTypes).toEqual({ Ref: "InstanceTypes" });
  });

  it("offers only AMIs whose root volume fits the launch template's 2 GiB /dev/xvda: Bottlerocket's OS volume", () => {
    const t = load("infra/cloudformation/wardensec-cluster.yaml");
    const lt = resourcesOf(t).NodeLaunchTemplate?.Properties as { LaunchTemplateData: CfnObject };
    const disks = lt.LaunchTemplateData.BlockDeviceMappings as { DeviceName: string; Ebs: { VolumeSize: unknown } }[];
    expect(disks.find((d) => d.DeviceName === "/dev/xvda")?.Ebs.VolumeSize).toBe(2);
    const allowed = (t.Parameters as Record<string, CfnObject>).AmiType?.AllowedValues as string[];
    expect(allowed.length).toBeGreaterThan(0);
    expect(allowed.filter((ami) => !ami.startsWith("BOTTLEROCKET_"))).toEqual([]);
  });

  it("makes the model-invoke role and its endpoint only while models are chosen, and the application always", () => {
    const t = load("infra/cloudformation/wardensec-hub.yaml");
    // Every parameter at its default (or empty), the way a first launch leaves the ones it does not name.
    const defaults = Object.fromEntries(
      Object.entries(t.Parameters as Record<string, CfnObject>).map(([k, v]) => [
        k,
        String(v.Type).startsWith("CommaDelimitedList") ? [String(v.Default ?? "")] : String(v.Default ?? ""),
      ]),
    );
    const base = { ...defaults, GlobalRegion: GLOBAL };
    const conditions = (models: string[]) =>
      evaluateConditions(t, {
        pseudo: { "AWS::Region": ELSEWHERE, "AWS::AccountId": HUB_ACCT, "AWS::Partition": "aws" },
        refs: { ...base, AgentModelArns: models.length === 0 ? [""] : models },
        getAtts: {},
      });
    const r = resourcesOf(t);
    expect([
      r.AgentInvokeRole?.Condition,
      resourcesOf(load("infra/cloudformation/wardensec-boundaries.yaml")).AgentInvokeBoundary?.Condition,
      r.BedrockRuntimeEndpoint?.Condition,
    ]).toEqual(["AgentsOn", "AgentsOn", "AgentEndpoint"]);
    expect(conditions([]).AgentsOn).toBe(false);
    expect(conditions(["arn:aws:bedrock:eu-central-1::foundation-model/m"]).AgentEndpoint).toBe(true);
    const props = (id: string) => (r[id] as CfnObject).Properties as CfnObject;
    expect(props("AgentInvokeRole").RoleName).toBe("Wardensec-Agent-Invoke");
    expect(props("BedrockRuntimeEndpoint").PrivateDnsEnabled).toBe(false);
    // No AppRegistry application (closed to new accounts); tools/hub-template.test.ts holds that.
    expect(r.Application).toBeUndefined();
  });

  it("ships no self-test or sandbox template", () => {
    expect(() => readFileSync(join(ROOT, "infra/cloudformation/wardensec-selftest.yaml"))).toThrow();
    expect(() => readFileSync(join(ROOT, "infra/cloudformation/wardensec-sandbox.yaml"))).toThrow();
  });
});

// ---- the event lane's path (5.) -------------------------------------------
// Rendered for one install and asked of the policy evaluator: who may put events on the hub bus, who may fill and who
// may drain each queue, what the forward role may do, and that the scanner reaches its two lane queues and no other
// queue through every layer (its own policy, its boundary, its denies, the organisation guard and the RCP).

describe("the event lane's path", () => {
  const values = { ...INSTALL_VALUES, ORG_ID: "o-abcdefghij" };
  const hubT = load("infra/cloudformation/wardensec-hub.yaml");
  const memberT = load(MEMBER);
  const H = INSTALL_VALUES.HUB_ACCT as string;
  const R = INSTALL_VALUES.REGION as string;
  const OTHER = "333333333333";
  const bus = `arn:aws:events:${R}:${H}:event-bus/wardensec-trail`;
  const forward = (acct: string) => `arn:aws:iam::${acct}:role/Wardensec-Trail-Forward`;
  const hubDocs = [
    ...extractPolicyDocuments(hubT),
    ...extractPolicyDocuments(load("infra/cloudformation/wardensec-boundaries.yaml")),
  ];
  const render = (doc: unknown): Policy => renderJson(doc, values, { strict: true }) as Policy;
  const hubDoc = (id: string, path = "PolicyDocument", map = HUB_TEMPLATE_MAP) =>
    render(placeholderDoc(findPolicyDoc(hubDocs, id, path), map));
  // An organisation policy is an allow-list: each level carries AWS's full-access policy beside Warden's.
  const FULL: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
  const busPolicy = (org: boolean): Policy => {
    const resources = resourcesOf(load("infra/cloudformation/wardensec-boundaries.yaml"));
    const map = { ...HUB_TEMPLATE_MAP, conditions: { ...HUB_TEMPLATE_MAP.conditions, HasOrg: org } };
    const busMap = { ...map, getAtts: { ...map.getAtts, "TrailBus.Arn": bus, "TrailForwardRole.Arn": forward(H) } };
    const statements = ["TrailBusPermission", "TrailBusDenyOtherWriters"].map((id) =>
      normalise(((resources[id] as CfnObject).Properties as CfnObject).Statement as CfnObject, busMap),
    );
    return render({ Version: "2012-10-17", Statement: statements });
  };

  it("admits assumed forward roles within the organization without a service source account", () => {
    const put = (policy: Policy, principalAcct: string, org = "o-abcdefghij") =>
      evaluate(
        { identity: [FULL], resource: policy },
        {
          principal: forward(principalAcct),
          action: "events:PutEvents",
          resource: bus,
          resourceAccount: H,
          sessionArn: `arn:aws:sts::${principalAcct}:assumed-role/Wardensec-Trail-Forward/events`,
          context: { "aws:PrincipalAccount": principalAcct, "aws:PrincipalOrgID": org },
        },
      ).verdict;
    const org = busPolicy(true);
    expect(put(org, OTHER)).toBe("allow");
    expect(put(org, OTHER, "")).not.toBe("allow");
    expect(put(org, OTHER, "o-zzzzzzzzzz")).not.toBe("allow");
    expect(
      evaluate(
        { identity: [FULL], resource: org },
        {
          principal: `arn:aws:iam::${OTHER}:role/Admin`,
          action: "events:PutEvents",
          resource: bus,
          resourceAccount: H,
          context: { "aws:PrincipalAccount": OTHER, "aws:PrincipalOrgID": "o-abcdefghij" },
        },
      ).verdict,
    ).not.toBe("allow");
    const single = busPolicy(false);
    expect(put(single, H)).toBe("allow");
    expect(put(single, OTHER)).not.toBe("allow");
    for (const resource of [org, single]) {
      expect(
        evaluate(
          { identity: [FULL], resource },
          {
            principal: `arn:aws:iam::${H}:role/Unrelated`,
            action: "events:PutEvents",
            resource: bus,
            resourceAccount: H,
            context: { "aws:PrincipalAccount": H },
          },
        ).verdict,
      ).toBe("explicit deny");
    }
  });

  it("separates scanner and lane state from the console, checks and pairing writers", () => {
    const principal = `arn:aws:iam::${H}:role/Wardensec-Hub-ReadOnly`;
    const state = `arn:aws:s3:::${INSTALL_VALUES.STATE_BUCKET}`;
    const root = `wardensec/${INSTALL_VALUES.INSTALL_ID}/`;
    const boundary = hubDoc("Boundary");
    const identity = [hubDoc("ReadExtras"), hubDoc("DenyDataPlane")];
    const context = { "aws:SecureTransport": "true", "s3:if-none-match": "*" };
    for (const enabled of [false, true]) {
      const bucket = hubDoc("StateBucketPolicy", "PolicyDocument", {
        ...HUB_TEMPLATE_MAP,
        conditions: {
          ...HUB_TEMPLATE_MAP.conditions,
          CreateConsole: enabled,
          HasChecks: enabled,
          HasAnalyst: enabled,
          HasAuditor: enabled,
          DefendOn: enabled,
          IsEcs: enabled,
        },
      });
      const documents = { identity, boundary, resource: bucket };
      for (const [action, path] of [
        ["s3:GetObject", "console/intent-key.json"],
        ["s3:GetObjectVersion", "console/intent-key.json"],
        ["s3:PutObject", "console/defend/act.json"],
        ["s3:PutObject", "checks/rate/slot.json"],
        ["s3:PutObject", "pair/request.json"],
      ] as const) {
        const request = { principal, action, resource: state + "/" + root + path, context };
        for (const docs of [
          documents,
          { identity },
          { identity: [FULL], boundary },
          { identity: [FULL], resource: bucket },
        ])
          expect(evaluate(docs, request).verdict, action + " " + path).toBe("explicit deny");
      }
      const object = (action: string, path: string) =>
        evaluate(documents, { principal, action, resource: state + "/" + root + path, context }).verdict;
      expect(object("s3:PutObject", "console/runs/request.json")).toBe("explicit deny");
      expect(object("s3:GetObject", "console/runs/request.json")).toBe("allow");
      expect(object("s3:PutObject", "runs/run.manifest.json")).toBe("allow");
      expect(object("s3:PutObject", "lane/hits/entry.json")).toBe("allow");
      const list = (prefix: string) =>
        evaluate(documents, {
          principal,
          action: "s3:ListBucket",
          resource: state,
          context: { ...context, "s3:prefix": root + prefix },
        }).verdict;
      for (const prefix of ["", "con", "console/", "console/d", "console/defend/", "console/defend/pending/"])
        expect(list(prefix), prefix).toBe("explicit deny");
      expect(evaluate(documents, { principal, action: "s3:ListBucket", resource: state, context }).verdict).toBe(
        "explicit deny",
      );
      for (const prefix of [
        "runs/",
        "profiles/log/runs/",
        "lane/hits/",
        "footprint/",
        "console/runs/",
        "console/runs/preview-",
      ])
        expect(list(prefix), prefix).toBe("allow");
      if (enabled)
        expect(
          evaluate(
            { identity: [FULL], resource: bucket },
            {
              principal: `arn:aws:iam::${H}:role/Wardensec-Console`,
              action: "s3:GetObject",
              resource: state + "/" + root + "console/intent-key.json",
              context,
            },
          ).verdict,
        ).toBe("allow");
    }
  });

  it("lets only the bus's own rule fill each lane queue, and only the scanner drain it", () => {
    for (const [policyId, queue, rule] of [
      ["LaneQueuePolicy", "wardensec-lane", "wardensec-lane-in"],
      ["LaneQueuePolicy", "wardensec-lane", "wardensec-lane-recon-in"],
      ["LanePriorityQueuePolicy", "wardensec-lane-priority", "wardensec-lane-priority-in"],
    ] as const) {
      const policy = hubDoc(policyId);
      const arn = `arn:aws:sqs:${R}:${H}:${queue}`;
      const send = (sourceArn: string | undefined) =>
        evaluate(
          { identity: [FULL], resource: policy },
          {
            principal: "events.amazonaws.com",
            action: "sqs:SendMessage",
            resource: arn,
            resourceAccount: H,
            context: sourceArn === undefined ? {} : { "aws:SourceArn": sourceArn },
          },
        ).verdict;
      expect(send(`arn:aws:events:${R}:${H}:rule/wardensec-trail/${rule}`), policyId).toBe("allow");
      expect(send(`arn:aws:events:${R}:${H}:rule/other`), policyId).not.toBe("allow");
      const deploy = `arn:aws:iam::${H}:role/Wardensec-Deploy`;
      const asks = (principal: string, action: string) =>
        evaluate(
          {
            identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "sqs:*", Resource: "*" }] }],
            resource: policy,
          },
          { principal, action, resource: arn, resourceAccount: H },
        ).verdict;
      expect(asks(deploy, "sqs:SendMessage"), policyId).toBe("explicit deny");
      for (const action of ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:PurgeQueue"]) {
        expect(asks(deploy, action), `${policyId} ${action}`).toBe("explicit deny");
        expect(asks(`arn:aws:iam::${H}:role/Wardensec-Hub-ReadOnly`, action), `${policyId} ${action}`).toBe("allow");
      }
    }
  });

  it("lets the scanner receive and delete on the two lane queues, through every layer, and no other queue", () => {
    const scanner = `arn:aws:iam::${H}:role/Wardensec-Hub-ReadOnly`;
    const scp = renderJson(loadOrgJson("scp"), values, { strict: true }) as Policy;
    const rcp = renderJson(loadOrgJson("rcp"), values, { strict: true }) as Policy;
    const denySecrets = hubDoc("DenySecrets");
    const offEstate = (denySecrets.Statement as Statement[]).find((x) => x.Sid === "GDenyOffEstateUse");
    const notEquals = offEstate?.Condition?.StringNotEqualsIfExists as Record<string, Values>;
    const vpce = asList(notEquals["aws:SourceVpce"])[0];
    const ask = (action: string, queue: string) =>
      evaluate(
        {
          identity: [hubDoc("ReadExtras"), denySecrets, hubDoc("DenyDataPlane")],
          boundary: hubDoc("Boundary"),
          scps: [[FULL, scp]],
          rcps: [[{ ...FULL, Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }] }, rcp]],
        },
        {
          principal: scanner,
          action,
          resource: `arn:aws:sqs:${R}:${H}:${queue}`,
          context: { "aws:SourceVpce": vpce as string, "aws:ViaAWSService": "false" },
        },
      ).verdict;
    for (const q of ["wardensec-lane", "wardensec-lane-priority"]) {
      expect(ask("sqs:ReceiveMessage", q), q).toBe("allow");
      expect(ask("sqs:DeleteMessage", q), q).toBe("allow");
    }
    // Warden's other queues and anyone else's stay unreadable; the scanner never sends or purges.
    for (const q of ["wardensec-defend-trail", "wardensec-defend-intake", "orders", "wardensec-lanes-x"]) {
      expect(ask("sqs:ReceiveMessage", q), q).not.toBe("allow");
      expect(ask("sqs:DeleteMessage", q), q).not.toBe("allow");
    }
    expect(ask("sqs:SendMessage", "wardensec-lane")).not.toBe("allow");
    expect(ask("sqs:PurgeQueue", "wardensec-lane")).not.toBe("allow");
  });

  it("gives the forward role PutEvents on the hub bus alone, assumable by this account's own rules alone", () => {
    const memberDocs = extractPolicyDocuments(memberT);
    const doc = (id: string, path: string) =>
      render(placeholderDoc(findPolicyDoc(memberDocs, id, path), SPOKE_MAP)) as Policy;
    const role = forward(INSTALL_VALUES.SPOKE_ACCT as string);
    const can = (action: string, resource: string) =>
      evaluate(
        {
          identity: [doc("TrailForwardRole", "Policies[0].PolicyDocument")],
          boundary: doc("TrailForwardBoundary", "PolicyDocument"),
          resource: resource === bus ? busPolicy(true) : null,
        },
        {
          principal: role,
          action,
          resource,
          resourceAccount: H,
          context: { "aws:SourceAccount": INSTALL_VALUES.SPOKE_ACCT as string, "aws:PrincipalOrgID": "o-abcdefghij" },
        },
      ).verdict;
    expect(can("events:PutEvents", bus)).toBe("allow");
    expect(can("events:PutEvents", `arn:aws:events:${R}:${H}:event-bus/default`)).not.toBe("allow");
    expect(can("sqs:SendMessage", `arn:aws:sqs:${R}:${H}:wardensec-lane`)).not.toBe("allow");
    const trust = doc("TrailForwardRole", "AssumeRolePolicyDocument");
    const spoke = INSTALL_VALUES.SPOKE_ACCT as string;
    const assume = (sourceAccount: string, rule: string) =>
      evaluate(
        { identity: [FULL], resource: trust },
        {
          principal: "events.amazonaws.com",
          action: "sts:AssumeRole",
          resource: role,
          resourceAccount: spoke,
          context: {
            "aws:SourceAccount": sourceAccount,
            "aws:SourceArn": `arn:aws:events:eu-west-1:${sourceAccount}:rule/${rule}`,
          },
        },
      ).verdict;
    expect(assume(spoke, "wardensec-trail")).toBe("allow");
    expect(assume(spoke, "wardensec-trail-integrity")).toBe("allow");
    expect(assume(OTHER, "wardensec-trail")).not.toBe("allow");
    expect(assume(spoke, "wardensec-trail-unowned")).not.toBe("allow");
    expect(assume(spoke, "someone-elses-rule")).not.toBe("allow");
  });

  it("guards the forwarders: the organization guard denies their edits to all but the deploy roles", () => {
    const scp = renderJson(loadOrgJson("scp"), values, { strict: true }) as Policy;
    const edit = (principal: string, action: string, rule: string) =>
      evaluate(
        { identity: [FULL], scps: [[FULL, scp]] },
        { principal, action, resource: `arn:aws:events:eu-west-1:${OTHER}:rule/${rule}` },
      ).verdict;
    const admin = `arn:aws:iam::${OTHER}:role/Admin`;
    for (const action of [
      "events:PutRule",
      "events:DeleteRule",
      "events:DisableRule",
      "events:RemoveTargets",
      "events:PutTargets",
    ]) {
      expect(edit(admin, action, "wardensec-trail"), action).toBe("explicit deny");
      expect(edit(admin, action, "wardensec-trail-integrity"), action).toBe("explicit deny");
      expect(edit(admin, action, "wardensec-trail/wardensec-lane-in"), action).toBe("explicit deny");
      expect(edit(admin, action, "team-rule"), action).toBe("allow");
      expect(edit(`arn:aws:iam::${OTHER}:role/stacksets-exec-abc`, action, "wardensec-trail"), action).toBe("allow");
    }
  });

  it("copies every lane event to the verifier's own intake queue, which the scanner can never read", () => {
    const defend = load("infra/cloudformation/wardensec-defend.yaml");
    const docs = extractPolicyDocuments(defend);
    const policy = renderJson(placeholderDoc(findPolicyDoc(docs, "IntakeQueuePolicy"), DEFEND_MAP), values, {
      strict: true,
    }) as Policy;
    const arn = `arn:aws:sqs:${R}:${H}:wardensec-defend-intake`;
    const all = [
      { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "sqs:*", Resource: "*" }] },
    ] as Policy[];
    const ask = (principal: string, action: string) =>
      evaluate({ identity: all, resource: policy }, { principal, action, resource: arn, resourceAccount: H }).verdict;
    expect(ask(`arn:aws:iam::${H}:role/Wardensec-Hub-ReadOnly`, "sqs:ReceiveMessage")).toBe("explicit deny");
    expect(ask(`arn:aws:iam::${H}:role/Wardensec-Hub-ReadOnly`, "sqs:DeleteMessage")).toBe("explicit deny");
    expect(ask(`arn:aws:iam::${H}:role/Wardensec-Defend-Verifier`, "sqs:ReceiveMessage")).toBe("allow");
    const rule = resourcesOf(defend).IntakeRule as CfnObject;
    expect(rule.Condition).toBe("DefendActive");
    expect((rule.Properties as CfnObject).EventBusName).toBe("wardensec-trail");
    expect((rule.Properties as CfnObject).Name).toBe("wardensec-defend-intake-in");
  });
});

// (row O8): one hub-bound forwarder, in every enabled region and the IAM region of every watched account, the hub's own
// included. built the rules, the bus and the role; this holds the path for each estate shape. The hub's own member
// stacks carry rules only and use the hub stack's forward role; a member account makes its role once, in the IAM
// region; and the organisation stack's StackSet never reaches the hub and builds the IAM region before the regions
// whose rules name its role.
describe("the hub-bound forwarder reaches the hub bus from every account and region", () => {
  const read = (f: string) => parseTemplate(readFileSync(join(ROOT, "infra/cloudformation", f), "utf8"));
  const member = read("wardensec-member.yaml");
  const HUB = "000000000000";
  const OTHER = "111111111111";
  const HOME = "ap-southeast-2";
  const GLOBAL = "us-east-1";
  const BUS = `arn:aws:events:${HOME}:${HUB}:event-bus/wardensec-trail`;
  type Res = { Type: string; Condition?: string; Properties?: CfnObject };
  const rendered = (account: string, region: string) => {
    const map = {
      pseudo: { "AWS::AccountId": account, "AWS::Region": region, "AWS::Partition": "aws" },
      refs: {
        // A Ref to one of the stack's own resources reads as its logical id; only the rules' targets are asserted.
        ...Object.fromEntries(
          [...Object.keys(member.Resources as CfnObject), ...Object.keys(member.Parameters as CfnObject)].map((id) => [
            id,
            `ref:${id}`,
          ]),
        ),
        ...SPOKE_MAP.refs,
        InstallId: "abcdefgh",
        HubAccountId: HUB,
        HubRegion: HOME,
        GlobalRegion: GLOBAL,
        RegionalAuditOnly: "no",
        ReconEnabled: "no",
        SpokeRoleName: "Wardensec-Spoke-ReadOnly",
      },
      getAtts: {},
    };
    const conditions = evaluateConditions(member, map);
    return Object.entries(member.Resources as Record<string, Res>)
      .filter(([, r]) => r.Condition === undefined || conditions[r.Condition] === true)
      .map(([id, r]) => ({
        id,
        type: r.Type,
        props: normalise(r.Properties ?? {}, { ...map, conditions }) as CfnObject,
      }));
  };
  const SHAPES: [string, string, string][] = [
    ["the hub, home region", HUB, HOME],
    ["the hub, IAM region", HUB, GLOBAL],
    ["a member account, IAM region", OTHER, GLOBAL],
    ["a member account, another enabled region", OTHER, "eu-west-1"],
  ];

  it("sends every account's write events and integrity edits to the one hub bus, under that account's forward role", () => {
    for (const [what, account, region] of SHAPES) {
      const res = rendered(account, region);
      const rules = res.filter((r) => r.type === "AWS::Events::Rule");
      // the hub's home region holds the hub stack's own forwarder (src/lane/hub-forwarder.test.ts), not these.
      const hubStackForwards = account === HUB && region === HOME;
      expect(rules.map((r) => r.id).sort(), what).toEqual(
        hubStackForwards
          ? []
          : [
              "TrailForwarder",
              "TrailForwarderEcr",
              "TrailIntegrity",
              ...(account === HUB ? ["TrailStackSetAdmin"] : []),
            ],
      );
      for (const r of rules)
        expect(r.props.Targets, `${what} ${r.id}`).toEqual([
          { Id: "hub", Arn: BUS, RoleArn: `arn:aws:iam::${account}:role/Wardensec-Trail-Forward` },
        ]);
    }
  });

  it("makes the forward role once per member account, in the IAM region, and never in the hub", () => {
    const iam = (account: string, region: string) =>
      rendered(account, region)
        .filter((r) => r.type.startsWith("AWS::IAM::"))
        .map((r) => r.id);
    expect(iam(HUB, HOME)).toEqual([]);
    expect(iam(HUB, GLOBAL)).toEqual([]);
    expect(iam(OTHER, "eu-west-1")).toEqual([]);
    expect(iam(OTHER, GLOBAL)).toEqual(expect.arrayContaining(["TrailForwardRole", "TrailForwardBoundary"]));
  });

  it("gives the hub's own rules, in any region, the hub stack's forward role", () => {
    const role = (read("wardensec-boundaries.yaml").Resources as Record<string, Res>).TrailForwardRole as Res;
    expect(role.Condition).toBeUndefined();
    expect(role.Properties?.RoleName).toBe("Wardensec-Trail-Forward");
    const trust = normalise(role.Properties?.AssumeRolePolicyDocument as CfnObject, {
      pseudo: { "AWS::AccountId": HUB, "AWS::Partition": "aws" },
      refs: {},
      getAtts: {},
      conditions: {},
    }) as { Statement: { Condition: { ArnLike: Record<string, string[]> } }[] };
    const patterns = trust.Statement[0]?.Condition.ArnLike["aws:SourceArn"] ?? [];
    const glob = (p: string, v: string) => new RegExp(`^${p.replace(/[.]/g, "\\.").replace(/\*/g, ".*")}$`).test(v);
    for (const region of [HOME, GLOBAL, "eu-west-1"])
      for (const rule of ["wardensec-trail", "wardensec-trail-integrity"])
        expect(
          patterns.some((pattern) => glob(pattern, `arn:aws:events:${region}:${HUB}:rule/${rule}`)),
          `${region} ${rule}`,
        ).toBe(true);
    expect(patterns.some((pattern) => glob(pattern, `arn:aws:events:${HOME}:${OTHER}:rule/wardensec-trail`))).toBe(
      false,
    );
    const bus = (read("wardensec-boundaries.yaml").Resources as Record<string, Res>).TrailBus as Res;
    expect(bus.Properties?.Name).toBe("wardensec-trail");
  });

  it("never reaches the hub by StackSet, and builds a member's IAM region before the regions that name its role", () => {
    const org = read("wardensec-org.yaml");
    const set = (org.Resources as Record<string, Res>).MemberStackSet?.Properties as CfnObject;
    // This test's subject changed: the targets are the gate's derived MemberAccountFilter and MemberAccounts.
    // DIFFERENCE always takes the hub away; INTERSECTION lists only what the gate derived, which never names the hub
    // (src/gate/derived/accounts.test.ts); NONE drops the group.
    const groupOf = (filter: string, listed: string[]) => {
      const refs = {
        HubAccountId: "111122223333",
        HubRegion: HOME,
        GlobalRegion: GLOBAL,
        TargetOus: ["ou-ab12-cdef3456"],
        MemberAccountFilter: filter,
        MemberAccounts: listed,
        // The org template's conditions read every parameter they name, the flow-log bucket's too.
        FlowLogBucket: "",
        MemberRegions: ["none"],
        ExistingResourcePolicy: "no",
        HubGuards: "attached",
      };
      const conditions = evaluateConditions(org, { refs, getAtts: {} });
      const g = normalise({ g: set.StackInstancesGroup as CfnValue }, { refs, getAtts: {}, conditions }) as CfnObject;
      return ((g.g ?? []) as CfnObject[])[0]?.DeploymentTargets ?? null;
    };
    expect(groupOf("DIFFERENCE", [""])).toEqual({
      OrganizationalUnitIds: ["ou-ab12-cdef3456"],
      Accounts: ["111122223333"],
      AccountFilterType: "DIFFERENCE",
    });
    expect(groupOf("DIFFERENCE", ["234567890123"])).toMatchObject({
      Accounts: ["111122223333", "234567890123"],
      AccountFilterType: "DIFFERENCE",
    });
    expect(groupOf("INTERSECTION", ["234567890123"])).toMatchObject({
      Accounts: ["234567890123"],
      AccountFilterType: "INTERSECTION",
    });
    expect(groupOf("NONE", [""])).toBeNull();
    // The group itself, as the template writes it when the filter is not NONE.
    const branches = (set.StackInstancesGroup as { "Fn::If": CfnValue[] })["Fn::If"];
    const group = (branches[2] as CfnObject[])[0] as CfnObject;
    const map = (one: boolean, others = ["none"]) => ({
      refs: { HubRegion: HOME, GlobalRegion: one ? HOME : GLOBAL, MemberRegions: others },
      getAtts: {},
      conditions: { OneRegion: one, MemberRegionsNone: others[0] === "none" },
    });
    expect(normalise(group.Regions as CfnObject, map(false))).toEqual([GLOBAL, HOME]);
    expect(normalise(group.Regions as CfnObject, map(true))).toEqual([HOME]);
    const prefs = set.OperationPreferences as CfnObject;
    expect(prefs.RegionConcurrencyType).toBe("SEQUENTIAL");
    expect(normalise(prefs.RegionOrder as CfnObject, map(false))).toEqual([GLOBAL, HOME]);
    // The other watched regions follow, so the role exists before any rule names it there too.
    for (const at of [group.Regions, prefs.RegionOrder])
      expect(normalise(at as CfnObject, map(false, ["ap-southeast-2", "sa-east-1"]))).toEqual([
        GLOBAL,
        HOME,
        "ap-southeast-2",
        "sa-east-1",
      ]);
  });
});

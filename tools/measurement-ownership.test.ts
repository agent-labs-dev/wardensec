import { describe, expect, it } from "vitest";
import { extractPolicyDocuments } from "./cfn.js";
import { INSTALL_VALUES, loadTemplate, placeholderDoc, TEMPLATES } from "./policy-docs.js";
import { asList, evaluate, type Policy, type Statement } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";

const account = String(INSTALL_VALUES.HUB_ACCT);
const prefix = `arn:aws:iam::${account}`;
const reader = `${prefix}:role/wardensec/IAM`;
const resources = [reader, `${prefix}:policy/wardensec/InventoryRead`, `${prefix}:policy/wardensec/InventoryBoundary`];
const actions = [
  "CreateRole",
  "UpdateRole",
  "UpdateRoleDescription",
  "DeleteRole",
  "UpdateAssumeRolePolicy",
  "PassRole",
  "PutRolePolicy",
  "DeleteRolePolicy",
  "AttachRolePolicy",
  "DetachRolePolicy",
  "PutRolePermissionsBoundary",
  "DeleteRolePermissionsBoundary",
  "CreatePolicy",
  "CreatePolicyVersion",
  "SetDefaultPolicyVersion",
  "DeletePolicyVersion",
  "DeletePolicy",
  "TagPolicy",
  "UntagPolicy",
  "TagRole",
  "UntagRole",
].map((name) => `iam:${name}`);
const none: Policy = { Version: "2012-10-17", Statement: [] };

// Maximize every allow, including a verifier session targeting the reader. Only unconditional denies count.
// The hub may itself host the member roles, and the arbitrary node-role parameter is set to the protected ARN.
function upperBound(doc: Policy): Policy {
  const statements: Statement[] = [];
  for (const { Condition, ...s } of doc.Statement) {
    if (s.Effect === "Deny" && (Condition || s.Sid === "NeverProtectedNamed")) continue;
    if (s.Effect === "Allow" && s.Resource)
      s.Resource = asList(s.Resource).map((r) => r.replace(/\$\{aws:[^}]+\}/gi, "*"));
    statements.push(s);
  }
  return { Version: "2012-10-17", Statement: statements };
}

describe.each(["eks", "ecs"])("administrator ownership of the measurement reader on %s", (hosting) => {
  const documents = TEMPLATES.flatMap((t) => {
    const map = {
      ...t.map,
      conditions: {
        ...t.map.conditions,
        IsEcs: hosting === "ecs",
        IsEks: hosting === "eks",
        ConsoleOnEks: hosting === "eks",
        ConsoleOnEcs: hosting === "ecs",
        HasNodeRole: hosting === "eks",
      },
    };
    const values = { ...INSTALL_VALUES, SPOKE_ACCT: account, NODE_ROLE_ARN: reader };
    return extractPolicyDocuments(loadTemplate(t))
      .filter((d) => d.type.startsWith("AWS::IAM::") && d.path !== "AssumeRolePolicyDocument")
      .map((d) => ({
        ...d,
        template: t.name,
        doc: renderJson<Policy>(placeholderDoc(d.doc, map), values, { strict: true }),
      }));
  });
  function policy(template: string, id: string, path = "PolicyDocument"): Policy {
    const found = documents.find((d) => d.template === template && d.logicalId === id && d.path === path);
    if (!found) throw new Error(`Missing ${template}/${id}/${path}`);
    return upperBound(found.doc as Policy);
  }
  const boundary = policy("base", "DeployBoundary");
  const deployTemplate = hosting === "ecs" ? "base-deploy-ecs" : "base-deploy";
  const deploy = {
    Version: "2012-10-17",
    Statement: documents
      .filter((d) => d.template === deployTemplate)
      .flatMap((d) => upperBound(d.doc as Policy).Statement),
  };
  const actGuard = policy("member-defend", "ActGuard");
  const writer = policy("member-defend", "FenceWriterRole", "Policies[0].PolicyDocument");
  function mutations(principal: string, identity: Policy, ceiling?: Policy) {
    const admitted: string[] = [];
    for (const action of actions)
      for (const resource of resources) {
        const req = { principal: `${prefix}:role/${principal}`, action, resource };
        if (
          evaluate(none, identity, req, account).verdict === "allow" &&
          (!ceiling || evaluate(none, ceiling, req, account).verdict === "allow")
        )
          admitted.push(`${action} ${resource}`);
      }
    return admitted;
  }

  it("denies mutation even through an open deployment window and a matching node-role parameter", () => {
    expect(mutations("Wardensec-Deploy", deploy, boundary)).toEqual([]);
    expect(
      evaluate(
        none,
        boundary,
        { principal: `${prefix}:role/Wardensec-Deploy`, action: "iam:PassRole", resource: reader },
        account,
      ).verdict,
    ).toBe("deny");
  });
  it("cannot attach the administrator policies to a different role, including as its permissions boundary", () => {
    const actual = documents.find((d) => d.template === "base" && d.logicalId === "DeployBoundary")?.doc as Policy;
    const openGrants: Policy = {
      ...none,
      Statement: documents.filter((d) => d.template === deployTemplate).flatMap((d) => (d.doc as Policy).Statement),
    };
    for (const arn of resources.slice(1)) {
      for (const target of ["wardensec-node", "Wardensec-Gate"]) {
        for (const action of [
          "iam:AttachRolePolicy",
          "iam:DetachRolePolicy",
          "iam:CreateRole",
          "iam:PutRolePermissionsBoundary",
        ]) {
          const req = {
            principal: `${prefix}:role/Wardensec-Deploy`,
            action,
            resource: `${prefix}:role/${target}`,
            context: { "iam:PolicyARN": arn, "iam:PermissionsBoundary": arn },
          };
          const can = [openGrants, actual].every((p) => evaluate(none, p, req, account).verdict === "allow");
          expect(can, `${action} ${target} ${arn}`).toBe(false);
        }
      }
    }
  });

  it("simulates standing role identities against all three administrator-owned resources", () => {
    const inline = (template: string, id: string) =>
      documents
        .filter((d) => d.template === template && d.logicalId === id && d.path.startsWith("Policies["))
        .flatMap((d) => upperBound(d.doc as Policy).Statement);
    const join = (...statements: (readonly Statement[])[]): Policy => ({
      Version: "2012-10-17",
      Statement: statements.flat(),
    });
    const baseReader = policy("base", "InstallerBoundary");
    const gateCap = policy("boundaries", "GateBoundary");
    const roles: [string, Policy, Policy?][] = [
      [
        "Wardensec-Gate",
        join(
          inline("gate", "GateRole"),
          policy("gate", "GateMeasurementAccess").Statement,
          policy("gate", "GateRegionalAuditPolicy").Statement,
        ),
        gateCap,
      ],
      ["Wardensec-Gate-Retire", join(inline("gate", "RetireRole")), policy("boundaries", "RetireBoundary")],
      ["Wardensec-Deploy", deploy, boundary],
      ["wardensec-iac-deploy", join(inline("base", "IacDeployRole"))],
      ["Wardensec-Installer", join(inline("base", "InstallerRole"), baseReader.Statement), baseReader],
      ["Wardensec-Console", join(inline("hub", "ConsoleRole"), policy("hub", "EcsBootRead").Statement)],
      ["wardensec/IAM", policy("base", "GateMeasurementPolicy"), policy("base", "GateMeasurementBoundary")],
      ["Wardensec-Defend-FenceWriter", writer, policy("boundaries", "FenceWriterBoundary")],
    ];
    for (const [name, identity, cap] of roles) expect(mutations(name, identity, cap), name).toEqual([]);
  });

  it("every template grant remains insufficient even when an allow condition is satisfied", () => {
    const offending = [];
    for (const d of documents) {
      let grants = upperBound(d.doc as Policy);
      let ceiling: Policy | undefined;
      if (d.template === "base-deploy" || d.template === "base-deploy-ecs") ceiling = boundary;
      // These caps grant nothing on their own; test them with the identities that actually carry them.
      if (d.template === "base" && d.logicalId === "DeployBoundary") {
        ceiling = grants;
        grants = deploy;
      }
      if (d.template === "member-defend" && (d.logicalId === "ActBoundary" || /^ActActions[0-9]+$/.test(d.logicalId)))
        grants = { ...grants, Statement: [...grants.Statement, ...actGuard.Statement] };
      if (d.template === "boundaries" && d.logicalId === "ActBoundary") {
        ceiling = grants;
        grants = actGuard;
      }
      if (d.template === "boundaries" && d.logicalId === "FenceWriterBoundary") {
        ceiling = grants;
        grants = writer;
      }
      if (d.template === "member-fence-admin") {
        if (d.logicalId === "MemberActBoundary" || d.logicalId === "MemberWriterBoundary") {
          ceiling = grants;
          grants = d.logicalId === "MemberActBoundary" ? actGuard : writer;
        } else if (d.logicalId === "ExecutionBoundary") {
          ceiling = grants;
          const inline = documents.filter(
            (p) => p.template === d.template && p.logicalId === "MemberExecutionRole" && p.path.startsWith("Policies["),
          );
          expect(inline.length).toBeGreaterThan(0);
          grants = { Version: "2012-10-17", Statement: inline.flatMap((p) => upperBound(p.doc as Policy).Statement) };
        }
      }
      const hits = mutations(d.logicalId, grants, ceiling);
      if (hits.length) offending.push({ template: d.template, id: d.logicalId, hits });
    }
    expect(offending).toEqual([]);
  });
});

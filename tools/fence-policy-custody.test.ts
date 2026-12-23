import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { FENCE_DOCUMENT, FENCE_POLICY_PATH } from "../src/verifier/actions/fence.js";
import { type CfnObject, extractPolicyDocuments, iamSize, parseTemplate } from "./cfn.js";
import { evaluate, glob, type Policy, statementsOf } from "./defend-iam.js";
import { DEFEND_VALUES, renderDefendOrg } from "./defend-scp.js";
import {
  conditionCombinations,
  documentConditions,
  INSTALL_VALUES,
  loadTemplate,
  placeholderDoc,
  sizedTemplateDocs,
  TEMPLATES,
} from "./policy-docs.js";
import { renderJson } from "./render-placeholders.js";

const account = INSTALL_VALUES.HUB_ACCT;
const stack = `arn:aws:cloudformation:${INSTALL_VALUES.REGION}:${account}:stack/wardensec-base/11111111-2222-3333-4444-555555555555`;
const policy = `arn:aws:iam::${account}:policy/${FENCE_POLICY_PATH}-${INSTALL_VALUES.INSTALL_ID}`;
const memberStack = `arn:aws:cloudformation:${INSTALL_VALUES.REGION}:${INSTALL_VALUES.SPOKE_ACCT}:stack/wardensec-member-fence-admin-${INSTALL_VALUES.INSTALL_ID}/11111111-2222-3333-4444-555555555555`;
const memberPolicy = `arn:aws:iam::${INSTALL_VALUES.SPOKE_ACCT}:policy/${FENCE_POLICY_PATH}-${INSTALL_VALUES.INSTALL_ID}`;
const principal = `arn:aws:iam::${account}:role/Wardensec-Deploy`;
const iam = ["CreatePolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion", "DeletePolicy", "DeletePolicyVersion"];
const cfn = [
  "CreateChangeSet",
  "ExecuteChangeSet",
  "UpdateStack",
  "ContinueUpdateRollback",
  "RollbackStack",
  "SetStackPolicy",
  "DeleteStack",
  "CreateStackRefactor",
  "ExecuteStackRefactor",
];

function matching(doc: Policy, action: string, allowOnly: boolean): Policy {
  return {
    Version: doc.Version,
    Statement: statementsOf(doc)
      .filter(
        (s) =>
          (!allowOnly || s.Effect === "Allow") &&
          [s.Action ?? s.NotAction ?? []].flat().some((p) => glob(p, action, true)) === (s.NotAction === undefined),
      )
      .map((s) => {
        if (!allowOnly) return s;
        const { Condition: _, ...withoutCondition } = s;
        return withoutCondition;
      }),
  };
}

describe("administrator ownership of the fence policy", () => {
  it("keeps the fixed policy in the administrator templates", () => {
    const owners = TEMPLATES.flatMap((t) =>
      Object.entries(loadTemplate(t).Resources as Record<string, CfnObject>).flatMap(([id, r]) => {
        const props = r.Properties as CfnObject;
        return r.Type === "AWS::IAM::ManagedPolicy" &&
          (props.ManagedPolicyName as CfnObject)?.["Fn::Sub"] === `Wardensec-Defend-Fence-\${InstallId}`
          ? [[t.name, id, r.DeletionPolicy, r.UpdateReplacePolicy]]
          : [];
      }),
    );
    expect(owners).toEqual([
      ["base", "FenceDenyPolicy", "RetainExceptOnCreate", "Retain"],
      ["member-fence-admin", "FenceDenyPolicy", "Retain", "Retain"],
    ]);
    const member = parseTemplate(
      readFileSync(new URL("../infra/cloudformation/wardensec-member-fence-admin.yaml", import.meta.url), "utf8"),
    );
    const resources = member.Resources as Record<string, CfnObject>;
    expect(resources.MemberExecutionRole?.Type).toBe("AWS::IAM::Role");
    expect(resources.FenceDenyPolicy).toMatchObject({ DeletionPolicy: "Retain", UpdateReplacePolicy: "Retain" });
    const doc = extractPolicyDocuments(member)[0]?.doc;
    expect(doc).toEqual(FENCE_DOCUMENT);
    expect(iamSize(doc)).toBeLessThanOrEqual(6144);
  });

  it("denies standing identities policy mutations and lifecycle changes on both hosting variants", () => {
    const requests = [
      ...iam.map((a) => ({ action: `iam:${a}`, resource: policy, principal })),
      ...iam.map((a) => ({ action: `iam:${a}`, resource: memberPolicy, principal })),
      ...cfn.flatMap((a) =>
        [stack, memberStack].map((resource) => ({ action: `cloudformation:${a}`, resource, principal })),
      ),
    ];
    const customerRoles = [
      `arn:aws:iam::${account}:role/Wardensec-MemberAdmin-${INSTALL_VALUES.INSTALL_ID}`,
      `arn:aws:iam::${INSTALL_VALUES.SPOKE_ACCT}:role/AWSCloudFormationStackSetExecutionRole`,
      `arn:aws:iam::${INSTALL_VALUES.SPOKE_ACCT}:role/CustomerExecution`,
    ];
    for (const resource of customerRoles)
      for (const action of ["sts:AssumeRole", "iam:PassRole"]) requests.push({ action, resource, principal });
    for (const action of [
      "cloudformation:UpdateStackInstances",
      "cloudformation:UpdateStackSet",
      "cloudformation:TagResource",
    ])
      requests.push({
        action,
        principal,
        resource: `arn:aws:cloudformation:${INSTALL_VALUES.REGION}:${account}:stackset/wardensec-member-fence-admin-${INSTALL_VALUES.INSTALL_ID}:fixture`,
      });
    const candidates = new Set<string>();
    for (const t of TEMPLATES) {
      for (const d of extractPolicyDocuments(loadTemplate(t))) {
        if (!d.type.startsWith("AWS::IAM::") || d.path === "AssumeRolePolicyDocument") continue;
        for (const map of [t.map, ...conditionCombinations(t.map, documentConditions(d.doc))]) {
          let rendered: Policy;
          try {
            rendered = renderJson(placeholderDoc(d.doc, map), INSTALL_VALUES, { strict: true }) as Policy;
          } catch (e) {
            // This assignment refers to a resource absent from that template variant.
            if (e instanceof Error && /^unmapped /.test(e.message)) continue;
            throw e;
          }
          if (!rendered?.Statement) continue;
          for (const request of requests) {
            // Overestimate a standing identity: ignore conditions and explicit denies here.
            const identity = matching(rendered, request.action, true);
            if (statementsOf(identity).length && evaluate({ identity: [identity] }, request).verdict === "allow")
              candidates.add(`${t.name}/${d.logicalId}`);
          }
        }
      }
    }
    // Only permission ceilings have a matching Allow. The gate's
    // scoped identity policies cannot reach the base, and neither can any other standing role.
    expect([...candidates].sort()).toEqual([
      "base/DeployBoundary",
      "boundaries/VerifierBoundary",
      "member-fence-admin/ExecutionBoundary",
    ]);

    const doc = (name: string, id: string) => {
      const t = TEMPLATES.find((t) => t.name === name);
      if (!t) throw new Error(name);
      const d = extractPolicyDocuments(loadTemplate(t)).find((d) => d.logicalId === id);
      if (!d) throw new Error(id);
      return renderJson(placeholderDoc(d.doc, t.map), INSTALL_VALUES, { strict: true }) as Policy;
    };
    const deployBoundary = doc("base", "DeployBoundary");
    const deploy = doc("base-deploy", "DeployPolicy1");
    for (const request of requests)
      expect(
        evaluate(
          {
            identity: [matching(deploy, request.action, false)],
            boundary: matching(
              request.resource.includes(String(INSTALL_VALUES.SPOKE_ACCT))
                ? (JSON.parse(
                    JSON.stringify(deployBoundary).replaceAll(String(account), String(INSTALL_VALUES.SPOKE_ACCT)),
                  ) as Policy)
                : deployBoundary,
              request.action,
              false,
            ),
          },
          request,
        ).verdict,
        request.action,
      ).not.toBe("allow");
  });
});

const full: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };

describe("the enrolled member execution role", () => {
  const docs = sizedTemplateDocs();
  const document = (template: string, id: string, path = "PolicyDocument") => {
    const doc = docs.find((d) => d.template === template && d.logicalId === id && d.path === path)?.doc;
    if (!doc) throw new Error(`missing IAM document ${template}/${id}.${path}`);
    return doc as Policy;
  };
  const member = String(INSTALL_VALUES.SPOKE_ACCT);
  const install = String(INSTALL_VALUES.INSTALL_ID);
  const executor = `arn:aws:iam::${member}:role/Wardensec-MemberExec`;
  const administrator = `arn:aws:iam::${account}:role/Wardensec-MemberAdmin`;
  const customer = `arn:aws:iam::${member}:role/CustomerExecution`;
  const adminSet = `arn:aws:cloudformation:${INSTALL_VALUES.REGION}:${account}:stackset/wardensec-member-fence-admin-${INSTALL_VALUES.INSTALL_ID}:fixture`;
  const memberSet = `arn:aws:cloudformation:${INSTALL_VALUES.REGION}:${account}:stackset/wardensec-member-defend:fixture`;

  it.each(["MemberActBoundary", "MemberK8sBoundary", "MemberWriterBoundary"])(
    "explicitly denies mutations of the actual %s in both execution policies",
    (logicalId) => {
      const template = TEMPLATES.find((t) => t.name === "member-fence-admin");
      if (!template) throw new Error("missing member administrator template");
      const resources = loadTemplate(template).Resources as Record<string, CfnObject>;
      const name = (resources[logicalId]?.Properties as CfnObject | undefined)?.ManagedPolicyName;
      expect(name).toBe(`Wardensec-Boundary-Defend-${logicalId.replace(/Boundary$/, "")}`);
      const resource = `arn:aws:iam::${member}:policy/${name}`;
      const identity = document("member-fence-admin", "MemberExecutionRole", "Policies[0].PolicyDocument");
      const boundary = document("member-fence-admin", "ExecutionBoundary");
      for (const op of [...iam, "TagPolicy", "UntagPolicy"]) {
        const action = `iam:${op}`;
        const request = { action, resource, principal: executor };
        expect(evaluate({ identity: [matching(identity, action, false)] }, request).verdict, action).toBe(
          "explicit deny",
        );
        expect(
          evaluate({ identity: [full], boundary: matching(boundary, action, false) }, request).verdict,
          action,
        ).toBe("explicit deny");
      }
    },
  );

  it.each(["account", "organization"])(
    "explicitly denies all custody mutations in both IAM documents in %s mode",
    (mode) => {
      const identity = document("member-fence-admin", "MemberExecutionRole", "Policies[0].PolicyDocument");
      const boundary = document("member-fence-admin", "ExecutionBoundary");
      const scps = mode === "organization" ? [[full, renderDefendOrg("hold", DEFEND_VALUES)]] : undefined;
      const requests = [
        ...iam.map((a) => ({ action: `iam:${a}`, resource: memberPolicy })),
        ...cfn.map((a) => ({ action: `cloudformation:${a}`, resource: memberStack })),
        { action: "cloudformation:UpdateTerminationProtection", resource: memberStack },
        { action: "iam:PutRolePolicy", resource: executor },
        { action: "iam:DeleteRolePermissionsBoundary", resource: executor },
        { action: "iam:UpdateAssumeRolePolicy", resource: executor },
        {
          action: "iam:CreatePolicyVersion",
          resource: `arn:aws:iam::${member}:policy/Wardensec-Boundary-MemberExec`,
        },
      ];
      for (const r of requests) {
        const request = { ...r, principal: executor, context: { "aws:PrincipalArn": executor } };
        expect(evaluate({ identity: [matching(identity, r.action, false)] }, request).verdict, r.action).toBe(
          "explicit deny",
        );
        expect(
          evaluate(
            { identity: [full], boundary: matching(boundary, r.action, false), ...(scps ? { scps } : {}) },
            request,
          ).verdict,
          r.action,
        ).toBe("explicit deny");
      }
    },
  );

  it("keeps former fence attachments and fixed administrator role tags outside a deployment window", () => {
    const identity = document("base-deploy", "DeployPolicy1");
    const boundary = document("base", "DeployBoundary");
    const role = `arn:aws:iam::${account}:role/Wardensec-Workload`;
    const oldPolicy = `arn:aws:iam::${account}:policy/wardensec/Wardensec-Defend-Fence-zzzzzzzz`;
    for (const action of ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]) {
      expect(
        evaluate(
          { identity: [matching(identity, action, false)], boundary: matching(boundary, action, false) },
          { action, principal, resource: role, context: { "iam:PolicyARN": oldPolicy } },
        ).verdict,
      ).not.toBe("allow");
    }
    for (const name of ["MemberAdmin", "MemberExec"]) {
      for (const action of ["iam:CreateRole", "iam:TagRole", "iam:UntagRole"]) {
        expect(
          evaluate(
            { identity: [full], boundary: matching(boundary, action, false) },
            { action, principal, resource: `arn:aws:iam::${account}:role/Wardensec-${name}` },
          ).verdict,
        ).toBe("explicit deny");
      }
    }
  });

  it("allows only the dedicated hub administrator role to assume the member executor", () => {
    const trust = document("member-fence-admin", "MemberExecutionRole", "AssumeRolePolicyDocument");
    const request = { action: "sts:AssumeRole", resource: executor };
    expect(
      evaluate(
        { identity: [full], resource: trust },
        {
          ...request,
          principal: administrator,
          resourceAccount: member,
          context: { "aws:PrincipalArn": administrator, "aws:PrincipalTag/wardensec:install": install },
        },
      ).verdict,
    ).toBe("allow");
    expect(
      evaluate(
        { identity: [full], resource: trust },
        {
          ...request,
          principal: administrator,
          resourceAccount: member,
          context: { "aws:PrincipalArn": administrator, "aws:PrincipalTag/wardensec:install": "stuvwxyz" },
        },
      ).verdict,
    ).not.toBe("allow");
    expect(
      evaluate(
        { identity: [full], resource: trust },
        { ...request, principal: customer, resourceAccount: member, context: { "aws:PrincipalArn": customer } },
      ).verdict,
    ).not.toBe("allow");
    expect(
      evaluate(
        { identity: [full], resource: trust },
        {
          ...request,
          principal: `arn:aws:iam::${account}:role/Wardensec-Gate`,
          resourceAccount: member,
        },
      ).verdict,
    ).not.toBe("allow");
  });

  it("keeps the executor ceiling equal to the named lifecycle calls", () => {
    const actions = (doc: Policy) =>
      [
        ...new Set(
          statementsOf(doc)
            .filter((s) => s.Effect === "Allow")
            .flatMap((s) => [s.Action ?? []].flat()),
        ),
      ].sort();
    expect(actions(document("member-fence-admin", "ExecutionBoundary"))).toEqual(
      actions(document("member-fence-admin", "MemberExecutionRole", "Policies[0].PolicyDocument")),
    );
  });

  it("keeps the tagged StackSet mutation with the applier and denies Gate", () => {
    const action = "cloudformation:UpdateStackInstances";
    const gate = document("gate", "GateRegionalAuditPolicy");
    const gateBoundary = document("boundaries", "GateBoundary");
    const applier = document("applier", "ApplierBoundary");
    const applierIdentity = [document("applier", "ApplierGrants"), document("applier", "ApplierReadGrants")];
    const check = (role: "Gate" | "Applier", resource: string, context: Record<string, string | string[]>) =>
      evaluate(
        { identity: role === "Gate" ? [gate] : applierIdentity, boundary: role === "Gate" ? gateBoundary : applier },
        { action, resource, context, principal: `arn:aws:iam::${account}:role/Wardensec-${role}` },
      ).verdict;
    const admitted = {
      "aws:ResourceTag/wardensec:member-executor": install,
      "cloudformation:TargetRegion": [String(INSTALL_VALUES.REGION)],
    };
    expect(check("Gate", memberSet, admitted)).toBe("explicit deny");
    expect(check("Applier", memberSet, admitted)).toBe("allow");
    expect(check("Applier", memberSet, { ...admitted, "cloudformation:TargetRegion": ["eu-west-3"] })).not.toBe(
      "allow",
    );
    expect(check("Applier", memberSet, {})).not.toBe("allow");
    expect(check("Applier", adminSet, admitted)).not.toBe("allow");
  });
});

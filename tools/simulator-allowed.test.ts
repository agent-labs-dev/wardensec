// blast radius asks AWS's policy simulator, so every read role that makes the call must be allowed
// iam:SimulatePrincipalPolicy through every layer, and still be refused iam:SimulateCustomPolicy. This evaluates the
// real documents, rendered out of the hub and member templates and the organisation policies, with offline evaluator:
// the hub's read role and its spoke role in the hub account, and a member account's read role (the role a spoke
// principal is simulated with). Each template carries the three edits; this proves the result, not the text.
//
// SecurityAudit is AWS-managed and not in the repository: its grant stands in as an Allow of the action itself, as in
// tools/cfn.test.ts. The question is what the boundary, Warden's three managed policies, the guard SCP and the RCP
// leave of it. That the managed policy carries the action is part of cloud proof V-A6.

import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { extractPolicyDocuments, findPolicyDoc, parseTemplate } from "./cfn.js";
import { asList, type Documents, evaluate, type Policy, type Statement, type Values } from "./defend-iam.js";
import {
  HUB_TEMPLATE_MAP,
  INSTALL_VALUES,
  loadOrgJson,
  loadTemplate,
  placeholderDoc,
  ROOT,
  TEMPLATES,
} from "./policy-docs.js";
import { SPOKE_MAP } from "./policy-maps.js";
import { renderJson } from "./render-placeholders.js";

const values = { ...INSTALL_VALUES, ORG_ID: "o-abcdefghij" };
const HUB = INSTALL_VALUES.HUB_ACCT as string;
const SPOKE = INSTALL_VALUES.SPOKE_ACCT as string;
const render = (doc: unknown): Policy => renderJson(doc, values, { strict: true }) as Policy;
const load = (file: string) => extractPolicyDocuments(parseTemplate(readFileSync(join(ROOT, file), "utf8")));
const hubDocs = load("infra/cloudformation/wardensec-hub.yaml");
const memberDocs = load("infra/cloudformation/wardensec-member.yaml");
const administrator = TEMPLATES.find((t) => t.name === "boundaries");
if (!administrator) throw new Error("missing administrator boundaries");
const boundaryDocs = extractPolicyDocuments(loadTemplate(administrator));
const hubDoc = (id: string, path = "PolicyDocument") =>
  id.endsWith("Boundary")
    ? render(placeholderDoc(findPolicyDoc(boundaryDocs, id, path), administrator.map))
    : render(placeholderDoc(findPolicyDoc(hubDocs, id, path), HUB_TEMPLATE_MAP));
const memberDoc = (id: string) => render(placeholderDoc(findPolicyDoc(memberDocs, id), SPOKE_MAP));

// An organisation policy is an allow-list: each level carries AWS's full-access policy beside Warden's.
const FULL: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };
const RCP_FULL: Policy = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }],
};
const scp = render(loadOrgJson("scp"));
const rcp = render(loadOrgJson("rcp"));

function vpceOf(denySecrets: Policy): string {
  const offEstate = (denySecrets.Statement as Statement[]).find((s) => s.Sid === "GDenyOffEstateUse");
  const notEquals = offEstate?.Condition?.StringNotEqualsIfExists as Record<string, Values>;
  return asList(notEquals["aws:SourceVpce"])[0] as string;
}

interface ReadRole {
  readonly name: string;
  readonly arn: string;
  readonly account: string;
  readonly docs: (action: string) => Documents;
  readonly managed: readonly Policy[];
  readonly vpce: string;
}

function readRole(name: string, arn: string, account: string, doc: (id: string) => Policy): ReadRole {
  const managed = [doc("ReadExtras"), doc("DenySecrets"), doc("DenyDataPlane")];
  return {
    name,
    arn,
    account,
    managed,
    vpce: vpceOf(doc("DenySecrets")),
    docs: (action) => ({
      identity: [
        { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: action, Resource: "*" }] },
        ...managed,
      ],
      boundary: doc("Boundary"),
      scps: [[FULL, scp]],
      rcps: [[RCP_FULL, rcp]],
    }),
  };
}

const ROLES: readonly ReadRole[] = [
  readRole("the hub's read role", `arn:aws:iam::${HUB}:role/Wardensec-Hub-ReadOnly`, HUB, hubDoc),
  readRole("the hub account's spoke role", `arn:aws:iam::${HUB}:role/Wardensec-Spoke-ReadOnly`, HUB, hubDoc),
  readRole("a member account's read role", `arn:aws:iam::${SPOKE}:role/Wardensec-Spoke-ReadOnly`, SPOKE, memberDoc),
];

function ask(r: ReadRole, action: string, resource: string) {
  return evaluate(r.docs(action), {
    principal: r.arn,
    sessionArn: `${r.arn.replace(":iam::", ":sts::").replace(":role/", ":assumed-role/")}/wardensec-run-1`,
    action,
    resource,
    context: { "aws:SourceVpce": r.vpce, "aws:ViaAWSService": "false" },
  });
}

describe("the read roles may call the policy simulator, by the real documents", () => {
  for (const r of ROLES) {
    const targets = [
      `arn:aws:iam::${r.account}:role/ci-admin`,
      `arn:aws:iam::${r.account}:user/ops/alice`,
      `arn:aws:iam::${r.account}:group/admins`,
    ];

    it(`${r.name}: SimulatePrincipalPolicy on any principal of its account is allowed through every layer`, () => {
      for (const t of targets) expect(ask(r, "iam:SimulatePrincipalPolicy", t).verdict, t).toBe("allow");
    });

    it(`${r.name}: SimulateCustomPolicy stays denied, by the boundary's compact deny`, () => {
      const d = ask(r, "iam:SimulateCustomPolicy", "*");
      expect(d.verdict).toBe("explicit deny");
      expect(d.deniedBy.join(" ")).toMatch(/DenyCompact/);
    });

    it(`${r.name}: no Warden managed policy denies SimulatePrincipalPolicy on its own`, () => {
      for (const m of r.managed) {
        const d = evaluate(
          { identity: [{ Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] }, m] },
          {
            principal: r.arn,
            action: "iam:SimulatePrincipalPolicy",
            resource: targets[0] as string,
            context: { "aws:SourceVpce": r.vpce, "aws:ViaAWSService": "false" },
          },
        );
        expect(d.verdict, d.deniedBy.join(" ")).toBe("allow");
      }
    });
  }

  it("the model-invoke role cannot call the simulator: only the read roles can", () => {
    const d = evaluate(
      {
        identity: [hubDoc("AgentInvokeRole", "Policies[0].PolicyDocument")],
        boundary: hubDoc("AgentInvokeBoundary"),
      },
      {
        principal: `arn:aws:iam::${HUB}:role/Wardensec-Agent-Invoke`,
        action: "iam:SimulatePrincipalPolicy",
        resource: `arn:aws:iam::${HUB}:role/ci-admin`,
      },
    );
    expect(d.verdict).not.toBe("allow");
  });
});

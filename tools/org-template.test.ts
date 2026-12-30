import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { ORG_GUARD_POLICIES } from "../src/setup/org/count.js";
import { type CfnObject, type CfnValue, normalise, orgSizeBytes, parseTemplate } from "./cfn.js";
import { evaluate as iamEvaluate, type Policy } from "./defend-iam.js";
import { DEFEND_VALUES, renderDefendOrg } from "./defend-scp.js";
import { DEFAULT_STACK_ID, templateNames } from "./estate-names.js";
import { withoutHubOnly } from "./gen-boundary.js";
import {
  CAPS,
  FUSE_VERSION_ACTIONS,
  GATE_PARTITIONS,
  guardCopy,
  INSTALL_VALUES,
  inPartition,
  loadOrgJson,
  MEMBER_STACKSET_DEFEND_DENY,
  MEMBER_STACKSET_SIDS,
  ORG_TEMPLATE_MAP,
  type ScpRequest,
  SELF_MANAGED_EXEC_ROLE,
  scpDeniedBy,
  sizedOrgDocs,
  TEMPLATES,
  type Template,
  WINDOW_ROLE_ACTIONS,
  WINDOW_SIDS,
} from "./policy-docs.js";
import { renderJson } from "./render-placeholders.js";
import { renderStack } from "./stack-render.js";

// The organisation step's policies (offered only when an organisation exists, a single account is first-class without
// it). Each case renders a document the way the org template does and asks the organisation evaluator what
// Organizations would answer.

const ACCT = "111122223333";
const role = (name: string) => `arn:aws:iam::${ACCT}:role/${name}`;
const ADMIN = role("OrganizationAccountAccessRole");
const GATE = role("Wardensec-Gate");
const APPLIER = `arn:aws:iam::${INSTALL_VALUES.HUB_ACCT}:role/Wardensec-Applier`;
const BOOTSTRAP = `arn:aws:iam::${INSTALL_VALUES.HUB_ACCT}:role/Wardensec-BootstrapDeployment`;
const RETIRE = role("Wardensec-Gate-Retire");
const DEPLOY = role("Wardensec-Deploy");
const ACT = role("Wardensec-Defend-Act");
const INSTALLER = role("Wardensec-Installer");

// The org template renders `<IAC_DEPLOY_ROLE>` as Wardensec-Deploy.
const ORG_VALUES = { ...INSTALL_VALUES, IAC_DEPLOY_ROLE: "Wardensec-Deploy" };

describe("the organization documents fit Organizations' caps (D-O1)", () => {
  it("measures the guard and the install guard, rendered at representative and at worst-case size", () => {
    for (const values of [INSTALL_VALUES, ORG_VALUES, { ...ORG_VALUES, CLUSTER: "c".repeat(100) }]) {
      const docs = sizedOrgDocs(values);
      for (const name of ["scp", "install"]) {
        const d = docs.find((x) => x.logicalId === name);
        expect(d, name).toBeDefined();
        expect(d?.size, name).toBeLessThanOrEqual(CAPS.serviceControlPolicy);
      }
    }
  });
});

describe("the install guard (distribution 3.11.6, D-O1)", () => {
  const INSTALL = renderJson(loadOrgJson("install"), ORG_VALUES, { strict: true });
  const denied = (principal: string, action: string, resource: string, context = {}): string[] =>
    scpDeniedBy(INSTALL, { principal, action, resource, context });
  const stack = (name: string) => `arn:aws:cloudformation:us-east-1:${ACCT}:stack/${name}/0f1e2d3c`;
  // A request after the door (ORG_VALUES renders the template's default, 1970-01-01T00:00:00Z: closed).
  const NOW = { "aws:CurrentTime": "2026-10-30T12:00:00Z" };

  it("carries the design's statements", () => {
    const sids = (INSTALL as { Statement: { Sid: string }[] }).Statement.map((s) => s.Sid);
    expect(sids).toEqual([
      "OnlyGateDrivesStacks",
      "OnlyReviewerStagesEcsNetwork",
      "EcsNetworkReviewOnly",
      "OnlyGateDrivesTheDoorStacks",
      "OnlyGateChangesTheAddress",
      "OnlyGateDeletesHubAndGate",
      "AdminDoor",
      "OnlyGatePassesDeploy",
      "OnlyDeployPassesOwnRoles",
      "ProtectGate",
      "ProtectAccessEntryGroups",
      "ProtectAccessEntryNames",
      "ProtectAccessEntryNamesUpdate",
      "ProtectAccessEntryNamesAct",
      "ProtectAccessEntries",
      "ProtectStackSetExec",
      "OnlyNamedInvokeHands",
      "OnlyNamedInvokeRetireHands",
      "OnlyNamedInvokeGate",
      "OnlyInstallerInvokesEcsBootstrap",
      "OnlyNamedInvokeRetire",
      "ProtectReleaseStore",
      "ProtectReleaseImages",
    ]);
  });

  it("does not block the removal identity reads for the install administrator or retire function", () => {
    const guards = [
      INSTALL,
      ...(["hub", "member"] as const).map((copy) => renderJson(guardCopy(copy), ORG_VALUES, { strict: true })),
    ];
    for (const guard of guards) {
      for (const action of ["s3:GetObject", "s3:PutObject"])
        expect(
          scpDeniedBy(guard, {
            principal: RETIRE,
            action,
            resource: `arn:aws:s3:::wardensec-authority-${ACCT}-abcdefgh-g01/uninstall/manifests/${"a".repeat(64)}`,
            context: { ...NOW, "s3:if-none-match": "*" },
          }),
        ).toEqual([]);
      for (const principal of [RETIRE, ADMIN]) {
        const names = ["edge", "address", "defend", "member-defend", "hub", "hub-global", "cluster", "ecs"];
        if (principal === ADMIN) names.push("gate", "release", "base-deploy", "base");
        for (const name of names)
          expect(
            scpDeniedBy(guard, {
              principal,
              action: "cloudformation:ListStackResources",
              resource: stack(`wardensec-${name}`),
              context: NOW,
            }),
          ).toEqual([]);
        expect(scpDeniedBy(guard, { principal, action: "iam:GetRole", resource: DEPLOY, context: NOW })).toEqual([]);
      }
      for (const action of ["kms:DescribeKey", "kms:ListResourceTags"])
        expect(
          scpDeniedBy(guard, {
            principal: ADMIN,
            action,
            resource: `arn:aws:kms:us-east-1:${ACCT}:key/11111111-1111-4111-8111-111111111111`,
            context: NOW,
          }),
        ).toEqual([]);
    }
  });

  it("admits only ECS review and cleanup for the reviewer, and no network provisioning principal", () => {
    const reviewer = role("Wardensec-EcsBootstrap");
    const network = stack("wardensec-ecs-network");
    for (const op of ["CreateChangeSet", "TagResource", "DeleteChangeSet"]) {
      expect(denied(reviewer, `cloudformation:${op}`, network)).toEqual([]);
      for (const principal of [INSTALLER, ADMIN, DEPLOY, GATE, RETIRE])
        expect(denied(principal, `cloudformation:${op}`, network)).toEqual(["OnlyReviewerStagesEcsNetwork"]);
    }
    for (const op of ["ExecuteChangeSet", "CreateStack", "UpdateStack", "ContinueUpdateRollback", "DeleteStack"])
      for (const principal of [reviewer, ADMIN, DEPLOY, GATE, RETIRE])
        expect(denied(principal, `cloudformation:${op}`, network)).toEqual(["EcsNetworkReviewOnly"]);
    expect(denied(reviewer, "iam:PassRole", DEPLOY)).toEqual(["OnlyGatePassesDeploy"]);
    const alias = `arn:aws:lambda:us-east-1:${ACCT}:function:wardensec-ecs-bootstrap:live`;
    expect(denied(INSTALLER, "lambda:InvokeFunction", alias)).toEqual([]);
    for (const principal of [GATE, DEPLOY, reviewer, role("Wardensec-Console")])
      expect(denied(principal, "lambda:InvokeFunction", alias)).toEqual(["OnlyInstallerInvokesEcsBootstrap"]);
  });

  const STACK_VERBS = [
    "cloudformation:CreateChangeSet",
    "cloudformation:ExecuteChangeSet",
    "cloudformation:CreateStack",
    "cloudformation:UpdateStack",
    "cloudformation:DeleteStack",
    "cloudformation:SetStackPolicy",
    "cloudformation:UpdateTerminationProtection",
    "cloudformation:ContinueUpdateRollback",
    "cloudformation:RollbackStack",
    "cloudformation:CancelUpdateStack",
    "cloudformation:TagResource",
    "cloudformation:UntagResource",
    "cloudformation:CreateStackRefactor",
    "cloudformation:ExecuteStackRefactor",
  ];

  // Which statements refuse a verb on a stack outside the door. The door's four stacks (hub, gate, edge, address) are
  // split out of OnlyGateDrivesStacks by verb, so that the time-boxed AdminDoor can admit exactly its own calls; its
  // deny covers the four door verbs on all four stacks, so outside the door a delete of the hub reads twice.
  const refusedBy = (action: string, name: string): string[] => {
    const verb = action.slice("cloudformation:".length);
    const door = ["CreateChangeSet", "ExecuteChangeSet", "DeleteStack", "UpdateTerminationProtection"].includes(verb);
    if (!["wardensec-hub", "wardensec-gate", "wardensec-edge", "wardensec-address"].includes(name))
      return ["OnlyGateDrivesStacks"];
    if (!door) return ["OnlyGateDrivesTheDoorStacks"];
    const changeSet = verb === "CreateChangeSet" || verb === "ExecuteChangeSet";
    if (changeSet && name === "wardensec-address") return ["OnlyGateChangesTheAddress", "AdminDoor"];
    if (!changeSet && (name === "wardensec-hub" || name === "wardensec-gate"))
      return ["OnlyGateDeletesHubAndGate", "AdminDoor"];
    return ["AdminDoor"];
  };

  it("exempts the applier, bootstrap and retire roles from the stack guard", () => {
    for (const action of STACK_VERBS)
      for (const name of [
        "wardensec-hub",
        "wardensec-base",
        "wardensec-gate",
        "wardensec-edge",
        "wardensec-address",
        "wardensec-hub-global",
      ]) {
        for (const who of [ADMIN, DEPLOY, INSTALLER, GATE])
          expect(denied(who, action, stack(name), NOW), `${who} ${action} ${name}`).toEqual(refusedBy(action, name));
        for (const who of [APPLIER, BOOTSTRAP, RETIRE])
          expect(denied(who, action, stack(name), NOW), `${who} ${action} ${name}`).toEqual([]);
      }
    // A look-alike of the gate's role name is not the gate.
    expect(denied(role("Wardensec-Gate-Evil"), "cloudformation:UpdateStack", stack("wardensec-hub"), NOW)).toEqual([
      "OnlyGateDrivesTheDoorStacks",
    ]);
    // The customer's own stacks are theirs.
    for (const action of STACK_VERBS) expect(denied(ADMIN, action, stack("payments"), NOW), action).toEqual([]);
  });

  // Every stack ARN is arn:${Partition}:cloudformation:${Region}:${Account}:stack/${StackName}/${Id}, and a stack name
  // holds no "/" (Service Authorization Reference, CloudFormation resource types). So stack/wardensec-hub?*/* is the
  // hub family less the one stack wardensec-hub, and the two together are the family stack/wardensec-hub* was.
  it("covers each door stack's whole family with its exact name and the rest of the family", () => {
    const doc = loadOrgJson("install") as { Statement: { Sid: string; Resource: string | string[] }[] };
    const res = (sid: string) => [doc.Statement.find((x) => x.Sid === sid)?.Resource ?? []].flat();
    for (const family of ["address", "edge", "gate", "hub"]) {
      expect(res("OnlyGateDrivesStacks")).toContain(`arn:<P>:cloudformation:*:*:stack/wardensec-${family}?*/*`);
      expect(res("OnlyGateDrivesTheDoorStacks")).toContain(`arn:<P>:cloudformation:*:*:stack/wardensec-${family}/*`);
      expect(res("AdminDoor")).toContain(`arn:<P>:cloudformation:*:*:stack/wardensec-${family}/*`);
      for (const name of [`wardensec-${family}-x`, `wardensec-${family}x`, `wardensec-${family}-global-2`])
        expect(denied(ADMIN, "cloudformation:CreateChangeSet", stack(name), NOW), name).toEqual([
          "OnlyGateDrivesStacks",
        ]);
    }
  });

  // ECS hosting's one runtime stack: only the gate drives wardensec-ecs, by its exact name, and the
  // line names no other stack: the parked network review's wardensec-ecs-network keeps its own statements.
  it("guards wardensec-ecs by one exact line that names no other stack", () => {
    const doc = loadOrgJson("install") as { Statement: { Sid: string; Resource: string | string[] }[] };
    const res = (sid: string) => [doc.Statement.find((x) => x.Sid === sid)?.Resource ?? []].flat();
    expect(res("OnlyGateDrivesStacks").filter((r) => r.includes("wardensec-ecs"))).toEqual([
      "arn:<P>:cloudformation:*:*:stack/wardensec-ecs/*",
    ]);
    for (const action of STACK_VERBS) {
      expect(denied(ADMIN, action, stack("wardensec-ecs"), NOW), action).toEqual(["OnlyGateDrivesStacks"]);
      expect(denied(GATE, action, stack("wardensec-ecs"), NOW), action).toEqual(["OnlyGateDrivesStacks"]);
      for (const who of [APPLIER, BOOTSTRAP])
        expect(denied(who, action, stack("wardensec-ecs"), NOW), action).toEqual([]);
      for (const name of ["wardensec-ecs-network", "wardensec-ecs-bootstrap", "wardensec-ecsx"])
        expect(denied(ADMIN, action, stack(name), NOW), `${name} ${action}`).not.toContain("OnlyGateDrivesStacks");
    }
  });

  it("exempts the applier, bootstrap and retire roles from the Deploy pass guard", () => {
    expect(denied(ADMIN, "iam:PassRole", DEPLOY)).toEqual(["OnlyGatePassesDeploy"]);
    expect(denied(INSTALLER, "iam:PassRole", DEPLOY)).toEqual(["OnlyGatePassesDeploy"]);
    expect(denied(GATE, "iam:PassRole", DEPLOY)).toEqual(["OnlyGatePassesDeploy"]);
    expect(denied(APPLIER, "iam:PassRole", DEPLOY)).toEqual([]);
    expect(denied(BOOTSTRAP, "iam:PassRole", DEPLOY)).toEqual([]);
    expect(denied("arn:aws:iam::123456789012:role/Wardensec-Applier", "iam:PassRole", DEPLOY)).toEqual([
      "OnlyGatePassesDeploy",
    ]);
    expect(denied(RETIRE, "iam:PassRole", DEPLOY)).toEqual([]);
    expect(denied(ADMIN, "iam:PassRole", role("payments-deploy"))).toEqual([]);
  });

  it("lets only the deploy role pass the hub's Lambda execution roles", () => {
    for (const name of [
      "Wardensec-Gate",
      "Wardensec-Gate-Kube",
      "Wardensec-Gate-Retire",
      "Wardensec-Gate-Retire-Kube",
      "Wardensec-Authority-Notary",
      "Wardensec-Checks",
      "Wardensec-Advisories-Fetch",
      "Wardensec-Sbom-Export",
      "wardensec-signer",
    ]) {
      for (const who of [ADMIN, INSTALLER, GATE, RETIRE]) {
        expect(denied(who, "iam:PassRole", role(name)), `${who} ${name}`).toEqual(["OnlyDeployPassesOwnRoles"]);
      }
      expect(denied(DEPLOY, "iam:PassRole", role(name)), name).toEqual([]);
    }
    expect(denied(ADMIN, "iam:PassRole", role("payments-lambda"))).toEqual([]);
  });

  it("keeps the gate functions, their versions and aliases as the deploy role built them", () => {
    const fns = ["wardensec-gate", "wardensec-gate:live", "wardensec-gate-kube", "wardensec-gate-retire:3"].map(
      (f) => `arn:aws:lambda:us-east-1:${ACCT}:function:${f}`,
    );
    for (const action of [
      "lambda:UpdateFunctionCode",
      "lambda:UpdateFunctionConfiguration",
      "lambda:PublishVersion",
      "lambda:UpdateAlias",
      "lambda:AddPermission",
      "lambda:DeleteFunction",
      "lambda:PutFunctionConcurrency",
      "lambda:CreateFunctionUrlConfig",
      "lambda:PutFunctionEventInvokeConfig",
    ])
      for (const fn of fns) {
        expect(denied(ADMIN, action, fn), `${action} ${fn}`).toEqual(["ProtectGate"]);
        expect(denied(GATE, action, fn), `${action} ${fn}`).toEqual(["ProtectGate"]);
        expect(denied(DEPLOY, action, fn), `${action} ${fn}`).toEqual([]);
      }
  });

  it("reserves Warden's access entries, by group, by user name and by role", () => {
    const cluster = `arn:aws:eks:us-east-1:${ACCT}:cluster/prod`;
    const create = (context: Record<string, string | string[]>) =>
      denied(ADMIN, "eks:CreateAccessEntry", cluster, context);
    expect(create({ "eks:kubernetesGroups": ["system:masters", "wardensec-installers"] })).toEqual([
      "ProtectAccessEntryGroups",
    ]);
    expect(create({ "eks:username": "wardensec-installer" })).toEqual(["ProtectAccessEntryNames"]);
    expect(create({ "eks:kubernetesGroups": ["payments"], "eks:username": "payments-ci" })).toEqual([]);
    expect(create({})).toEqual([]);
    expect(
      denied(DEPLOY, "eks:CreateAccessEntry", cluster, {
        "eks:kubernetesGroups": ["wardensec-installers"],
        "eks:username": "wardensec-installer",
      }),
    ).toEqual([]);
    const entry = `arn:aws:eks:us-east-1:${ACCT}:access-entry/prod/role/${ACCT}/Wardensec-Installer/6ec8a1b2-0000`;
    for (const action of [
      "eks:UpdateAccessEntry",
      "eks:DeleteAccessEntry",
      "eks:AssociateAccessPolicy",
      "eks:DisassociateAccessPolicy",
    ]) {
      expect(denied(ADMIN, action, entry), action).toEqual(["ProtectAccessEntries"]);
      expect(denied(DEPLOY, action, entry), action).toEqual([]);
    }
    const theirs = `arn:aws:eks:us-east-1:${ACCT}:access-entry/prod/role/${ACCT}/payments-ci/6ec8a1b2-0000`;
    expect(denied(ADMIN, "eks:DeleteAccessEntry", theirs)).toEqual([]);
  });

  it("lets no principal rewrite a StackSet execution role, the deploy role included", () => {
    const exec = role("stacksets-exec-0123456789abcdef");
    for (const action of [
      "iam:UpdateAssumeRolePolicy",
      "iam:CreateRole",
      "iam:DeleteRole",
      "iam:PutRolePolicy",
      "iam:DeleteRolePolicy",
      "iam:PutRolePermissionsBoundary",
      "iam:AttachRolePolicy",
      "iam:DetachRolePolicy",
      "iam:UpdateRole",
      "iam:TagRole",
      "iam:UntagRole",
    ])
      for (const who of [ADMIN, DEPLOY, GATE])
        expect(denied(who, action, exec), `${who} ${action}`).toEqual(["ProtectStackSetExec"]);
    expect(denied(ADMIN, "iam:GetRole", exec)).toEqual([]);
  });

  it("is an organization document only: no single-account template references it", () => {
    const dir = new URL("../infra/cloudformation/", import.meta.url);
    for (const f of readdirSync(dir).filter((x) => x.endsWith(".yaml") && x !== "wardensec-org.yaml"))
      expect(readFileSync(new URL(f, dir), "utf8"), f).not.toContain("scp-wardensec-install");
  });
});

describe("the organization evaluator", () => {
  it("throws on an operator it does not model rather than guessing", () => {
    const doc = {
      Version: "2012-10-17",
      Statement: [{ Sid: "X", Effect: "Deny", Action: "*", Resource: "*", Condition: { BinaryEquals: { k: "dg==" } } }],
    };
    expect(() => scpDeniedBy(doc, { principal: ADMIN, action: "s3:GetObject", resource: "*" })).toThrow(/BinaryEquals/);
  });

  // IAM: ForAnyValue holds when at least one value of the request's set matches, and never on an absent key; with a
  // negated operator, a value matches when it matches none of the policy's values.
  it("reads ForAnyValue with a negated operator as some request value matching none of the policy's", () => {
    const deny = (operator: string, want: string | string[]) => ({
      Version: "2012-10-17",
      Statement: [{ Sid: "X", Effect: "Deny", Action: "*", Resource: "*", Condition: { [operator]: { k: want } } }],
    });
    const run = (operator: string, want: string | string[], have?: string[]) =>
      scpDeniedBy(deny(operator, want), {
        principal: ADMIN,
        action: "iam:TagRole",
        resource: "*",
        context: have === undefined ? {} : { k: have },
      });
    const notLike = "ForAnyValue:StringNotLike";
    expect(run(notLike, "wardensec:window:*", ["wardensec:window:a", "Name"])).toEqual(["X"]);
    expect(run(notLike, "wardensec:window:*", ["wardensec:window:a", "wardensec:window:b"])).toEqual([]);
    expect(run(notLike, ["a*", "b*"], ["a1", "b2"])).toEqual([]);
    expect(run(notLike, ["a*", "b*"], ["a1", "c3"])).toEqual(["X"]);
    expect(run(notLike, "wardensec:window:*", [])).toEqual([]);
    expect(run(notLike, "wardensec:window:*")).toEqual([]);
    expect(run("ForAnyValue:StringNotEquals", ["a", "b"], ["a", "c"])).toEqual(["X"]);
    expect(run("ForAnyValue:ArnNotLike", "arn:aws:iam::*:role/x", ["arn:aws:iam::1:role/x"])).toEqual([]);
    expect(() => run("ForAnyValue:NotIpAddress", "10.0.0.0/8", ["10.1.1.1"])).toThrow(/NotIpAddress/);
  });

  it("gives every request aws:PrincipalAccount, the principal's own account", () => {
    const doc = {
      Version: "2012-10-17",
      Statement: [
        {
          Sid: "NotHub",
          Effect: "Deny",
          Action: "*",
          Resource: "*",
          Condition: { StringNotEquals: { "aws:PrincipalAccount": ACCT } },
        },
      ],
    };
    expect(scpDeniedBy(doc, { principal: ADMIN, action: "s3:GetObject", resource: "*" })).toEqual([]);
    const other = "arn:aws:iam::444455556666:role/Admin";
    expect(scpDeniedBy(doc, { principal: other, action: "s3:GetObject", resource: "*" })).toEqual(["NotHub"]);
  });
});

// (12.7 row O4): the guard rendered twice. The hub copy exempts no StackSet role at all: a StackSet that targets the
// hub's OU runs in the hub as stacksets-exec-*, and nothing of Warden's reaches the hub by StackSet. The member
// copy keeps the exemption only on the statements whose resources the member StackSet deploys (wardensec-member
// replaces the spoke): its roles and policies (ProtectRoles) and its forwarder rules (ProtectStateLedgerAndAlarms). The
// hub inherits the member copy as well; denies from every level apply.
describe("the hub and member guard copies (D-O4)", () => {
  const EXEC = "arn:<P>:iam::*:role/stacksets-exec-*";
  const exemptSids = (doc: unknown): string[] =>
    (
      doc as { Statement: { Sid: string; Condition?: { ArnNotLike?: Record<string, string | string[]> } }[] }
    ).Statement.filter((st) => [st.Condition?.ArnNotLike?.["aws:PrincipalArn"] ?? []].flat().includes(EXEC)).map(
      (st) => st.Sid,
    );
  const HUB = renderJson(guardCopy("hub"), ORG_VALUES, { strict: true });
  const MEMBER = renderJson(guardCopy("member"), ORG_VALUES, { strict: true });
  const MEMBER_ACCT = "444455556666";
  const at = (acct: string, name: string) => `arn:aws:iam::${acct}:role/${name}`;
  const execIn = (acct: string) => at(acct, "stacksets-exec-0123456789abcdef0123456789abcdef");
  // In the hub both copies apply; in a member account only the member copy.
  // Every role the templates create names a Warden boundary, as RequireBoundary requires of all callers.
  const req = (principal: string, action: string, resource: string): ScpRequest => ({
    principal,
    action,
    resource,
    context:
      action === "iam:CreateRole"
        ? { "iam:PermissionsBoundary": `arn:aws:iam::${resource.split(":")[4]}:policy/Wardensec-Boundary` }
        : { "aws:CurrentTime": "2026-10-30T12:00:01Z" },
  });
  const deniedInHub = (principal: string, action: string, resource: string): string[] => [
    ...scpDeniedBy(HUB, req(principal, action, resource)),
    ...scpDeniedBy(MEMBER, req(principal, action, resource)),
  ];
  const deniedInMember = (principal: string, action: string, resource: string): string[] =>
    scpDeniedBy(MEMBER, req(principal, action, resource));

  // This test's subject changed: the member copy now also exempts the self-managed
  // AWSCloudFormationStackSetExecutionRole on the same two statements, for estates whose management account is off
  // limits; the hub copy and the guard as written still exempt it nowhere.
  const MEMBER_EXEMPT_SIDS = [
    "ProtectRoles",
    "ProtectDeployWindow",
    "DeployWindowHubOnly",
    "DeployWindowPolicies",
    "DeployWindowTags",
    "ProtectPolicyVersions",
    "ProtectStateLedgerAndAlarms",
  ];
  // A copy with the deploy window's statements taken out and their four calls put back into ProtectRoles, in the
  // guard's own order: what the copy was before the window.
  const unsplit = (doc: unknown): unknown => {
    const copy = structuredClone(doc) as { Statement: { Sid?: string; Action?: string[] }[] };
    const guard = loadOrgJson("scp") as { Statement: { Sid?: string; Action: string[] }[] };
    const was = guard.Statement.find((st) => st.Sid === "ProtectRoles")?.Action ?? [];
    const protect = copy.Statement.find((st) => st.Sid === "ProtectRoles") as { Action: string[] };
    expect(was.filter((a) => !protect.Action.includes(a))).toEqual([...WINDOW_ROLE_ACTIONS, ...FUSE_VERSION_ACTIONS]);
    protect.Action = was.filter(
      (a) => protect.Action.includes(a) || WINDOW_ROLE_ACTIONS.includes(a) || FUSE_VERSION_ACTIONS.includes(a),
    );
    copy.Statement = copy.Statement.filter((st) => !WINDOW_SIDS.includes(st.Sid as string));
    return copy;
  };

  it("exempts stacksets-exec-* nowhere in the hub copy, and only where the member StackSet deploys in the member copy", () => {
    expect(exemptSids(guardCopy("hub"))).toEqual([]);
    // ProtectRoles' four window calls, split out of it, keep its exemption.
    expect(exemptSids(guardCopy("member"))).toEqual(MEMBER_EXEMPT_SIDS);
    expect(JSON.stringify(guardCopy("hub"))).not.toContain("AWSCloudFormationStackSetExecutionRole");
    expect(JSON.stringify(loadOrgJson("scp"))).not.toContain("AWSCloudFormationStackSetExecutionRole");
    const selfManaged = (doc: unknown, principal = SELF_MANAGED_EXEC_ROLE) =>
      (
        doc as { Statement: { Sid: string; Condition?: { ArnNotLike?: Record<string, string | string[]> } }[] }
      ).Statement.filter((st) => [st.Condition?.ArnNotLike?.["aws:PrincipalArn"] ?? []].flat().includes(principal)).map(
        (st) => st.Sid,
      );
    expect(selfManaged(guardCopy("member"))).toEqual(MEMBER_EXEMPT_SIDS);
    // Every other statement is the guard's, unchanged: the copies differ only in those exemptions, the deploy window's
    // statements (ProtectRoles' AttachRolePolicy, DetachRolePolicy, TagRole and UntagRole, split out of it so that
    // the gate, retire and the organisation's door can make exactly the window's calls), the member copy adds
    // NoStackSetOnDefend (the one statement that names stacksets-exec-* as its subject, not an exemption), and its
    // ConfineS3AndChain trades the flow-log sensor's two bucket names for Athena's forward reads.
    const memberExecutor = "arn:<P>:iam::*:role/Wardensec-MemberExec";
    expect(selfManaged(guardCopy("member"), memberExecutor)).toEqual(["ProtectRoles", "ProtectPolicyVersions"]);
    const strip = (doc: unknown) =>
      JSON.stringify(doc)
        .replaceAll(`,"${EXEC}"`, "")
        .replaceAll(`,"${SELF_MANAGED_EXEC_ROLE}"`, "")
        .replaceAll(`,"${memberExecutor}"`, "");
    expect(strip(unsplit(guardCopy("hub")))).toBe(strip(loadOrgJson("scp")));
    const member = unsplit(guardCopy("member")) as { Statement: { Sid?: string }[] };
    expect(member.Statement.at(-1)).toEqual(MEMBER_STACKSET_DEFEND_DENY);
    const guard = structuredClone(loadOrgJson("scp")) as { Statement: Record<string, unknown>[] };
    const confine = guard.Statement.find((st) => st.Sid === "ConfineS3AndChain") as Record<string, unknown>;
    const sensor = ["wardensec-athena-<HUB_ACCT>-*-<INSTALL_ID>*", "<FLOWLOG_BUCKET>", "<FLOWLOG_BUCKET>/*"];
    confine.NotResource = (confine.NotResource as string[]).filter(
      (r) => !sensor.some((b) => r === `arn:<P>:s3:::${b}`),
    );
    confine.Condition = {
      ...(confine.Condition as object),
      StringNotEqualsIfExists: { "aws:CalledViaFirst": "athena.amazonaws.com" },
    };
    expect(strip({ ...member, Statement: member.Statement.slice(0, -1) })).toBe(strip(guard));
  });

  // ProtectRoles' role/Wardensec-* also matches Defend's roles, so the member copy's exemption let a
  // StackSet from any delegated administrator rewrite Wardensec-Defend-Act's trust and undo every containment.
  it("keeps a StackSet instance in a member account off Defend's roles and fixed policies", () => {
    const exec = at(MEMBER_ACCT, "stacksets-exec-x");
    expect(deniedInMember(exec, "iam:UpdateAssumeRolePolicy", at(MEMBER_ACCT, "Wardensec-Defend-Act"))).toEqual([
      "NoStackSetOnDefend",
    ]);
    const names = templateNames(TEMPLATES.find((t) => t.name === "member-defend") as Template, {
      installId: "abcdefgh",
      account: MEMBER_ACCT,
      region: "us-east-1",
      stackId: DEFAULT_STACK_ID,
    });
    const roles = names.filter((n) => n.type === "AWS::IAM::Role").map((n) => at(MEMBER_ACCT, n.name));
    const policies = names
      .filter((n) => n.type === "AWS::IAM::ManagedPolicy")
      .map((n) => `arn:aws:iam::${MEMBER_ACCT}:policy/wardensec/${n.name}`);
    expect(roles).toContain(at(MEMBER_ACCT, "Wardensec-Defend-Act"));
    expect(policies).toContain(`arn:aws:iam::${MEMBER_ACCT}:policy/wardensec/Wardensec-Defend-DenyAll`);
    for (const r of roles)
      for (const a of [
        "iam:UpdateAssumeRolePolicy",
        "iam:PutRolePolicy",
        "iam:AttachRolePolicy",
        "iam:DeleteRole",
        "iam:PassRole",
      ])
        expect(deniedInMember(exec, a, r), `${a} ${r}`).toContain("NoStackSetOnDefend");
    for (const p of policies)
      for (const a of ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:DeletePolicy"])
        expect(deniedInMember(exec, a, p), `${a} ${p}`).toContain("NoStackSetOnDefend");
    // Only StackSet instances: the deploy role still manages Defend.
    expect(
      deniedInMember(at(MEMBER_ACCT, "Wardensec-Deploy"), "iam:UpdateAssumeRolePolicy", roles[0] as string),
    ).toEqual([]);
  });

  // In a member account the two exempted statements must match nothing but wardensec-member's own resources and the
  // Defend resources NoStackSetOnDefend takes back: every other resource they list is the hub's alone.
  it("leaves the member-copy exemption reaching nothing a member-account template creates but wardensec-member's", () => {
    const ctx = { installId: "abcdefgh", account: MEMBER_ACCT, region: "us-east-1", stackId: DEFAULT_STACK_ID };
    const own = new Set(
      templateNames(TEMPLATES.find((t) => t.name === "member") as Template, ctx).map((n) => `${n.type} ${n.name}`),
    );
    const exec = execIn(MEMBER_ACCT);
    for (const n of templateNames(TEMPLATES.find((t) => t.name === "member-defend") as Template, ctx)) {
      if (own.has(`${n.type} ${n.name}`)) continue;
      const probe: [string, string] | null =
        n.type === "AWS::IAM::Role"
          ? ["iam:UpdateAssumeRolePolicy", at(MEMBER_ACCT, n.name)]
          : n.type === "AWS::IAM::ManagedPolicy"
            ? ["iam:CreatePolicyVersion", `arn:aws:iam::${MEMBER_ACCT}:policy/wardensec/${n.name}`]
            : n.type === "AWS::Events::Rule"
              ? ["events:PutTargets", `arn:aws:events:us-east-1:${MEMBER_ACCT}:rule/${n.name}`]
              : null;
      if (probe === null) continue;
      const covered = scpDeniedBy(MEMBER, req(at(MEMBER_ACCT, "OrganizationAccountAccessRole"), ...probe)).some((sid) =>
        (MEMBER_STACKSET_SIDS as readonly string[]).includes(sid),
      );
      if (covered) expect(deniedInMember(exec, ...probe), probe.join(" ")).not.toEqual([]);
    }
  });

  it("lets the member StackSet build every named resource of wardensec-member in a member account, and nobody else", () => {
    const names = templateNames(TEMPLATES.find((t) => t.name === "member") as Template, {
      installId: "abcdefgh",
      account: MEMBER_ACCT,
      region: "us-east-1",
      stackId: DEFAULT_STACK_ID,
    });
    const cases: [string, string][] = [];
    for (const n of names) {
      if (n.type === "AWS::IAM::Role") cases.push(["iam:CreateRole", at(MEMBER_ACCT, n.name)]);
      if (n.type === "AWS::IAM::ManagedPolicy")
        cases.push(["iam:CreatePolicy", `arn:aws:iam::${MEMBER_ACCT}:policy/${n.name}`]);
      if (n.type === "AWS::Events::Rule")
        cases.push(["events:PutRule", `arn:aws:events:us-east-1:${MEMBER_ACCT}:rule/${n.name}`]);
    }
    expect(cases.length).toBe(names.length);
    for (const [action, resource] of cases) {
      expect(deniedInMember(execIn(MEMBER_ACCT), action, resource), `${action} ${resource}`).toEqual([]);
      expect(deniedInMember(at(MEMBER_ACCT, "OrganizationAccountAccessRole"), action, resource), resource).not.toEqual(
        [],
      );
    }
  });

  it("gives a StackSet instance in the hub nothing: no Warden role, ledger, alarm or trust-path function", () => {
    const HUB_ACCT = "000000000000";
    const exec = execIn(HUB_ACCT);
    const cases: [string, string][] = [
      ["iam:UpdateAssumeRolePolicy", at(HUB_ACCT, "Wardensec-Hub-ReadOnly")],
      ["iam:CreateRole", at(HUB_ACCT, "Wardensec-Spoke-ReadOnly")],
      ["iam:CreatePolicyVersion", `arn:aws:iam::${HUB_ACCT}:policy/Wardensec-Boundary`],
      ["s3:PutBucketPolicy", `arn:aws:s3:::wardensec-state-${HUB_ACCT}-abcdefgh`],
      ["logs:DeleteLogGroup", `arn:aws:logs:us-east-1:${HUB_ACCT}:log-group:/wardensec/ledger-abcdefgh`],
      ["cloudwatch:DeleteAlarms", `arn:aws:cloudwatch:us-east-1:${HUB_ACCT}:alarm:wardensec-deadman`],
      ["events:PutRule", `arn:aws:events:us-east-1:${HUB_ACCT}:rule/wardensec-trail`],
      ["lambda:UpdateFunctionCode", `arn:aws:lambda:us-east-1:${HUB_ACCT}:function:wardensec-signer`],
    ];
    for (const [action, resource] of cases) {
      expect(deniedInHub(exec, action, resource), `${action} ${resource}`).not.toEqual([]);
      expect(deniedInHub(at(HUB_ACCT, "Wardensec-Deploy"), action, resource), `${action} ${resource}`).toEqual([]);
    }
  });

  it("keeps the trust-path functions from a StackSet instance in a member account too", () => {
    const fn = `arn:aws:lambda:us-east-1:${MEMBER_ACCT}:function:wardensec-authority-notary`;
    expect(deniedInMember(execIn(MEMBER_ACCT), "lambda:UpdateFunctionCode", fn)).toEqual(["ProtectNotary"]);
  });

  // The hub account and the inherited guard both confine writers to the two fuse policies.
  it("lets the window openers write fuse versions in the hub through both copies, under its Deploy name only", () => {
    const policy = (name: string) => `arn:aws:iam::${INSTALL_VALUES.HUB_ACCT}:policy/${name}`;
    const hubRole = (name: string) => `arn:aws:iam::${INSTALL_VALUES.HUB_ACCT}:role/${name}`;
    for (const name of ["Wardensec-Deploy-Fuse", "Wardensec-Deploy-Ecs-Fuse"]) {
      for (const action of [
        "iam:CreatePolicyVersion",
        "iam:DeletePolicyVersion",
        "iam:ListPolicyVersions",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
      ])
        for (const who of [
          hubRole("Wardensec-Gate"),
          hubRole("Wardensec-Gate-Retire"),
          APPLIER,
          BOOTSTRAP,
          hubRole("Wardensec-Applier-Fuse"),
        ])
          expect(deniedInHub(who, action, policy(name)), `${who} ${action} ${name}`).toEqual([]);
      expect(
        deniedInHub(hubRole("Wardensec-Gate"), "iam:CreatePolicyVersion", policy("Wardensec-Deny-Fuse")),
      ).toContain("OnlyFuseVersions");
      for (const who of [ADMIN, GATE, RETIRE])
        expect(deniedInHub(who, "iam:CreatePolicyVersion", policy(name))).toContain("ProtectFuseVersions");
    }
    const attach = (who: string, name: string, resource: string, t = "1970-01-01T00:00:00Z") => [
      ...scpDeniedBy(HUB, {
        principal: who,
        action: "iam:AttachRolePolicy",
        resource,
        context: { "iam:PolicyARN": policy(name), "aws:CurrentTime": t },
      }),
      ...scpDeniedBy(MEMBER, {
        principal: who,
        action: "iam:AttachRolePolicy",
        resource,
        context: { "iam:PolicyARN": policy(name), "aws:CurrentTime": t },
      }),
    ];
    for (const who of [hubRole("Wardensec-Gate"), hubRole("Wardensec-Gate-Retire"), APPLIER])
      expect(attach(who, "Wardensec-Deploy-Fuse", hubRole("Wardensec-Deploy")), who).toEqual([]);
    // The fuse attaches to no other role, in either copy.
    expect(attach(hubRole("Wardensec-Gate"), "Wardensec-Deploy-Fuse", hubRole("Wardensec-Gate"))).toContain(
      "DeployPoliciesOnDeployOnly",
    );
  });

  it("fits both copies in the SCP cap rendered, with a cluster name at EKS's maximum", () => {
    for (const values of [INSTALL_VALUES, ORG_VALUES, { ...ORG_VALUES, CLUSTER: "c".repeat(100) }]) {
      const docs = sizedOrgDocs(values);
      for (const name of ["scp-hub", "scp-member"]) {
        const d = docs.find((x) => x.logicalId === name);
        expect(d, name).toBeDefined();
        expect(d?.size, name).toBeLessThanOrEqual(CAPS.serviceControlPolicy);
      }
    }
  });
});

describe("the install guard's invoke and release-store statements (D-O4)", () => {
  const INSTALL = renderJson(loadOrgJson("install"), ORG_VALUES, { strict: true });
  const denied = (principal: string, action: string, resource: string): string[] =>
    scpDeniedBy(INSTALL, { principal, action, resource });
  const fn = (name: string) => `arn:aws:lambda:us-east-1:${ACCT}:function:${name}`;
  const SCHEDULER = role("Wardensec-Gate-Scheduler");

  it("lets each gate function be invoked by its named callers only (OnlyNamedInvoke, C2)", () => {
    const callers: [string, string[]][] = [
      ["wardensec-gate", [INSTALLER, SCHEDULER]],
      ["wardensec-gate:live", [INSTALLER, SCHEDULER]],
      ["wardensec-gate-kube:live", [GATE]],
      ["wardensec-gate-retire", [INSTALLER]],
      ["wardensec-gate-retire:live", [INSTALLER]],
      ["wardensec-gate-retire:uninstall", [INSTALLER]],
      ["wardensec-gate-retire-kube:live", [RETIRE]],
    ];
    const everyone = [INSTALLER, SCHEDULER, GATE, RETIRE, DEPLOY, ADMIN, role("Wardensec-Gate-Kube")];
    for (const [name, allowed] of callers)
      for (const who of everyone) {
        const got = denied(who, "lambda:InvokeFunction", fn(name));
        if (allowed.includes(who)) expect(got, `${who} ${name}`).toEqual([]);
        else expect(got.length, `${who} ${name}`).toBeGreaterThan(0);
      }
    // Other functions, the customer's included, are not the gate's business.
    expect(denied(ADMIN, "lambda:InvokeFunction", fn("payments-api"))).toEqual([]);
    expect(denied(ADMIN, "lambda:InvokeFunction", fn("wardensec-signer"))).toEqual([]);
  });

  it("refuses replication out of the release, state and authority buckets to every principal", () => {
    for (const bucket of ["release", "state", "authority"])
      for (const action of ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"])
        for (const who of [ADMIN, DEPLOY, GATE]) {
          const key = `arn:aws:s3:::wardensec-${bucket}-${ACCT}-abcdefgh/index/x`;
          expect(denied(who, action, key), `${who} ${action} ${bucket}`).toEqual(["ProtectReleaseStore"]);
        }
    expect(denied(ADMIN, "s3:ReplicateObject", "arn:aws:s3:::payments-data/x")).toEqual([]);
  });

  it("leaves the release repositories' lifecycle and replication to the deploy role", () => {
    const repos = ["wardensec/abcdefgh/wardensec", "wardensec/abcdefgh/charts/wardensec"].map(
      (r) => `arn:aws:ecr:us-east-1:${ACCT}:repository/${r}`,
    );
    for (const action of [
      "ecr:PutLifecyclePolicy",
      "ecr:DeleteLifecyclePolicy",
      "ecr:StartLifecyclePolicyPreview",
      "ecr:ReplicateImage",
    ])
      for (const repo of repos) {
        expect(denied(ADMIN, action, repo), action).toEqual(["ProtectReleaseImages"]);
        expect(denied(DEPLOY, action, repo), action).toEqual([]);
      }
    expect(denied(ADMIN, "ecr:PutLifecyclePolicy", `arn:aws:ecr:us-east-1:${ACCT}:repository/payments`)).toEqual([]);
  });
});

// The organisation template. It carries the release's own documents, rendered with the estate's names, and
// wardensec-member byte for byte; nothing in it grants anything.
describe("the organization template (D-O2)", () => {
  const ORG_FILE = new URL("../infra/cloudformation/wardensec-org.yaml", import.meta.url);
  const MEMBER_FILE = new URL("../infra/cloudformation/wardensec-member.yaml", import.meta.url);
  const text = readFileSync(ORG_FILE, "utf8");
  const template = parseTemplate(text);
  const resources = template.Resources as Record<string, { Type: string; Properties: CfnObject }>;
  const props = (id: string): CfnObject => (resources[id] as { Properties: CfnObject }).Properties;
  // The estate's names, as the documents spell them before rendering.
  const asOrg = (doc: unknown): unknown =>
    JSON.parse(
      JSON.stringify(doc)
        .replaceAll("role/<IAC_DEPLOY_ROLE>", "role/Wardensec-Deploy<DEPLOY_ROLE_SUFFIX>")
        .replaceAll("policy/<IAC_DEPLOY_ROLE>-*", "policy/Wardensec-Deploy-*")
        .replaceAll("<STATE_BUCKET>", "wardensec-state-<HUB_ACCT>-<INSTALL_ID>"),
    );
  const content = (id: string): unknown => normalise(props(id).Content as CfnValue, ORG_TEMPLATE_MAP);

  it("holds the organization policies, the delegation and the member StackSet, and creates no principal", () => {
    expect(Object.fromEntries(Object.entries(resources).map(([id, r]) => [id, r.Type]))).toEqual({
      GuardHubPolicy: "AWS::Organizations::Policy",
      GuardMemberPolicy: "AWS::Organizations::Policy",
      InstallGuardPolicy: "AWS::Organizations::Policy",
      NoDataPolicy: "AWS::Organizations::Policy",
      Delegation: "AWS::Organizations::ResourcePolicy",
      MemberStackSet: "AWS::CloudFormation::StackSet",
    });
  });

  it("carries the release's documents exactly: both guard copies, the install guard, the RCP and the delegation", () => {
    expect(content("GuardHubPolicy")).toEqual(asOrg(guardCopy("hub")));
    expect(content("GuardMemberPolicy")).toEqual(asOrg(guardCopy("member")));
    expect(content("InstallGuardPolicy")).toEqual(asOrg(loadOrgJson("install")));
    expect(content("NoDataPolicy")).toEqual(asOrg(loadOrgJson("rcp")));
    expect(content("Delegation")).toEqual(asOrg(loadOrgJson("delegation")));
    expect(props("NoDataPolicy").Type).toBe("RESOURCE_CONTROL_POLICY");
    for (const id of ["GuardHubPolicy", "GuardMemberPolicy", "InstallGuardPolicy"])
      expect(props(id).Type, id).toBe("SERVICE_CONTROL_POLICY");
  });

  it.each(["", "V2"])("restricts the EKS suspension username across all SCPs with deploy suffix %j", (suffix) => {
    const values = { ...ORG_VALUES, DEPLOY_ROLE_SUFFIX: suffix };
    const policies = {
      template: renderJson(
        normalise(props("InstallGuardPolicy").Content as CfnValue, {
          ...ORG_TEMPLATE_MAP,
          refs: { ...ORG_TEMPLATE_MAP.refs, DeployRoleSuffix: suffix },
        }),
        values,
        { strict: true },
      ),
      install: renderJson(loadOrgJson("install"), values, { strict: true }),
      hold: renderDefendOrg("hold", { ...DEFEND_VALUES, ...values }),
    };
    const cluster = `arn:aws:eks:us-east-1:${ACCT}:cluster/cluster`;
    const entry = `arn:aws:eks:us-east-1:${ACCT}:access-entry/cluster/role/${ACCT}/Developer/entry`;
    const suspended = "wardensec-suspended:abc123456789";
    const deploy = role(`Wardensec-Deploy${suffix}`);
    const otherDeploy = role(`Wardensec-Deploy${suffix === "" ? "V2" : ""}`);
    for (const [name, policy] of Object.entries(policies)) {
      for (const [principal, verb, username, denied] of [
        [ACT, "Update", suspended, false],
        [ACT, "Create", suspended, true],
        [ACT, "Update", "wardensec-gate", true],
        [ACT, "Update", "wardensec-defend", true],
        [ACT, "Update", "developer", false],
        [ADMIN, "Update", suspended, true],
        [ADMIN, "Create", "wardensec-gate", true],
        [deploy, "Create", "wardensec-gate", false],
        [deploy, "Update", "wardensec-gate", false],
        [otherDeploy, "Update", "wardensec-gate", true],
      ] as const) {
        const { deniedBy: reasons } = iamEvaluate(
          { scps: [[policy as Policy]] },
          {
            principal,
            action: `eks:${verb}AccessEntry`,
            resource: verb === "Create" ? cluster : entry,
            context: { "eks:username": username },
          },
        );
        expect.soft(reasons.length > 0, `${name}: ${principal} ${verb} ${username} (${reasons})`).toBe(denied);
      }
    }
  });

  // The member copy exempts the self-managed StackSet execution role, whose trust is the account's own and whose name
  // nothing in a member account protects. The RCP this stack attaches to the hub and the target OUs lets only the hub's
  // StackSets administration role become it, by any trust.
  it("lets only the hub's StackSets administration role become the self-managed execution role", () => {
    const rcp = renderJson(content("NoDataPolicy"), ORG_VALUES, { strict: true });
    const hub = String(INSTALL_VALUES.HUB_ACCT);
    const member = "444455556666";
    const exec = `arn:aws:iam::${member}:role/AWSCloudFormationStackSetExecutionRole`;
    const become = (principal: string, action = "sts:AssumeRole") =>
      scpDeniedBy(rcp, { principal, action, resource: exec });
    expect(become(`arn:aws:iam::${hub}:role/AWSCloudFormationStackSetAdministrationRole`)).toEqual([]);
    for (const principal of [
      `arn:aws:iam::${member}:role/Developer`,
      // The same name minted in the member account itself, or the role assuming itself after a trust edit.
      `arn:aws:iam::${member}:role/AWSCloudFormationStackSetAdministrationRole`,
      exec,
      `arn:aws:iam::${hub}:role/SomeOtherHubRole`,
      "arn:aws:iam::999999999999:role/AWSCloudFormationStackSetAdministrationRole",
    ]) {
      expect(become(principal), principal).toEqual(["OnlyTheHubBecomesStackSetExec"]);
    }
    expect(become(`arn:aws:iam::${member}:role/Developer`, "sts:AssumeRoleWithWebIdentity")).toEqual([
      "OnlyTheHubBecomesStackSetExec",
    ]);
    // Any other role is untouched by it.
    const other = `arn:aws:iam::${member}:role/stacksets-exec-0123456789abcdef0123456789abcdef`;
    expect(scpDeniedBy(rcp, { principal: exec, action: "sts:AssumeRole", resource: other })).toEqual([]);
  });

  it("keeps the administrator door closed by default and times only role, fuse and stack operations", () => {
    const param = (template.Parameters as Record<string, Record<string, unknown>>).AdminDoorUntil as {
      Type: string;
      Default: string;
      AllowedPattern: string;
    };
    expect(param.Type).toBe("String");
    expect(param.Default).toBe("1970-01-01T00:00:00Z");
    const form = new RegExp(param.AllowedPattern);
    for (const ok of ["1970-01-01T00:00:00Z", "2026-10-30T14:05:00Z", "2028-02-29T23:59:59Z", "2026-12-31T00:00:00Z"])
      expect(form.test(ok), ok).toBe(true);
    for (const bad of [
      "",
      "2026-10-30",
      "2026-10-30T14:05Z",
      "2026-10-30 14:05:00Z",
      "2026-10-30T14:05:00",
      "2026-10-30T14:05:00+07:00",
      "2026-10-30T14:05:00.5Z",
      "2026-13-01T00:00:00Z",
      "2026-10-32T00:00:00Z",
      "2026-10-30T24:00:00Z",
      "2026-10-30T14:60:00Z",
      "1730296800",
      "2026-10-30T14:05:00Z\n",
    ])
      expect(form.test(bad), bad).toBe(false);
    const timed: string[] = [];
    for (const id of ["GuardHubPolicy", "GuardMemberPolicy", "InstallGuardPolicy", "NoDataPolicy"]) {
      const doc = content(id) as { Statement: { Sid: string; Effect: string; Condition?: Record<string, unknown> }[] };
      for (const st of doc.Statement) {
        if (!JSON.stringify(st).includes("<ADMIN_DOOR_UNTIL>")) continue;
        expect(st.Effect, `${id} ${st.Sid}`).toBe("Deny");
        expect(st.Condition?.DateGreaterThan, `${id} ${st.Sid}`).toEqual({ "aws:CurrentTime": "<ADMIN_DOOR_UNTIL>" });
        timed.push(`${id} ${st.Sid}`);
      }
    }
    expect(timed).toEqual([
      "GuardHubPolicy ProtectDeployWindow",
      "GuardHubPolicy ProtectFuseVersions",
      "GuardMemberPolicy ProtectDeployWindow",
      "GuardMemberPolicy ProtectFuseVersions",
      "InstallGuardPolicy AdminDoor",
    ]);
    // The member StackSet and the delegation never see it.
    expect(JSON.stringify(props("MemberStackSet"))).not.toContain("AdminDoorUntil");
    expect(JSON.stringify(props("Delegation"))).not.toContain("AdminDoorUntil");
  });

  it("fits every rendered policy in its type's Organizations cap, in every partition the size gate measures", () => {
    const caps: Record<string, number> = {
      GuardHubPolicy: CAPS.serviceControlPolicy,
      GuardMemberPolicy: CAPS.serviceControlPolicy,
      InstallGuardPolicy: CAPS.serviceControlPolicy,
      NoDataPolicy: CAPS.resourceControlPolicy,
      Delegation: CAPS.delegationPolicy,
    };
    for (const values of [INSTALL_VALUES, { ...INSTALL_VALUES, CLUSTER: "c".repeat(100), DEPLOY_ROLE_SUFFIX: "V2" }])
      for (const partition of GATE_PARTITIONS)
        for (const [id, cap] of Object.entries(caps)) {
          const rendered = renderJson(content(id), inPartition(values, partition), { strict: true });
          expect(orgSizeBytes(rendered), `${id} ${partition}`).toBeLessThanOrEqual(cap);
        }
  });

  it("attaches the hub copy and the install guard to the hub account, the member copy to the target OUs", () => {
    const targets = (id: string) => normalise(props(id).TargetIds as CfnValue, ORG_TEMPLATE_MAP);
    expect(targets("GuardHubPolicy")).toEqual(["<HUB_ACCT>"]);
    expect(targets("InstallGuardPolicy")).toEqual(["<HUB_ACCT>"]);
    expect(targets("GuardMemberPolicy")).toEqual(["<TARGET_OU_IDS>"]);
    // The names A15's count adds (src/setup/org/count.ts) are the names this stack attaches.
    expect([props("GuardHubPolicy").Name, props("InstallGuardPolicy").Name]).toEqual([...ORG_GUARD_POLICIES.hub]);
    expect([props("GuardMemberPolicy").Name]).toEqual([...ORG_GUARD_POLICIES.ou]);
  });

  it("deploys wardensec-member byte for byte, service-managed, to every target account except the hub", () => {
    const set = props("MemberStackSet");
    // less the resources only the hub account's own member stack makes: the StackSet never targets the hub.
    expect(set.TemplateBody).toBe(withoutHubOnly(readFileSync(MEMBER_FILE, "utf8")));
    expect(set).toMatchObject({
      StackSetName: "wardensec-member",
      PermissionModel: "SERVICE_MANAGED",
      CallAs: { Ref: "CallAs" },
      AutoDeployment: { Enabled: true, RetainStacksOnAccountRemoval: false },
      ManagedExecution: { Active: true },
      Capabilities: ["CAPABILITY_NAMED_IAM"],
      // the IAM region first, where a member's forward role is made, then the hub's region.
      // One account that fails must not stop the rest; its instance is listed by the FailedMemberStacks output.
      OperationPreferences: {
        FailureTolerancePercentage: 100,
        MaxConcurrentPercentage: 25,
        RegionConcurrencyType: "SEQUENTIAL",
      },
    });
    // This test's subject changed: the accounts are the gate's derived targets (every account scope.accounts has ever
    // included; src/gate/derived/accounts.test.ts renders each case), the hub never among them.
    expect(set.StackInstancesGroup).toMatchObject({
      "Fn::If": [
        "MemberNone",
        { Ref: "AWS::NoValue" },
        [
          {
            DeploymentTargets: {
              OrganizationalUnitIds: { Ref: "TargetOus" },
              Accounts: {
                "Fn::If": [
                  "MemberOnly",
                  { Ref: "MemberAccounts" },
                  {
                    "Fn::If": [
                      "MemberListed",
                      {
                        "Fn::Split": [
                          ",",
                          {
                            "Fn::Join": [
                              ",",
                              [{ Ref: "HubAccountId" }, { "Fn::Join": [",", { Ref: "MemberAccounts" }] }],
                            ],
                          },
                        ],
                      },
                      [{ Ref: "HubAccountId" }],
                    ],
                  },
                ],
              },
              AccountFilterType: { "Fn::If": ["MemberOnly", "INTERSECTION", "DIFFERENCE"] },
            },
          },
        ],
      ],
    });
    const group = ((set.StackInstancesGroup as { "Fn::If": CfnValue[] })["Fn::If"][2] as CfnObject[])[0];
    // The IAM region, the hub's region (one region when they are the same), then every other watched region, in the
    // order the operation runs them.
    const order = (set.OperationPreferences as CfnObject).RegionOrder as CfnValue;
    expect(order).toEqual(group?.Regions);
    const regions = (one: boolean, others: string[]) =>
      normalise(order, {
        ...ORG_TEMPLATE_MAP,
        refs: { ...ORG_TEMPLATE_MAP.refs, MemberRegions: others },
        conditions: { OneRegion: one, MemberRegionsNone: others[0] === "none" },
      });
    expect(regions(false, ["none"])).toEqual(["<GLOBAL_REGION>", "<REGION>"]);
    expect(regions(true, ["none"])).toEqual(["<GLOBAL_REGION>"]);
    expect(regions(false, ["ap-southeast-2", "eu-west-1"])).toEqual([
      "<GLOBAL_REGION>",
      "<REGION>",
      "ap-southeast-2",
      "eu-west-1",
    ]);
    expect(regions(true, ["eu-west-1"])).toEqual(["<GLOBAL_REGION>", "eu-west-1"]);
    const params = (template.Parameters ?? {}) as Record<string, { AllowedValues?: string[]; Default?: string }>;
    expect(params.CallAs?.AllowedValues).toEqual(["SELF", "DELEGATED_ADMIN"]);
  });

  it("makes the administrator name the member regions, and keeps the stack's own resource policy by default", () => {
    const params = (template.Parameters ?? {}) as Record<
      string,
      { AllowedPattern?: string; AllowedValues?: string[]; Default?: string }
    >;
    // A default for the regions would leave some silently without live detection. The policy question defaults to the
    // answer that keeps a policy this stack made; a new stack fails if the organization already has one.
    expect(params.MemberRegions).toBeDefined();
    expect(params.MemberRegions?.Default).toBeUndefined();
    expect(params.ExistingResourcePolicy?.Default).toBe("no");
    expect(params.ExistingResourcePolicy?.AllowedValues).toEqual(["no", "yes"]);
    const pattern = new RegExp(params.MemberRegions?.AllowedPattern as string);
    for (const ok of ["none", "eu-west-1", "ap-southeast-2", "us-gov-west-1"]) expect(ok).toMatch(pattern);
    for (const bad of ["", " eu-west-1", "eu-west", "all", "*"]) expect(bad).not.toMatch(pattern);
  });

  it("lists the member stacks that failed, which the tolerance would otherwise hide", () => {
    const outputs = template.Outputs as Record<string, { Value: CfnValue }>;
    const map = { ...ORG_TEMPLATE_MAP, refs: { ...ORG_TEMPLATE_MAP.refs, CallAs: "SELF" } };
    expect(normalise(outputs.FailedMemberStacks?.Value as CfnValue, map)).toMatch(
      /^aws cloudformation list-stack-instances --region \S+ --call-as \S+ --stack-set-name wardensec-member --filters Name=DETAILED_STATUS,Values=FAILED$/,
    );
  });

  it("creates the resource policy only where none exists, and otherwise outputs the same statements to merge", () => {
    const resources = template.Resources as Record<string, { Condition?: string }>;
    const outputs = template.Outputs as Record<string, { Condition?: string; Value: CfnValue }>;
    expect(resources.Delegation?.Condition).toBe("CreateResourcePolicy");
    expect(outputs.ResourcePolicyStatements?.Condition).toBe("MergeResourcePolicy");
    const made = normalise(props("Delegation").Content as CfnValue, ORG_TEMPLATE_MAP) as { Statement: unknown[] };
    const merged = normalise(outputs.ResourcePolicyStatements?.Value as CfnValue, ORG_TEMPLATE_MAP) as string;
    expect(JSON.parse(merged)).toEqual(made.Statement);
  });

  it("keeps the resource policy when an update leaves the policy question at its default", () => {
    const answered = {
      HubAccountId: "111122223333",
      HubRegion: "eu-west-1",
      GlobalRegion: "us-east-1",
      MemberRegions: ["none"],
    };
    const { resources, outputs } = renderStack(template, answered, {});
    expect(resources.Delegation).toMatchObject({ Type: "AWS::Organizations::ResourcePolicy" });
    expect(outputs.ResourcePolicyStatements).toBeUndefined();
    const merged = renderStack(template, { ...answered, ExistingResourcePolicy: "yes" }, {});
    expect(merged.resources.Delegation).toBeUndefined();
    expect(merged.outputs.ResourcePolicyStatements).toBeDefined();
  });

  it("lets an administrator finish a removal once the hub account's two policies are lifted", () => {
    const targets = (id: string, attached: boolean) =>
      normalise(
        { TargetIds: props(id).TargetIds as CfnValue },
        { ...ORG_TEMPLATE_MAP, conditions: { ...ORG_TEMPLATE_MAP.conditions, HubGuardsAttached: attached } },
      );
    for (const id of ["GuardHubPolicy", "InstallGuardPolicy"]) {
      expect(targets(id, true), id).toEqual({ TargetIds: ["<HUB_ACCT>"] });
      expect(targets(id, false), id).toEqual({});
    }
    // The member accounts' copy never moves with it.
    expect(targets("GuardMemberPolicy", false)).toEqual({ TargetIds: ["<TARGET_OU_IDS>"] });
    const params = (template.Parameters ?? {}) as Record<string, { Default?: string }>;
    expect(params.HubGuards?.Default).toBe("attached");
    // Both are needed: while attached, each one denies the administrator a step of the removal.
    const denied = (doc: unknown, action: string, resource: string) =>
      scpDeniedBy(renderJson(doc, ORG_VALUES, { strict: true }), {
        principal: ADMIN,
        action,
        resource,
        context: { "aws:CurrentTime": "2026-10-30T12:00:00Z" },
      });
    for (const name of ["wardensec-base", "wardensec-release", "wardensec-boundaries", "wardensec-gate"])
      expect(
        denied(
          loadOrgJson("install"),
          "cloudformation:DeleteStack",
          `arn:aws:cloudformation:us-east-1:${ACCT}:stack/${name}/0f1e2d3c`,
        ),
        name,
      ).not.toEqual([]);
    expect(denied(guardCopy("hub"), "iam:DeleteRole", role("Wardensec-Scanner"))).not.toEqual([]);
  });

  it("passes every member parameter that has no default, and no parameter the member template lacks", () => {
    const member = parseTemplate(readFileSync(MEMBER_FILE, "utf8"));
    const memberParams = (member.Parameters ?? {}) as Record<string, { Default?: unknown }>;
    const passed = (props("MemberStackSet").Parameters as { ParameterKey: string; ParameterValue: CfnValue }[]).map(
      (p) => p.ParameterKey,
    );
    for (const p of passed) expect(Object.keys(memberParams), p).toContain(p);
    for (const [name, p] of Object.entries(memberParams))
      if (p.Default === undefined) expect(passed, name).toContain(name);
    const value = (key: string) =>
      normalise(
        (props("MemberStackSet").Parameters as { ParameterKey: string; ParameterValue: CfnValue }[]).find(
          (p) => p.ParameterKey === key,
        )?.ParameterValue as CfnValue,
        ORG_TEMPLATE_MAP,
      );
    expect(value("StateBucketName")).toBe("wardensec-state-<HUB_ACCT>-<INSTALL_ID>");
    expect(value("HubAccountId")).toBe("<HUB_ACCT>");
    expect(value("HubClusterName")).toBe("<CLUSTER>");
  });

  it("keeps the member trust's pins and drops sts:ExternalId (decision D19)", () => {
    const body = props("MemberStackSet").TemplateBody as string;
    expect(body).not.toContain("sts:ExternalId");
    for (const pin of [
      "aws:PrincipalTag/eks-cluster-arn",
      "aws:PrincipalTag/kubernetes-namespace",
      "aws:PrincipalTag/kubernetes-service-account",
      "sts:SourceIdentity",
    ])
      expect(body, pin).toContain(pin);
  });

  it("limits references to the organization stack to its exact deployment scope", () => {
    const dir = new URL("../infra/cloudformation/", import.meta.url);
    const scope = "stack/wardensec-org/*";
    const templatePath = "/templates/wardensec-org/";
    for (const f of readdirSync(dir).filter((x) => x.endsWith(".yaml") && x !== "wardensec-org.yaml")) {
      const text = readFileSync(new URL(f, dir), "utf8");
      // The applier template names the organization stack in its boundary, its grants and its template pin.
      const allowed = f === "wardensec-gate.yaml" ? 1 : f === "wardensec-applier.yaml" ? 3 : 0;
      expect(text.split(scope).length - 1, f).toBe(allowed);
      expect(text.split(templatePath).length - 1, f).toBe(f === "wardensec-applier.yaml" ? 1 : 0);
      const other = text.replaceAll(scope, "").replaceAll(templatePath, "");
      for (const name of ["wardensec-org", "Wardensec-Guard-Hub", "Wardensec-Install-Guard"])
        expect(other.includes(name), `${f} ${name}`).toBe(false);
    }
  });
});

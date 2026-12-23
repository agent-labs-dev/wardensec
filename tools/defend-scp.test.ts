import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { HoldMode } from "../src/authority/kernel/genesiscarry.js";
import { DEFEND_ACTIONS } from "../src/verifier/actions/table.js";
import { TAG_KEYS } from "../src/verifier/tags.js";
import { type CfnObject, orgSizeBytes, parseTemplate } from "./cfn.js";
import { sizedDocs } from "./check-iam-size.js";
import { type ContextValue, type Decision, evaluate, type Policy } from "./defend-iam.js";
import {
  breakglassUserids,
  DEFEND_ORG_FILES,
  DEFEND_ORG_TYPES,
  DEFEND_VALUES,
  defendOrgPolicies,
  loadDefendOrg,
  renderDefendOrg,
  sizedDefendOrgDocs,
} from "./defend-scp.js";
import {
  atLongest,
  GATE_PARTITIONS,
  INSTALL_VALUES,
  inPartition,
  loadOrgJson,
  ORG_CAPS,
  ROOT,
  scpDeniedBy,
} from "./policy-docs.js";
import { renderJson } from "./render-placeholders.js";

// The Defend-Hold and Defend-Hub SCPs and the Defend-Sts RCP, rendered
// and asked through the offline evaluator what AWS would answer.

const P = "aws";
const HUB = "000000000000";
const MEMBER = "111111111111";
const ORG_ACCT = "333333333333";
const MGMT = "444444444444";
const role = (acct: string, name: string): string => `arn:${P}:iam::${acct}:role/${name}`;
const user = (acct: string, name: string): string => `arn:${P}:iam::${acct}:user/${name}`;

const ADMIN = role(MEMBER, "MemberAdmin");
const ACT = role(MEMBER, "Wardensec-Defend-Act");
const DEPLOY = role(MEMBER, "Wardensec-Deploy");
const HUB_DEPLOY = role(HUB, "Wardensec-Deploy");
const VERIFIER = role(HUB, "Wardensec-Defend-Verifier");
const STACKSET = role(MEMBER, "stacksets-exec-0123456789abcdef0123456789abcdef");
const BREAKGLASS = { arn: role(MEMBER, "BreakGlassAdmin"), unique_id: "AROAEXAMPLEBREAKGLAS1" };
const BREAKGLASS_USER = { arn: user(MEMBER, "breakglass-operator"), unique_id: "AIDAEXAMPLEBREAKGLAS2" };

const VALUES = {
  ...DEFEND_VALUES,
  BREAKGLASS_USERIDS: breakglassUserids([BREAKGLASS, BREAKGLASS_USER]),
  WARDEN_NODE_GROUPS: ["eks-wardensec-system-0ac6f2b5"],
};
const HOLD = renderDefendOrg("hold", VALUES);
const HUB_SCP = renderDefendOrg("hub", VALUES);
const RCP = renderDefendOrg("sts", VALUES);

const FULL_SCP: Policy = {
  Version: "2012-10-17",
  Statement: [{ Sid: "FullAWSAccess", Effect: "Allow", Action: "*", Resource: "*" }],
};
const FULL_RCP: Policy = {
  Version: "2012-10-17",
  Statement: [{ Sid: "RCPFullAWSAccess", Effect: "Allow", Principal: "*", Action: "*", Resource: "*" }],
};
const ALLOW_ALL: Policy = { Version: "2012-10-17", Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }] };

interface Ask {
  action: string;
  resource: string;
  context?: Record<string, ContextValue>;
}

/** What AWS answers an administrator-equivalent principal under the full-access SCP and `scp` at the account. */
function underScp(scp: Policy, principal: string, ask: Ask, userid?: string): Decision {
  const context = { ...(ask.context ?? {}), ...(userid === undefined ? {} : { "aws:userid": userid }) };
  return evaluate(
    { identity: [ALLOW_ALL], scps: [[FULL_SCP], [FULL_SCP, scp]] },
    { principal, action: ask.action, resource: ask.resource, context },
  );
}

/** A role session that is no break-glass identity. */
const sessionOf = (_arn: string): string => "AROAEXAMPLEOTHERROLE9:session";

// Every undo of a containment, each with its hold mark. Tag keys and condition keys appear in several cases.
const IAM_ROLE = role(MEMBER, "app-backend");
const IAM_USER = user(MEMBER, "ci-deployer");
const INSTANCE = `arn:${P}:ec2:ap-southeast-2:${MEMBER}:instance/i-0123456789abcdef0`;
const ENI = `arn:${P}:ec2:ap-southeast-2:${MEMBER}:network-interface/eni-0123456789abcdef0`;
const SG = `arn:${P}:ec2:ap-southeast-2:${MEMBER}:security-group/sg-0123456789abcdef0`;
const ENTRY = `arn:${P}:eks:ap-southeast-2:${MEMBER}:access-entry/prod/role/${MEMBER}/app-ci/0ac6f2b5-1d2e-3f40-5a6b-7c8d9e0f1a2b`;
const DENY_ALL = `arn:${P}:iam::${MEMBER}:policy/wardensec/Wardensec-Defend-DenyAll`;
const DENY_BOUNDARY = `arn:${P}:iam::${MEMBER}:policy/wardensec/Wardensec-Defend-DenyAllBoundary`;

const caseVariants = (key: string): string[] => [
  key,
  key.toUpperCase(),
  key.replace(/(^|[-:])([a-z])/g, (m) => m.toUpperCase()),
];

function undoPaths(): (Ask & { why: string })[] {
  const out: (Ask & { why: string })[] = [];
  for (const policy of [DENY_ALL, DENY_BOUNDARY]) {
    out.push({
      why: "detach from role",
      action: "iam:DetachRolePolicy",
      resource: IAM_ROLE,
      context: { "iam:PolicyARN": policy },
    });
    out.push({
      why: "detach from user",
      action: "iam:DetachUserPolicy",
      resource: IAM_USER,
      context: { "iam:PolicyARN": policy },
    });
  }
  for (const k of caseVariants("wardensec-held")) {
    const held = { [`aws:ResourceTag/${k}`]: "0123456789ab" };
    for (const [action, resource] of [
      ["iam:PutRolePermissionsBoundary", IAM_ROLE],
      ["iam:DeleteRolePermissionsBoundary", IAM_ROLE],
      ["iam:PutUserPermissionsBoundary", IAM_USER],
      ["iam:DeleteUserPermissionsBoundary", IAM_USER],
      ["iam:TagRole", IAM_ROLE],
      ["iam:TagUser", IAM_USER],
    ] as const) {
      out.push({ why: `${action} on a principal tagged ${k}`, action, resource, context: held });
    }
    for (const [action, resource] of [
      ["iam:UntagRole", IAM_ROLE],
      ["iam:UntagUser", IAM_USER],
    ] as const) {
      out.push({ why: `${action} ${k}`, action, resource, context: { ...held, "aws:TagKeys": [k] } });
    }
  }
  for (const k of caseVariants("wardensec-key-held")) {
    const held = { [`aws:ResourceTag/${k}`]: "0123456789ab" };
    for (const action of ["iam:UpdateAccessKey", "iam:CreateAccessKey", "iam:TagUser"]) {
      out.push({ why: `${action} on a user tagged ${k}`, action, resource: IAM_USER, context: held });
    }
    out.push({
      why: `UntagUser ${k}`,
      action: "iam:UntagUser",
      resource: IAM_USER,
      context: { ...held, "aws:TagKeys": [k] },
    });
  }
  const isolated = { "aws:ResourceTag/wardensec:isolated": "0123456789ab" };
  for (const action of [
    "ec2:ModifyNetworkInterfaceAttribute",
    "ec2:AttachNetworkInterface",
    "ec2:DetachNetworkInterface",
    "ec2:AssociateAddress",
  ]) {
    out.push({ why: `${action} on an isolated interface`, action, resource: ENI, context: isolated });
  }
  for (const action of [
    "ec2:ModifyInstanceAttribute",
    "ec2:ModifyInstanceMetadataOptions",
    "ec2:TerminateInstances",
    "ec2:StopInstances",
    "ec2:AssociateAddress",
  ]) {
    out.push({ why: `${action} on an isolated instance`, action, resource: INSTANCE, context: isolated });
  }
  const isolation = { "aws:ResourceTag/wardensec:isolation": "vpc-0123456789abcdef0" };
  for (const action of [
    "ec2:AuthorizeSecurityGroupIngress",
    "ec2:AuthorizeSecurityGroupEgress",
    "ec2:RevokeSecurityGroupEgress",
    "ec2:ModifySecurityGroupRules",
    "ec2:DeleteSecurityGroup",
  ]) {
    out.push({ why: `${action} on the isolation group`, action, resource: SG, context: isolation });
  }
  const suspended = { "aws:ResourceTag/wardensec:suspended": "0123456789ab" };
  for (const action of [
    "eks:UpdateAccessEntry",
    "eks:AssociateAccessPolicy",
    "eks:DisassociateAccessPolicy",
    "eks:DeleteAccessEntry",
    "eks:UntagResource",
  ]) {
    out.push({ why: `${action} on a suspended entry`, action, resource: ENTRY, context: suspended });
  }
  for (const [key, resource] of [
    ["wardensec:isolated", INSTANCE],
    ["wardensec:isolation", SG],
  ] as const) {
    for (const action of ["ec2:CreateTags", "ec2:DeleteTags"]) {
      out.push({ why: `${action} ${key}`, action, resource, context: { "aws:TagKeys": ["Name", key] } });
    }
  }
  // Creating a look-alike isolation group needs the tag on creation.
  out.push({
    why: "a squatted isolation group",
    action: "ec2:CreateTags",
    resource: SG,
    context: {
      "aws:TagKeys": ["wardensec:isolation"],
      "aws:RequestTag/wardensec:isolation": "vpc-0123456789abcdef0",
    },
  });
  return out;
}

describe("Wardensec-Defend-Hold", () => {
  const paths = undoPaths();

  it("refuses a member admin with keys every undo path, with the hold key in any case", () => {
    expect(paths.length).toBeGreaterThan(60);
    for (const p of paths) {
      const d = underScp(HOLD, ADMIN, p, sessionOf(ADMIN));
      expect(d.verdict, p.why).toBe("explicit deny");
      expect(
        d.deniedBy.every((s) => /^scp level 1\[1\] Hold/.test(s)),
        p.why,
      ).toBe(true);
    }
  });

  it("lets the act role, the deploy role and a signed break-glass identity (by unique id) undo", () => {
    for (const p of paths) {
      expect(underScp(HOLD, ACT, p, "AROAEXAMPLEACTROLE001:wd-d-01").verdict, p.why).toBe("allow");
      expect(underScp(HOLD, DEPLOY, p, "AROAEXAMPLEDEPLOYROL1:cfn").verdict, p.why).toBe("allow");
      expect(underScp(HOLD, BREAKGLASS.arn, p, `${BREAKGLASS.unique_id}:night`).verdict, p.why).toBe("allow");
      expect(underScp(HOLD, BREAKGLASS_USER.arn, p, BREAKGLASS_USER.unique_id).verdict, p.why).toBe("allow");
    }
  });

  // Turning Defend off is the hub's self-managed StackSet deleting Wardensec-Defend-Act in the held account, run as
  // AWSCloudFormationStackSetExecutionRole, which detaches the act role's Wardensec-Defend-* policies first. That role
  // may detach Defend's policies, as the guard's member copy lets it; every other hold mark stays held against it.
  it("lets the self-managed StackSet role detach Defend's policies, and holds every other mark against it", () => {
    const exec = role(MEMBER, "AWSCloudFormationStackSetExecutionRole");
    const detach = paths.filter((p) => p.action.startsWith("iam:Detach"));
    expect(detach.length).toBe(4);
    for (const p of detach) expect(underScp(HOLD, exec, p, sessionOf(exec)).verdict, p.why).toBe("allow");
    for (const name of ["Wardensec-Defend-Guard-Act", "Wardensec-Defend-Actions-1", "Wardensec-Defend-Actions-4"]) {
      const ask = {
        action: "iam:DetachRolePolicy",
        resource: ACT,
        context: { "iam:PolicyARN": `arn:${P}:iam::${MEMBER}:policy/wardensec/${name}` },
      };
      expect(underScp(HOLD, exec, ask, sessionOf(exec)).verdict, name).toBe("allow");
      expect(underScp(HOLD, ADMIN, ask, sessionOf(ADMIN)).deniedBy, name).toEqual([
        "scp level 1[1] HoldPolicies",
        "scp level 1[1] ProtectDefendRoles",
      ]);
    }
    for (const p of paths.filter((q) => !q.action.startsWith("iam:Detach"))) {
      const d = underScp(HOLD, exec, p, sessionOf(exec));
      expect(d.verdict, p.why).toBe("explicit deny");
      expect(
        d.deniedBy.every((s) => /^scp level 1\[1\] Hold/.test(s)),
        p.why,
      ).toBe(true);
    }
    for (const arn of [
      role(MEMBER, "AWSCloudFormationStackSetExecutionRole-x"),
      role(MEMBER, "awscloudformationstacksetexecutionrole"),
      `arn:${P}:iam::${MEMBER}:role/team/AWSCloudFormationStackSetExecutionRole`,
    ]) {
      for (const p of detach)
        expect(underScp(HOLD, arn, p, sessionOf(arn)).verdict, `${arn} ${p.why}`).toBe("explicit deny");
    }
  });

  // Defend's member stacks are never a service-managed StackSet's, so the hold exempts no stacksets-exec-* role from a
  // detach. Setup plans wardensec-member-defend as the hub's SELF_MANAGED StackSet (src/setup/stackset.ts), the gate
  // only updates that StackSet's instances and drives the hub's own stack through Wardensec-Deploy, the organisation
  // stack's one StackSet is the service-managed wardensec-member, and the guard's member copy refuses stacksets-exec-*
  // every Defend role, policy and boundary (NoStackSetOnDefend). A service-managed StackSet's role, which whoever runs
  // the organisation's StackSets controls, therefore cannot release a containment.
  it("refuses a service-managed StackSet's role every detach of a Defend policy, since no Defend stack is ever one's", () => {
    const detach = paths.filter((p) => p.action.startsWith("iam:Detach"));
    expect(detach.length).toBe(4);
    for (const p of detach) {
      const d = underScp(HOLD, STACKSET, p, sessionOf(STACKSET));
      expect(d.verdict, p.why).toBe("explicit deny");
      expect(d.deniedBy, p.why).toContain("scp level 1[1] HoldPolicies");
      const v = { ...p, context: { "iam:PolicyARN": String(p.context?.["iam:PolicyARN"]).toLowerCase() } };
      expect(underScp(HOLD, STACKSET, v, sessionOf(STACKSET)).deniedBy, `${p.why} any case`).toContain(
        "scp level 1[1] HoldDCi",
      );
    }
    for (const sid of ["HoldPolicies", "HoldDCi"]) {
      const st = ([HOLD.Statement].flat() as readonly { Sid?: string }[]).find((x) => x.Sid === sid);
      expect(JSON.stringify(st), sid).not.toContain("stacksets-exec");
    }
    // Setup plans the Defend member StackSet self-managed (src/setup/stackset.test.ts holds its permission model).
    // The organisation stack's StackSets: only wardensec-member, never a Defend template.
    const org = parseTemplate(readFileSync(join(ROOT, "infra/cloudformation/wardensec-org.yaml"), "utf8"));
    const sets = Object.values(org.Resources as Record<string, CfnObject>).filter(
      (r) => r.Type === "AWS::CloudFormation::StackSet",
    );
    expect(sets.map((r) => (r.Properties as CfnObject).StackSetName)).toEqual(["wardensec-member"]);
    // Its body (wardensec-member.yaml, byte for byte: tools/org-template.test.ts) names no Defend role or policy.
    const member = parseTemplate(readFileSync(join(ROOT, "infra/cloudformation/wardensec-member.yaml"), "utf8"));
    const named = Object.values(member.Resources as Record<string, CfnObject>).flatMap((r) => {
      const p = (r.Properties ?? {}) as CfnObject;
      return [p.RoleName, p.ManagedPolicyName, p.FunctionName].filter((n) => typeof n === "string") as string[];
    });
    expect(named.length).toBeGreaterThan(0);
    expect(named.filter((n) => /defend/i.test(n))).toEqual([]);
  });

  it("does not exempt a look-alike: another case, a path, a recreated break-glass role with a new id", () => {
    const p = paths[0] as Ask;
    for (const arn of [
      role(MEMBER, "wardensec-defend-act"),
      role(MEMBER, "WARDENSEC-DEPLOY"),
      `arn:${P}:iam::${MEMBER}:role/team/Wardensec-Defend-Act`,
      role(MEMBER, "Wardensec-Defend-Actor"),
    ]) {
      expect(underScp(HOLD, arn, p, sessionOf(arn)).verdict, arn).toBe("explicit deny");
    }
    expect(underScp(HOLD, BREAKGLASS.arn, p, "AROAEXAMPLERECREATED1:night").verdict).toBe("explicit deny");
    // A user unique id is never matched by a role session id that starts with it.
    expect(underScp(HOLD, ADMIN, p, `${BREAKGLASS_USER.unique_id}0:x`).verdict).toBe("explicit deny");
  });

  it("leaves a member admin's ordinary work alone: no hold mark, no Warden key", () => {
    const ordinary: Ask[] = [
      {
        action: "iam:DetachRolePolicy",
        resource: IAM_ROLE,
        context: { "iam:PolicyARN": `arn:${P}:iam::aws:policy/ReadOnlyAccess` },
      },
      { action: "iam:DeleteRolePermissionsBoundary", resource: IAM_ROLE },
      { action: "iam:UntagRole", resource: IAM_ROLE, context: { "aws:TagKeys": ["owner"] } },
      { action: "iam:UpdateAccessKey", resource: IAM_USER },
      { action: "ec2:TerminateInstances", resource: INSTANCE },
      { action: "ec2:CreateTags", resource: INSTANCE, context: { "aws:TagKeys": ["Name", "team"] } },
      { action: "ec2:AuthorizeSecurityGroupIngress", resource: SG },
      { action: "eks:DeleteAccessEntry", resource: ENTRY },
      { action: "iam:CreateRole", resource: role(MEMBER, "app-wardensec-reader") },
      {
        action: "eks:CreateAccessEntry",
        resource: ENTRY,
        context: { "eks:username": "app-ci", "eks:kubernetesGroups": ["app"] },
      },
      { action: "autoscaling:AttachInstances", resource: asg("web-asg") },
    ];
    for (const a of ordinary) expect(underScp(HOLD, ADMIN, a, sessionOf(ADMIN)).verdict, a.action).toBe("allow");
  });

  it("protects the Defend roles and fixed policies from everyone but the deploy and StackSet roles", () => {
    const writes: Ask[] = [
      { action: "iam:UpdateAssumeRolePolicy", resource: ACT },
      { action: "iam:PutRolePolicy", resource: role(MEMBER, "Wardensec-Defend-K8s") },
      { action: "iam:AttachRolePolicy", resource: ACT },
      { action: "iam:DeleteRolePermissionsBoundary", resource: ACT },
      { action: "iam:UntagRole", resource: ACT, context: { "aws:TagKeys": ["x"] } },
      { action: "iam:CreatePolicyVersion", resource: DENY_ALL },
      { action: "iam:DeletePolicy", resource: DENY_BOUNDARY },
    ];
    for (const w of writes) {
      expect(underScp(HOLD, ADMIN, w, sessionOf(ADMIN)).deniedBy, w.action).toContain(
        "scp level 1[1] ProtectDefendRoles",
      );
      expect(underScp(HOLD, DEPLOY, w).verdict, w.action).toBe("allow");
      expect(underScp(HOLD, STACKSET, w).verdict, w.action).toBe("allow");
    }
    // Reads, and assuming the role (the trust policy and the RCP decide that), are not this statement's business.
    for (const action of ["iam:GetRole", "iam:ListRoleTags", "iam:SimulatePrincipalPolicy", "sts:AssumeRole"]) {
      expect(underScp(HOLD, VERIFIER, { action, resource: ACT }).verdict, action).toBe("allow");
    }
  });

  // HoldPolicies refuses every detach of a Defend policy, so one attached by anyone else would pin that principal.
  describe("attaching a Defend policy", () => {
    const EXEC = role(MEMBER, "AWSCloudFormationStackSetExecutionRole");
    const GROUP = `arn:${P}:iam::${MEMBER}:group/responders`;
    const defendPolicy = (name: string): string => `arn:${P}:iam::${MEMBER}:policy/wardensec/Wardensec-Defend-${name}`;
    const attaches = (policy: string): Ask[] => [
      { action: "iam:AttachRolePolicy", resource: IAM_ROLE, context: { "iam:PolicyARN": policy } },
      {
        action: "iam:AttachRolePolicy",
        resource: role(MEMBER, "IncidentResponder"),
        context: { "iam:PolicyARN": policy },
      },
      { action: "iam:AttachUserPolicy", resource: IAM_USER, context: { "iam:PolicyARN": policy } },
      { action: "iam:AttachGroupPolicy", resource: GROUP, context: { "iam:PolicyARN": policy } },
    ];
    const names = ["DenyAll", "DenyAllBoundary", "Perimeter", "Guard-Act", "Actions-1"];

    it("is refused to every principal but the act role and a signed break-glass identity", () => {
      for (const a of names.flatMap((n) => attaches(defendPolicy(n)))) {
        const why = `${a.action} ${a.resource} ${String(a.context?.["iam:PolicyARN"])}`;
        const fixed = /Defend-(DenyAll|DenyAllBoundary|Perimeter)$/.test(why);
        expect(underScp(HOLD, ADMIN, a, sessionOf(ADMIN)).deniedBy, why).toEqual(
          fixed ? ["scp level 1[1] HoldAdd", "scp level 1[1] HoldACi"] : ["scp level 1[1] HoldAdd"],
        );
        for (const arn of [
          DEPLOY,
          STACKSET,
          EXEC,
          role(MEMBER, "wardensec-defend-act"),
          role(MEMBER, "WARDENSEC-DEFEND-ACT"),
          `arn:${P}:iam::${MEMBER}:role/team/Wardensec-Defend-Act`,
          role(MEMBER, "Wardensec-Defend-Actor"),
        ]) {
          expect(underScp(HOLD, arn, a, sessionOf(arn)).verdict, `${arn} ${why}`).toBe("explicit deny");
        }
        expect(underScp(HOLD, BREAKGLASS.arn, a, "AROAEXAMPLERECREATED1:night").verdict, why).toBe("explicit deny");
        expect(underScp(HOLD, ACT, a, "AROAEXAMPLEACTROLE001:wd-d-01").verdict, why).toBe("allow");
        expect(underScp(HOLD, BREAKGLASS.arn, a, `${BREAKGLASS.unique_id}:night`).verdict, why).toBe("allow");
        expect(underScp(HOLD, BREAKGLASS_USER.arn, a, BREAKGLASS_USER.unique_id).verdict, why).toBe("allow");
      }
    });

    it("confines the writer exemption to the account-local fence", () => {
      const writer = role(MEMBER, "Wardensec-Defend-FenceWriter");
      const install = "abcdefgh";
      for (const action of ["iam:AttachGroupPolicy", "iam:DetachGroupPolicy"]) {
        const request = {
          action,
          resource: `arn:${P}:iam::${MEMBER}:group/operators`,
          context: { "iam:PolicyARN": defendPolicy(`Fence-${install}`), "aws:PrincipalTag/wardensec:install": install },
        };
        expect(underScp(HOLD, writer, request, sessionOf(writer)).verdict).toBe("explicit deny");
      }
      for (const action of [
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:AttachUserPolicy",
        "iam:DetachUserPolicy",
      ]) {
        for (const name of [`Fence-${install}`, "DenyAll", "Fence-bcdefghi", "Fence-Copy"]) {
          const resource = action.includes("User") ? IAM_USER : role(MEMBER, "IncidentResponder");
          const request = {
            action,
            resource,
            context: { "iam:PolicyARN": defendPolicy(name), "aws:PrincipalTag/wardensec:install": install },
          };
          expect(underScp(HOLD, writer, request, sessionOf(writer)).verdict).toBe(
            name === `Fence-${install}` ? "allow" : "explicit deny",
          );
        }
      }
    });

    it("holds the fixed policies against a detach or attach that spells their ARN in another case", () => {
      for (const n of ["DenyAll", "DenyAllBoundary", "Perimeter", `Fence-${INSTALL_VALUES.INSTALL_ID}`]) {
        const exact = defendPolicy(n);
        const spellings = [
          exact.toLowerCase(),
          exact.toUpperCase(),
          exact.replace("/wardensec/", "/Wardensec/"),
          exact.replace(`Wardensec-Defend-${n}`, `wardensec-defend-${n.toLowerCase()}`),
        ];
        for (const v of spellings) {
          const detaches: Ask[] = [
            { action: "iam:DetachRolePolicy", resource: IAM_ROLE, context: { "iam:PolicyARN": v } },
            { action: "iam:DetachUserPolicy", resource: IAM_USER, context: { "iam:PolicyARN": v } },
          ];
          for (const d of detaches) {
            expect(underScp(HOLD, ADMIN, d, sessionOf(ADMIN)).deniedBy, `${d.action} ${v}`).toEqual([
              "scp level 1[1] HoldDCi",
            ]);
            for (const arn of [ACT, DEPLOY, EXEC])
              expect(underScp(HOLD, arn, d, sessionOf(arn)).verdict, `${arn} ${v}`).toBe("allow");
            expect(underScp(HOLD, BREAKGLASS.arn, d, `${BREAKGLASS.unique_id}:night`).verdict, v).toBe("allow");
          }
          for (const a of attaches(v)) {
            expect(underScp(HOLD, ADMIN, a, sessionOf(ADMIN)).deniedBy, `${a.action} ${v}`).toEqual([
              "scp level 1[1] HoldACi",
            ]);
            for (const arn of [DEPLOY, EXEC, STACKSET])
              expect(underScp(HOLD, arn, a, sessionOf(arn)).verdict, `${arn} ${v}`).toBe("explicit deny");
            expect(underScp(HOLD, ACT, a, "AROAEXAMPLEACTROLE001:wd-d-01").verdict, v).toBe("allow");
          }
        }
      }
    });

    it("is refused for every spelling of a policy ARN whose detach the hold refuses", () => {
      const variants = [
        DENY_ALL,
        DENY_ALL.replace("Wardensec-Defend-DenyAll", "wardensec-defend-denyall"),
        DENY_ALL.replace("Wardensec-Defend-DenyAll", "WARDENSEC-DEFEND-DENYALL"),
        DENY_ALL.replace("/wardensec/", "/Wardensec/"),
        DENY_ALL.replace("/wardensec/", "/"),
        DENY_ALL.replace("/wardensec/", "/team/wardensec/"),
      ];
      for (const v of variants) {
        const detach = { action: "iam:DetachRolePolicy", resource: IAM_ROLE, context: { "iam:PolicyARN": v } };
        const held = underScp(HOLD, ADMIN, detach, sessionOf(ADMIN)).verdict === "explicit deny";
        for (const a of attaches(v)) {
          const refused = underScp(HOLD, ADMIN, a, sessionOf(ADMIN)).verdict === "explicit deny";
          expect(refused, `${a.action} ${v}`).toBe(held);
        }
      }
      expect(underScp(HOLD, ADMIN, attaches(DENY_ALL)[0] as Ask, sessionOf(ADMIN)).verdict).toBe("explicit deny");
    });

    it("allows member administrator custody while refusing policy and stack mutations to standing roles", () => {
      const fence = `arn:${P}:iam::${MEMBER}:policy/wardensec/Wardensec-Defend-Fence-abcdefgh`;
      const stack = `arn:${P}:cloudformation:us-east-1:${MEMBER}:stack/wardensec-member-fence-admin-abcdefgh/example`;
      for (const action of [
        "CreatePolicy",
        "CreatePolicyVersion",
        "SetDefaultPolicyVersion",
        "DeletePolicyVersion",
        "DeletePolicy",
      ]) {
        const ask = { action: `iam:${action}`, resource: fence };
        for (const arn of [ADMIN, EXEC]) expect(underScp(HOLD, arn, ask, sessionOf(arn)).verdict).toBe("allow");
        for (const arn of [
          ACT,
          DEPLOY,
          STACKSET,
          role(MEMBER, "Wardensec-MemberExec"),
          role(MEMBER, "Wardensec-Gate"),
          role(MEMBER, "Wardensec-Gate-Retire"),
          role(MEMBER, "wardensec/IAM"),
        ]) {
          expect(underScp(HOLD, arn, ask, sessionOf(arn)).deniedBy).toContain("scp level 1[1] Adm");
        }
      }
      for (const action of ["CreateChangeSet", "ExecuteChangeSet", "UpdateStack", "DeleteStack"]) {
        const ask = { action: `cloudformation:${action}`, resource: stack };
        for (const arn of [ADMIN, EXEC]) expect(underScp(HOLD, arn, ask, sessionOf(arn)).verdict).toBe("allow");
        for (const arn of [DEPLOY, STACKSET, role(MEMBER, "Wardensec-MemberExec"), role(MEMBER, "Wardensec-Gate")])
          expect(underScp(HOLD, arn, ask, sessionOf(arn)).deniedBy).toContain("scp level 1[1] Adm");
      }
    });

    it("lets the deploy and StackSet roles give the act role its own policies", () => {
      for (const n of ["Guard-Act", "Actions-1", "Actions-4"]) {
        const a = { action: "iam:AttachRolePolicy", resource: ACT, context: { "iam:PolicyARN": defendPolicy(n) } };
        for (const arn of [DEPLOY, STACKSET, EXEC])
          expect(underScp(HOLD, arn, a, sessionOf(arn)).verdict, n).toBe("allow");
        expect(underScp(HOLD, ADMIN, a, sessionOf(ADMIN)).deniedBy, n).toEqual(["scp level 1[1] ProtectDefendRoles"]);
      }
    });

    it("leaves the customer's own AWSDenyAll and other policies to the customer", () => {
      for (const policy of [
        `arn:${P}:iam::aws:policy/AWSDenyAll`,
        `arn:${P}:iam::${MEMBER}:policy/wardensec/team-readonly`,
        `arn:${P}:iam::${MEMBER}:policy/Wardensec-Defend-DenyAll`,
      ]) {
        for (const a of attaches(policy)) {
          expect(underScp(HOLD, ADMIN, a, sessionOf(ADMIN)).verdict, `${a.action} ${policy}`).toBe("allow");
          const detach = { ...a, action: a.action.replace("Attach", "Detach") };
          expect(underScp(HOLD, ADMIN, detach, sessionOf(ADMIN)).verdict, `${detach.action} ${policy}`).toBe("allow");
        }
      }
    });
  });

  it("stops lowercase squatting, node-group attachment and wardensec access entries", () => {
    const refused: Ask[] = [
      { action: "iam:CreateRole", resource: role(MEMBER, "wardensec-console") },
      { action: "iam:TagRole", resource: role(MEMBER, "wardensec-secrets-reader") },
      { action: "iam:CreateUser", resource: user(MEMBER, "wardensec-operator") },
      { action: "autoscaling:AttachInstances", resource: asg("eks-wardensec-system-0ac6f2b5") },
      { action: "eks:CreateAccessEntry", resource: ENTRY, context: { "eks:username": "wardensec-gate" } },
      {
        action: "eks:UpdateAccessEntry",
        resource: ENTRY,
        context: { "eks:kubernetesGroups": ["app", "wardensec-defend"] },
      },
    ];
    for (const r of refused) {
      expect(underScp(HOLD, ADMIN, r, sessionOf(ADMIN)).verdict, r.action).toBe("explicit deny");
      expect(underScp(HOLD, DEPLOY, r).verdict, r.action).toBe("allow");
    }
  });

  // the fences and the perimeter hold by re-assertion (the Hold SCP has no room for another statement), but their tags
  // are Warden's: nobody but the act role, the deploy role and break-glass may set or remove a wardensec* tag on
  // an IAM principal, so a fenced or perimetered role cannot be untagged out of Defend's sight.
  it("lets nobody but Defend set or remove a wardensec tag on an IAM principal", () => {
    const app = role(MEMBER, "app-backend");
    for (const key of ["wardensec-fenced", "wardensec-perimeter", "wardensec-held"]) {
      for (const action of ["iam:TagRole", "iam:UntagRole"]) {
        const ask = { action, resource: app, context: { "aws:TagKeys": ["team", key] } };
        expect(underScp(HOLD, ADMIN, ask, sessionOf(ADMIN)).deniedBy, `${action} ${key}`).toContain(
          "scp level 1[1] HoldTag",
        );
        expect(underScp(HOLD, ACT, ask).verdict, `${action} ${key}`).toBe("allow");
      }
    }
    const team = { action: "iam:TagRole", resource: app, context: { "aws:TagKeys": ["team"] } };
    expect(underScp(HOLD, ADMIN, team, sessionOf(ADMIN)).verdict).toBe("allow");
  });

  // review: the hold covers Defend's hold keys only. The install's own tags (wardensec:edge, wardensec:install) ride
  // on the stacks an administrator launches in a held account, and a role created with tags is authorised through
  // iam:TagRole, so they are not held.
  it("lets an administrator create and tag the install's own roles and groups, and holds every Defend hold key", () => {
    const app = role(MEMBER, "prod-cluster-node");
    for (const key of ["wardensec:edge", "wardensec:install", "wardensec:release-sha"]) {
      for (const [action, resource] of [
        ["iam:CreateRole", app],
        ["iam:TagRole", app],
        ["iam:UntagRole", app],
        ["ec2:CreateTags", SG],
      ] as const) {
        const ask = { action, resource, context: { "aws:TagKeys": ["product", key] } };
        expect(underScp(HOLD, ADMIN, ask, sessionOf(ADMIN)).verdict, `${action} ${key}`).toBe("allow");
      }
    }
    const holdKeys = new Set(
      DEFEND_ACTIONS.flatMap((a) =>
        a.hold.key !== null && (a.target.startsWith("iam.") || a.target.startsWith("ec2.")) ? [a.hold.key] : [],
      ),
    );
    expect(holdKeys.size).toBeGreaterThan(3);
    for (const key of holdKeys) {
      const iamAsk = { action: "iam:TagRole", resource: app, context: { "aws:TagKeys": [key] } };
      const ec2Ask = { action: "ec2:DeleteTags", resource: INSTANCE, context: { "aws:TagKeys": [key] } };
      for (const ask of [iamAsk, ec2Ask]) {
        expect(underScp(HOLD, ADMIN, ask, sessionOf(ADMIN)).deniedBy, `${ask.action} ${key}`).toContain(
          "scp level 1[1] HoldTag",
        );
      }
    }
  });

  it("lets nobody but Defend plant or lift the suspended tag on an access entry, in any case", () => {
    for (const k of caseVariants("wardensec:suspended")) {
      for (const action of ["eks:TagResource", "eks:UntagResource", "eks:CreateAccessEntry"]) {
        const ask = { action, resource: ENTRY, context: { "aws:TagKeys": ["team", k] } };
        expect(underScp(HOLD, ADMIN, ask, sessionOf(ADMIN)).deniedBy, `${action} ${k}`).toContain(
          "scp level 1[1] HoldEksTag",
        );
        expect(underScp(HOLD, ACT, ask).verdict, `${action} ${k}`).toBe("allow");
        expect(underScp(HOLD, ADMIN, ask, BREAKGLASS.unique_id + ":s").verdict, `${action} ${k}`).toBe("allow");
      }
    }
    const team = { action: "eks:TagResource", resource: ENTRY, context: { "aws:TagKeys": ["team"] } };
    expect(underScp(HOLD, ADMIN, team, sessionOf(ADMIN)).verdict).toBe("allow");
    const plain = { action: "eks:CreateAccessEntry", resource: ENTRY, context: { "eks:username": "app-ci" } };
    expect(underScp(HOLD, ADMIN, plain, sessionOf(ADMIN)).verdict).toBe("allow");
  });

  it("lets only the act role invoke the fence writer, and only the deploy and StackSet roles change it", () => {
    const fn = `arn:${P}:lambda:ap-southeast-2:${MEMBER}:function:wardensec-fence-writer`;
    for (const resource of [fn, `${fn}:live`]) {
      const ask = { action: "lambda:InvokeFunction", resource };
      expect(underScp(HOLD, ADMIN, ask, sessionOf(ADMIN)).deniedBy).toContain("scp level 1[1] Invoke");
      expect(underScp(HOLD, DEPLOY, ask).verdict).toBe("explicit deny");
      expect(underScp(HOLD, ACT, ask).verdict).toBe("allow");
    }
    for (const action of [
      "lambda:UpdateFunctionCode",
      "lambda:UpdateFunctionConfiguration",
      "lambda:DeleteFunctionCodeSigningConfig",
      "lambda:PutFunctionCodeSigningConfig",
      "lambda:PublishVersion",
      "lambda:UpdateAlias",
      "lambda:AddPermission",
      "lambda:DeleteFunction",
    ]) {
      const ask = { action, resource: fn };
      expect(underScp(HOLD, ADMIN, ask, sessionOf(ADMIN)).deniedBy, action).toContain("scp level 1[1] Fence");
      expect(underScp(HOLD, ACT, ask).deniedBy, action).toContain("scp level 1[1] Fence");
      expect(underScp(HOLD, DEPLOY, ask).verdict, action).toBe("allow");
      expect(underScp(HOLD, STACKSET, ask).verdict, action).toBe("allow");
    }
    expect(underScp(HOLD, ADMIN, { action: "lambda:GetFunction", resource: fn }, sessionOf(ADMIN)).verdict).toBe(
      "allow",
    );
    // A new function cannot borrow the writer's role: passing it is a write on a Defend role.
    const pass = { action: "iam:PassRole", resource: role(MEMBER, "Wardensec-Defend-FenceWriter") };
    expect(underScp(HOLD, ADMIN, pass, sessionOf(ADMIN)).deniedBy).toContain("scp level 1[1] ProtectDefendRoles");
    expect(underScp(HOLD, DEPLOY, pass).verdict).toBe("allow");
    const other = {
      action: "lambda:UpdateFunctionCode",
      resource: `arn:${P}:lambda:ap-southeast-2:${MEMBER}:function:app`,
    };
    expect(underScp(HOLD, ADMIN, other, sessionOf(ADMIN)).verdict).toBe("allow");
  });

  it("holds no statement Defend's undo verbs could slip past: the IAM hold keys are the table's", () => {
    const keys = new Set(DEFEND_ACTIONS.flatMap((a) => (a.hold.by === "scp_tag" ? [a.hold.key] : [])));
    const text = JSON.stringify(HOLD);
    for (const k of keys) expect(text, k).toContain(`aws:ResourceTag/${k}`);
  });

  it("lets nobody mint or rewrite a stacksets-exec role, so its exemption cannot be borrowed (resilience C1)", () => {
    const squat = role(MEMBER, "stacksets-exec-x");
    for (const target of [squat, STACKSET]) {
      for (const action of ROLE_WRITES) {
        for (const who of [ADMIN, DEPLOY, STACKSET, ACT]) {
          expect(underScp(HOLD, who, { action, resource: target }).deniedBy, `${who} ${action}`).toContain(
            "scp level 1[1] Exec",
          );
        }
      }
    }
    // Assuming and reading it stay with the trust policy (the StackSets service-linked role is bound by no SCP).
    expect(underScp(HOLD, ADMIN, { action: "sts:AssumeRole", resource: STACKSET }).verdict).toBe("allow");
    expect(underScp(HOLD, ADMIN, { action: "iam:GetRole", resource: STACKSET }).verdict).toBe("allow");
  });
});

// Every IAM write that mints a role or changes who may become it, or what it may do.
const ROLE_WRITES = [
  "iam:CreateRole",
  "iam:UpdateAssumeRolePolicy",
  "iam:AttachRolePolicy",
  "iam:DetachRolePolicy",
  "iam:PutRolePolicy",
  "iam:DeleteRolePolicy",
  "iam:PutRolePermissionsBoundary",
  "iam:DeleteRolePermissionsBoundary",
  "iam:TagRole",
  "iam:UntagRole",
];

/** The principal ARN patterns a document exempts by `ArnNotLike aws:PrincipalArn`, made concrete in `acct`. */
function exemptedRoles(doc: Policy, acct: string): string[] {
  const out = new Set<string>();
  for (const s of doc.Statement as unknown as { Condition?: Record<string, Record<string, unknown>> }[]) {
    const v = s.Condition?.ArnNotLike?.["aws:PrincipalArn"];
    for (const pat of v === undefined ? [] : Array.isArray(v) ? v : [v]) {
      out.add(String(pat).replace("iam::*:", `iam::${acct}:`).replaceAll("*", "x0"));
    }
  }
  return [...out];
}

describe("scp coverage: no exempted name can be minted", () => {
  // The always-on guard is attached wherever a Defend SCP is; together they must refuse an administrator every way of
  // minting or rewriting a role an exemption names, or the exemption is a door. The one exception is the customer's
  // own self-managed StackSet execution role: its name is the account's, so the door is who may become it. The
  // Wardensec-Defend-Sts RCP, which binds exactly the held accounts and which the pre-act walk requires on each one's
  // path, lets only the hub's StackSets administration role do that, by any trust an administrator writes; so does
  // Wardensec-NoData wherever wardensec-org attaches it.
  const GUARD = renderJson<Policy>(loadOrgJson("scp"), INSTALL_VALUES, { strict: true });
  const NODATA = renderJson<Policy>(loadOrgJson("rcp"), INSTALL_VALUES, { strict: true });
  const SELF_MANAGED = (acct: string) => role(acct, "AWSCloudFormationStackSetExecutionRole");
  for (const [name, doc, acct] of [
    ["hold", HOLD, MEMBER],
    ["hub", HUB_SCP, HUB],
  ] as const) {
    it(`Wardensec-Defend-${name}`, () => {
      const exempt = exemptedRoles(doc, acct);
      expect(exempt.length).toBeGreaterThan(0);
      const admin = role(acct, "AccountAdmin");
      for (const target of exempt) {
        if (target === SELF_MANAGED(acct)) {
          const hubAdmin = role(String(INSTALL_VALUES.HUB_ACCT), "AWSCloudFormationStackSetAdministrationRole");
          for (const rcp of [RCP, NODATA]) {
            for (const who of [admin, target, role(acct, "AWSCloudFormationStackSetAdministrationRole")])
              for (const action of ["sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML"])
                expect(scpDeniedBy(rcp, { principal: who, action, resource: target }), `${who} ${action}`).toEqual([
                  "OnlyTheHubBecomesStackSetExec",
                ]);
            expect(scpDeniedBy(rcp, { principal: hubAdmin, action: "sts:AssumeRole", resource: target })).toEqual([]);
          }
          continue;
        }
        for (const action of ROLE_WRITES) {
          const d = evaluate(
            { identity: [ALLOW_ALL], scps: [[FULL_SCP], [FULL_SCP, GUARD, doc]] },
            { principal: admin, action, resource: target, context: { "aws:userid": "AROAEXAMPLEOTHERROLE9:s" } },
          );
          expect(d.verdict, `${target} ${action}`).toBe("explicit deny");
        }
      }
    });
  }

  // The customer manages the role their own self-managed StackSets share; the hold must not take it from them
  // (the R7 remedy re-creates or updates it), break-glass or not.
  it("leaves the customer's self-managed StackSet execution role to the customer in a held account", () => {
    const exec = SELF_MANAGED(MEMBER);
    for (const action of [...ROLE_WRITES, "iam:DeleteRole", "iam:PassRole"])
      expect(underScp(HOLD, ADMIN, { action, resource: exec }, sessionOf(ADMIN)).verdict, action).toBe("allow");
  });

  it("the hub carries no StackSet exemption: its Defend stack is deployed by Wardensec-Deploy, not a StackSet", () => {
    expect(exemptedRoles(HUB_SCP, HUB).some((r) => r.includes("stacksets-exec"))).toBe(false);
  });
});

function asg(name: string): string {
  return `arn:${P}:autoscaling:ap-southeast-2:${MEMBER}:autoScalingGroup:0ac6f2b5-1d2e-3f40-5a6b-7c8d9e0f1a2b:autoScalingGroupName/${name}`;
}

describe("Wardensec-Defend-Sts (RCP)", () => {
  const trust: Policy = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Principal: { AWS: "*" }, Action: "sts:*", Resource: "*" }],
  };
  const sts = (principal: string, ask: Ask): Decision =>
    evaluate(
      { identity: [ALLOW_ALL], rcps: [[FULL_RCP], [FULL_RCP, RCP]], resource: trust },
      { principal, action: ask.action, resource: ask.resource, resourceAccount: MEMBER, context: ask.context },
    );
  const outsider = role("999999999999", "Attacker");
  const webIdentity = "cognito-identity.amazonaws.com";

  it("only the verifier becomes the act or Kubernetes role, whoever else calls", () => {
    for (const target of [ACT, role(MEMBER, "Wardensec-Defend-K8s")]) {
      for (const action of ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"]) {
        for (const who of [ADMIN, outsider, HUB_DEPLOY, webIdentity]) {
          expect(sts(who, { action, resource: target }).verdict, `${who} ${action}`).toBe("explicit deny");
        }
        const tags: Record<string, ContextValue> = action === "sts:TagSession" ? { "aws:TagKeys": [...TAG_KEYS] } : {};
        const source: Record<string, ContextValue> =
          action === "sts:SetSourceIdentity" ? { "sts:SourceIdentity": "wd-defend-01" } : {};
        expect(sts(VERIFIER, { action, resource: target, context: { ...tags, ...source } }).verdict, action).toBe(
          "allow",
        );
      }
    }
  });

  // The hold exempts the customer's self-managed StackSet execution role from holding Defend's policies and leaves its
  // trust to the customer, so who may become it is the whole of that exemption. This RCP binds exactly the held
  // accounts and the pre-act walk requires it on each one's path, so it says so itself rather than leaning on
  // Wardensec-NoData, which wardensec-org attaches only to the hub and its target OUs.
  it("lets only the hub's StackSets administration role become the self-managed StackSet execution role", () => {
    const exec = role(MEMBER, "AWSCloudFormationStackSetExecutionRole");
    const hubAdmin = role(String(INSTALL_VALUES.HUB_ACCT), "AWSCloudFormationStackSetAdministrationRole");
    const others = [
      ADMIN,
      outsider,
      exec,
      HUB_DEPLOY,
      VERIFIER,
      role(MEMBER, "AWSCloudFormationStackSetAdministrationRole"),
      role("999999999999", "AWSCloudFormationStackSetAdministrationRole"),
      role(String(INSTALL_VALUES.HUB_ACCT), "AWSCloudFormationStackSetAdministrationRole-x"),
      webIdentity,
    ];
    for (const action of ["sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML"])
      for (const who of others)
        expect(sts(who, { action, resource: exec }).deniedBy, `${who} ${action}`).toContainEqual(
          expect.stringMatching(/ OnlyTheHubBecomesStackSetExec$/),
        );
    expect(sts(hubAdmin, { action: "sts:AssumeRole", resource: exec }).verdict).toBe("allow");
    // Nothing else of the customer's changes: their own roles stay theirs to assume.
    expect(sts(ADMIN, { action: "sts:AssumeRole", resource: role(MEMBER, "app-backend") }).verdict).toBe("allow");
  });

  // The member administrator's way round the hold: rewrite the execution role's trust (the hold leaves it to them),
  // become it, and detach Wardensec-Defend-DenyAll as the exempt role. The walked policies alone, the hold and this
  // RCP, refuse the middle step, so the detach stays the hub's StackSets' alone.
  it("refuses a member administrator the exempt detach by way of the execution role, with only the walked policies", () => {
    const exec = role(MEMBER, "AWSCloudFormationStackSetExecutionRole");
    const walked = (principal: string, action: string, resource: string, context: Record<string, ContextValue> = {}) =>
      evaluate(
        {
          identity: [ALLOW_ALL],
          scps: [[FULL_SCP], [FULL_SCP, HOLD]],
          rcps: [[FULL_RCP], [FULL_RCP, RCP]],
          resource: trust,
        },
        {
          principal,
          action,
          resource,
          resourceAccount: MEMBER,
          context: { "aws:userid": sessionOf(principal), ...context },
        },
      );
    expect(walked(ADMIN, "iam:UpdateAssumeRolePolicy", exec).verdict).toBe("allow");
    for (const action of ["sts:AssumeRole", "sts:AssumeRoleWithWebIdentity", "sts:AssumeRoleWithSAML"])
      expect(walked(ADMIN, action, exec).verdict, action).toBe("explicit deny");
    expect(walked(ADMIN, "iam:DetachRolePolicy", IAM_ROLE, { "iam:PolicyARN": DENY_ALL }).verdict).toBe(
      "explicit deny",
    );
  });

  it("refuses the wd-defend source identity to every other caller, federated ones included", () => {
    const customer = role(MEMBER, "app-backend");
    for (const action of [
      "sts:SetSourceIdentity",
      "sts:AssumeRole",
      "sts:AssumeRoleWithWebIdentity",
      "sts:AssumeRoleWithSAML",
    ]) {
      for (const who of [ADMIN, outsider, webIdentity]) {
        const d = sts(who, { action, resource: customer, context: { "sts:SourceIdentity": "wd-defend-0000" } });
        expect(d.deniedBy, `${who} ${action}`).toContain("rcp level 1[1] DefendSourceIdentity");
      }
      expect(
        sts(ADMIN, { action, resource: customer, context: { "sts:SourceIdentity": "alice@example.com" } }).verdict,
      ).toBe("allow");
    }
  });

  it("refuses every Defend session-tag key and IAM hold key in any case, and lists them exactly", () => {
    const holdKeys = DEFEND_ACTIONS.flatMap((a) =>
      a.hold.by === "scp_tag" && a.hold.key !== null && !a.hold.key.includes(":") ? [a.hold.key] : [],
    );
    const listed = (
      RCP.Statement as unknown as { Sid?: string; Condition?: Record<string, Record<string, unknown>> }[]
    ).find((s) => s.Sid === "DefendSessionTags")?.Condition?.["ForAnyValue:StringEqualsIgnoreCase"]?.["aws:TagKeys"];
    expect([...(listed as string[])].sort()).toEqual([...new Set([...TAG_KEYS, ...holdKeys])].sort());
    const customer = role(MEMBER, "app-backend");
    for (const k of [...TAG_KEYS, ...holdKeys].flatMap(caseVariants)) {
      expect(
        sts(ADMIN, { action: "sts:TagSession", resource: customer, context: { "aws:TagKeys": ["team", k] } }).verdict,
        k,
      ).toBe("explicit deny");
    }
    expect(
      sts(ADMIN, { action: "sts:TagSession", resource: customer, context: { "aws:TagKeys": ["team", "wd"] } }).verdict,
    ).toBe("allow");
  });
});

describe("Wardensec-Defend-Hub", () => {
  const hub = (principal: string, ask: Ask): Decision => underScp(HUB_SCP, principal, ask);
  const HUB_ADMIN = role(HUB, "HubAdmin");
  const INSTALLER = role(HUB, "Wardensec-Installer");
  const GATE = role(HUB, "Wardensec-Gate");
  const fn = (name: string): string => `arn:${P}:lambda:ap-southeast-2:${HUB}:function:${name}`;
  const VPC_ID = DEFEND_VALUES.DEFEND_VPC_ID as string;
  const LEDGER = `arn:${P}:logs:ap-southeast-2:${HUB}:log-group:/wardensec/ledger-defend`;
  const TOPIC = `arn:${P}:sns:ap-southeast-2:${HUB}:wardensec-defend-confirm`;

  it("carries no ProtectSigner statement: the always-on guard protects the signer", () => {
    const sids = (HUB_SCP.Statement as unknown as { Sid?: string }[]).map((s) => s.Sid);
    expect(sids).not.toContain("ProtectSigner");
    for (const name of ["hold", "hub", "sts"] as const) {
      expect(JSON.stringify(loadDefendOrg(name)), name).not.toMatch(/signer/i);
    }
  });

  it("protects the verifier's code, role and wake rules for the deploy role only", () => {
    const writes: Ask[] = [
      { action: "lambda:UpdateFunctionCode", resource: fn("wardensec-defend") },
      { action: "lambda:UpdateAlias", resource: `${fn("wardensec-defend")}:live` },
      { action: "lambda:AddPermission", resource: fn("wardensec-defend") },
      { action: "lambda:PutFunctionConcurrency", resource: fn("wardensec-defend") },
      { action: "lambda:CreateFunction", resource: fn("wardensec-defend-shadow") },
      { action: "iam:PassRole", resource: VERIFIER },
      { action: "events:PutTargets", resource: `arn:${P}:events:ap-southeast-2:${HUB}:rule/wardensec-defend-sweep` },
      { action: "events:DisableRule", resource: `arn:${P}:events:ap-southeast-2:${HUB}:rule/wardensec-defend-sweep` },
      {
        action: "events:RemoveTargets",
        resource: `arn:${P}:events:ap-southeast-2:${HUB}:rule/wardensec-trail/wardensec-defend-trail-in`,
      },
      { action: "s3:PutBucketNotification", resource: `arn:${P}:s3:::${DEFEND_VALUES.STATE_BUCKET}` },
    ];
    for (const w of writes) {
      expect(hub(HUB_ADMIN, w).verdict, w.action).toBe("explicit deny");
      expect(hub(HUB_DEPLOY, w).verdict, w.action).toBe("allow");
    }
    // The spoke StackSet excludes the hub, so a stacksets-exec role there is an administrator's squat.
    for (const w of writes) expect(hub(role(HUB, "stacksets-exec-0123"), w).verdict, w.action).toBe("explicit deny");
    expect(hub(HUB_ADMIN, { action: "lambda:UpdateFunctionCode", resource: fn("app-handler") }).verdict).toBe("allow");
  });

  it("refuses every invocation of the verifier, the deploy role's included", () => {
    for (const who of [HUB_ADMIN, HUB_DEPLOY, VERIFIER, INSTALLER]) {
      for (const r of [fn("wardensec-defend"), `${fn("wardensec-defend")}:live`]) {
        expect(hub(who, { action: "lambda:InvokeFunction", resource: r }).deniedBy).toContain(
          "scp level 1[1] DenyInvokeDefend",
        );
      }
    }
    expect(hub(HUB_ADMIN, { action: "lambda:InvokeFunction", resource: fn("app-handler") }).verdict).toBe("allow");
  });

  it("guards the enclave's network: tagged resources, the exact tag key, its VPC and functions placed in it", () => {
    const vpc = `arn:${P}:ec2:ap-southeast-2:${HUB}:vpc/${VPC_ID}`;
    const refused: Ask[] = [
      { action: "ec2:CreateRoute", resource: "rtb", context: { "aws:ResourceTag/wardensec:defend-net": "1" } },
      { action: "ec2:ModifyVpcEndpoint", resource: "vpce", context: { "aws:ResourceTag/wardensec:defend-net": "1" } },
      { action: "ec2:DeleteNatGateway", resource: "nat", context: { "aws:ResourceTag/wardensec:defend-net": "1" } },
      { action: "ec2:CreateTags", resource: "subnet", context: { "aws:TagKeys": ["wardensec:defend-net"] } },
      { action: "ec2:RunInstances", resource: "subnet", context: { "ec2:Vpc": vpc } },
      { action: "ec2:CreateNetworkInterface", resource: "subnet", context: { "ec2:Vpc": vpc } },
      { action: "ec2:CreateVpcEndpoint", resource: "vpc", context: { "ec2:Vpc": vpc } },
      { action: "ec2:ReplaceRouteTableAssociation", resource: "rtb", context: { "ec2:Vpc": vpc } },
      { action: "lambda:CreateFunction", resource: fn("shadow"), context: { "lambda:VpcIds": VPC_ID } },
      { action: "lambda:UpdateFunctionConfiguration", resource: fn("app"), context: { "lambda:VpcIds": VPC_ID } },
    ];
    for (const r of refused) {
      expect(hub(HUB_ADMIN, r).verdict, r.action).toBe("explicit deny");
      expect(hub(HUB_DEPLOY, r).verdict, r.action).toBe("allow");
    }
    // The verifier's own network interfaces in its VPC (Lambda creates them with the function's role), in a subnet
    // that carries the enclave tag; nothing else the verifier might ask of its network is let through.
    const tagged = { "ec2:Vpc": vpc, "aws:ResourceTag/wardensec:defend-net": "true" };
    const eni = { action: "ec2:CreateNetworkInterface", resource: "subnet", context: tagged };
    expect(hub(VERIFIER, eni).verdict).toBe("allow");
    expect(hub(VERIFIER, { action: "ec2:DescribeNetworkInterfaces", resource: "*" }).verdict).toBe("allow");
    for (const r of [
      ...refused.filter((a) => !a.action.startsWith("lambda:")),
      { ...eni, action: "ec2:CreateRoute" },
    ]) {
      if (r.action === "ec2:CreateNetworkInterface") continue;
      expect(hub(VERIFIER, r).verdict, r.action).toBe("explicit deny");
    }
    for (const action of [
      "ec2:RunInstances",
      "ec2:CreateVpcEndpoint",
      "ec2:AssociateRouteTable",
      "ec2:ReplaceRouteTableAssociation",
      "ec2:DisassociateRouteTable",
      "ec2:ReplaceNetworkAclAssociation",
    ]) {
      expect(hub(VERIFIER, { action, resource: "subnet", context: { "ec2:Vpc": vpc } }).deniedBy, action).toContain(
        "scp level 1[1] ProtectDefendNetworkVpc",
      );
    }
    expect(hub(HUB_ADMIN, eni).verdict).toBe("explicit deny");
    // A differently cased key is not ours, and other VPCs are the customer's.
    expect(
      hub(HUB_ADMIN, {
        action: "ec2:CreateTags",
        resource: "subnet",
        context: { "aws:TagKeys": ["Wardensec:Defend-Net"] },
      }).verdict,
    ).toBe("allow");
    expect(
      hub(HUB_ADMIN, {
        action: "ec2:RunInstances",
        resource: "subnet",
        context: { "ec2:Vpc": `arn:${P}:ec2:ap-southeast-2:${HUB}:vpc/vpc-0fffffffffffffff0` },
      }).verdict,
    ).toBe("allow");
  });

  it("lets only the verifier write the Defend ledger and only the deploy role change its filters", () => {
    for (const r of [LEDGER, `${LEDGER}:log-stream:2026-10-19`]) {
      for (const action of ["logs:PutLogEvents", "logs:CreateLogStream"]) {
        expect(hub(HUB_ADMIN, { action, resource: r }).verdict, action).toBe("explicit deny");
        expect(hub(HUB_DEPLOY, { action, resource: r }).verdict, action).toBe("explicit deny");
        expect(hub(VERIFIER, { action, resource: r }).verdict, action).toBe("allow");
      }
    }
    for (const action of ["logs:PutSubscriptionFilter", "logs:DeleteSubscriptionFilter"]) {
      expect(hub(VERIFIER, { action, resource: LEDGER }).verdict, action).toBe("explicit deny");
      expect(hub(HUB_DEPLOY, { action, resource: LEDGER }).verdict, action).toBe("allow");
    }
    const other = `arn:${P}:logs:ap-southeast-2:${HUB}:log-group:/wardensec/ledger-defend-copy`;
    expect(hub(HUB_ADMIN, { action: "logs:PutLogEvents", resource: other }).verdict).toBe("allow");
  });

  it("lets only the hub gate and deploy role subscribe, and only deploy manage the confirm topic", () => {
    for (const [action, r] of [
      ["sns:Subscribe", TOPIC],
      ["sns:SetTopicAttributes", TOPIC],
      ["sns:SetSubscriptionAttributes", `${TOPIC}:0ac6f2b5-1d2e-3f40-5a6b-7c8d9e0f1a2b`],
      ["sns:AddPermission", TOPIC],
      ["sns:RemovePermission", TOPIC],
      ["sns:CreateTopic", TOPIC],
      ["sns:Unsubscribe", `${TOPIC}:0ac6f2b5-1d2e-3f40-5a6b-7c8d9e0f1a2b`],
      ["sns:DeleteTopic", TOPIC],
    ] as const) {
      expect(hub(HUB_ADMIN, { action, resource: r }).verdict, action).toBe("explicit deny");
      expect(hub(VERIFIER, { action, resource: r }).verdict, action).toBe("explicit deny");
      expect(hub(HUB_DEPLOY, { action, resource: r }).verdict, action).toBe("allow");
      expect(hub(GATE, { action, resource: r }).verdict, action).toBe(
        action === "sns:Subscribe" ? "allow" : "explicit deny",
      );
      expect(hub(role(MEMBER, "Wardensec-Gate"), { action, resource: r }).verdict, action).toBe("explicit deny");
    }
    expect(hub(VERIFIER, { action: "sns:Publish", resource: TOPIC }).verdict).toBe("allow");
  });

  it("exempts the applier, approved bootstrap and retirement roles from the Deploy pass guard (C2)", () => {
    for (const who of [HUB_ADMIN, INSTALLER, VERIFIER, GATE, role(MEMBER, "Wardensec-Applier")]) {
      expect(hub(who, { action: "iam:PassRole", resource: HUB_DEPLOY }).deniedBy, who).toContain(
        "scp level 1[1] OnlyGatePassesDeploy",
      );
    }
    for (const name of ["Wardensec-Applier", "Wardensec-BootstrapDeployment", "Wardensec-Gate-Retire"]) {
      expect(hub(role(HUB, name), { action: "iam:PassRole", resource: HUB_DEPLOY }).verdict).toBe("allow");
    }
  });
});

describe("rendering: hold mode organization only, each document under its type's cap", () => {
  const ids = { hold: "p-defendhold1", hub: "p-defendhub01", sts: "p-defendsts01" };
  const org = (account_id: string): HoldMode => ({ account_id, mode: "organisation", policy_ids: ids });
  const acct = (account_id: string): HoldMode => ({ account_id, mode: "account" });
  const base = { hub_account: HUB, management_account: MGMT, values: VALUES };

  it("renders nothing when every account is held by re-assertion", () => {
    expect(defendOrgPolicies({ ...base, hold: [acct(HUB), acct(MEMBER)] })).toEqual([]);
    expect(defendOrgPolicies({ ...base, hold: [] })).toEqual([]);
  });

  it("renders Hold and the RCP for the organization-mode accounts only, and Hub for the hub account", () => {
    const out = defendOrgPolicies({ ...base, hold: [acct(HUB), org(ORG_ACCT), acct(MEMBER)] });
    expect(out.map((p) => [p.name, p.type, p.accounts])).toEqual([
      ["hold", "SERVICE_CONTROL_POLICY", [ORG_ACCT]],
      ["hub", "SERVICE_CONTROL_POLICY", [HUB]],
      ["sts", "RESOURCE_CONTROL_POLICY", [ORG_ACCT]],
    ]);
    for (const p of out) {
      expect(JSON.stringify(p.document)).not.toMatch(/<[A-Za-z_]+>/);
      expect(Buffer.byteLength(JSON.stringify(p.document)), p.name).toBeLessThanOrEqual(ORG_CAPS[p.type]);
    }
  });

  it("refuses an organization-mode management account, and renders no Hub SCP where it cannot bind", () => {
    expect(() => defendOrgPolicies({ ...base, hold: [org(MGMT)] })).toThrow(/management account/);
    const out = defendOrgPolicies({ ...base, management_account: HUB, hold: [acct(HUB), org(ORG_ACCT)] });
    expect(out.map((p) => p.name)).toEqual(["hold", "sts"]);
  });

  it("exempts only the selected serial deploy role in the hub and hold SCPs", () => {
    const docs = defendOrgPolicies({ ...base, hold: [org(MEMBER)], deployRoleSuffix: "V2" });
    for (const [name, account, ask] of [
      ["hub", HUB, { action: "sns:DeleteTopic", resource: `arn:aws:sns:us-east-1:${HUB}:wardensec-defend-confirm` }],
      [
        "hold",
        MEMBER,
        {
          action: "eks:CreateAccessEntry",
          resource: `arn:aws:eks:us-east-1:${MEMBER}:cluster/cluster`,
          context: { "eks:username": "wardensec-gate" },
        },
      ],
    ] as const) {
      const policy = docs.find((entry) => entry.name === name)?.document;
      if (!policy) throw new Error(`missing ${name} policy`);
      expect(underScp(policy, role(account, "Wardensec-DeployV2"), ask).verdict, name).toBe("allow");
      for (const old of ["Wardensec-Deploy", "Wardensec-DeployV20"])
        expect(underScp(policy, role(account, old), ask).verdict, name).toBe("explicit deny");
    }
  });

  it("uses the selected exact role in every deploy ARN in the organization SCPs", () => {
    const render = (suffix: "" | "V2") => {
      const values = { ...DEFEND_VALUES, DEPLOY_ROLE_SUFFIX: suffix };
      return [
        renderDefendOrg("hub", values),
        renderDefendOrg("hold", values),
        renderJson(loadOrgJson("install"), values, { strict: true }),
      ];
    };
    expect(JSON.stringify(render("V2"))).toBe(
      JSON.stringify(render("")).replaceAll('/Wardensec-Deploy"', '/Wardensec-DeployV2"'),
    );
    expect(() => renderDefendOrg("hub", { ...DEFEND_VALUES, DEPLOY_ROLE_SUFFIX: "*" })).toThrow(
      "deploy role suffix must be empty or V2",
    );
  });

  it("identifies each organization SCP statement with a unique non-empty Sid", () => {
    for (const [name, policy] of [
      ["Defend Hold", loadDefendOrg("hold")],
      ["Defend Hub", loadDefendOrg("hub")],
      ["Install Guard", loadOrgJson("install")],
    ] as const) {
      const statements = (policy as { Statement: readonly { Sid?: string }[] }).Statement;
      const sids = statements.map(({ Sid }) => Sid);
      for (const sid of sids) expect(sid, name).toMatch(/^[A-Za-z0-9]+$/);
      expect(new Set(sids).size, name).toBe(statements.length);
    }
  });

  it("without break-glass identities or node groups, drops their clauses and keeps the act and deploy exemptions", () => {
    const bare = renderDefendOrg("hold", { ...VALUES, BREAKGLASS_USERIDS: [], WARDEN_NODE_GROUPS: [] });
    const text = JSON.stringify(bare);
    expect(text).not.toContain("aws:userid");
    expect(text).not.toContain("Nodes");
    const p = undoPaths()[0] as Ask;
    expect(underScp(bare, ADMIN, p).verdict).toBe("explicit deny");
    expect(underScp(bare, ACT, p).verdict).toBe("allow");
    expect(underScp(bare, BREAKGLASS.arn, p, `${BREAKGLASS.unique_id}:night`).verdict).toBe("explicit deny");
  });

  it("derives break-glass ids from signed unique ids: a role's sessions, a user exactly", () => {
    expect(breakglassUserids([BREAKGLASS, BREAKGLASS_USER])).toEqual([
      `${BREAKGLASS.unique_id}:*`,
      BREAKGLASS_USER.unique_id,
    ]);
    expect(() => breakglassUserids([{ arn: BREAKGLASS.arn, unique_id: "AROA*" }])).toThrow();
    expect(() => breakglassUserids([{ arn: BREAKGLASS.arn, unique_id: BREAKGLASS_USER.unique_id }])).toThrow();
  });

  it("both deploy role suffixes fit the organization's caps and contribute to the size gate", () => {
    const sized = sizedDefendOrgDocs();
    const gated = sizedDocs();
    const scenarios = [DEFEND_VALUES, atLongest(DEFEND_VALUES)];
    expect(sized.map((d) => d.path).sort()).toEqual(Object.values(DEFEND_ORG_FILES).sort());
    // https://docs.aws.amazon.com/organizations/latest/userguide/orgs_reference_limits.html: SCPs 10,240, RCPs 5,120.
    const caps = { SERVICE_CONTROL_POLICY: 10240, RESOURCE_CONTROL_POLICY: 5120 };
    for (const name of Object.keys(DEFEND_ORG_FILES) as (keyof typeof DEFEND_ORG_FILES)[]) {
      const path = DEFEND_ORG_FILES[name];
      const d = sized.find((x) => x.path === path);
      const cap = caps[DEFEND_ORG_TYPES[name]];
      const measured: number[] = [];
      for (const suffix of ["", "V2"]) {
        for (const values of scenarios) {
          for (const partition of GATE_PARTITIONS) {
            const doc = renderDefendOrg(name, inPartition({ ...values, DEPLOY_ROLE_SUFFIX: suffix }, partition));
            const bytes = orgSizeBytes(doc);
            expect(bytes, `${name}, ${partition}, suffix ${JSON.stringify(suffix)}`).toBeLessThanOrEqual(cap);
            measured.push(bytes);
          }
        }
      }
      expect(d?.type, name).toBe(DEFEND_ORG_TYPES[name]);
      expect(d?.cap, name).toBe(cap);
      expect(d?.size, name).toBe(Math.max(...measured));
      expect(gated.find((entry) => entry.path === path)?.size, name).toBe(d?.size);
    }
  });
});

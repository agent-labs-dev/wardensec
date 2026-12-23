import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { A17_READBACK_TAG } from "../../src/authority/kernel/genesiscarry.js";
import { GATE_STACK_NAMES } from "../../src/gate/api.js";
import { DEPLOY_ROLE } from "../../src/run/posture-live.js";
import { type CfnObject, type CfnValue, extractPolicyDocuments, findPolicyDoc, normalise } from "../cfn.js";
import { evaluate, type Policy } from "../defend-iam.js";
import { DEFEND_VALUES, renderDefendOrg } from "../defend-scp.js";
import { DEPLOY_TEMPLATES } from "../deploy-policy.js";
import { DEFAULT_STACK_ID, templateNames } from "../estate-names.js";
import { type Statement as GrantStatement, evaluate as grants } from "../lambda-grants.js";
import {
  CAPS,
  guardCopy,
  INSTALL_VALUES,
  loadOrgJson,
  loadTemplate,
  placeholderDoc,
  ROOT,
  type ScpRequest,
  scpDeniedBy,
  sizedOrgDocs,
  TEMPLATES,
  type Template,
  withoutFlowLogBucket,
} from "../policy-docs.js";
import { renderJson } from "../render-placeholders.js";

// The organisation guard's org-mode blockers, held over the policy
// evaluator and the member templates as the release ships them:
//
// - An estate whose management account is off limits deploys wardensec-member and wardensec-member-defend as the
//   hub's SELF_MANAGED StackSets (src/setup/stackset.ts planMembers), which run in each member account as
//   AWSCloudFormationStackSetExecutionRole. The member copy exempts that role where it exempts stacksets-exec-*; the hub
//   copy does not, so in the hub it is any other administrator.
// - Every Wardensec-Defend-* role carries a boundary RequireBoundary admits: the boundaries moved to
//   policy/Wardensec-Boundary-Defend-* at path / (tools/gen-defend-spoke.ts). Under the old /wardensec/ path every
//   one of them was denied CreateRole, whoever created it.
// - NoStackSetOnDefend still keeps a service-managed StackSet off every Defend role, policy and boundary.

const MEMBER = "444455556666";
const HUB = "000000000000";
const ORG_VALUES = { ...INSTALL_VALUES, IAC_DEPLOY_ROLE: "Wardensec-Deploy" };
const HUB_COPY = renderJson(guardCopy("hub"), ORG_VALUES, { strict: true });
const MEMBER_COPY = renderJson<Policy>(guardCopy("member"), ORG_VALUES, { strict: true });
const role = (acct: string, name: string) => `arn:aws:iam::${acct}:role/${name}`;
const SELF_MANAGED = (acct: string) => role(acct, "AWSCloudFormationStackSetExecutionRole");
const SERVICE_MANAGED = (acct: string) => role(acct, "stacksets-exec-0123456789abcdef0123456789abcdef");
const ADMIN = (acct: string) => role(acct, "OrganizationAccountAccessRole");
const template = (name: string) => TEMPLATES.find((t) => t.name === name) as Template;

// One member-account template's IAM, read off the template itself: each role with the boundary it names, and each
// managed policy at its own path.
function iamOf(name: string) {
  const t = template(name);
  const resources = loadTemplate(t).Resources as Record<string, CfnObject>;
  const names = new Map(
    templateNames(t, { installId: "abcdefgh", account: MEMBER, region: "us-east-1", stackId: DEFAULT_STACK_ID }).map(
      (n) => [n.logicalId, n.name],
    ),
  );
  const policies = new Map<string, string>();
  const roles: { name: string; boundary: string | null; attached: string[] }[] = [];
  for (const [id, r] of Object.entries(resources)) {
    const props = (r.Properties ?? {}) as Record<string, CfnValue>;
    if (r.Type === "AWS::IAM::ManagedPolicy") {
      const path = typeof props.Path === "string" ? props.Path : "/";
      policies.set(id, `arn:aws:iam::${MEMBER}:policy${path}${names.get(id)}`);
    }
  }
  for (const [id, r] of Object.entries(resources)) {
    if (r.Type !== "AWS::IAM::Role") continue;
    // A boundary by Ref, or (the spoke role) `!If [InHubAccount, <the hub's>, !Ref Boundary]`: the member account's.
    const raw = ((r.Properties ?? {}) as Record<string, CfnValue>).PermissionsBoundary as
      | { Ref?: string; "Fn::If"?: CfnValue[] }
      | undefined;
    const b = raw?.["Fn::If"]?.[2] ?? raw;
    // The managed policies the template attaches to the role, by Ref (the member account's branch of an `!If`).
    const arns = (((r.Properties ?? {}) as Record<string, CfnValue>).ManagedPolicyArns ?? []) as {
      Ref?: string;
      "Fn::If"?: CfnValue[];
    }[];
    const attached = arns.flatMap((a) => {
      const ref = ((a["Fn::If"]?.[2] ?? a) as { Ref?: string }).Ref;
      const arn = ref === undefined ? undefined : policies.get(ref);
      return arn === undefined ? [] : [arn];
    });
    roles.push({
      name: names.get(id) as string,
      boundary:
        b === undefined
          ? null
          : String(
              normalise(b as CfnValue, {
                refs: { ...Object.fromEntries(policies), InstallId: "abcdefgh" },
                pseudo: { "AWS::Partition": "aws", "AWS::AccountId": MEMBER },
                conditions: { ...t.map.conditions, HubAccount: false, LocalDefendBoundaries: false },
                getAtts: {},
              }),
            ),
      attached,
    });
  }
  return { roles, policies: [...policies.values()] };
}

const createRole = (principal: string, roleArn: string, boundary: string | null): ScpRequest => ({
  principal,
  action: "iam:CreateRole",
  resource: roleArn,
  context: boundary === null ? {} : { "iam:PermissionsBoundary": boundary },
});

describe("the member-defend roles under the organization guard", () => {
  const defend = iamOf("member-defend");

  it("names a boundary on every Wardensec-Defend-* role, each under policy/Wardensec-Boundary-Defend-* at path /", () => {
    expect(defend.roles.map((r) => r.name).sort()).toEqual([
      "Wardensec-Defend-Act",
      "Wardensec-Defend-FenceWriter",
      "Wardensec-Defend-K8s",
    ]);
    expect(defend.roles.map((r) => r.boundary).sort()).toEqual(
      ["MemberAct", "MemberK8s", "MemberWriter"].map(
        (suffix) => `arn:aws:iam::${MEMBER}:policy/Wardensec-Boundary-Defend-${suffix}`,
      ),
    );
  });

  it("lets the self-managed StackSet role create each of them in a member account, and no account admin", () => {
    for (const r of defend.roles) {
      const req = (p: string) => createRole(p, role(MEMBER, r.name), r.boundary);
      expect(scpDeniedBy(MEMBER_COPY, req(SELF_MANAGED(MEMBER))), r.name).toEqual([]);
      expect(scpDeniedBy(MEMBER_COPY, req(role(MEMBER, "Wardensec-Deploy"))), r.name).toEqual([]);
      expect(scpDeniedBy(MEMBER_COPY, req(ADMIN(MEMBER))), r.name).toContain("ProtectRoles");
    }
    for (const p of defend.policies.filter((x) => x.includes("Wardensec-Boundary-Defend-"))) {
      const req = (principal: string): ScpRequest => ({ principal, action: "iam:CreatePolicy", resource: p });
      expect(scpDeniedBy(MEMBER_COPY, req(SELF_MANAGED(MEMBER))), p).toEqual([]);
      expect(scpDeniedBy(MEMBER_COPY, req(ADMIN(MEMBER))), p).toContain("ProtectRoles");
    }
  });

  it("would have been denied under the old pathed boundary, whoever created it", () => {
    for (const r of defend.roles) {
      const old = `arn:aws:iam::${MEMBER}:policy/wardensec/Wardensec-Defend-Boundary-${r.name.slice("Wardensec-Defend-".length)}`;
      expect(scpDeniedBy(MEMBER_COPY, createRole(SELF_MANAGED(MEMBER), role(MEMBER, r.name), old)), r.name).toEqual([
        "RequireBoundary",
      ]);
      expect(scpDeniedBy(MEMBER_COPY, createRole(SELF_MANAGED(MEMBER), role(MEMBER, r.name), null)), r.name).toEqual([
        "RequireBoundary",
      ]);
    }
  });

  it("keeps a service-managed StackSet off every Defend role, policy and boundary", () => {
    const exec = SERVICE_MANAGED(MEMBER);
    for (const r of defend.roles) {
      expect(scpDeniedBy(MEMBER_COPY, createRole(exec, role(MEMBER, r.name), r.boundary)), r.name).toContain(
        "NoStackSetOnDefend",
      );
      expect(
        scpDeniedBy(MEMBER_COPY, {
          principal: exec,
          action: "iam:UpdateAssumeRolePolicy",
          resource: role(MEMBER, r.name),
        }),
        r.name,
      ).toContain("NoStackSetOnDefend");
    }
    expect(defend.policies.length).toBeGreaterThan(4);
    for (const p of defend.policies)
      for (const action of ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:DeletePolicy"])
        expect(scpDeniedBy(MEMBER_COPY, { principal: exec, action, resource: p }), `${action} ${p}`).toContain(
          "NoStackSetOnDefend",
        );
  });
});

describe("the self-managed StackSet role under the two guard copies", () => {
  const member = iamOf("member");

  it("builds every role and policy of wardensec-member in a member account, with its boundary", () => {
    expect(member.roles.length).toBeGreaterThan(0);
    for (const r of member.roles) {
      expect(r.boundary, r.name).not.toBeNull();
      expect(
        scpDeniedBy(MEMBER_COPY, createRole(SELF_MANAGED(MEMBER), role(MEMBER, r.name), r.boundary)),
        r.name,
      ).toEqual([]);
    }
    for (const p of member.policies)
      expect(
        scpDeniedBy(MEMBER_COPY, { principal: SELF_MANAGED(MEMBER), action: "iam:CreatePolicy", resource: p }),
        p,
      ).toEqual([]);
    const trail = `arn:aws:events:us-east-1:${MEMBER}:rule/wardensec-trail-forward`;
    expect(
      scpDeniedBy(MEMBER_COPY, { principal: SELF_MANAGED(MEMBER), action: "events:PutRule", resource: trail }),
    ).toEqual([]);
  });

  it("is any other administrator in the hub: both copies apply there, and the hub copy exempts it nowhere", () => {
    const inHub = (req: ScpRequest) => [...scpDeniedBy(HUB_COPY, req), ...scpDeniedBy(MEMBER_COPY, req)];
    const boundary = `arn:aws:iam::${HUB}:policy/Wardensec-Boundary`;
    for (const [action, resource] of [
      ["iam:CreateRole", role(HUB, "Wardensec-Hub-ReadOnly")],
      ["iam:UpdateAssumeRolePolicy", role(HUB, "Wardensec-Deploy")],
      ["iam:CreatePolicyVersion", boundary],
      ["events:PutRule", `arn:aws:events:us-east-1:${HUB}:rule/wardensec-trail`],
      ["s3:PutBucketPolicy", `arn:aws:s3:::wardensec-state-${HUB}-abcdefgh`],
    ] as const) {
      const req: ScpRequest = {
        principal: SELF_MANAGED(HUB),
        action,
        resource,
        context: action === "iam:CreateRole" ? { "iam:PermissionsBoundary": boundary } : {},
      };
      expect(scpDeniedBy(HUB_COPY, req), `${action} ${resource}`).not.toEqual([]);
      expect(inHub(req), `${action} ${resource}`).not.toEqual([]);
    }
  });

  it("still fits the SCP cap in the member copy, with a cluster name at EKS's maximum", () => {
    for (const values of [ORG_VALUES, { ...ORG_VALUES, CLUSTER: "c".repeat(100) }]) {
      const d = sizedOrgDocs(values).find((x) => x.logicalId === "scp-member");
      expect(d?.size).toBeLessThanOrEqual(CAPS.serviceControlPolicy);
    }
  });
});

// Every Wardensec- role in every released template, with the boundary it names rendered the way the release ships it
// (install audit finding 1): the Deploy role's own boundary (WardensecRolesCarryABoundary) and the guard's
// RequireBoundary hold both to policy/Wardensec-Boundary or policy/Wardensec-Boundary-*, so a role whose boundary is
// named otherwise fails its stack's CREATE, alone or in an organisation.
describe("every Wardensec- role's boundary under the Deploy boundary and RequireBoundary (install audit 1)", () => {
  const base = template("base");
  const deployBoundary = renderJson(
    placeholderDoc(findPolicyDoc(extractPolicyDocuments(loadTemplate(base)), "DeployBoundary"), base.map),
    INSTALL_VALUES,
    { strict: true },
  ) as { Statement: { Effect: string; Sid?: string; Resource: string | string[] }[] };
  const HUB_ACCT = INSTALL_VALUES.HUB_ACCT as string;
  const DEPLOY = role(HUB_ACCT, "Wardensec-Deploy");

  const wardenRoles = TEMPLATES.flatMap((t) => {
    const resources = loadTemplate(t).Resources as Record<string, CfnObject>;
    const names = new Map(
      templateNames(t, {
        installId: "abcdefgh",
        account: HUB_ACCT,
        region: "us-east-1",
        stackId: DEFAULT_STACK_ID,
      }).map((n) => [n.logicalId, n.name]),
    );
    return Object.entries(resources)
      .filter(([id, r]) => r.Type === "AWS::IAM::Role" && (names.get(id) ?? "").startsWith("Wardensec-"))
      .flatMap(([id, r]) => {
        // A boundary by Ref to a policy of the same template is that policy at its path; `!If` is each branch.
        const boundaries = (v: CfnValue | undefined): (string | null)[] => {
          if (v === undefined) return [null];
          const o = v as { Ref?: string; "Fn::If"?: CfnValue[] };
          if (o["Fn::If"] !== undefined) return [...boundaries(o["Fn::If"][1]), ...boundaries(o["Fn::If"][2])];
          const target = o.Ref === undefined ? undefined : resources[o.Ref];
          if (target?.Type === "AWS::IAM::ManagedPolicy") {
            const path = ((target.Properties ?? {}) as Record<string, CfnValue>).Path;
            return [
              `arn:aws:iam::${HUB_ACCT}:policy${typeof path === "string" ? path : "/"}${names.get(o.Ref as string)}`,
            ];
          }
          // A template's own account renders as its map's (a member's is 111111111111): CloudFormation makes the role
          // and names the boundary in one account, so it is read here as the hub's, like every name above.
          const out = renderJson(normalise(v, t.map), INSTALL_VALUES, {
            strict: true,
          });
          return [typeof out === "string" ? out.replace(/^(arn:aws:iam::)\d{12}:/, `$1${HUB_ACCT}:`) : null];
        };
        return boundaries(((r.Properties ?? {}) as Record<string, CfnValue>).PermissionsBoundary).map((boundary) => ({
          at: `${t.name}.${id}`,
          underDeploy: (DEPLOY_TEMPLATES as readonly string[]).includes(t.file.split("/").at(-1) ?? ""),
          arn: role(HUB_ACCT, names.get(id) as string),
          boundary,
        }));
      });
  });

  it("finds the roles, the Defend verifier among them", () => {
    expect(wardenRoles.map((r) => r.at)).toContain("defend.VerifierRole");
    expect(wardenRoles.length).toBeGreaterThan(10);
  });

  it("requires a boundary and reserves administrator roles from Deploy", () => {
    for (const r of wardenRoles) {
      expect(typeof r.boundary, r.at).toBe("string");
      const req = createRole(DEPLOY, r.arn, r.boundary as string);
      const administratorOwned = [
        "applier.BootstrapDeployment",
        "applier.ApplierRole",
        "applier.ApplierReadRole",
        "applier.FuseClockRole",
      ].includes(r.at);
      const administratorRole = [
        "base.InstallerRole",
        "base.MemberStackSetAdministrator",
        "member-fence-admin.MemberExecutionRole",
      ].includes(r.at);
      const protectedBaseRole = [
        "base.InstallerRole",
        "member.TrailForwardRole",
        "boundaries.TrailForwardRole",
      ].includes(r.at);
      const memberOnly =
        r.at.startsWith("member-defend.") &&
        ["MemberAct", "MemberK8s", "MemberWriter"].some(
          (suffix) => r.boundary === `arn:aws:iam::${HUB_ACCT}:policy/Wardensec-Boundary-Defend-${suffix}`,
        );
      if (administratorOwned) {
        const matchesArn = (pattern: string, arn: string): boolean => {
          const escaped = pattern
            .replace(/[.+^${}()|[\]\\]/g, "\\$&")
            .replace(/\*/g, ".*")
            .replace(/\?/g, ".");
          return new RegExp(`^${escaped}$`).test(arn);
        };
        const namedDenials = deployBoundary.Statement.flatMap((statement, index) =>
          [statement.Resource].flat().some((res) => res !== "*" && matchesArn(res, r.arn)) &&
          statement.Effect === "Deny"
            ? [statement.Sid ?? `statement ${index}`]
            : [],
        );
        expect(namedDenials, r.at).toHaveLength(1);
        expect(scpDeniedBy(deployBoundary, req), r.at).toEqual(["WardensecRolesCarryABoundary", ...namedDenials]);
        const ordinary = `arn:aws:iam::${HUB_ACCT}:policy/Wardensec-Boundary`;
        expect(scpDeniedBy(deployBoundary, createRole(DEPLOY, r.arn, ordinary)), r.at).toEqual(namedDenials);
      } else {
        expect(scpDeniedBy(deployBoundary, req), `${r.at} ${r.boundary}`).toEqual(
          administratorRole
            ? ["WardensecRolesCarryABoundary", "NoWriteToBaseRoles", "statement 9"]
            : r.at === "base.DeployRole" || memberOnly
              ? ["WardensecRolesCarryABoundary"]
              : protectedBaseRole
                ? ["NoWriteToBaseRoles"]
                : [],
        );
      }
      expect(scpDeniedBy(HUB_COPY, req), r.at).not.toContain("RequireBoundary");
      expect(scpDeniedBy(MEMBER_COPY, req), r.at).not.toContain("RequireBoundary");
    }
  });

  it("names the verifier's boundary policy/Wardensec-Boundary-Defend-Verifier, which ProtectRoles keeps to Deploy", () => {
    const verifier = wardenRoles.find((r) => r.at === "defend.VerifierRole");
    expect(verifier?.boundary).toBe(`arn:aws:iam::${HUB_ACCT}:policy/Wardensec-Boundary-Defend-Verifier`);
    const create = (p: string): ScpRequest => ({
      principal: p,
      action: "iam:CreatePolicy",
      resource: verifier?.boundary as string,
    });
    expect(scpDeniedBy(HUB_COPY, create(DEPLOY))).toEqual([]);
    expect(scpDeniedBy(HUB_COPY, create(ADMIN(HUB_ACCT)))).toContain("ProtectRoles");
  });
});

// The Defend-Hub SCP repeats the install guard's OnlyGatePassesDeploy; SCP denies add up, so its exemptions must be
// the install guard's, or retire's DeleteStack under Wardensec-Deploy fails while Defend is on (install audit 22).
describe("the Defend-Hub SCP passes Wardensec-Deploy as the install guard does (install audit 22)", () => {
  const HUB_ACCT = DEFEND_VALUES.HUB_ACCT as string;
  const DEFEND_HUB = renderDefendOrg("hub", DEFEND_VALUES);
  const INSTALL = renderJson(loadOrgJson("install"), DEFEND_VALUES, {
    strict: true,
  }) as Policy;
  const FULL: Policy = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
  };
  // The whole Defend-Hub document as IAM decides it (it uses Null, which scpDeniedBy does not model).
  const passDeploy = (principal: string, scp: Policy) =>
    evaluate(
      { identity: [FULL], scps: [[FULL, scp]] },
      {
        principal,
        action: "iam:PassRole",
        resource: role(HUB_ACCT, "Wardensec-Deploy"),
      },
    ).deniedBy;

  it("exempts the applier, bootstrap and retire roles from the Deploy pass guard", () => {
    for (const name of ["Wardensec-Applier", "Wardensec-BootstrapDeployment", "Wardensec-Gate-Retire"]) {
      expect(passDeploy(role(HUB_ACCT, name), DEFEND_HUB), name).toEqual([]);
      expect(passDeploy(role(HUB_ACCT, name), INSTALL), name).toEqual([]);
    }
    for (const name of [
      "OrganizationAccountAccessRole",
      "Wardensec-Installer",
      "Wardensec-Gate",
      "Wardensec-Gate-Retire-x",
    ]) {
      expect(passDeploy(role(HUB_ACCT, name), DEFEND_HUB), name).toEqual(["scp level 0[1] OnlyGatePassesDeploy"]);
    }
  });
});

// The gate's DefendEnabled updates (src/gate/head-wiring.ts updateMemberDefend) carry no CallAs, so they reach only the
// hub's own SELF_MANAGED StackSets (src/setup/stackset.ts planMembers makes member-defend one), whose stacks run in
// each member account as AWSCloudFormationStackSetExecutionRole. Defend's hold SCP must let that role build, change and
// remove Defend's roles and policies there, as the guard's member copy does (install audit 21).
describe("the self-managed StackSet role under the Defend hold SCP (install audit 21)", () => {
  const HOLD = renderDefendOrg("hold", DEFEND_VALUES);
  const FULL: Policy = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
  };
  const held = (principal: string, action: string, resource: string, context: Record<string, string> = {}) =>
    evaluate({ identity: [FULL], scps: [[FULL, HOLD]] }, { principal, action, resource, context }).deniedBy;
  const writes = (
    name: "member" | "member-defend",
  ): { action: string; resource: string; context: Record<string, string> }[] => {
    const { roles, policies } = iamOf(name);
    return [
      ...roles.flatMap((r) =>
        [
          "iam:CreateRole",
          "iam:DeleteRole",
          "iam:PutRolePolicy",
          "iam:DeleteRolePolicy",
          "iam:AttachRolePolicy",
          "iam:UpdateAssumeRolePolicy",
          "iam:TagRole",
        ].map((action) => ({
          action,
          resource: role(MEMBER, r.name),
          context: action === "iam:CreateRole" && r.boundary !== null ? { "iam:PermissionsBoundary": r.boundary } : {},
        })),
      ),
      // CloudFormation attaches a role's managed policies on create and detaches them before it deletes the role.
      ...roles.flatMap((r) =>
        r.attached.flatMap((policy) =>
          ["iam:AttachRolePolicy", "iam:DetachRolePolicy"].map((action) => ({
            action,
            resource: role(MEMBER, r.name),
            context: { "iam:PolicyARN": policy },
          })),
        ),
      ),
      ...policies.flatMap((p) =>
        ["iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:DeletePolicyVersion", "iam:DeletePolicy"].map(
          (action) => ({
            action,
            resource: p,
            context: {},
          }),
        ),
      ),
    ];
  };

  it("lets it turn Defend on and off and apply a release in a held member account", () => {
    const all = [...writes("member-defend"), ...writes("member")];
    expect(all.length).toBeGreaterThan(40);
    // Turning Defend off deletes Wardensec-Defend-Act, which first detaches its Wardensec-Defend-* policies.
    const detachAct = all.filter(
      (w) => w.action === "iam:DetachRolePolicy" && w.resource === role(MEMBER, "Wardensec-Defend-Act"),
    );
    expect(detachAct.map((w) => w.context["iam:PolicyARN"]?.split("/").pop()).sort()).toEqual([
      "Wardensec-Defend-Actions-1",
      "Wardensec-Defend-Actions-2",
      "Wardensec-Defend-Actions-3",
      "Wardensec-Defend-Actions-4",
      // the fence recovery statements split the act policy into a fifth part (tools/defend-policy.ts).
      "Wardensec-Defend-Actions-5",
      "Wardensec-Defend-Guard-Act",
    ]);
    for (const w of all)
      expect(held(SELF_MANAGED(MEMBER), w.action, w.resource, w.context), `${w.action} ${w.resource}`).toEqual([]);
    // In an organisation estate the guard's member copy binds the same account alongside the hold.
    for (const w of writes("member-defend")) {
      const d = evaluate(
        { identity: [FULL], scps: [[FULL, MEMBER_COPY, HOLD]] },
        { principal: SELF_MANAGED(MEMBER), action: w.action, resource: w.resource, context: w.context },
      );
      expect(d.deniedBy, `${w.action} ${w.resource}`).toEqual([]);
    }
  });

  it("still holds Defend's roles and policies against the account's administrators and any other role of that name", () => {
    for (const w of writes("member-defend")) {
      expect(held(ADMIN(MEMBER), w.action, w.resource, w.context), `${w.action} ${w.resource}`).toContain(
        "scp level 0[1] ProtectDefendRoles",
      );
      expect(
        held(role(MEMBER, "AWSCloudFormationStackSetExecutionRole-x"), w.action, w.resource, w.context),
        `${w.action} ${w.resource}`,
      ).toContain("scp level 0[1] ProtectDefendRoles");
    }
  });
});

// In an organisation estate the guard's ConfineS3AndChain and Wardensec-NoData must leave the scanner its authority
// fold and, through Athena, the flow-log sensor, which the hub boundary and ReadExtras grant. Both copies apply in the
// hub (it inherits the member copy), and NoData applies to the hub's own buckets.
describe("the scanner's own reads under the organization guard", () => {
  const RCP = renderJson(loadOrgJson("rcp"), ORG_VALUES, { strict: true });
  const SCANNER = role(HUB, "Wardensec-Hub-ReadOnly");
  const INSTALL = INSTALL_VALUES.INSTALL_ID as string;
  const s3 = (name: string) => `arn:aws:s3:::${name}`;
  const DIRECT = { "aws:SourceVpce": (INSTALL_VALUES.VPCE_IDS as string[])[0] as string, "aws:ViaAWSService": "false" };
  const ATHENA = { "aws:CalledViaFirst": "athena.amazonaws.com", "aws:ViaAWSService": "true" };
  const deniedBy = (action: string, resource: string, context: Record<string, string> = DIRECT): string[] => {
    const req: ScpRequest = { principal: SCANNER, action, resource, context };
    return [...scpDeniedBy(HUB_COPY, req), ...scpDeniedBy(MEMBER_COPY, req), ...scpDeniedBy(RCP, req)];
  };
  const authority = (gen: string, install = INSTALL) => s3(`wardensec-authority-${HUB}-${install}-${gen}`);

  it("lets the scanner fold the authority records of this install, in every generation", () => {
    for (const gen of ["g01", "g02"]) {
      for (const action of ["s3:ListBucket", "s3:ListBucketVersions"])
        expect(deniedBy(action, authority(gen)), `${action} ${gen}`).toEqual([]);
      for (const action of ["s3:GetObject", "s3:GetObjectVersion"])
        expect(deniedBy(action, `${authority(gen)}/r/000000000001.json`), `${action} ${gen}`).toEqual([]);
    }
  });

  it("still denies another install's authority records and any other bucket's objects", () => {
    const other = `${authority("g01", "zzzzzzzz")}/r/000000000001.json`;
    expect(deniedBy("s3:GetObjectVersion", other)).toEqual([
      "ConfineS3AndChain",
      "ConfineS3AndChain",
      "WardensecNeverReadsData",
    ]);
    expect(deniedBy("s3:GetObject", `${s3("customer-data")}/x.csv`)).toEqual([
      "ConfineS3AndChain",
      "ConfineS3AndChain",
      "WardensecNeverReadsData",
    ]);
    expect(deniedBy("s3:ListBucket", s3("customer-data"))).toEqual(["ConfineS3AndChain", "ConfineS3AndChain"]);
  });

  // The flow-log sensor's two buckets, by name, for the hub's scanner, through Athena: the hub copy names the buckets
  // (the org template's FlowLogBucket) and lifts nothing else; NoData lets only the hub's own scanner read their
  // objects, and only through Athena. The member copy, which the hub inherits, keeps its Athena exemption: member
  // principals never call Athena, and NoData now refuses an Athena read of any other bucket in the estate.
  const flow = s3(INSTALL_VALUES.FLOWLOG_BUCKET as string);
  const results = s3(`wardensec-athena-${HUB}-eu-west-1-${INSTALL}`);
  const SPOKE = role(HUB, String(INSTALL_VALUES.spoke_role_name));
  const by = (
    principal: string,
    action: string,
    resource: string,
    context: Record<string, string> = DIRECT,
  ): string[] => {
    const req: ScpRequest = { principal, action, resource, context };
    return [...scpDeniedBy(HUB_COPY, req), ...scpDeniedBy(MEMBER_COPY, req), ...scpDeniedBy(RCP, req)];
  };

  it("lets Athena read the flow-log bucket and write-read its results for the scanner", () => {
    for (const bucket of [flow, results]) {
      expect(deniedBy("s3:ListBucket", bucket, ATHENA), bucket).toEqual([]);
      expect(deniedBy("s3:GetObject", `${bucket}/AWSLogs/x.log.gz`, ATHENA), bucket).toEqual([]);
      // Read directly, the member copy and NoData refuse the objects.
      expect(deniedBy("s3:GetObject", `${bucket}/AWSLogs/x.log.gz`), bucket).toEqual([
        "ConfineS3AndChain",
        "OnlyAthenaReadsFlowLogs",
      ]);
    }
    // A request some other service makes for the scanner is no exception.
    const viaOther = { "aws:CalledViaFirst": "cloudformation.amazonaws.com" };
    expect(deniedBy("s3:GetObject", `${flow}/AWSLogs/x.log.gz`, viaOther)).toContain("ConfineS3AndChain");
  });

  it("refuses an Athena read of any other bucket, so a drifted grant cannot read customer data through Athena", () => {
    for (const bucket of [s3("customer-data"), s3(`wardensec-athena-${HUB}-eu-west-1-zzzzzzzz`)]) {
      expect(deniedBy("s3:GetObject", `${bucket}/x.csv`, ATHENA), bucket).toEqual([
        "ConfineS3AndChain",
        "WardensecNeverReadsData",
      ]);
      expect(deniedBy("s3:ListBucket", bucket, ATHENA), bucket).toEqual(["ConfineS3AndChain"]);
    }
  });

  it("lets no principal but the hub's own scanner read the sensor's objects, even through Athena", () => {
    for (const who of [
      SPOKE,
      role(HUB, "Wardensec-Hub-ReadOnly-Other"),
      role("444455556666", "Wardensec-Hub-ReadOnly"),
    ])
      expect(by(who, "s3:GetObject", `${flow}/AWSLogs/x.log.gz`, ATHENA), who).toContain("OnlyTheScannerReadsFlowLogs");
  });

  it("names no flow-log bucket when the install names none", () => {
    const none = { ...ORG_VALUES, FLOWLOG_BUCKET: "" };
    const hub = renderJson(withoutFlowLogBucket(guardCopy("hub")), none, { strict: true });
    const rcp = renderJson(withoutFlowLogBucket(loadOrgJson("rcp")), none, { strict: true });
    expect(JSON.stringify([hub, rcp])).not.toMatch(/s3:::(\/|")/);
    const req: ScpRequest = { principal: SCANNER, action: "s3:GetObject", resource: `${flow}/x`, context: ATHENA };
    expect(scpDeniedBy(hub, req)).toEqual(["ConfineS3AndChain"]);
    expect(scpDeniedBy(rcp, req)).toEqual(["WardensecNeverReadsData"]);
  });

  // Parity with the hub boundary: every direct S3 read DenyS3Data admits (the flow-log and results buckets
  // are Athena's, above), the guard admits too.
  it("admits every direct read the hub boundary admits", () => {
    const hub = TEMPLATES.find((t) => t.name === "boundaries") as Template;
    const boundary = (
      renderJson(
        placeholderDoc(findPolicyDoc(extractPolicyDocuments(loadTemplate(hub)), "Boundary"), hub.map),
        INSTALL_VALUES,
        {
          strict: true,
        },
      ) as { Statement: GrantStatement[] }
    ).Statement.filter((st) => st.Effect === "Deny" && Array.isArray(st.Action) && st.Action.includes("s3:GetObject*"));
    expect(boundary).toHaveLength(1);
    const state = s3(INSTALL_VALUES.STATE_BUCKET as string);
    const reads: [string, string][] = [
      ["s3:GetObject", `${state}/wardensec/wardensec/runs/x.json`],
      ["s3:ListBucket", state],
      ["s3:GetObjectVersion", `${authority("g01")}/r/000000000001.json`],
      ["s3:GetObject", `${s3(`wardensec-advisories-${HUB}-${INSTALL}`)}/sbom/x.json`],
      ["s3:GetObject", `${s3(`wardensec-release-${HUB}-${INSTALL}`)}/gate/reconcile/x.json`],
    ];
    for (const [action, resource] of reads) {
      const b = grants(boundary, { action, resource, context: {}, unproven: "assume" });
      expect(b.blockedBy, `${action} ${resource}`).toEqual([]);
      const req: ScpRequest = { principal: SCANNER, action, resource, context: DIRECT };
      expect([...scpDeniedBy(HUB_COPY, req), ...scpDeniedBy(MEMBER_COPY, req)], `${action} ${resource}`).toEqual([]);
    }
  });
});

// A17's readback record is a TagRole on the hub's Wardensec-Hub-ReadOnly. Both guard copies let only the guard's
// <IAC_DEPLOY_ROLE> (Wardensec-Deploy, which only CloudFormation can assume) tag it, so the install service records it
// through the hub stack as that role (src/gate/readback.ts); no person's session and not the gate's own role.
describe("the A17 readback goes through the one role the guard exempts", () => {
  const values = { ...INSTALL_VALUES, IAC_DEPLOY_ROLE: DEPLOY_ROLE };
  const copies = [guardCopy("hub"), guardCopy("member")].map((c) => renderJson(c, values, { strict: true }));
  const tag = (principal: string): ScpRequest => ({
    principal,
    action: "iam:TagRole",
    resource: role(HUB, "Wardensec-Hub-ReadOnly"),
    context: { "aws:TagKeys": [A17_READBACK_TAG] },
  });

  it("lets Wardensec-Deploy tag the hub role, and no other session", () => {
    for (const c of copies) expect(scpDeniedBy(c, tag(role(HUB, DEPLOY_ROLE)))).toEqual([]);
    const others = [
      "Admin",
      "Wardensec-Gate",
      "Wardensec-Installer",
      "wardensec-iac-deploy",
      "OrganizationAccountAccessRole",
      `${DEPLOY_ROLE}-x`,
    ];
    for (const name of others) {
      const denied = copies.flatMap((c) => scpDeniedBy(c, tag(role(HUB, name))));
      expect(denied.length, name).toBeGreaterThan(0);
    }
  });

  it("is a parameter of the hub stack, tagged on the hub role", () => {
    const hub = readFileSync(`${ROOT}/infra/cloudformation/wardensec-hub.yaml`, "utf8");
    expect(hub).toContain(`{Key: "${A17_READBACK_TAG}", Value: !Ref A17Readback}`);
  });
});

// wardensec-flowlogs is launched by hand in the flow-log bucket's region and is not a stack the gate drives, so the
// install guard names Warden's stacks by family and leaves that one to its launcher. Every other stack stays the
// gate's.
describe("the install guard leaves the hand-launched flow-log stack to its launcher", () => {
  const INSTALL_GUARD = renderJson(loadOrgJson("install"), ORG_VALUES, { strict: true });
  const stack = (name: string) =>
    `arn:aws:cloudformation:eu-west-1:${HUB}:stack/${name}/0f1e2d3c-1111-2222-3333-444455556666`;
  const VERBS = [
    "cloudformation:CreateStack",
    "cloudformation:CreateChangeSet",
    "cloudformation:UpdateStack",
    "cloudformation:DeleteStack",
  ];
  // At a time after the door (the template's default door is 1970-01-01T00:00:00Z, closed).
  const NOW = { "aws:CurrentTime": "2026-10-30T12:00:00Z" };
  const denied = (who: string, action: string, name: string) =>
    scpDeniedBy(INSTALL_GUARD, { principal: who, action, resource: stack(name), context: NOW });
  // The install guard's statements on Warden's stack families: OnlyGateDrivesStacks for every family but the
  // door's four stacks, and on those four the statements that keep each verb the gate's, the door's time-boxed one
  // among them.
  const STACK_SIDS = [
    "OnlyGateDrivesStacks",
    "OnlyGateDrivesTheDoorStacks",
    "OnlyGateChangesTheAddress",
    "OnlyGateDeletesHubAndGate",
    "AdminDoor",
  ];

  it("lets an administrator create, update and delete wardensec-flowlogs", () => {
    for (const action of VERBS) expect(denied(ADMIN(HUB), action, "wardensec-flowlogs"), action).toEqual([]);
  });

  it("guards the runtime stack families and leaves the applier stack to the administrator", () => {
    const templates = readdirSync(`${ROOT}/infra/cloudformation`)
      .filter((f) => f.endsWith(".yaml"))
      .map((f) => f.slice(0, -".yaml".length));
    expect(templates).toContain("wardensec-flowlogs");
    const names = [
      ...templates.filter((n) => n !== "wardensec-flowlogs" && n !== "wardensec-applier"),
      ...Object.values(GATE_STACK_NAMES),
      "wardensec-defend-cluster-prod-eks",
      "wardensec-edge-dev",
    ];
    for (const name of names)
      for (const action of VERBS) {
        const sids = denied(ADMIN(HUB), action, name);
        expect(sids.length, `${name} ${action}`).toBeGreaterThan(0);
        for (const sid of sids) expect(STACK_SIDS, `${name} ${action}`).toContain(sid);
        // Outside the door's four stacks, the one statement it always was.
        if (!/^wardensec-(hub|gate|edge|address)$/.test(name))
          expect(sids, `${name} ${action}`).toEqual(["OnlyGateDrivesStacks"]);
        expect(denied(role(HUB, "Wardensec-Gate"), action, name), `${name} ${action}`).toEqual(sids);
        expect(denied(role(HUB, "Wardensec-Applier"), action, name), `${name} ${action}`).toEqual([]);
      }
    for (const action of VERBS) expect(denied(ADMIN(HUB), action, "wardensec-applier"), action).toEqual([]);
  });
});

// The deploy window in an organisation estate. Both guard copies bind the hub (the hub copy targets it, and it sits in
// a target OU of the member copy), and Wardensec-Install-Guard binds it too; an SCP deny in any of them refuses the
// call. The window's four writes on role/Wardensec-Deploy are the gate's and retire's alone, pinned to the generated
// Wardensec-Deploy-* policies and to wardensec:window:* tag keys. The organisation's door (AdminDoorUntil) admits
// the hub account's principals to the same four calls and to the door's change sets and front-door removal, only while
// aws:CurrentTime is before it.
describe("the deploy window and the organization's door, in the hub through both copies and the install guard", () => {
  const DOOR = "2026-10-30T12:00:00Z";
  const INSIDE = "2026-10-30T11:59:59Z";
  const AFTER = "2026-10-30T12:00:01Z";
  const values = { ...ORG_VALUES, ADMIN_DOOR_UNTIL: DOOR };
  const hubCopy = renderJson<Policy>(guardCopy("hub"), values, {
    strict: true,
  });
  const memberCopy = renderJson<Policy>(guardCopy("member"), values, {
    strict: true,
  });
  const installGuard = renderJson<Policy>(loadOrgJson("install"), values, {
    strict: true,
  });
  const FULL: Policy = {
    Version: "2012-10-17",
    Statement: [{ Effect: "Allow", Action: "*", Resource: "*" }],
  };
  type Call = {
    action: string;
    resource: string;
    context: Record<string, string | string[]>;
  };
  // Each request carries the time, as every AWS request does (aws:CurrentTime is always in the request context).
  const at = (call: Call, time: string): Call => ({
    ...call,
    context: { ...call.context, "aws:CurrentTime": time },
  });
  // The organisation evaluator through all three documents, and IAM's evaluator over the same three as one SCP level
  // under a full allow: both must give the same answer.
  const inHub = (principal: string, call: Call): string[] => {
    const req: ScpRequest = { principal, ...call };
    const org = [...scpDeniedBy(hubCopy, req), ...scpDeniedBy(memberCopy, req), ...scpDeniedBy(installGuard, req)];
    const iam = evaluate({ identity: [FULL], scps: [[FULL, hubCopy, memberCopy, installGuard]] }, req);
    expect(iam.verdict === "allow", `${principal} ${call.action} ${call.resource}`).toBe(org.length === 0);
    return org;
  };
  const inMember = (principal: string, call: Call): string[] => scpDeniedBy(memberCopy, { principal, ...call });

  const DEPLOY = role(HUB, "Wardensec-Deploy");
  const GATE = role(HUB, "Wardensec-Gate");
  const APPLIER = role(HUB, "Wardensec-Applier");
  const BOOTSTRAP = role(HUB, "Wardensec-BootstrapDeployment");
  const RETIRE = role(HUB, "Wardensec-Gate-Retire");
  const INSTALLER = role(HUB, "Wardensec-Installer");
  const policy = (name: string) => `arn:aws:iam::${HUB}:policy/${name}`;
  it("admits the sealed installer's image-pull preflight through the organization guards", () => {
    for (const action of ["iam:ListAttachedRolePolicies", "iam:ListRolePolicies", "ec2:DescribeSecurityGroups"]) {
      const resource = action.startsWith("iam:") ? role(HUB, "eks/worker") : "*";
      expect(inHub(INSTALLER, { action, resource, context: {} })).toEqual([]);
    }
  });
  const LEASE = "wardensec:window:gate:0123456789abcdef";
  const MARKER = "wardensec:window:stack:fedcba9876543210";
  const IDLE = "wardensec:window:idle";
  const window = (target = DEPLOY): Call[] => [
    {
      action: "iam:AttachRolePolicy",
      resource: target,
      context: { "iam:PolicyARN": policy("Wardensec-Deploy-1") },
    },
    {
      action: "iam:DetachRolePolicy",
      resource: target,
      context: { "iam:PolicyARN": policy("Wardensec-Deploy-4") },
    },
    {
      action: "iam:TagRole",
      resource: target,
      context: { "aws:TagKeys": [LEASE, MARKER] },
    },
    {
      action: "iam:UntagRole",
      resource: target,
      context: { "aws:TagKeys": [LEASE, MARKER, IDLE] },
    },
  ];
  const attach = (name: string): Call => ({
    action: "iam:AttachRolePolicy",
    resource: DEPLOY,
    context: { "iam:PolicyARN": name },
  });
  const tag = (action: "iam:TagRole" | "iam:UntagRole", keys: string[]): Call => ({
    action,
    resource: DEPLOY,
    context: { "aws:TagKeys": keys },
  });
  const stack = (name: string) =>
    `arn:aws:cloudformation:us-east-1:${HUB}:stack/${name}/0f1e2d3c-1111-2222-3333-444455556666`;
  const cfn = (action: string, name: string): Call => ({
    action: `cloudformation:${action}`,
    resource: stack(name),
    context: {},
  });

  it("lets the gate and retire make the window's four calls on Wardensec-Deploy, at any time", () => {
    for (const who of [GATE, RETIRE])
      for (const call of window())
        for (const time of [INSIDE, AFTER]) expect(inHub(who, at(call, time)), `${who} ${call.action}`).toEqual([]);
  });

  it("refuses the gate and retire any other policy, any other role and any other tag key", () => {
    for (const who of [GATE, RETIRE]) {
      for (const name of [
        policy("AdministratorAccess"),
        "arn:aws:iam::aws:policy/AdministratorAccess",
        policy("Wardensec-ReadExtras"),
        policy("Wardensec-Deploy"),
        policy("Wardensec-DeployX"),
        `arn:aws:iam::${HUB}:policy/x/Wardensec-Deploy-1`,
      ]) {
        expect(inHub(who, at(attach(name), AFTER)), name).toEqual(["DeployWindowPolicies", "DeployWindowPolicies"]);
        expect(inHub(who, at({ ...attach(name), action: "iam:DetachRolePolicy" }, AFTER)), name).toEqual([
          "DeployWindowPolicies",
          "DeployWindowPolicies",
        ]);
      }
      for (const keys of [["Name"], ["wardensec:windows"], [LEASE, "owner"], ["wardensec:other:x"]])
        for (const action of ["iam:TagRole", "iam:UntagRole"] as const)
          expect(inHub(who, at(tag(action, keys), AFTER)), `${action} ${keys}`).toEqual([
            "DeployWindowTags",
            "DeployWindowTags",
          ]);
      // Another Warden role: the window's own policies and keys are Wardensec-Deploy's only.
      for (const name of ["Wardensec-Gate", "Wardensec-Hub-ReadOnly", "Wardensec-Spoke-ReadOnly", "Wardensec-Deploy-x"])
        for (const call of window(role(HUB, name))) {
          const sid = call.action.endsWith("RolePolicy") ? "DeployPoliciesOnDeployOnly" : "WindowTagsOnDeployOnly";
          expect(inHub(who, at(call, AFTER)), `${name} ${call.action}`).toEqual([sid, sid]);
        }
      // A role outside Warden's namespace takes neither the deploy policies nor a window key either.
      for (const call of window(role(HUB, "payments-deploy"))) expect(inHub(who, at(call, AFTER))).not.toEqual([]);
      // Any other write of the deploy role stays ProtectRoles'.
      expect(inHub(who, at({ action: "iam:PutRolePolicy", resource: DEPLOY, context: {} }, AFTER))).toEqual([
        "ProtectRoles",
        "ProtectRoles",
      ]);
    }
  });

  it("refuses the window's calls to every other principal outside the door, a look-alike of the gate's name included", () => {
    for (const who of [
      ADMIN(HUB),
      INSTALLER,
      role(HUB, "Wardensec-Gate-Evil"),
      SELF_MANAGED(HUB),
      SERVICE_MANAGED(HUB),
    ])
      for (const call of window())
        expect(inHub(who, at(call, AFTER)), `${who} ${call.action}`).toEqual(
          // The member copy exempts the StackSet roles, the hub copy does not.
          who === SERVICE_MANAGED(HUB) || who === SELF_MANAGED(HUB)
            ? ["ProtectDeployWindow"]
            : ["ProtectDeployWindow", "ProtectDeployWindow"],
        );
    // The deploy role itself is as before: no guard copy refuses it its own role's writes.
    for (const call of window()) expect(inHub(DEPLOY, at(call, AFTER)), call.action).toEqual([]);
  });

  it("opens the window's four calls to the hub account's principals inside the door, still pinned", () => {
    for (const who of [ADMIN(HUB), INSTALLER])
      for (const call of window()) expect(inHub(who, at(call, INSIDE)), `${who} ${call.action}`).toEqual([]);
    expect(inHub(ADMIN(HUB), at(attach(policy("AdministratorAccess")), INSIDE))).toEqual([
      "DeployWindowPolicies",
      "DeployWindowPolicies",
    ]);
    expect(inHub(ADMIN(HUB), at(tag("iam:TagRole", ["Name"]), INSIDE))).toEqual([
      "DeployWindowTags",
      "DeployWindowTags",
    ]);
    for (const call of window(role(HUB, "Wardensec-Hub-ReadOnly")))
      expect(inHub(ADMIN(HUB), at(call, INSIDE)), call.action).not.toEqual([]);
    // Every other write of Warden's roles stays closed inside the door.
    for (const action of ["iam:PutRolePolicy", "iam:UpdateAssumeRolePolicy", "iam:DeleteRole"])
      expect(inHub(ADMIN(HUB), at({ action, resource: DEPLOY, context: {} }, INSIDE)), action).toContain(
        "ProtectRoles",
      );
    for (const action of ["iam:CreatePolicyVersion", "iam:DeletePolicyVersion"])
      for (const name of ["Wardensec-Deploy-1", "Wardensec-Boundary-Applier-Fuse", "wardensec/InventoryRead"])
        expect(inHub(ADMIN(HUB), at({ action, resource: policy(name), context: {} }, INSIDE)), name).toEqual([
          "ProtectPolicyVersions",
          "ProtectPolicyVersions",
        ]);
  });

  it("admits hub administrator fuse rotation only inside the door, through both guards", () => {
    for (const action of ["iam:CreatePolicyVersion", "iam:DeletePolicyVersion"]) {
      for (const name of ["Wardensec-Deploy-Fuse", "Wardensec-Deploy-Ecs-Fuse"]) {
        const version = { action, resource: policy(name), context: {} };
        expect(inHub(ADMIN(HUB), at(version, INSIDE))).toEqual([]);
        expect(inHub(ADMIN(HUB), at(version, AFTER))).toEqual(["ProtectFuseVersions", "ProtectFuseVersions"]);
        for (const time of [INSIDE, AFTER]) {
          expect(inHub(role(HUB, "Wardensec-Applier-Fuse"), at(version, time))).toEqual([]);
          expect(
            inMember(ADMIN(MEMBER), at({ ...version, resource: version.resource.replace(HUB, MEMBER) }, time)),
          ).toContain("DeployWindowHubOnly");
          expect(inHub(ADMIN(HUB), at({ ...version, resource: policy("customer") }, time))).toEqual([]);
        }
      }
    }
  });

  it("keeps every other installed managed policy protected with the door open or closed", () => {
    const policies = new Set<string>();
    for (const t of TEMPLATES) {
      const resources = loadTemplate(t).Resources as Record<string, CfnObject>;
      const names = templateNames(t, {
        installId: "abcdefgh",
        account: HUB,
        region: "us-east-1",
        stackId: DEFAULT_STACK_ID,
      });
      for (const { logicalId, name } of names) {
        const r = resources[logicalId];
        if (r?.Type !== "AWS::IAM::ManagedPolicy") continue;
        const path = (r.Properties as CfnObject).Path ?? "/";
        if (typeof path !== "string") throw new Error(logicalId);
        policies.add(path.slice(1) + name);
      }
    }
    expect(policies.delete("Wardensec-Deploy-Fuse")).toBe(true);
    expect(policies.delete("Wardensec-Deploy-Ecs-Fuse")).toBe(true);
    expect(policies.size).toBeGreaterThan(50);
    for (const name of policies) {
      for (const action of ["iam:CreatePolicyVersion", "iam:DeletePolicyVersion"]) {
        const change = { action, resource: policy(name), context: {} };
        for (const time of [INSIDE, AFTER])
          expect(inHub(ADMIN(HUB), at(change, time)), name).toEqual(["ProtectPolicyVersions", "ProtectPolicyVersions"]);
      }
    }
  });

  it("keeps a member account's principals out of the window whether or not the door is open", () => {
    const deployThere = role(MEMBER, "Wardensec-Deploy");
    for (const time of [INSIDE, AFTER])
      for (const call of window(deployThere))
        for (const who of [ADMIN(MEMBER), role(MEMBER, "Wardensec-Gate")])
          expect(inMember(who, at(call, time)), `${who} ${call.action} ${time}`).toContain("DeployWindowHubOnly");
    // The member StackSet's own roles keep their exemption.
    for (const call of window(deployThere)) expect(inMember(SELF_MANAGED(MEMBER), at(call, AFTER))).toEqual([]);
  });

  // The door's admit in Wardensec-Install-Guard: CreateChangeSet and ExecuteChangeSet on wardensec-hub,
  // wardensec-gate and wardensec-edge; DeleteStack and UpdateTerminationProtection on wardensec-edge and
  // wardensec-address; nothing else.
  const DOOR_CALLS: [string, string][] = [
    ["CreateChangeSet", "wardensec-hub"],
    ["ExecuteChangeSet", "wardensec-hub"],
    ["CreateChangeSet", "wardensec-gate"],
    ["ExecuteChangeSet", "wardensec-gate"],
    ["CreateChangeSet", "wardensec-edge"],
    ["ExecuteChangeSet", "wardensec-edge"],
    ["DeleteStack", "wardensec-edge"],
    ["UpdateTerminationProtection", "wardensec-edge"],
    ["DeleteStack", "wardensec-address"],
    ["UpdateTerminationProtection", "wardensec-address"],
  ];
  const VERBS = [
    "CreateChangeSet",
    "ExecuteChangeSet",
    "CreateStack",
    "UpdateStack",
    "DeleteStack",
    "SetStackPolicy",
    "UpdateTerminationProtection",
    "ContinueUpdateRollback",
    "RollbackStack",
    "CancelUpdateStack",
    "TagResource",
    "UntagResource",
    "CreateStackRefactor",
    "ExecuteStackRefactor",
  ];
  const STACKS = [
    "wardensec-hub",
    "wardensec-hub-global",
    "wardensec-gate",
    "wardensec-gate-kube",
    "wardensec-edge",
    "wardensec-edge-dev",
    "wardensec-address",
    "wardensec-addressbook",
    "wardensec-base",
    "wardensec-cluster",
    "wardensec-defend",
    "wardensec-defend-cluster-prod-eks",
    "wardensec-member",
    "wardensec-org",
    "wardensec-spoke",
  ];
  const isDoor = (verb: string, name: string) => DOOR_CALLS.some(([v, n]) => v === verb && n === name);

  it("refuses the door's change sets, the edge's change set and the front door's removal outside the door", () => {
    for (const who of [ADMIN(HUB), INSTALLER])
      for (const [verb, name] of DOOR_CALLS)
        expect(inHub(who, at(cfn(verb, name), AFTER)), `${verb} ${name}`).toEqual(["AdminDoor"]);
  });

  it("admits exactly those calls inside the door, and every other verb and stack family stays the gate's", () => {
    for (const who of [ADMIN(HUB), INSTALLER])
      for (const verb of VERBS)
        for (const name of STACKS) {
          const denied = inHub(who, at(cfn(verb, name), INSIDE));
          if (isDoor(verb, name)) expect(denied, `${verb} ${name}`).toEqual([]);
          else expect(denied, `${verb} ${name}`).toHaveLength(1);
        }
    // wardensec-base is not in the door: its updates run as the administrator's own session.
    for (const verb of ["CreateChangeSet", "ExecuteChangeSet", "UpdateStack", "DeleteStack"])
      expect(inHub(ADMIN(HUB), at(cfn(verb, "wardensec-base"), INSIDE)), verb).toEqual(["OnlyGateDrivesStacks"]);
    // The customer's own stacks are theirs, inside the door and out.
    for (const time of [INSIDE, AFTER])
      for (const verb of VERBS) expect(inHub(ADMIN(HUB), at(cfn(verb, "payments"), time)), verb).toEqual([]);
  });

  it("blocks the administrator's base upgrade even inside the door", () => {
    const admin = ADMIN(HUB);
    for (const time of [INSIDE, AFTER]) {
      for (const name of ["wardensec-base", "wardensec-base-deploy"])
        for (const verb of ["CreateChangeSet", "ExecuteChangeSet"])
          expect(inHub(admin, at(cfn(verb, name), time))).toEqual(["OnlyGateDrivesStacks"]);
      for (const action of ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion", "iam:DeletePolicyVersion"])
        expect(
          inHub(admin, at({ action, resource: policy("Wardensec-Boundary-Installer"), context: {} }, time)),
        ).toEqual(Array(2).fill(action === "iam:SetDefaultPolicyVersion" ? "ProtectRoles" : "ProtectPolicyVersions"));
    }
  });

  it.each([
    ["applier", APPLIER],
    ["bootstrap", BOOTSTRAP],
    ["retire", RETIRE],
  ])("exempts the %s role at the SCP layer inside and outside the door", (_name, who) => {
    for (const time of [INSIDE, AFTER])
      for (const verb of VERBS)
        for (const name of STACKS)
          expect(inHub(who, at(cfn(verb, name), time)), `${time}: ${verb} ${name}`).toEqual([]);
  });

  // The ECS deploy-window closer is gone: a role by its old name is any other principal, and after
  // the door it may make none of the four window calls on Warden's roles.
  it("gives a role named like the removed ECS closer none of the deploy window's calls after the door", () => {
    const closer = role(HUB, "wardensec-ecs-window-closer");
    for (const call of window()) {
      expect(inHub(closer, at(call, AFTER)), call.action).toContain("ProtectDeployWindow");
      const elsewhere = { ...call, resource: role(HUB, "Wardensec-Hub-ReadOnly") };
      expect(inHub(closer, at(elsewhere, AFTER)), call.action).toContain("ProtectDeployWindow");
    }
  });

  it("closes the door by the time alone: before AdminDoorUntil admitted, after it refused", () => {
    const call = cfn("ExecuteChangeSet", "wardensec-hub");
    for (const [time, open] of [
      ["2026-10-30T10:00:00Z", true],
      [INSIDE, true],
      [AFTER, false],
      ["2026-10-30T14:00:00Z", false],
      ["2027-01-01T00:00:00Z", false],
      // The same instants in other zones.
      ["2026-10-30T18:59:59+07:00", true],
      ["2026-10-30T19:00:01+07:00", false],
    ] as const) {
      expect(inHub(ADMIN(HUB), at(call, time)), time).toEqual(open ? [] : ["AdminDoor"]);
      for (const w of window())
        expect(inHub(ADMIN(HUB), at(w, time)), `${time} ${w.action}`).toEqual(
          open ? [] : ["ProtectDeployWindow", "ProtectDeployWindow"],
        );
    }
    // The template's default, 1970-01-01T00:00:00Z, is a door that is closed.
    const closed = { ...ORG_VALUES, ADMIN_DOOR_UNTIL: "1970-01-01T00:00:00Z" };
    const install = renderJson<Policy>(loadOrgJson("install"), closed, {
      strict: true,
    });
    const hub = renderJson<Policy>(guardCopy("hub"), closed, { strict: true });
    expect(scpDeniedBy(install, { principal: ADMIN(HUB), ...at(call, INSIDE) })).toEqual(["AdminDoor"]);
    expect(
      scpDeniedBy(hub, {
        principal: ADMIN(HUB),
        ...at(window()[0] as Call, INSIDE),
      }),
    ).toEqual(["ProtectDeployWindow"]);
  });

  it("refuses administrator, installer and gate refactors of runtime stacks", () => {
    for (const time of [INSIDE, AFTER])
      for (const verb of ["CreateStackRefactor", "ExecuteStackRefactor"])
        for (const name of STACKS) {
          expect(inHub(ADMIN(HUB), at(cfn(verb, name), time)), `${verb} ${name}`).toHaveLength(1);
          expect(inHub(INSTALLER, at(cfn(verb, name), time)), `${verb} ${name}`).toHaveLength(1);
          expect(inHub(GATE, at(cfn(verb, name), time)), `${verb} ${name}`).toHaveLength(1);
        }
  });

  it("refuses the installer and gate and exempts bootstrap for termination protection", () => {
    for (const name of STACKS.filter((n) => !isDoor("UpdateTerminationProtection", n))) {
      const call = cfn("UpdateTerminationProtection", name);
      for (const time of [INSIDE, AFTER]) {
        const denied = inHub(INSTALLER, at(call, time));
        expect(denied.length, `${name} ${time}`).toBeGreaterThan(0);
        // Every refusal is the install guard's: the guard copies say nothing about stacks.
        expect(
          scpDeniedBy(installGuard, {
            principal: INSTALLER,
            ...at(call, time),
          }),
          name,
        ).toEqual(denied);
        expect(inHub(GATE, at(call, time)), name).toEqual(denied);
        expect(inHub(BOOTSTRAP, at(call, time)), name).toEqual([]);
      }
    }
    for (const name of ["wardensec-edge", "wardensec-address"])
      expect(inHub(INSTALLER, at(cfn("UpdateTerminationProtection", name), AFTER)), name).toEqual(["AdminDoor"]);
  });
});

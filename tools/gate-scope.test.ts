import { describe, expect, it } from "vitest";
import { GATE_FUNCTION_ACTIONS } from "../src/gate/functions.js";
import {
  DEPLOY_POLICY_NAMES,
  ECS_DEPLOY_POLICY_COUNT,
  FUSE_CLOCK_ACTIONS,
  FUSE_POLICY_NAMES,
  WINDOW_ACTIONS,
} from "../src/install/deploy-window.js";
import {
  BASE_MAP,
  GATE_MAP,
  guardCopy,
  INSTALL_VALUES,
  loadOrgJson,
  loadTemplate,
  placeholderDoc,
  scpDeniedBy,
  TEMPLATES,
} from "./policy-docs.js";
import { type Statement as EvalStatement, evaluate, glob, type Policy, type Request } from "./policy-eval.js";
import { renderJson } from "./render-placeholders.js";

// What each gate role may do, asked of its own policy read through its boundary, Wardensec-Boundary-Gate. Conditions
// are taken as met, so an allow here is the most a role could get: every "cannot" below holds whatever the request's
// context. The head plans and applies and never deletes a stack; the hands hold no AWS write; retire deletes the hub
// stacks and never base or gate, and never creates or executes a change set; only the named callers reach each
// function; the scheduler reaches the head alone.

type Stmt = { Sid?: string; Effect: "Allow" | "Deny"; Action: string | string[]; Resource: string | string[] };
type Res = { Type: string; Properties: Record<string, unknown> };
const TEMPLATE = TEMPLATES.find((t) => t.name === "gate");
if (TEMPLATE === undefined) throw new Error("the gate template is not in TEMPLATES");
const FOUNDATION = TEMPLATES.find((t) => t.name === "boundaries");
if (!FOUNDATION) throw new Error("missing administrator boundaries");
const RES = {
  ...(loadTemplate(FOUNDATION).Resources as Record<string, Res>),
  ...(loadTemplate(TEMPLATE).Resources as Record<string, Res>),
};
const list = (v: string | string[]) => (Array.isArray(v) ? v : [v]);
const doc = (v: unknown) => placeholderDoc(v as never, GATE_MAP) as { Statement: Stmt[] };
const statementsOf = (role: string): Stmt[] => [
  ...((RES[role]?.Properties.Policies as { PolicyDocument: unknown }[]) ?? []).flatMap(
    (p) => doc(p.PolicyDocument).Statement,
  ),
  ...((RES[role]?.Properties.ManagedPolicyArns as { Ref: string }[]) ?? []).flatMap(
    ({ Ref }) => doc(RES[Ref]?.Properties.PolicyDocument).Statement,
  ),
];
// Every question here is asked of the role's own function, which its OnlyOwnFunction deny never refuses: that deny
// binds only another function given the role (tools/lambda-grants.test.ts holds every Lambda role to it).
const inline = (role: string): Stmt[] => statementsOf(role).filter((s) => s.Sid !== "OnlyOwnFunction");
const BOUNDARY = doc(RES.GateBoundary?.Properties.PolicyDocument).Statement;
const RETIRE_BOUNDARY = doc(RES.RetireBoundary?.Properties.PolicyDocument).Statement;
const boundaryOf = (role: string) => {
  if (role === "RetireRole") return RETIRE_BOUNDARY.filter((s) => s.Sid !== "OnlyOwnFunction");
  return BOUNDARY;
};

const matches = (s: Stmt, action: string, resource: string) =>
  list(s.Action).some((a) => glob(a, action, true)) && list(s.Resource).some((r) => glob(r, resource, false));
const allows = (stmts: Stmt[], action: string, resource: string) =>
  stmts.some((s) => s.Effect === "Allow" && matches(s, action, resource)) &&
  !stmts.some((s) => s.Effect === "Deny" && matches(s, action, resource));
/** Allowed by the role's policy and by the boundary it carries. */
const can = (role: string, action: string, resource: string) =>
  allows(inline(role), action, resource) && allows(boundaryOf(role), action, resource);

const STACK = (n: string) => `arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stack/${n}/0b1c2d3e`;
const FN = (n: string) => `arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:${n}:live`;
const BUCKET = "wardensec-release-<HUB_ACCT>-<INSTALL_ID>";
const AUTH = "wardensec-authority-<HUB_ACCT>-<INSTALL_ID>";
const ROLES = ["GateRole", "HandsRole", "RetireRole", "RetireKubeRole", "SchedulerRole"];

it("allows only the Gate's exact current protected archive by version", () => {
  const grant = renderJson(inline("GateRole"), INSTALL_VALUES) as Stmt[];
  const ceiling = renderJson(BOUNDARY, INSTALL_VALUES) as Stmt[];
  const bucket = `wardensec-templates-${INSTALL_VALUES.HUB_ACCT}-${INSTALL_VALUES.REGION}-${INSTALL_VALUES.INSTALL_ID}`;
  const version = "s3:GetObjectVersion";
  const arn = (key: string, store = bucket) => `arn:${INSTALL_VALUES.P}:s3:::${store}/${key}`;
  const current = arn(`code/${INSTALL_VALUES.SHA256_HEX}`);
  expect(allows(grant, version, current)).toBe(true);
  expect(allows(ceiling, version, current)).toBe(true);
  expect(allows(grant, version, arn(`code/${"f".repeat(64)}`))).toBe(false);
  for (const resource of [
    arn(`templates/${INSTALL_VALUES.SHA256_HEX}`),
    arn(`code/${"f".repeat(63)}`),
    arn(`code/${INSTALL_VALUES.SHA256_HEX}`, `${bucket}-other`),
  ]) {
    expect(allows(grant, version, resource), resource).toBe(false);
    expect(allows(ceiling, version, resource), resource).toBe(false);
  }
  for (const action of ["s3:GetObject", "s3:ListBucketVersions", "s3:PutObject"]) {
    expect(allows(grant, action, current), action).toBe(false);
    expect(allows(ceiling, action, current), action).toBe(false);
  }
});
const HUB_STACKS = [
  "wardensec-edge",
  "wardensec-address",
  "wardensec-defend",
  "wardensec-cluster",
  "wardensec-hub-global",
  "wardensec-hub",
];

describe("the gate roles' scope", () => {
  it("admits listing and simulation only through the exact measurement role", () => {
    const bt = TEMPLATES.find((t) => t.name === "base");
    if (!bt) throw new Error("missing administrator base");
    const base = (loadTemplate(bt) as { Resources: Record<string, Res> }).Resources;
    const policy = (id: string) => placeholderDoc(base[id]?.Properties.PolicyDocument as never, BASE_MAP) as Policy;
    const grant = policy("GateMeasurementBoundary").Statement;
    const arn = "arn:<P>:iam::<HUB_ACCT>:role/wardensec/IAM";
    const reader = base.GateMeasurementRole?.Properties;
    expect(reader?.PermissionsBoundary).toEqual({ Ref: "GateMeasurementBoundary" });
    expect(reader?.ManagedPolicyArns).toEqual([{ Ref: "GateMeasurementPolicy" }]);
    expect(policy("GateMeasurementPolicy").Statement).toEqual(grant);
    const trust = placeholderDoc(reader?.AssumeRolePolicyDocument as never, BASE_MAP) as Policy;
    const gatePrincipal = "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate";
    expect(trust.Statement).toEqual([
      {
        Effect: "Allow",
        Action: "sts:AssumeRole",
        Principal: { AWS: "arn:<P>:iam::<HUB_ACCT>:root" },
        Condition: {
          ArnEquals: { "aws:PrincipalArn": gatePrincipal },
          StringEquals: { "sts:RoleSessionName": "wardensec-inventory" },
        },
      },
    ]);
    // STS requires a matching trust statement in addition to the caller-side policy. Evaluate these gates separately.
    const trustCheck = { Version: "2012-10-17", Statement: trust.Statement.map((s) => ({ ...s, Resource: arn })) };
    for (const name of [
      "Wardensec-Gate",
      "Wardensec-Gate-Other",
      "Wardensec-Deploy",
      "wardensec-iac-deploy",
      "Wardensec-Installer",
      "Wardensec-Console",
      "Wardensec-Gate-Retire",
    ]) {
      for (const session of ["wardensec-inventory", "other"]) {
        const req = {
          principal: gatePrincipal.replace("Wardensec-Gate", name),
          action: "sts:AssumeRole",
          resource: arn,
          context: { "sts:RoleSessionName": session },
        };
        expect(evaluate({ Version: "2012-10-17", Statement: [] }, trustCheck, req, "<HUB_ACCT>").verdict, name).toBe(
          name === "Wardensec-Gate" && session === "wardensec-inventory" ? "allow" : "implicit deny",
        );
      }
    }
    expect(RES.GateRole?.Properties.ManagedPolicyArns).toEqual([
      { Ref: "GateRegionalAuditPolicy" },
      { Ref: "GateMeasurementAccess" },
    ]);
    expect(grant).toEqual([
      {
        Effect: "Allow",
        Action: [
          "iam:ListRoles",
          "iam:ListUsers",
          "ec2:DescribeNetworkInterfaces",
          "ec2:DescribeVpcEndpoints",
          "ec2:DescribeSubnets",
          "ec2:DescribeInstances",
          "ec2:DescribeManagedPrefixLists",
          "ec2:GetManagedPrefixListEntries",
          "ec2:DescribeRouteTables",
          "ec2:DescribeNatGateways",
        ],
        Resource: "*",
      },
      {
        Effect: "Allow",
        Action: "iam:SimulatePrincipalPolicy",
        Resource: ["arn:<P>:iam::<HUB_ACCT>:role/*", "arn:<P>:iam::<HUB_ACCT>:user/*"],
      },
      {
        Effect: "Allow",
        Action: "sns:ListSubscriptionsByTopic",
        Resource: [
          "arn:<P>:sns:<REGION>:<HUB_ACCT>:wardensec-defend-confirm",
          "arn:<P>:sns:<REGION>:<HUB_ACCT>:wardensec-pager",
        ],
      },
    ]);
    expect(doc(RES.GateMeasurementAccess?.Properties.PolicyDocument).Statement).toEqual([
      {
        Effect: "Allow",
        Action: "sts:AssumeRole",
        Resource: arn,
        Condition: {
          ArnEquals: { "lambda:SourceFunctionArn": "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate" },
        },
      },
    ]);
    const access: Policy = {
      Version: "2012-10-17",
      Statement: doc(RES.GateMeasurementAccess?.Properties.PolicyDocument).Statement,
    };
    const gate = "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-gate";
    for (const [source, expected] of [
      [gate, "allow"],
      [gate + "-other", "implicit deny"],
      ["", "implicit deny"],
    ] as const) {
      const request = {
        principal: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate",
        resource: arn,
        action: "sts:AssumeRole",
        context: source ? { "lambda:SourceFunctionArn": source } : ({} as Record<string, string>),
      };
      expect(evaluate({ Version: "2012-10-17", Statement: [] }, access, request, "<HUB_ACCT>").verdict).toBe(expected);
    }
    for (const action of [
      "iam:PassRole",
      "iam:CreateRole",
      "iam:PutRolePolicy",
      "iam:UpdateAssumeRolePolicy",
      "iam:DeleteRole",
    ])
      expect(can("GateRole", action, arn)).toBe(false);
    expect(allows(BOUNDARY, "sts:AssumeRole", arn)).toBe(true);
    for (const role of ROLES.filter((r) => r !== "GateRole")) {
      expect(RES[role]?.Properties.ManagedPolicyArns ?? []).not.toContainEqual({ Ref: "GateMeasurementAccess" });
      expect(can(role, "sts:AssumeRole", arn)).toBe(false);
    }
    expect(can("GateRole", "sts:AssumeRole", arn + "Other")).toBe(false);
    for (const action of ["iam:ListRoles", "iam:ListUsers", "iam:SimulatePrincipalPolicy"])
      expect(allows(BOUNDARY, action, action === "iam:SimulatePrincipalPolicy" ? arn : "*")).toBe(false);
  });

  it("lets retire read its progress through both policies without listing its prefix", () => {
    const bucket = "arn:<P>:s3:::wardensec-state-<HUB_ACCT>-<INSTALL_ID>";
    const prefix = "wardensec/<INSTALL_ID>/uninstall/run/";
    const values = { ...INSTALL_VALUES, IAC_DEPLOY_ROLE: "Wardensec-Deploy" };
    const principal = `arn:aws:iam::${INSTALL_VALUES.HUB_ACCT}:role/Wardensec-Gate-Retire`;
    const resource = `arn:aws:s3:::wardensec-state-${INSTALL_VALUES.HUB_ACCT}-${INSTALL_VALUES.INSTALL_ID}/wardensec/${INSTALL_VALUES.INSTALL_ID}/uninstall/run/progress.json`;
    for (const guard of [guardCopy("hub"), guardCopy("member"), loadOrgJson("install")])
      expect(
        scpDeniedBy(renderJson(guard, values, { strict: true }), { principal, action: "s3:GetObject", resource }),
      ).toEqual([]);
    for (const statements of [inline("RetireRole"), boundaryOf("RetireRole")]) {
      const policy: Policy = { Version: "2012-10-17", Statement: statements as EvalStatement[] };
      const ask = (action: string, resource: string) =>
        evaluate(
          { Version: "2012-10-17", Statement: [] },
          policy,
          {
            principal: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Retire",
            action,
            resource,
            context: { "s3:prefix": prefix },
          },
          "<HUB_ACCT>",
        ).verdict;
      expect(ask("s3:GetObject", `${bucket}/${prefix}progress.json`)).toBe("allow");
      expect(ask("s3:GetObject", `${bucket}/${prefix}other.json`)).not.toBe("allow");
      expect(ask("s3:ListBucket", bucket)).not.toBe("allow");
    }
  });

  it("grants the retirement receipt only at this install's key", () => {
    const key = "arn:<P>:s3:::wardensec-state-<HUB_ACCT>-<INSTALL_ID>/wardensec/<INSTALL_ID>/uninstall/preview.json";
    expect(can("RetireRole", "s3:GetObject", key)).toBe(true);
    expect(can("RetireRole", "s3:PutObject", key)).toBe(true);
    expect(can("RetireRole", "s3:DeleteObject", key)).toBe(false);
    expect(can("RetireRole", "s3:PutObject", key.replace("preview.json", "another.json"))).toBe(false);
    expect(can("RetireRole", "s3:PutObject", key.replace("/<INSTALL_ID>/", "/aaaaaaaa/"))).toBe(false);
  });

  it("every role carries the expected boundary, and every grant sits inside it", () => {
    for (const r of ROLES) {
      expect(RES[r]?.Properties.PermissionsBoundary, r).toEqual({
        "Fn::Sub":
          "arn:${AWS::Partition}:iam::${AWS::AccountId}:policy/Wardensec-Boundary-Gate" +
          (r === "RetireRole" ? "-Retire" : ""),
      });
      for (const s of inline(r).filter((x) => x.Effect === "Allow")) {
        for (const a of list(s.Action)) {
          for (const res of list(s.Resource)) {
            // The shared boundary limits retire-kube's ledger reads to this installation.
            const withinInstall = r === "RetireKubeRole" ? res.replace("wardensec-authority-*", `${AUTH}-g01`) : res;
            const concrete = withinInstall
              .replace("<SHA256_HEX>", String(INSTALL_VALUES.SHA256_HEX))
              .replace(/\*/g, "x");
            expect(allows(boundaryOf(r), a, concrete), `${r} ${s.Sid} ${a} ${res}`).toBe(true);
          }
        }
      }
    }
  });

  it("keeps retirement-only actions out of the boundary carried by the remaining gate roles", () => {
    for (const action of [
      "cloudformation:UpdateTerminationProtection",
      "s3:DeleteObjectVersion",
      "s3:GetBucketObjectLockConfiguration",
    ]) {
      const names = (statements: readonly Stmt[]) =>
        statements.some((s) => s.Effect === "Allow" && list(s.Action).some((a) => glob(a, action, true)));
      expect(names(BOUNDARY), action).toBe(false);
      expect(names(RETIRE_BOUNDARY), action).toBe(true);
    }
  });

  it("lets Retire delete only receipt versions, and leaves image deletion to the approved stack", () => {
    const bucket = `arn:<P>:s3:::${BUCKET}`;
    expect(can("RetireRole", "s3:DeleteObjectVersion", `${bucket}/gate/create-receipts/intent/x`)).toBe(true);
    expect(can("RetireRole", "s3:DeleteObjectVersion", `${bucket}/gate/cluster.json`)).toBe(false);
    for (const action of ["ecr:ListImages", "ecr:BatchDeleteImage"])
      for (const statements of [BOUNDARY, RETIRE_BOUNDARY, inline("RetireRole")])
        expect(statements.some((s) => s.Effect === "Allow" && list(s.Action).some((a) => glob(a, action, true)))).toBe(
          false,
        );
  });

  it("every Lambda role refuses every function but its own", () => {
    for (const r of ["GateRole", "HandsRole", "RetireRole", "RetireKubeRole"]) {
      expect(statementsOf(r).filter((s) => s.Sid === "OnlyOwnFunction" && s.Effect === "Deny").length, r).toBe(1);
    }
  });

  it("no role holds a wildcard action", () => {
    for (const r of ["GateBoundary", "RetireBoundary", ...ROLES]) {
      const stmts = r === "GateBoundary" ? BOUNDARY : r === "RetireBoundary" ? boundaryOf("RetireRole") : inline(r);
      for (const s of stmts) for (const a of list(s.Action)) expect(a, `${r} ${s.Sid}`).not.toMatch(/\*/);
    }
  });

  it("only the head can verify the install image, with no registry write or access to other repositories", () => {
    const repo = "arn:<P>:ecr:<REGION>:<HUB_ACCT>:repository/wardensec/<INSTALL_ID>/wardensec";
    for (const action of ["ecr:BatchGetImage", "ecr:BatchCheckLayerAvailability"]) {
      expect(can("GateRole", action, repo)).toBe(true);
      expect(can("GateRole", action, repo.replace("<INSTALL_ID>", "another"))).toBe(false);
      expect(can("HandsRole", action, repo)).toBe(false);
    }
    expect(can("GateRole", "ecr:PutImage", repo)).toBe(false);
  });

  it("the head reads stack evidence but holds no CloudFormation deployment mutation or Deploy pass", () => {
    for (const name of ["wardensec-gate", "wardensec-address", "wardensec-hub", "wardensec-ecs", "wardensec-cluster"]) {
      expect(can("GateRole", "cloudformation:DescribeStacks", STACK(name))).toBe(true);
      for (const action of [
        "CreateChangeSet",
        "ExecuteChangeSet",
        "DeleteChangeSet",
        "DeleteStack",
        "SetStackPolicy",
        "ContinueUpdateRollback",
      ]) {
        expect(can("GateRole", `cloudformation:${action}`, STACK(name)), `${action} ${name}`).toBe(false);
      }
    }
    expect(can("GateRole", "iam:PassRole", "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Deploy")).toBe(false);
    expect(
      can(
        "GateRole",
        "cloudformation:UpdateStackInstances",
        "arn:<P>:cloudformation:<REGION>:<HUB_ACCT>:stackset/wardensec-member-defend:held",
      ),
    ).toBe(false);
  });

  it("adds no ECS placement read grants to the EKS gate roles", () => {
    for (const role of ROLES) {
      for (const action of ["DescribeAvailabilityZones", "DescribeVpcEndpointServices"]) {
        expect(can(role, `ec2:${action}`, "*"), `${role}: ${action}`).toBe(false);
      }
    }
  });

  it("the head writes only the release bucket's index/ and gate/ prefixes, and never the authority bucket", () => {
    expect(can("GateRole", "s3:PutObject", `arn:<P>:s3:::${BUCKET}/gate/0123456789abcdef/x.yaml`)).toBe(true);
    expect(can("GateRole", "s3:PutObject", `arn:<P>:s3:::${BUCKET}/index/00000001.txt`)).toBe(true);
    for (const key of [`${BUCKET}/sha256/ab`, `${BUCKET}/releases/r1/x.zip`, `${AUTH}/r/000000000001.json`]) {
      expect(can("GateRole", "s3:PutObject", `arn:<P>:s3:::${key}`), key).toBe(false);
    }
    for (const r of ROLES) expect(can(r, "s3:PutObject", `arn:<P>:s3:::${AUTH}/r/000000000001.json`), r).toBe(false);
  });

  it("the hands hold no AWS write but their own network interfaces and log lines", () => {
    expect(can("HandsRole", "s3:GetObject", `arn:<P>:s3:::${BUCKET}/gate/plans/${"a".repeat(64)}.json`)).toBe(true);
    expect(can("HandsRole", "s3:GetObject", `arn:<P>:s3:::${BUCKET}/sha256/ab`)).toBe(true);
    // the hands re-verify the release they apply from its stock manifest (verifyStocked), so they read stock/.
    expect(can("HandsRole", "s3:GetObject", `arn:<P>:s3:::${BUCKET}/stock/${"a".repeat(64)}.txt`)).toBe(true);
    expect(can("HandsRole", "s3:GetObject", `arn:<P>:s3:::${BUCKET}/index/00000001.txt`)).toBe(false);
    const writes = inline("HandsRole")
      .filter((s) => s.Effect === "Allow")
      .flatMap((s) => list(s.Action))
      .filter(
        (a) =>
          !/^(s3:Get|kms:Decrypt$|ec2:Describe|ec2:(Create|Delete)NetworkInterface$|ec2:(Assign|Unassign)PrivateIpAddresses$|logs:(CreateLogStream|PutLogEvents)$)/.test(
            a,
          ),
      );
    expect(writes).toEqual([]);
    // the hands carry two variables (RELEASE_BUCKET, CLUSTER_ARN); kms:Decrypt is held through Lambda only.
    const kms = inline("HandsRole").filter((s) => list(s.Action).includes("kms:Decrypt"));
    expect(kms.map((s) => (s as { Condition?: unknown }).Condition)).toEqual([
      { StringEquals: { "kms:ViaService": expect.stringMatching(/^lambda\./) } },
    ]);
    for (const n of [...HUB_STACKS, "wardensec-gate"])
      expect(can("HandsRole", "cloudformation:DeleteStack", STACK(n))).toBe(false);
  });

  it("retire deletes exactly the hub stacks, and never creates or executes a change set", () => {
    // This line's subject changed: the global watchers' stack lives in the global region (act A07), so that is where
    // the retire deletes it.
    const at = (n: string) => (n === "wardensec-hub-global" ? STACK(n).replace("<REGION>", "us-east-1") : STACK(n));
    for (const n of HUB_STACKS) expect(can("RetireRole", "cloudformation:DeleteStack", at(n)), n).toBe(true);
    for (const n of ["wardensec-base", "wardensec-gate", "wardensec-org", "someone-elses"])
      expect(can("RetireRole", "cloudformation:DeleteStack", STACK(n)), n).toBe(false);
    for (const a of ["CreateChangeSet", "ExecuteChangeSet", "UpdateStack", "CreateStack"])
      expect(can("RetireRole", `cloudformation:${a}`, STACK("wardensec-hub")), a).toBe(false);
    expect(can("RetireKubeRole", "cloudformation:DeleteStack", STACK("wardensec-hub"))).toBe(false);
  });

  it("each function is reached only by its named caller, and the scheduler reaches the head alone", () => {
    const callers = Object.entries(RES)
      .filter(([, r]) => r.Type === "AWS::Lambda::Permission")
      .map(([, r]) => `${JSON.stringify(r.Properties.FunctionName)} <- ${JSON.stringify(r.Properties.Principal)}`)
      .sort();
    expect(callers).toEqual(
      [
        `{"Fn::Sub":"arn:\${AWS::Partition}:lambda:\${AWS::Region}:\${AWS::AccountId}:function:wardensec-gate:live"} <- {"Fn::GetAtt":["SchedulerRole","Arn"]}`,
        // the bell's rule, pinned to its own ARN (tools/gate-template.test.ts), for {op: reconcile} alone.
        `{"Fn::Sub":"arn:\${AWS::Partition}:lambda:\${AWS::Region}:\${AWS::AccountId}:function:wardensec-gate:live"} <- "events.amazonaws.com"`,
        `{"Fn::Sub":"arn:\${AWS::Partition}:lambda:\${AWS::Region}:\${AWS::AccountId}:function:wardensec-gate:live"} <- {"Fn::Sub":"arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/Wardensec-Installer"}`,
        `{"Ref":"HandsAlias"} <- {"Fn::GetAtt":["GateRole","Arn"]}`,
        `{"Fn::Sub":"arn:\${AWS::Partition}:lambda:\${AWS::Region}:\${AWS::AccountId}:function:wardensec-gate-retire-kube:live"} <- {"Fn::Sub":"arn:\${AWS::Partition}:iam::\${AWS::AccountId}:role/Wardensec-Gate-Retire"}`,
      ].sort(),
    );
    const invokes = (r: string) =>
      ["wardensec-gate", "wardensec-gate-kube", "wardensec-gate-retire", "wardensec-gate-retire-kube"].filter((n) =>
        can(r, "lambda:InvokeFunction", FN(n)),
      );
    expect(invokes("SchedulerRole")).toEqual(["wardensec-gate"]);
    expect(invokes("GateRole")).toEqual(["wardensec-gate-kube"]);
    const applier = "arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-applier";
    for (const role of ROLES) expect(can(role, "lambda:InvokeFunction", applier)).toBe(role === "GateRole");
    expect(invokes("RetireRole")).toEqual(["wardensec-gate-retire-kube"]);
    expect(invokes("HandsRole")).toEqual([]);
    expect(invokes("RetireKubeRole")).toEqual([]);
  });
});

// The deploy window, asked with each request's own condition context: a grant here is allowed by the role's policy
// and by its boundary, each evaluated with the conditions it carries, so a key outside the decided set is refused by
// whichever of the two names it.
describe("the deploy window's grants and the closers' reads", () => {
  const PRINCIPALS: Record<string, string> = {
    GateRole: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate",
    HandsRole: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Kube",
    RetireRole: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Retire",
    RetireKubeRole: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Retire-Kube",
    SchedulerRole: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate-Scheduler",
  };
  const policy = (stmts: Stmt[]): Policy => ({ Version: "2012-10-17", Statement: stmts as unknown as EvalStatement[] });
  // IAM roles carry no resource policy: an identity-based allow inside the account decides.
  const NONE: Policy = { Version: "2012-10-17", Statement: [] };
  const permits = (
    role: string,
    action: string,
    resource: string,
    context: Record<string, string | readonly string[]> = {},
  ): boolean => {
    const req = { principal: PRINCIPALS[role] ?? "", action, resource, context };
    return (
      evaluate(NONE, policy(inline(role)), req, "<HUB_ACCT>").verdict === "allow" &&
      evaluate(NONE, policy(boundaryOf(role)), req, "<HUB_ACCT>").verdict === "allow"
    );
  };

  const ROLE = (n: string) => `arn:<P>:iam::<HUB_ACCT>:role/${n}`;
  const DEPLOY = ROLE("Wardensec-Deploy");
  const POLICY = (n: string) => `arn:<P>:iam::<HUB_ACCT>:policy/${n}`;
  const LEASE = "wardensec:window:gate:0123456789abcdef";
  const MARKER = "wardensec:window:stack:fedcba9876543210";
  const IDLE = "wardensec:window:idle";
  const AT = (region: string, n: string) => `arn:<P>:cloudformation:${region}:<HUB_ACCT>:stack/${n}/0b1c2d3e`;
  const THIRD = "eu-west-3";
  // A marker names a stack in one of the three patterns the gate deploys under Deploy: a wardensec- stack in the hub's
  // Region, wardensec-hub-global in us-east-1, and a Defend cluster stack in its cluster's Region, any of the account's.
  const MARKED = [
    AT("<REGION>", "wardensec-hub"),
    AT("<REGION>", "wardensec-gate"),
    AT("<REGION>", "wardensec-edge"),
    AT("us-east-1", "wardensec-hub-global"),
    AT("<REGION>", "wardensec-defend-cluster-prod"),
    AT(THIRD, "wardensec-defend-cluster-prod"),
  ];
  const OUTSIDE = [
    AT(THIRD, "wardensec-hub"),
    AT(THIRD, "wardensec-hub-global"),
    AT("<REGION>", "someone-elses"),
    AT(THIRD, "someone-elses"),
  ];
  const OPENERS = ["GateRole", "RetireRole"];
  const OTHERS = ["HandsRole", "RetireKubeRole", "SchedulerRole"];

  const attach = (role: string, action: string, target: string, policyArn: string) =>
    permits(role, action, target, { "iam:PolicyARN": policyArn });
  const tag = (role: string, action: string, target: string, keys: readonly string[]) =>
    permits(role, action, target, { "aws:TagKeys": keys });

  it("uses only the six Fargate policy names and the Fargate fuse for a Fargate gate and retire role", () => {
    const map = { ...GATE_MAP, conditions: { ...GATE_MAP.conditions, IsEcs: true, IsEks: false } };
    for (const role of OPENERS) {
      const identity = ((RES[role]?.Properties.Policies as { PolicyDocument: unknown }[]) ?? []).flatMap(
        (p) => (placeholderDoc(p.PolicyDocument as never, map) as { Statement: Stmt[] }).Statement,
      );
      const caller = policy(identity.filter((s) => s.Sid !== "OnlyOwnFunction"));
      const id = role === "RetireRole" ? "RetireBoundary" : "GateBoundary";
      const doc = placeholderDoc(RES[id]?.Properties.PolicyDocument as never, map) as { Statement: Stmt[] };
      const ceiling = policy(doc.Statement.filter((s) => s.Sid !== "OnlyOwnFunction"));
      const expected = [
        ...Array.from({ length: ECS_DEPLOY_POLICY_COUNT }, (_, i) => `Wardensec-Deploy-Ecs-${i + 1}`),
        FUSE_POLICY_NAMES.ecs,
      ];
      for (const action of ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]) {
        for (const name of [...expected, ...DEPLOY_POLICY_NAMES, FUSE_POLICY_NAMES.eks, "Wardensec-Deploy-Ecs-7"]) {
          const request = {
            principal: PRINCIPALS[role] ?? "",
            action,
            resource: DEPLOY,
            context: { "iam:PolicyARN": POLICY(name) },
          };
          expect(
            evaluate(NONE, caller, request, "<HUB_ACCT>").verdict === "allow" &&
              evaluate(NONE, ceiling, request, "<HUB_ACCT>").verdict === "allow",
            name,
          ).toBe(expected.includes(name));
        }
      }
    }
  });

  it("the head and retire attach and detach exactly the Wardensec-Deploy-n policies and the fuse, on Wardensec-Deploy only", () => {
    for (const r of OPENERS) {
      for (const a of ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]) {
        for (const n of [...DEPLOY_POLICY_NAMES, FUSE_POLICY_NAMES.eks])
          expect(attach(r, a, DEPLOY, POLICY(n)), `${r} ${a} ${n}`).toBe(true);
        // another policy
        for (const p of [
          "arn:<P>:iam::aws:policy/AdministratorAccess",
          POLICY("Wardensec-Boundary-Gate"),
          POLICY("Wardensec-Hub"),
          POLICY("Wardensec-Deploy"),
          POLICY("Wardensec-Deploy-Unlisted"),
          POLICY("Wardensec-Deploy-7"),
          POLICY("Wardensec-Deploy-Ecs-1"),
          POLICY(FUSE_POLICY_NAMES.ecs),
        ])
          expect(attach(r, a, DEPLOY, p), `${r} ${a} ${p}`).toBe(false);
        // no policy named at all
        expect(permits(r, a, DEPLOY), `${r} ${a} without iam:PolicyARN`).toBe(false);
        // another role, its own included
        for (const t of [
          "Wardensec-Gate",
          "Wardensec-Gate-Retire",
          "Wardensec-Hub-ReadOnly",
          "Wardensec-Installer",
          "Wardensec-Deploy-1",
        ])
          expect(attach(r, a, ROLE(t), POLICY("Wardensec-Deploy-1")), `${r} ${a} ${t}`).toBe(false);
      }
    }
  });

  it("the head and retire tag and untag Wardensec-Deploy with window keys only", () => {
    for (const r of OPENERS) {
      for (const a of ["iam:TagRole", "iam:UntagRole"]) {
        for (const keys of [[LEASE], [MARKER], [IDLE], [LEASE, MARKER], ["wardensec:window:retire:0123456789abcdef"]])
          expect(tag(r, a, DEPLOY, keys), `${r} ${a} ${keys.join(",")}`).toBe(true);
        // another tag key, alone or beside a window key
        for (const keys of [
          ["product"],
          ["wardensec:commitment"],
          ["wardensec:windows"],
          [LEASE, "product"],
          ["Wardensec:window:gate:0123456789abcdef"],
        ])
          expect(tag(r, a, DEPLOY, keys), `${r} ${a} ${keys.join(",")}`).toBe(false);
        // another role
        for (const t of ["Wardensec-Gate", "Wardensec-Hub-ReadOnly", "Wardensec-Installer"])
          expect(tag(r, a, ROLE(t), [LEASE]), `${r} ${a} ${t}`).toBe(false);
      }
    }
  });

  it("the head and retire hold read-only fuse verification and invoke the fuse clock, with zero policy-version writes", () => {
    const FUSE = POLICY(FUSE_POLICY_NAMES.eks);
    const FUSE_CLOCK = `arn:<P>:lambda:<REGION>:<HUB_ACCT>:function:wardensec-applier-fuse`;
    const reads = ["iam:GetPolicy", "iam:GetPolicyVersion"];
    const forbiddenWrites = [
      "iam:CreatePolicyVersion",
      "iam:DeletePolicyVersion",
      "iam:ListPolicyVersions",
      "iam:SetDefaultPolicyVersion",
      "iam:CreatePolicy",
      "iam:DeletePolicy",
      "iam:TagPolicy",
      "iam:UntagPolicy",
      "iam:AttachRolePolicy",
    ];
    for (const r of OPENERS) {
      for (const a of reads) expect(permits(r, a, FUSE), `${r} ${a} fuse`).toBe(true);
      expect(permits(r, "lambda:InvokeFunction", FUSE_CLOCK), `${r} invoke fuse clock`).toBe(true);
      for (const a of forbiddenWrites) expect(permits(r, a, FUSE), `${r} ${a} fuse`).toBe(false);
      for (const a of [...reads, "iam:CreatePolicyVersion", "iam:DeletePolicyVersion"])
        for (const target of [
          POLICY("Wardensec-Deploy-1"),
          POLICY("Wardensec-Boundary-Gate"),
          POLICY(FUSE_POLICY_NAMES.ecs),
          DEPLOY,
          "*",
        ])
          expect(permits(r, a, target), `${r} ${a} ${target}`).toBe(false);
    }
    for (const r of OTHERS) {
      for (const a of [...reads, "iam:CreatePolicyVersion", "iam:DeletePolicyVersion"])
        expect(permits(r, a, FUSE), `${r} ${a} fuse`).toBe(false);
      expect(permits(r, "lambda:InvokeFunction", FUSE_CLOCK), `${r} invoke fuse clock`).toBe(false);
    }
  });

  it("each closer's read set is allowed for a marker in each pattern, a Defend cluster stack in a third Region included", () => {
    for (const r of OPENERS) {
      expect(permits(r, "iam:ListRoleTags", DEPLOY), `${r} ListRoleTags`).toBe(true);
      expect(permits(r, "iam:ListAttachedRolePolicies", DEPLOY), `${r} ListAttachedRolePolicies`).toBe(true);
      expect(permits(r, "iam:ListRolePolicies", DEPLOY), `${r} ListRolePolicies`).toBe(true);
      expect(permits(r, "iam:ListRolePolicies", ROLE("Wardensec-Gate")), `${r} ListRolePolicies Wardensec-Gate`).toBe(
        false,
      );
      for (const t of ["Wardensec-Gate", "Wardensec-Installer"])
        expect(permits(r, "iam:ListAttachedRolePolicies", ROLE(t)), `${r} ListAttachedRolePolicies ${t}`).toBe(false);
      for (const a of ["cloudformation:DescribeStacks", "cloudformation:DescribeStackEvents"]) {
        for (const s of MARKED) expect(permits(r, a, s), `${r} ${a} ${s}`).toBe(true);
        for (const s of OUTSIDE) expect(permits(r, a, s), `${r} ${a} ${s}`).toBe(false);
      }
    }
  });

  it("no other role of the gate stack holds any window call", () => {
    for (const r of OTHERS) {
      expect(attach(r, "iam:AttachRolePolicy", DEPLOY, POLICY("Wardensec-Deploy-1")), r).toBe(false);
      expect(attach(r, "iam:DetachRolePolicy", DEPLOY, POLICY("Wardensec-Deploy-1")), r).toBe(false);
      expect(tag(r, "iam:TagRole", DEPLOY, [LEASE]), r).toBe(false);
      expect(tag(r, "iam:UntagRole", DEPLOY, [LEASE]), r).toBe(false);
      expect(permits(r, "iam:ListRoleTags", DEPLOY), r).toBe(false);
      expect(permits(r, "iam:ListAttachedRolePolicies", DEPLOY), r).toBe(false);
      expect(permits(r, "iam:ListRolePolicies", DEPLOY), r).toBe(false);
      expect(permits(r, "cloudformation:DescribeStacks", AT(THIRD, "wardensec-defend-cluster-prod")), r).toBe(false);
      expect(permits(r, "cloudformation:DescribeStackEvents", AT(THIRD, "wardensec-defend-cluster-prod")), r).toBe(
        false,
      );
    }
  });

  it("Gate declines stack policy and rollback calls in all stack scopes", () => {
    for (const a of ["ContinueUpdateRollback", "GetStackPolicy", "SetStackPolicy"]) {
      for (const s of MARKED) expect(permits("GateRole", `cloudformation:${a}`, s), `${a} ${s}`).toBe(false);
      for (const s of OUTSIDE) expect(permits("GateRole", `cloudformation:${a}`, s), `${a} ${s}`).toBe(false);
      for (const r of ["RetireRole", ...OTHERS])
        expect(permits(r, `cloudformation:${a}`, AT("<REGION>", "wardensec-hub")), `${r} ${a}`).toBe(false);
    }
    // wardensec-base is the account administrator's: no gate role rolls it forward or changes its stack policy.
    for (const a of ["ContinueUpdateRollback", "SetStackPolicy"])
      expect(permits("GateRole", `cloudformation:${a}`, AT("<REGION>", "wardensec-base")), a).toBe(false);
  });

  it("tracks the window calls and excludes direct stack policy, rollback, and fuse version writes from Gate", () => {
    const fuseClockOnly = new Set(FUSE_CLOCK_ACTIONS.map(([service, action]) => `${service}:${action}`));
    const gateWindow = [
      ...WINDOW_ACTIONS.map(([service, action]) => `${service}:${action}`).filter((a) => !fuseClockOnly.has(a)),
      "lambda:InvokeFunction",
    ];
    for (const fn of ["wardensec-gate", "wardensec-gate-retire"] as const) {
      for (const a of gateWindow) expect(GATE_FUNCTION_ACTIONS[fn], `${fn} ${a}`).toContain(a);
      for (const a of fuseClockOnly) expect(GATE_FUNCTION_ACTIONS[fn], `${fn} ${a}`).not.toContain(a);
    }
    for (const fn of ["wardensec-gate-kube", "wardensec-gate-retire-kube"] as const)
      for (const a of [...gateWindow, ...fuseClockOnly])
        expect(GATE_FUNCTION_ACTIONS[fn], `${fn} ${a}`).not.toContain(a);
    for (const a of [
      "cloudformation:ContinueUpdateRollback",
      "cloudformation:GetStackPolicy",
      "cloudformation:SetStackPolicy",
    ])
      expect(GATE_FUNCTION_ACTIONS["wardensec-gate"], a).not.toContain(a);
  });
});

// The hub plan's RouteTableIds is judged by the gate itself, on the reads setup's proof makes: the cluster and hub
// stacks, the cluster's VPC, its route tables and endpoints, the interfaces in the node subnets, the instances they are
// attached to, and the security groups Warden's own stacks created. Each read is asked of the head's own policy and
// of its boundary by the policy evaluator; the stack resource read reaches the gate and hub stacks and no other.
describe("the head's reads for the S3 path's proof, by the policy evaluator", () => {
  const NONE: Policy = { Version: "2012-10-17", Statement: [] };
  const policy = (stmts: Stmt[]): Policy => ({ Version: "2012-10-17", Statement: stmts as Policy["Statement"] });
  const ask = (action: string, resource: string) => {
    const r: Request = { principal: "arn:<P>:iam::<HUB_ACCT>:role/Wardensec-Gate", action, resource };
    const granted = evaluate(NONE, policy(inline("GateRole")), r, "<HUB_ACCT>").verdict;
    const capped = evaluate(NONE, policy(BOUNDARY), r, "<HUB_ACCT>").verdict;
    if (granted === "deny" || capped === "deny") return "deny";
    return granted === "allow" && capped === "allow" ? "allow" : "implicit deny";
  };
  const at = (n: string, account = "<HUB_ACCT>") =>
    `arn:<P>:cloudformation:<REGION>:${account}:stack/${n}/3f9a1c2e-1111-4222-8333-444455556666`;

  it("may read the stacks' parameters and outputs, the cluster, and the VPC's tables, endpoints, interfaces and instances", () => {
    for (const n of ["wardensec-cluster", "wardensec-hub"])
      expect(ask("cloudformation:DescribeStacks", at(n)), n).toBe("allow");
    expect(ask("eks:DescribeCluster", "*")).toBe("allow");
    for (const a of [
      "ec2:DescribeRouteTables",
      "ec2:DescribeVpcEndpoints",
      "ec2:DescribeNetworkInterfaces",
      "ec2:DescribeInstances",
    ])
      expect(ask(a, "*"), a).toBe("implicit deny");
  });

  it("may read the named gate, hub and Defend stack resources, and list only the observed stacks", () => {
    for (const n of ["wardensec-gate", "wardensec-hub", "wardensec-defend", "wardensec-member-defend"])
      expect(ask("cloudformation:DescribeStackResources", at(n)), n).toBe("allow");
    for (const n of ["wardensec-cluster", "wardensec-base", "wardensec-hub-orders", "orders"])
      expect(ask("cloudformation:DescribeStackResources", at(n)), n).not.toBe("allow");
    expect(ask("cloudformation:DescribeStackResources", "*")).not.toBe("allow");
    expect(ask("cloudformation:DescribeStackResources", at("wardensec-hub", "222222222222"))).not.toBe("allow");
    for (const n of ["wardensec-gate", "wardensec-hub"])
      expect(ask("cloudformation:ListStackResources", at(n)), n).toBe("allow");
    for (const n of [
      "wardensec-defend",
      "wardensec-member-defend",
      "wardensec-ecs",
      "wardensec-cluster",
      "wardensec-base",
      "wardensec-edge",
      "wardensec-address",
      "wardensec-hub-global",
      "wardensec-hub-orders",
      "orders",
    ]) {
      expect(ask("cloudformation:ListStackResources", at(n)), n).not.toBe("allow");
      expect(allows(BOUNDARY, "cloudformation:ListStackResources", at(n)), `boundary ${n}`).toBe(false);
    }
    expect(ask("cloudformation:ListStackResources", "*")).not.toBe("allow");
    expect(allows(BOUNDARY, "cloudformation:ListStackResources", "*")).toBe(false);
    expect(ask("cloudformation:ListStackResources", at("wardensec-hub", "222222222222"))).not.toBe("allow");
    expect(ask("cloudformation:ListStackResources", at("wardensec-hub").replace("<REGION>", "eu-west-3"))).not.toBe(
      "allow",
    );
  });
});

it("gives no gate role a write to a Pod Identity association or a pass of the scanner's or console's role to one", () => {
  const association = "arn:<P>:eks:<REGION>:<HUB_ACCT>:podidentityassociation/reference-cluster/a-0123456789abcdef0";
  const cluster = "arn:<P>:eks:<REGION>:<HUB_ACCT>:cluster/reference-cluster";
  const asked: string[] = [];
  for (const role of ROLES) {
    for (const action of [
      "eks:TagResource",
      "eks:UntagResource",
      "eks:UpdatePodIdentityAssociation",
      "eks:DeletePodIdentityAssociation",
    ])
      if (can(role, action, association)) asked.push(`${role} ${action}`);
    if (can(role, "eks:CreatePodIdentityAssociation", cluster)) asked.push(`${role} create`);
    for (const name of [
      "Wardensec-Hub-ReadOnly",
      "Wardensec-Console",
      "wardensec-pod-scanner",
      "wardensec-pod-console",
    ])
      if (can(role, "iam:PassRole", `arn:<P>:iam::<HUB_ACCT>:role/${name}`)) asked.push(`${role} pass ${name}`);
    // The administrator's pod roles and their boundaries: nothing the gate's roles may write.
    for (const pod of ["wardensec-pod-scanner", "wardensec-pod-console"])
      for (const action of [
        "iam:UpdateAssumeRolePolicy",
        "iam:PutRolePolicy",
        "iam:DeleteRolePolicy",
        "iam:AttachRolePolicy",
        "iam:DetachRolePolicy",
        "iam:PutRolePermissionsBoundary",
        "iam:DeleteRolePermissionsBoundary",
        "iam:TagRole",
        "iam:UntagRole",
        "iam:UpdateRole",
        "iam:DeleteRole",
      ])
        if (can(role, action, `arn:<P>:iam::<HUB_ACCT>:role/${pod}`)) asked.push(`${role} ${action} ${pod}`);
    for (const boundary of ["wardensec-pod-boundary-scanner", "wardensec-pod-boundary-console"])
      for (const action of [
        "iam:CreatePolicyVersion",
        "iam:SetDefaultPolicyVersion",
        "iam:DeletePolicyVersion",
        "iam:DeletePolicy",
        "iam:TagPolicy",
        "iam:UntagPolicy",
      ])
        if (can(role, action, `arn:<P>:iam::<HUB_ACCT>:policy/${boundary}`))
          asked.push(`${role} ${action} ${boundary}`);
  }
  expect(asked).toEqual([]);
});

import { describe, expect, it } from "vitest";
import type { z } from "zod";
import { releaseCommand } from "../release/command.js";
import { identityRowFor } from "./identities.js";
import {
  CHANGE_ASKS,
  changeGroups,
  DEPLOY_WINDOW_PARTS,
  DEPLOY_WINDOW_WORDS,
  IAM_PRINCIPAL_ARN,
  parseWhoCanChange,
  type SimulateAws,
  STACK_EXECUTION,
  simulateAllowed,
  stackExecutionFor,
  stackExecutionMarkdown,
  WHO_CAN_CHANGE_WORDS,
  whoCanChangeLines,
  whoCanChangeWarden,
} from "./who-can-change.js";

// Who else can change Warden, read from IAM's own policy simulation over the account's principals, the way the
// assurance panel reads who can change Defend's code. A fixture account: an administrator, a PowerUserAccess user, a
// read-only user, Warden's own deploy role, and a principal IAM will not simulate.

const AT = { partition: "aws", region: "eu-west-1", account: "111122223333" };
const arn = (kind: "user" | "role", name: string) => `arn:aws:iam::111122223333:${kind}/${name}`;
const ADMIN = arn("user", "admin");
const POWER = arn("user", "power-user");
const READER = arn("user", "auditor");
const DEPLOY = arn("role", "Wardensec-Deploy");
const BROKEN = arn("role", "throttled");

/** AWS managed policies as IAM evaluates them, for the actions the list asks about. */
type Policy = (action: string, resource: string) => boolean;
const ADMINISTRATOR: Policy = () => true;
// PowerUserAccess: NotAction iam:*, organizations:*, account:*, plus a few IAM reads and service-linked roles.
const POWER_USER: Policy = (a) =>
  !/^(iam|organizations|account):/.test(a) ||
  ["iam:CreateServiceLinkedRole", "iam:DeleteServiceLinkedRole", "iam:ListRoles"].includes(a);
const READ_ONLY: Policy = (a) => /:(Get|List|Describe)/.test(a);
// Wardensec-Deploy as tools/deploy-policy.ts generates it: the function, role and bucket calls the templates need
// (functions on "*", IAM writes on Wardensec-* roles, bucket policies on wardensec-* buckets), no stack call of its
// own, and iam:PassRole on the roles the templates pass, never on itself.
const DEPLOY_ROLE: Policy = (a, r) =>
  (a.startsWith("lambda:") && r === "*") ||
  (a.startsWith("lambda:") && r.includes(":function:wardensec-")) ||
  (a.startsWith("iam:") &&
    r.includes("role/Wardensec-") &&
    a !== "iam:PassRole" &&
    a !== "iam:DeleteRolePermissionsBoundary") ||
  (a.startsWith("s3:") && r.startsWith("arn:aws:s3:::wardensec-"));

const POLICIES: Record<string, Policy> = {
  [ADMIN]: ADMINISTRATOR,
  [POWER]: POWER_USER,
  [READER]: READ_ONLY,
  [DEPLOY]: DEPLOY_ROLE,
};

function simulator(calls: string[] = []): SimulateAws {
  return {
    call<T>(service: string, action: string, input: Readonly<Record<string, unknown>>, output: z.ZodType<T>) {
      calls.push(`${service}:${action}`);
      const src = input.PolicySourceArn as string;
      const policy = POLICIES[src];
      if (policy === undefined) return Promise.reject(new Error("Throttling"));
      const actions = input.ActionNames as string[];
      const resources = input.ResourceArns as string[];
      const results = actions.map((a) => ({
        EvalActionName: a,
        EvalDecision: resources.some((r) => policy(a, r)) ? "allowed" : "implicitDeny",
      }));
      return Promise.resolve(output.parse({ EvaluationResults: results }));
    },
  };
}

describe("who else can change Warden", () => {
  it("simulates PassRole and labels only the installed role", () => {
    const at = { ...AT, deployRoleSuffix: "V2" as const };
    const installed = DEPLOY + "V2";
    expect(CHANGE_ASKS.find((a) => a.kind === "deploy_role")?.resources(at)).toEqual([installed]);
    const lines = whoCanChangeLines(
      {
        principals: [
          { arn: DEPLOY, kinds: ["functions"] },
          { arn: installed, kinds: ["functions"] },
        ],
        unread: [],
      },
      at,
    ).join("\n");
    expect(lines).toContain(installed + " (the deploy role");
    expect(lines).not.toContain(DEPLOY + " (the deploy role");
  });
  it("lists the administrator and the PowerUserAccess user, names the deploy role, and leaves out the reader", async () => {
    const calls: string[] = [];
    const r = await whoCanChangeWarden(simulator(calls), [READER, POWER, ADMIN, DEPLOY, BROKEN], AT);
    expect(r.principals.map((p) => p.arn)).toEqual([ADMIN, DEPLOY, POWER].sort());
    expect(r.principals.find((p) => p.arn === ADMIN)?.kinds).toEqual([
      "administrator",
      "stacks",
      "stacksets",
      "functions",
      "deploy_role",
      "roles",
      "buckets",
    ]);
    // PowerUserAccess allows updating the stacks, driving the StackSets and assuming their administration role, and the
    // functions, and no IAM write.
    expect(r.principals.find((p) => p.arn === POWER)?.kinds).toEqual(["stacks", "stacksets", "functions", "buckets"]);
    expect(r.principals.find((p) => p.arn === DEPLOY)?.kinds).toEqual(["functions", "roles", "buckets"]);
    // The deploy role is named as what it is, not as one more principal that slipped in.
    const deployLine = whoCanChangeLines(r, AT).find((l) => l.includes(DEPLOY));
    expect(deployLine).toContain(`${DEPLOY} (the deploy role: CloudFormation's own`);
    // A principal IAM would not simulate is named, never left out.
    expect(r.unread).toEqual([BROKEN]);
    // Only IAM's read-only simulation is ever called.
    expect(new Set(calls)).toEqual(new Set(["iam:SimulatePrincipalPolicy"]));
    // Four principals answered every ask; the unread one stopped at its first.
    expect(calls.length).toBe(4 * CHANGE_ASKS.length + 1);
  });

  it("asks on Warden's own names only", () => {
    const resources = CHANGE_ASKS.flatMap((a) => a.resources(AT));
    expect(resources).toEqual([
      "*",
      "arn:aws:cloudformation:eu-west-1:111122223333:stack/wardensec-*/*",
      "arn:aws:cloudformation:eu-west-1:111122223333:stackset/*",
      "arn:aws:iam::111122223333:role/AWSCloudFormationStackSetAdministrationRole",
      "arn:aws:lambda:eu-west-1:111122223333:function:wardensec-*",
      "arn:aws:iam::111122223333:role/Wardensec-Deploy",
      "arn:aws:iam::111122223333:role/Wardensec-*",
      "arn:aws:iam::111122223333:role/wardensec-pod-scanner",
      "arn:aws:iam::111122223333:role/wardensec-pod-console",
      "arn:aws:iam::111122223333:policy/wardensec-pod-boundary-scanner",
      "arn:aws:iam::111122223333:policy/wardensec-pod-boundary-console",
      "arn:aws:s3:::wardensec-*",
    ]);
  });

  it.each([
    ["wardensec-pod-scanner", "iam:PutRolePolicy", "arn:aws:iam::111122223333:role/wardensec-pod-scanner"],
    ["wardensec-pod-console", "iam:UpdateAssumeRolePolicy", "arn:aws:iam::111122223333:role/wardensec-pod-console"],
    [
      "wardensec-pod-boundary-scanner",
      "iam:CreatePolicyVersion",
      "arn:aws:iam::111122223333:policy/wardensec-pod-boundary-scanner",
    ],
    [
      "wardensec-pod-boundary-console",
      "iam:SetDefaultPolicyVersion",
      "arn:aws:iam::111122223333:policy/wardensec-pod-boundary-console",
    ],
  ])("lists a principal that can only change %s under roles", async (_name, action, resource) => {
    const EDITOR = arn("role", "pod-editor");
    POLICIES[EDITOR] = (a, r) => a === action && r === resource;
    try {
      const r = await whoCanChangeWarden(simulator(), [EDITOR], AT);
      expect(r.principals).toEqual([{ arn: EDITOR, kinds: ["roles"] }]);
    } finally {
      Reflect.deleteProperty(POLICIES, EDITOR);
    }
  });

  it("asks, as stacksets, the eight StackSet calls and the calls that change, pass or assume the administration role", async () => {
    const asked = CHANGE_ASKS.filter((a) => a.kind === "stacksets").map((a) => [[...a.actions], a.resources(AT)]);
    expect(asked).toEqual([
      [
        [
          "cloudformation:CreateStackSet",
          "cloudformation:UpdateStackSet",
          "cloudformation:DeleteStackSet",
          "cloudformation:CreateStackInstances",
          "cloudformation:UpdateStackInstances",
          "cloudformation:DeleteStackInstances",
          "cloudformation:ImportStacksToStackSet",
          "cloudformation:StopStackSetOperation",
        ],
        ["arn:aws:cloudformation:eu-west-1:111122223333:stackset/*"],
      ],
      [
        [
          "iam:PassRole",
          "iam:UpdateAssumeRolePolicy",
          "iam:PutRolePolicy",
          "iam:DeleteRolePolicy",
          "iam:AttachRolePolicy",
          "iam:DetachRolePolicy",
          "iam:PutRolePermissionsBoundary",
          "iam:DeleteRolePermissionsBoundary",
          "sts:AssumeRole",
        ],
        ["arn:aws:iam::111122223333:role/AWSCloudFormationStackSetAdministrationRole"],
      ],
    ]);
    // A principal allowed only to assume the role is listed under stacksets, once.
    const ASSUMER = arn("role", "stackset-operator");
    POLICIES[ASSUMER] = (a, r) =>
      a === "sts:AssumeRole" && r.endsWith("role/AWSCloudFormationStackSetAdministrationRole");
    const r = await whoCanChangeWarden(simulator(), [ASSUMER], AT);
    expect(r.principals).toEqual([{ arn: ASSUMER, kinds: ["stacksets"] }]);
    expect(whoCanChangeLines(r)[0]).toContain(
      "principals allowed to drive Warden's StackSets, or to change, pass or assume its StackSets administration role",
    );
    Reflect.deleteProperty(POLICIES, ASSUMER);
  });

  it("says it in the design's sentence, groups each principal once under its strongest power, and the root user always", async () => {
    const r = await whoCanChangeWarden(simulator(), [POWER, ADMIN, BROKEN], AT);
    expect(changeGroups(r).map((g) => [g.kind, g.arns])).toEqual([
      ["administrator", [ADMIN]],
      ["stacks", [POWER]],
    ]);
    const lines = whoCanChangeLines(r, AT);
    expect(lines[0]).toBe(
      "In this account these principals can still change Warden directly: the account's root user; administrators; principals allowed to update stacks named wardensec-*.",
    );
    expect(lines).toContain(`Not read, so each may also: ${BROKEN}`);
    expect(lines.at(-1)).toBe("Each such change is caught by self-drift and paged.");
  });

  it("says the deploy window and what is left of a stack operator's power, before the closing line", async () => {
    const r = await whoCanChangeWarden(simulator(), [POWER, ADMIN, DEPLOY], AT);
    const lines = whoCanChangeLines(r, AT);
    expect(lines.at(-2)).toBe(WHO_CAN_CHANGE_WORDS.window);
    const w = WHO_CAN_CHANGE_WORDS.window;
    expect(w).toMatch(/^Wardensec-Deploy holds no grant at rest\./);
    expect(w).toContain("The applier opens a deploy window when it applies a signed change.");
    expect(w).toContain("The approved setup session opens one for bootstrap operations before founding.");
    expect(w).toContain("Retirement opens one to delete Warden's own stacks during signed removal.");
    expect(w).toMatch(/The standing installer role cannot open a window/);
    expect(w).toMatch(/closes when its operation completes, and at most 15 minutes after an apply/);
    expect(w).toMatch(/Sign the console closure with warden edge stop and its reopening with warden edge start/);
    expect(w).toMatch(/removes the console endpoint with warden edge remove/);
    expect(w).toMatch(/an IAM administrator can open a window by hand, and it pages/);
    expect(w).toMatch(/pages at the call \(wardensec-watch-stack-calls\)/);
    expect(w).toMatch(/UPDATE_ROLLBACK_FAILED until the applier continues the rollback/);
    expect(w).toMatch(
      /a refactor of a stack created in the last 15 minutes, which has no stack policy yet, is not refused; it pages/,
    );
    // The organization residual: the access the management account opens, and what any hub principal may do then.
    expect(w).toMatch(
      /While that access is open any principal of Warden's account may change wardensec-hub, wardensec-gate and wardensec-edge and delete wardensec-edge and wardensec-address through a window, each call paging/,
    );
    expect(w).toContain(
      `runs ${releaseCommand("org", undefined, ["--admin-door"], "<release>")}, which opens administrator access for two hours`,
    );
    expect(w).toMatch(/the install policy admits the applier for signed console switches/);
    // The deploy role, when listed, is named with the same fact.
    expect(lines.find((l) => l.includes(DEPLOY))).toContain("no grant outside a deploy window");
  });

  it("joins the deploy window's parts into the words a stack operator's power is listed with", () => {
    const P = DEPLOY_WINDOW_PARTS;
    expect(DEPLOY_WINDOW_WORDS).toBe([P.lead, P.opens, P.closes, P.stop, P.left].join(" "));
  });

  it("says the same on the deploy role's footprint row", () => {
    const deploy = identityRowFor("Wardensec-Deploy");
    expect(deploy?.who).toContain("The applier applies signed changes after founding.");
    expect(deploy?.who).toContain("The approved setup session applies the initial stacks before founding.");
    expect(deploy?.who).toContain("Retirement uses the role for signed deletions of Warden stacks.");
    // The row says the fact in short; the full words stand once, under Who can change Warden.
    expect(deploy?.who).toContain(DEPLOY_WINDOW_PARTS.lead);

    expect(deploy?.who).not.toContain(DEPLOY_WINDOW_PARTS.left);
    expect((deploy?.who ?? "").split(/\s+/).length).toBeLessThan(60);
  });

  it("treats a principal that is not an IAM ARN as not read, and takes a stored read only in its closed shape", async () => {
    const r = await whoCanChangeWarden(simulator(), ["<script>", ADMIN], AT);
    expect(r.unread).toEqual(["<script>"]);
    expect(parseWhoCanChange(JSON.parse(JSON.stringify(r)))).toEqual(r);
    expect(parseWhoCanChange({ principals: [{ arn: ADMIN, kinds: ["owner"] }], unread: [] })).toBeNull();
    expect(parseWhoCanChange({ principals: [{ arn: "x", kinds: ["stacks"] }], unread: [] })).toBeNull();
    expect(parseWhoCanChange({ principals: [], unread: [], extra: 1 })).toBeNull();
    expect(parseWhoCanChange(null)).toBeNull();
  });
});

describe("one question to IAM's simulator", () => {
  it("is allowed when any action on any resource is, and asks exactly what it was given", async () => {
    const calls: string[] = [];
    expect(await simulateAllowed(simulator(calls), POWER, ["lambda:UpdateFunctionCode"], ["*"])).toBe(true);
    expect(await simulateAllowed(simulator(calls), READER, ["iam:PutRolePolicy"], ["*"])).toBe(false);
    await expect(simulateAllowed(simulator(calls), BROKEN, ["s3:GetObject"], ["*"])).rejects.toThrow("Throttling");
    expect(calls).toEqual(Array(3).fill("iam:SimulatePrincipalPolicy"));
  });

  // The simulator answers a result per action and resource, a hundred to a page, with IsTruncated and a Marker. An
  // action allowed only on the second page is allowed all the same.
  it("reads every page of the simulation: an action allowed past the first page counts", async () => {
    const asked: unknown[] = [];
    const paged: SimulateAws = {
      call<T>(_service: string, _action: string, input: Readonly<Record<string, unknown>>, output: z.ZodType<T>) {
        asked.push(input.Marker);
        const first = input.Marker === undefined;
        return Promise.resolve(
          output.parse(
            first
              ? {
                  EvaluationResults: [{ EvalActionName: "a", EvalDecision: "implicitDeny" }],
                  IsTruncated: true,
                  Marker: "m2",
                }
              : { EvaluationResults: [{ EvalActionName: "b", EvalDecision: "allowed" }], IsTruncated: false },
          ),
        );
      },
    };
    expect(await simulateAllowed(paged, POWER, ["a", "b"], ["*"])).toBe(true);
    expect(asked).toEqual([undefined, "m2"]);
    // A truncated page that names no marker is not read as the whole answer.
    const lost: SimulateAws = {
      call: (_s, _a, _i, output) => Promise.resolve(output.parse({ EvaluationResults: [], IsTruncated: true })),
    };
    await expect(simulateAllowed(lost, POWER, ["a"], ["*"])).rejects.toThrow(RangeError);
  });

  it("takes only an IAM or STS principal ARN", () => {
    expect(IAM_PRINCIPAL_ARN.test(ADMIN)).toBe(true);
    expect(IAM_PRINCIPAL_ARN.test("arn:aws:s3:::bucket")).toBe(false);
  });
});

it.each(["ecs", "eks"] as const)("explains who can recover %s stacks and what the window attaches", (hosting) => {
  const release = stackExecutionFor("wardensec-release.yaml", hosting);
  expect(release.role).toBe("Wardensec-Deploy");
  expect(release.recovery).toContain("approved deploy window");
  expect(stackExecutionFor("wardensec-base.yaml", hosting).role).toContain("administrator");
  const output = stackExecutionMarkdown(hosting);
  expect(output).toContain("At rest, Wardensec-Deploy has no grants.");
  const policies = STACK_EXECUTION.windowPolicies[hosting];
  const defend = policies.filter((name) => name.includes("-Defend-"));
  expect(policies.filter((name) => !name.includes("-Defend-"))).toHaveLength(7);
  expect(defend).toHaveLength(hosting === "ecs" ? 1 : 2);
  expect(output).toContain(`When Defend is enabled, the window also attaches ${defend.join(", ")}.`);
  for (const policy of policies) expect(output).toContain(policy);
  const excluded = hosting === "ecs" ? "wardensec-cluster" : "wardensec-ecs";
  expect(output).not.toContain(`| \`${excluded}\` |`);
});

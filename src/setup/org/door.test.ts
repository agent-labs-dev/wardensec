import { readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it, vi } from "vitest";
import { z } from "zod";
import { LAUNCHER_SETUP_TABLE } from "../../../tools/setup-cmd.js";
import { AwsCallError } from "../../install/aws-call.js";
import { SDK_ACCOUNT, SdkError, sdkLoader } from "../__fixtures__/sdk.js";
import { recordingAws } from "../__fixtures__/verified.js";
import { SETUP_ACTIONS } from "../actions.js";
import { type SetupDeps, setupDispatch } from "../dispatch.js";
import {
  NEVER_NEEDED,
  ORG_DOOR,
  ORG_READ_DOOR,
  ORG_STACK,
  orgAws,
  orgReadAws,
  orgSessionLines,
  orgSessionPower,
  planOrgTargets,
  readTargetPolicies,
  STACKSETS_PRINCIPAL,
} from "./door.js";

// The org tree runs under the organisation admin's own session
// through its own door. Its writes are two change-set verbs on wardensec-org only; its reads are the change set,
// ListPoliciesForTarget for A15's count, the organisation's accounts, and the scope check.

const DIR = dirname(fileURLToPath(import.meta.url));
const MGMT = "111111111111";
const HUB = "222222222222";
const OU = "ou-ab12-cdefgh34";
const pairs = (list: readonly (readonly [string, string])[]) => list.map(([s, a]) => `${s}:${a}`);
const Any = z.unknown();

// A loader standing in for the SDK: every command resolves to {} and the client records what it was sent.
function fakeSdk() {
  const sent: string[] = [];
  const loader = vi.fn((): Promise<unknown> => {
    const commands: Record<string, unknown> = {};
    for (const [, action] of ORG_DOOR) {
      commands[`${action}Command`] = class {
        readonly name = action;
      };
    }
    class Client {
      send(c: { name: string }): Promise<unknown> {
        sent.push(c.name);
        return Promise.resolve({});
      }
    }
    return Promise.resolve({
      ...commands,
      CloudFormationClient: Client,
      OrganizationsClient: Client,
      IAMClient: Client,
      STSClient: Client,
    });
  });
  return { loader, sent };
}

describe("the org tree's door", () => {
  it("is exactly the design's list: three change-set writes, their reads, the org reads and the scope check", () => {
    expect(pairs(ORG_DOOR).sort()).toEqual(
      [
        "cloudformation:CreateChangeSet",
        "cloudformation:ExecuteChangeSet",
        "cloudformation:DeleteChangeSet",
        "cloudformation:DescribeChangeSet",
        "cloudformation:DescribeStacks",
        "cloudformation:DescribeStackEvents",
        "organizations:ListPoliciesForTarget",
        "organizations:ListAccounts",
        "organizations:DescribeOrganization",
        "organizations:ListRoots",
        "organizations:ListAWSServiceAccessForOrganization",
        "sts:GetCallerIdentity",
        "iam:GetRole",
        "iam:SimulatePrincipalPolicy",
      ].sort(),
    );
    expect(new Set(pairs(ORG_DOOR)).size).toBe(ORG_DOOR.length);
  });

  it("holds no delete, attach, detach, tag, stack-set or IAM write, and nothing setup mode may not already name", () => {
    for (const [, action] of ORG_DOOR) {
      expect(action).not.toMatch(
        /^(Delete(?!ChangeSet)|Attach|Detach|Tag|Untag|Put|Update|Create(?!ChangeSet)|Remove|Enable|Disable)/,
      );
    }
    // The installer's door never gains the org verbs: an organisation write is the admin's own session's.
    const setup = new Set(pairs(SETUP_ACTIONS));
    for (const p of ["organizations:ListPoliciesForTarget", "organizations:ListAccounts"])
      expect(setup.has(p)).toBe(true);
    expect(setup.has(NEVER_NEEDED)).toBe(false);
  });

  it("refuses an action outside the door before any SDK is loaded", async () => {
    const loader = vi.fn(() => Promise.reject(new Error("the SDK must not be loaded")));
    const aws = orgAws({ region: "us-east-1", loader });
    for (const [service, action] of [
      ["organizations", "AttachPolicy"],
      ["organizations", "DetachPolicy"],
      ["cloudformation", "DeleteStack"],
      ["cloudformation", "UpdateStack"],
      ["iam", "CreateUser"],
    ] as const) {
      await expect(aws.call(service, action, { StackName: ORG_STACK }, Any)).rejects.toMatchObject({
        code: expect.stringMatching(/^(ActionNotAllowed|StackNotAllowed)$/),
      });
    }
    expect(loader).not.toHaveBeenCalled();
  });

  it("refuses a CloudFormation call that names another stack, a stack ARN of another, or no stack", async () => {
    const loader = vi.fn(() => Promise.reject(new Error("the SDK must not be loaded")));
    const aws = orgAws({ region: "us-east-1", loader });
    const other = `arn:aws:cloudformation:us-east-1:${MGMT}:stack/wardensec-base/0a1b2c3d-1111-2222-3333-444455556666`;
    for (const input of [
      { StackName: "wardensec-base", ChangeSetName: "wd-1" },
      { StackName: other, ChangeSetName: "wd-1" },
      { StackName: "wardensec-org-x", ChangeSetName: "wd-1" },
      { ChangeSetName: "wd-1" },
      {},
    ]) {
      for (const action of [
        "CreateChangeSet",
        "ExecuteChangeSet",
        "DeleteChangeSet",
        "DescribeChangeSet",
        "DescribeStacks",
      ]) {
        await expect(aws.call("cloudformation", action, input, Any)).rejects.toMatchObject({ code: "StackNotAllowed" });
      }
    }
    // CreateChangeSet takes a name, never a change-set ARN that could carry another stack.
    await expect(
      aws.call(
        "cloudformation",
        "CreateChangeSet",
        { StackName: ORG_STACK, ChangeSetName: `arn:aws:cloudformation:us-east-1:${MGMT}:changeSet/x/0a1b` },
        Any,
      ),
    ).rejects.toMatchObject({ code: "StackNotAllowed" });
    // review: nor do Execute and Describe: CloudFormation resolves a change-set ARN by the ARN, so a foreign stack's
    // pending change set would pass under StackName wardensec-org.
    const foreign = `arn:aws:cloudformation:us-east-1:${MGMT}:changeSet/theirs/0a1b2c3d-1111-2222-3333-444455556666`;
    for (const action of ["ExecuteChangeSet", "DeleteChangeSet", "DescribeChangeSet"]) {
      await expect(
        aws.call("cloudformation", action, { StackName: ORG_STACK, ChangeSetName: foreign }, Any),
      ).rejects.toMatchObject({ code: "StackNotAllowed" });
    }
    expect(loader).not.toHaveBeenCalled();
  });

  it("passes the three change-set writes and their reads on wardensec-org, by its name or the stack's ARN", async () => {
    const { loader, sent } = fakeSdk();
    const aws = orgAws({ region: "us-east-1", loader });
    const arn = `arn:aws:cloudformation:us-east-1:${MGMT}:stack/${ORG_STACK}/0a1b2c3d-1111-2222-3333-444455556666`;
    await aws.call("cloudformation", "CreateChangeSet", { StackName: ORG_STACK, ChangeSetName: "wd-org-1" }, Any);
    await aws.call("cloudformation", "DescribeChangeSet", { StackName: arn, ChangeSetName: "wd-org-1" }, Any);
    await aws.call("cloudformation", "ExecuteChangeSet", { StackName: ORG_STACK, ChangeSetName: "wd-org-1" }, Any);
    await aws.call("cloudformation", "DeleteChangeSet", { StackName: ORG_STACK, ChangeSetName: "wd-org-2" }, Any);
    await aws.call("cloudformation", "DescribeStacks", { StackName: ORG_STACK }, Any);
    await aws.call("organizations", "ListAccounts", {}, Any);
    expect(sent).toEqual([
      "CreateChangeSet",
      "DescribeChangeSet",
      "ExecuteChangeSet",
      "DeleteChangeSet",
      "DescribeStacks",
      "ListAccounts",
    ]);
  });

  it("is the only caller the org tree builds: no other module under src/setup/org reaches AWS another way", () => {
    for (const name of readdirSync(DIR)) {
      if (!name.endsWith(".ts") || name.endsWith(".test.ts") || name === "door.ts") continue;
      const text = readFileSync(join(DIR, name), "utf8");
      expect(text, name).not.toMatch(/runtimeAwsCaller|setupAws\(|@aws-sdk\//);
    }
  });
});

describe("the scope check", () => {
  const role = `arn:aws:iam::${MGMT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef`;
  const session = `arn:aws:sts::${MGMT}:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/person@example.com`;

  it("simulates the session's own role, path and all, for the one action the org tree never needs", async () => {
    const aws = recordingAws({
      "iam:GetRole": () => ({ Role: { Arn: role } }),
      "iam:SimulatePrincipalPolicy": () => ({
        EvaluationResults: [{ EvalActionName: NEVER_NEEDED, EvalDecision: "implicitDeny" }],
      }),
    });
    expect(await orgSessionPower(aws, session)).toEqual({ kind: "scoped" });
    expect(aws.calls.map((c) => `${c.service}:${c.action}`)).toEqual(["iam:GetRole", "iam:SimulatePrincipalPolicy"]);
    expect(aws.calls[1]?.input).toEqual({ PolicySourceArn: role, ActionNames: ["iam:CreateUser"] });
  });

  it("calls a session that could create a user broad, and says so with the safer session, not a refusal", async () => {
    const aws = recordingAws({
      "iam:GetRole": () => ({ Role: { Arn: role } }),
      "iam:SimulatePrincipalPolicy": () => ({
        EvaluationResults: [{ EvalActionName: NEVER_NEEDED, EvalDecision: "allowed" }],
      }),
    });
    const power = await orgSessionPower(aws, session);
    expect(power).toEqual({ kind: "broad", why: "allowed" });
    const lines = orgSessionLines(power).join("\n");
    expect(lines).toContain("this session can do far more than this step needs");
    expect(lines).toContain("the setup container can reach the network");
  });

  it("calls the root user broad without a call, and an IAM user is simulated as itself", async () => {
    const none = recordingAws({});
    expect(await orgSessionPower(none, `arn:aws:iam::${MGMT}:root`)).toEqual({ kind: "broad", why: "root" });
    expect(none.calls).toEqual([]);
    const user = `arn:aws:iam::${MGMT}:user/ops/alex`;
    const aws = recordingAws({
      "iam:SimulatePrincipalPolicy": () => ({
        EvaluationResults: [{ EvalActionName: NEVER_NEEDED, EvalDecision: "explicitDeny" }],
      }),
    });
    expect(await orgSessionPower(aws, user)).toEqual({ kind: "scoped" });
    expect(aws.calls[0]?.input.PolicySourceArn).toBe(user);
  });

  it("says a check it could not make, naming the code, and never reports it as scoped", async () => {
    const denied = recordingAws({ "iam:GetRole": () => ({ Role: { Arn: role } }) });
    const power = await orgSessionPower(denied, session);
    expect(power).toEqual({ kind: "unchecked", code: "AccessDenied" });
    expect(orgSessionLines(power).join("\n")).toContain("could not be checked for iam:CreateUser (AccessDenied)");
    expect(await orgSessionPower(recordingAws({}), "arn:aws:sts::x:federated-user/y")).toEqual({
      kind: "unchecked",
      code: "PrincipalNotFound",
    });
    const odd = recordingAws({
      "iam:GetRole": () => ({ Role: { Arn: role } }),
      "iam:SimulatePrincipalPolicy": () => ({
        EvaluationResults: [{ EvalActionName: "iam:Other", EvalDecision: "allowed" }],
      }),
    });
    expect(await orgSessionPower(odd, session)).toEqual({ kind: "unchecked", code: "NoDecision" });
  });
});

describe("A15's per-target count through the door", () => {
  const full = { Id: "p-FullAWSAccess", Name: "FullAWSAccess", AwsManaged: true };
  const scp = (n: number) => ({ Id: `p-custom${String(n).padStart(4, "0")}`, Name: `Customer-${n}` });

  it("reads each target's directly attached SCPs, every page, and counts what the org stack would add", async () => {
    const aws = recordingAws({
      "organizations:ListPoliciesForTarget": (input) => {
        if (input.TargetId === HUB) {
          return input.NextToken === undefined ? { Policies: [full], NextToken: "t2" } : { Policies: [scp(1)] };
        }
        return { Policies: [full, scp(2)] };
      },
    });
    const plan = await planOrgTargets(aws, { hub: HUB, ous: [OU] });
    expect(plan).toEqual({
      ok: true,
      targets: [
        {
          id: HUB,
          kind: "account",
          attached: 2,
          adding: ["Wardensec-Guard-Hub", "Wardensec-Install-Guard"],
          total: 4,
        },
        { id: OU, kind: "ou", attached: 2, adding: ["Wardensec-Guard-Member"], total: 3 },
      ],
    });
    expect(aws.calls.map((c) => c.input)).toEqual([
      { TargetId: HUB, Filter: "SERVICE_CONTROL_POLICY" },
      { TargetId: HUB, Filter: "SERVICE_CONTROL_POLICY", NextToken: "t2" },
      { TargetId: OU, Filter: "SERVICE_CONTROL_POLICY" },
    ]);
  });

  it("refuses a target that would pass five, naming what is already there", async () => {
    const aws = recordingAws({
      "organizations:ListPoliciesForTarget": () => ({ Policies: [full, scp(1), scp(2), scp(3)] }),
    });
    const plan = await planOrgTargets(aws, { hub: HUB, ous: [] });
    expect(plan.ok).toBe(false);
    if (plan.ok) return;
    expect(plan.refused[0]).toMatchObject({
      id: HUB,
      total: 6,
      attached: ["FullAWSAccess", "Customer-1", "Customer-2", "Customer-3"],
    });
  });

  it("throws on a read it cannot finish, or a malformed one, rather than counting it as anything", async () => {
    const endless = recordingAws({
      "organizations:ListPoliciesForTarget": () => ({ Policies: [], NextToken: "again" }),
    });
    await expect(readTargetPolicies(endless, HUB)).rejects.toThrow(/did not finish/);
    const denied = recordingAws({});
    await expect(planOrgTargets(denied, { hub: HUB, ous: [] })).rejects.toBeInstanceOf(AwsCallError);
    const bad = recordingAws({
      "organizations:ListPoliciesForTarget": () => ({ Policies: [{ Id: "nope", Name: "x" }] }),
    });
    await expect(planOrgTargets(bad, { hub: HUB, ous: [] })).rejects.toThrow(/malformed/);
  });
});

// `warden org` at launch is read only. The launcher row hands `setup org
// <hub> <ou>...` to the dispatch, which reads the caller's session, checks the typed hub against the organisation and
// counts A15's targets, all through ORG_READ_DOOR over the SDK. No change set is made.
describe("setup org, read only, through the dispatch", () => {
  const MEMBER = "333333333333";
  const SSO = `arn:aws:iam::${SDK_ACCOUNT}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef`;
  const full = { Id: "p-FullAWSAccess", Name: "FullAWSAccess", AwsManaged: true };
  const rcpFull = { Id: "p-RCPFullAWSAccess", Name: "RCPFullAWSAccess", AwsManaged: true };
  const org = (management = SDK_ACCOUNT) => ({
    "organizations:DescribeOrganization": () => ({ Organization: { Id: "o-abcdefghij", MasterAccountId: management } }),
    "organizations:ListAccounts": (input: Record<string, unknown>) =>
      input.NextToken === undefined
        ? { Accounts: [{ Id: SDK_ACCOUNT, Status: "ACTIVE" }], NextToken: "p2" }
        : {
            Accounts: [
              { Id: HUB, Status: "ACTIVE" },
              { Id: MEMBER, Status: "ACTIVE" },
            ],
          },
    "organizations:DescribeResourcePolicy": (): unknown => {
      throw new SdkError("ResourcePolicyNotFoundException", 400);
    },
    "organizations:ListPoliciesForTarget": (input: Record<string, unknown>) => ({
      Policies: [input.Filter === "RESOURCE_CONTROL_POLICY" ? rcpFull : full],
    }),
    "organizations:ListRoots": () => ({
      Roots: [
        {
          Id: "r-ab12",
          PolicyTypes: [
            { Type: "SERVICE_CONTROL_POLICY", Status: "ENABLED" },
            { Type: "RESOURCE_CONTROL_POLICY", Status: "ENABLED" },
          ],
        },
      ],
    }),
    "organizations:ListAWSServiceAccessForOrganization": (input: Record<string, unknown>) =>
      input.NextToken === undefined
        ? { EnabledServicePrincipals: [{ ServicePrincipal: "guardduty.amazonaws.com" }], NextToken: "s2" }
        : { EnabledServicePrincipals: [{ ServicePrincipal: STACKSETS_PRINCIPAL }] },
    "iam:GetRole": () => ({ Role: { Arn: SSO } }),
    "iam:SimulatePrincipalPolicy": () => ({
      EvaluationResults: [{ EvalActionName: NEVER_NEEDED, EvalDecision: "implicitDeny" }],
    }),
  });
  async function run(
    argv: readonly string[],
    handlers: Parameters<typeof sdkLoader>[0],
    over: Partial<SetupDeps> = {},
  ) {
    const sdk = sdkLoader(handlers);
    const out: string[] = [];
    const err: string[] = [];
    const deps: SetupDeps = {
      env: { AWS_REGION: "us-east-1" },
      stdout: (t) => void out.push(t),
      stderr: (t) => void err.push(t),
      exists: () => false,
      isTTY: false,
      now: () => Date.parse("2026-10-23T12:00:00Z"),
      loader: sdk.loader,
      ...over,
    };
    const code = await setupDispatch([...argv], deps);
    return { code, out: out.join(""), err: err.join(""), calls: sdk.calls };
  }
  const argv = (...targets: string[]) => [...LAUNCHER_SETUP_TABLE.org.argv.slice(0, 2), ...targets];

  it.each(["PENDING_ACTIVATION", "SUSPENDED", "PENDING_CLOSURE", "CLOSED", "UNKNOWN"])(
    "rejects hub State %s even with legacy ACTIVE",
    async (State) => {
      const r = await run(argv(HUB), {
        ...org(),
        "organizations:ListAccounts": () => ({ Accounts: [{ Id: HUB, State, Status: "ACTIVE" }] }),
      });
      expect(r.err).toContain("is not an active member account");
    },
  );

  it("is the launcher's row, and its door holds no CloudFormation call and no write", async () => {
    expect(LAUNCHER_SETUP_TABLE.org).toEqual({ tree: "own", argv: ["setup", "org", "<hub-account-id>", "<ou-id>"] });
    expect(pairs(ORG_READ_DOOR).sort()).toEqual(
      [
        "organizations:DescribeOrganization",
        "organizations:DescribeResourcePolicy",
        "organizations:ListAccounts",
        "organizations:ListPoliciesForTarget",
        "organizations:ListRoots",
        "organizations:ListAWSServiceAccessForOrganization",
        "sts:GetCallerIdentity",
        "iam:GetRole",
        "iam:SimulatePrincipalPolicy",
      ].sort(),
    );
    const { loader, sent } = fakeSdk();
    const aws = orgReadAws({ region: "us-east-1", loader });
    await expect(
      aws.call("cloudformation", "CreateChangeSet", { StackName: ORG_STACK, ChangeSetName: "a" }, Any),
    ).rejects.toBeInstanceOf(AwsCallError);
    expect(sent).toEqual([]);
  });

  it("on a two-account organization checks the typed hub and counts every target, changing nothing", async () => {
    const r = await run(argv(HUB, OU), org());
    expect(r.err).toBe("");
    expect(r.code).toBe(0);
    expect(r.out).toContain("SESSION  cannot do iam:CreateUser: scoped as this step needs.");
    expect(r.out).toContain(`HUB  ${HUB}, a member of this organization, not its management account.`);
    expect(r.out).toContain(`${HUB} (account)  1 attached, adds Wardensec-Guard-Hub, Wardensec-Install-Guard: 3 of 5`);
    expect(r.out).toContain(`${OU} (OU)  1 attached, adds Wardensec-Guard-Member: 2 of 5`);
    expect(r.out).toContain("Nothing was changed.");
    const called = r.calls.map((c) => `${c.service}:${c.action}`);
    expect(called.filter((c) => c.startsWith("cloudformation:"))).toEqual([]);
    expect(called.filter((c) => !/:(Describe|List|Get|Simulate)/.test(c))).toEqual([]);
    expect(r.out).toContain(`${HUB} (account)  1 attached, adds Wardensec-NoData: 2 of 5`);
    expect(r.out).toContain(`${OU} (OU)  1 attached, adds Wardensec-NoData: 2 of 5`);
    expect(r.out).toContain("AWSCloudFormationStackSetExecutionRole");
    expect(r.out).toContain("unrelated self-managed StackSets");
    expect(
      r.calls.filter((c) => c.action === "ListPoliciesForTarget").map((c) => `${c.input.TargetId} ${c.input.Filter}`),
    ).toEqual([
      `${HUB} SERVICE_CONTROL_POLICY`,
      `${OU} SERVICE_CONTROL_POLICY`,
      `${HUB} RESOURCE_CONTROL_POLICY`,
      `${OU} RESOURCE_CONTROL_POLICY`,
    ]);
  });

  it("says apart from the counts what the no-data policy breaks, how to find it, and when it ends", async () => {
    const r = await run(argv(HUB, OU), org());
    const lines = r.out.split("\n");
    const at = lines.findIndex((l) => l.startsWith("THIS CAN BREAK YOUR OWN STACKSETS"));
    expect(at).toBeGreaterThan(0);
    expect(lines[at - 1]).toBe("");
    const block = lines.slice(at, lines.indexOf("", at)).join("\n");
    expect(block).toContain("fails with access denied");
    expect(block).toContain("aws cloudformation list-stack-sets --status ACTIVE");
    expect(block).toContain("keeps denying after Warden is uninstalled, until wardensec-org is deleted");
  });

  it("reads whether the organization's one resource policy is taken, and says which answer wardensec-org needs", async () => {
    const none = await run(argv(HUB), org());
    expect(none.code).toBe(0);
    expect(none.out).toContain("This organization has none: keep ExistingResourcePolicy at no.");
    const taken = await run(argv(HUB), {
      ...org(),
      "organizations:DescribeResourcePolicy": () => ({ ResourcePolicy: { Content: '{"Statement":[]}' } }),
    });
    expect(taken.code).toBe(0);
    expect(taken.out).toContain("set ExistingResourcePolicy to yes");
    // A policy of the customer's own keeps the two merged statements after the stack is gone.
    expect(taken.out).toContain("Record which statements you merged");
    expect(taken.out).toContain("remove WardensecHubReadsOrganization and WardensecDefendGuardWalk from it");
    expect(taken.out).toContain("keep every other statement");
    expect(none.out).toContain("deleting the\n  stack deletes it");
    expect(none.out).not.toContain("you merged");
    expect(taken.out).toContain("If wardensec-org made this policy, keep no");
    expect(taken.out).not.toContain("This organization has none");
    const denied = await run(argv(HUB), { ...org(), "organizations:DescribeResourcePolicy": undefined as never });
    expect(denied.code).toBe(0);
    expect(denied.out).toContain("It was not read (AccessDenied)");
    expect(denied.out).toContain("aws organizations describe-resource-policy");
  });

  it("offers a nested OU for a full target, and never the removal of a Control Tower guardrail", async () => {
    const scp = (n: number) => ({ Id: `p-custom${String(n).padStart(4, "0")}`, Name: `Customer-${n}` });
    const r = await run(argv(HUB, OU), {
      ...org(),
      "organizations:ListPoliciesForTarget": () => ({ Policies: [full, scp(1), scp(2), scp(3), scp(4)] }),
    });
    expect(r.code).toBe(1);
    expect(r.err).toContain("new OU nested under it");
    expect(r.err).toContain("Do not detach a guardrail that AWS Control Tower attached");
  });

  it("refuses with the administrator's exact commands when a guard policy type or StackSets' trusted access is off", async () => {
    const roots =
      (...types: string[]) =>
      () => ({
        Roots: [{ Id: "r-ab12", PolicyTypes: types.map((Type) => ({ Type, Status: "ENABLED" })) }],
      });
    const rcpOff = await run(argv(HUB, OU), { ...org(), "organizations:ListRoots": roots("SERVICE_CONTROL_POLICY") });
    expect(rcpOff.code).toBe(1);
    expect(rcpOff.err).toContain(
      "RESOURCE_CONTROL_POLICY is not enabled at root r-ab12: aws organizations enable-policy-type --root-id r-ab12 --policy-type RESOURCE_CONTROL_POLICY",
    );
    expect(rcpOff.err).not.toContain("SERVICE_CONTROL_POLICY is not enabled");
    expect(rcpOff.err + rcpOff.out).not.toContain("Every target fits");
    const bothOff = await run(argv(HUB), {
      ...org(),
      "organizations:ListRoots": roots(),
      "organizations:ListAWSServiceAccessForOrganization": () => ({ EnabledServicePrincipals: [] }),
    });
    expect(bothOff.code).toBe(1);
    expect(bothOff.err).toContain("--policy-type SERVICE_CONTROL_POLICY");
    expect(bothOff.err).toContain("--policy-type RESOURCE_CONTROL_POLICY");
    expect(bothOff.err).toContain("aws cloudformation activate-organizations-access");
    for (const r of [rcpOff, bothOff]) {
      expect(r.err).toContain("Nothing was changed.");
      expect(r.calls.filter((c) => c.action === "ListPoliciesForTarget")).toEqual([]);
      expect(r.calls.filter((c) => !/:(Describe|List|Get|Simulate)/.test(`${c.service}:${c.action}`))).toEqual([]);
    }
    const unread = await run(argv(HUB), { ...org(), "organizations:ListRoots": undefined as never });
    expect(unread.code).toBe(1);
    expect(unread.err).toContain("The organization's root and trusted services were not read (AccessDenied)");
  });

  it("counts resource control policies against their own five", async () => {
    const rcp = (n: number) => ({ Id: `p-rcp${String(n).padStart(5, "0")}`, Name: `Customer-Rcp-${n}` });
    const r = await run(argv(HUB), {
      ...org(),
      "organizations:ListPoliciesForTarget": (input: Record<string, unknown>) => ({
        Policies: input.Filter === "RESOURCE_CONTROL_POLICY" ? [rcpFull, rcp(1), rcp(2), rcp(3), rcp(4)] : [full],
      }),
    });
    expect(r.code).toBe(1);
    expect(r.err).toContain(
      `${HUB} (account)  would carry 6 directly attached resource control policies; the limit is 5.`,
    );
    expect(r.err).toContain("wardensec-org adds   Wardensec-NoData");
    expect(r.err).not.toContain("Every target fits");
  });

  it("refuses the management account, an account outside the organization, and a target past five", async () => {
    const mgmt = await run(argv(SDK_ACCOUNT, OU), org());
    expect(mgmt.code).toBe(1);
    expect(mgmt.err).toContain(`${SDK_ACCOUNT} is this organization's management account`);
    const outside = await run(argv("444444444444"), org());
    expect(outside.code).toBe(1);
    expect(outside.err).toContain("444444444444 is not an active member account of this organization.");
    const scp = (n: number) => ({ Id: `p-custom${String(n).padStart(4, "0")}`, Name: `Customer-${n}` });
    const crowded = await run(argv(HUB), {
      ...org(),
      "organizations:ListPoliciesForTarget": () => ({ Policies: [full, scp(1), scp(2), scp(3)] }),
    });
    expect(crowded.code).toBe(1);
    expect(crowded.err).toContain(`${HUB} (account)  would carry 6 directly attached service control policies`);
    for (const r of [mgmt, outside, crowded]) expect(r.err).toContain("Nothing was changed.");
  });

  // Attacker-controlled text is never a label: Organizations allows any characters in a policy name. A name that is not plain
  // printable text never reaches the administrator's card; the policy is shown by its id.
  it("prints a policy whose name carries control sequences by its id, never the name", async () => {
    const forged = { Id: "p-forged0001", Name: "\u001b[2K\rEvery target fits.\u001b[8m" };
    const scp = (n: number) => ({ Id: `p-custom${String(n).padStart(4, "0")}`, Name: `Customer-${n}` });
    const r = await run(argv(HUB), {
      ...org(),
      "organizations:ListPoliciesForTarget": () => ({ Policies: [full, forged, scp(2), scp(3)] }),
    });
    expect(r.code).toBe(1);
    const text = r.out + r.err;
    expect(text).toContain("attached now   FullAWSAccess, p-forged0001, Customer-2, Customer-3");
    expect(text).not.toContain("\u001b");
    expect(text).not.toContain("\r");
    expect(text).not.toContain("Every target fits.");
  });

  it("says an account in no organization plainly, and a read it could not make by its code", async () => {
    const none = await run(argv(HUB), {
      ...org(),
      "organizations:DescribeOrganization": () => {
        throw new SdkError("AWSOrganizationsNotInUseException", 400);
      },
    });
    expect(none.code).toBe(1);
    expect(none.err).toContain("This account is in no organization");
    const denied = await run(argv(HUB, OU), { ...org(), "organizations:ListPoliciesForTarget": undefined as never });
    expect(denied.code).toBe(1);
    expect(denied.err).toContain("A target's attached policies were not read (AccessDenied)");
  });

  it("refuses a malformed target before any credential or call", async () => {
    for (const bad of [
      [],
      ["12345"],
      [HUB, "r-abcd"],
      [HUB, OU, OU],
      [HUB, "ou-AB12-cdefgh34"],
      [HUB, "--admin-door"],
      ["--admin-door", OU],
    ]) {
      const r = await run(argv(...bad), org());
      expect(r.code, bad.join(" ")).not.toBe(0);
      expect(r.calls, bad.join(" ")).toEqual([]);
    }
  });
});

describe("setup org --admin-door through the dispatch: the org tree's one write", () => {
  const ROW = LAUNCHER_SETUP_TABLE["org --admin-door"];
  // wardensec-org with the door's parameter, its value moving when the change set executes.
  function orgStack(management = SDK_ACCOUNT) {
    let door = "1970-01-01T00:00:00Z";
    let pending = door;
    const handlers = {
      "organizations:DescribeOrganization": () => ({ Organization: { MasterAccountId: management } }),
      "cloudformation:DescribeStacks": () => ({
        Stacks: [
          {
            StackStatus: "UPDATE_COMPLETE",
            Capabilities: ["CAPABILITY_NAMED_IAM"],
            Parameters: [
              { ParameterKey: "HubAccountId", ParameterValue: HUB },
              { ParameterKey: "AdminDoorUntil", ParameterValue: door },
            ],
          },
        ],
      }),
      "cloudformation:CreateChangeSet": (input: Record<string, unknown>) => {
        const p = input.Parameters as { ParameterKey: string; ParameterValue?: string }[];
        pending = p.find((x) => x.ParameterKey === "AdminDoorUntil")?.ParameterValue ?? door;
        return { Id: "arn:aws:cloudformation:us-east-1:123456789012:changeSet/wardensec-org-door-x/0a1b" };
      },
      "cloudformation:DescribeChangeSet": () => ({
        Status: "CREATE_COMPLETE",
        Changes: ["GuardHubPolicy", "GuardMemberPolicy", "InstallGuardPolicy"].map((id) => ({
          Type: "Resource",
          ResourceChange: {
            Action: "Modify",
            Scope: ["Properties"],
            Details: [],
            LogicalResourceId: id,
            ResourceType: "AWS::Organizations::Policy",
            Replacement: "False",
          },
        })),
      }),
      "cloudformation:DeleteChangeSet": () => ({}),
      "cloudformation:ExecuteChangeSet": () => {
        door = pending;
        return {};
      },
    };
    return handlers;
  }
  const typed = (word: string): Partial<SetupDeps> => ({
    isTTY: true,
    prompt: () => ({ ask: () => Promise.resolve(word), close: () => undefined }),
    sleep: () => Promise.resolve(),
  });
  const writes = (calls: readonly { action: string }[]) =>
    calls.map((c) => c.action).filter((a) => /^(Create|Execute|Delete)ChangeSet$/.test(a));
  async function run(handlers: Parameters<typeof sdkLoader>[0], over: Partial<SetupDeps> = {}) {
    const sdk = sdkLoader(handlers);
    const out: string[] = [];
    const err: string[] = [];
    const code = await setupDispatch([...ROW.argv], {
      env: { AWS_REGION: "us-east-1" },
      stdout: (t) => void out.push(t),
      stderr: (t) => void err.push(t),
      exists: () => false,
      isTTY: false,
      now: () => Date.parse("2026-10-23T12:00:30Z"),
      loader: sdk.loader,
      ...over,
    });
    return { code, out: out.join(""), err: err.join(""), calls: sdk.calls };
  }

  it("is the launcher's row: the organization admin's own session", () => {
    expect(ROW).toEqual({ tree: "own", argv: ["setup", "org", "--admin-door"] });
  });

  it("opens the door for two hours on the typed confirm, through the time-boxed administrator access alone, and prints the time read back", async () => {
    const r = await run(orgStack(), typed("open"));
    expect(r.err).toBe("");
    expect(r.code).toBe(0);
    expect(writes(r.calls)).toEqual(["CreateChangeSet", "ExecuteChangeSet"]);
    expect(r.out).toContain("AdminDoorUntil=2026-10-23T14:00:00Z");
    for (const c of r.calls.filter((x) => x.service === "cloudformation")) expect(c.input.StackName).toBe(ORG_STACK);
  });

  it("refuses outside the management account, and with no terminal deletes its change set, executing nothing", async () => {
    const member = await run(orgStack("999999999999"), typed("open"));
    expect(member.code).toBe(1);
    expect(member.err).toContain("is not this organization's management account");
    expect(writes(member.calls)).toEqual([]);
    const blind = await run(orgStack());
    expect(blind.code).toBe(1);
    expect(blind.err).toContain("The administrator access was not confirmed");
    expect(writes(blind.calls)).toEqual(["CreateChangeSet", "DeleteChangeSet"]);
  });

  it("leaves plain warden org read only: no CloudFormation call at all", async () => {
    const plain = sdkLoader(orgStack());
    await setupDispatch(["setup", "org", HUB], {
      env: { AWS_REGION: "us-east-1" },
      stdout: () => undefined,
      stderr: () => undefined,
      exists: () => false,
      isTTY: true,
      loader: plain.loader,
      prompt: () => ({ ask: () => Promise.resolve("open"), close: () => undefined }),
    });
    expect(plain.calls.filter((c) => c.service === "cloudformation")).toEqual([]);
  });
});

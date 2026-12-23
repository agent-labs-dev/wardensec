import { describe, expect, it } from "vitest";
import { glob } from "../../tools/policy-eval.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import { SELF_CODES } from "../rules/selfcodes/index.js";
import { fixtureDeploymentPath } from "../testing/defend-targets.js";
import { simulateResults, whoCanChange } from "./path-simulation.js";
import {
  besidesDeployRole,
  DEFEND_PATH_ACTIONS,
  DEFEND_ROLE_ACTIONS,
  defendPathFunctions,
  IAM_WRITE_ACTIONS,
  pathChanged,
  pathQueries,
  readPathAccess,
  resourceDecisions,
  SIGNING_CONFIG_ACTIONS,
  SIGNING_PROFILE_ACTIONS,
  STACKSET_ADMIN_ROLE_ACTIONS,
  STACKSET_CALL_ACTIONS,
  signedDeploymentPath,
  signingProfileArn,
  targetArns,
  whoCanChangeLines,
} from "./who-can-change.js";

// in one account, anyone who may update a Lambda function holds Defend's write path. A17 and the panel name, by ARN,
// every identity whose policies allow changing the verifier or the signer, read with IAM's own policy simulation and
// nothing else; a change to that list is DEFEND_PATH_CHANGED (critical).

const ACCOUNT = "444455556666";
const role = (name: string) => `arn:aws:iam::${ACCOUNT}:role/${name}`;
const user = (name: string) => `arn:aws:iam::${ACCOUNT}:user/${name}`;

it("pins Defend targets and counts to the installed role in this account", async () => {
  const legacy = role("Wardensec-Deploy");
  const installed = legacy + "V2";
  const at = { partition: "aws", region: "eu-west-1", account: ACCOUNT, deployRoleSuffix: "V2" as const };
  const path = fixtureDeploymentPath(at);
  expect(path.iamTargets).toContain(installed);
  expect(path.iamTargets).not.toContain(legacy);
  const lines = whoCanChangeLines(
    await whoCanChange(
      iam({ [installed]: DEFEND_PATH_ACTIONS, [legacy]: DEFEND_PATH_ACTIONS }),
      [installed, legacy],
      path,
    ),
  );
  expect(lines).toContain(`${installed} (the deploy role)`);
  expect(lines).not.toContain(`${legacy} (the deploy role)`);
  expect(besidesDeployRole([legacy, installed, installed.replace(ACCOUNT, "111122223333")], at)).toBe(2);
  expect(() =>
    signedDeploymentPath(
      at,
      undefined,
      targetArns(path).map((t) => (t === installed ? legacy : t)),
    ),
  ).toThrow();
});

// IAM as a table: which principal may make which call. Anything not listed is implicitDeny.
function iam(
  allowed: Record<string, readonly string[]>,
  refused: readonly string[] = [],
  asked: Record<string, unknown>[] = [],
): ReadOnlyAws {
  return {
    call: (_service: string, action: string, input: Record<string, unknown>) => {
      asked.push(input);
      if (action !== "SimulatePrincipalPolicy") return Promise.reject(new Error(action));
      const who = String(input.PolicySourceArn);
      if (refused.includes(who))
        return Promise.reject(Object.assign(new Error("AccessDenied"), { code: "AccessDenied" }));
      const names = input.ActionNames as string[];
      const resources = input.ResourceArns as string[];
      return Promise.resolve({
        EvaluationResults: names.flatMap((a) =>
          resources.map((r) => ({
            EvalActionName: a,
            EvalResourceName: r,
            EvalDecision: (allowed[who] ?? []).includes(a) ? "allowed" : "implicitDeny",
          })),
        ),
      });
    },
  } as unknown as ReadOnlyAws;
}

describe("who can change Defend's write path", () => {
  const fns = defendPathFunctions({ partition: "aws", region: "eu-central-1", account: ACCOUNT });
  const at = { partition: "aws", region: "eu-central-1", account: ACCOUNT };
  const path = fixtureDeploymentPath(at);

  const setName = `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stackset/wardensec-member-defend:`;
  const existing = setName + "11111111-2222-4333-8444-555555555555";
  const planned = setName + "00000000-0000-0000-0000-000000000000";
  it.each([
    [existing, existing, true],
    [existing, existing.replace("member-defend", "unrelated"), false],
    [existing, `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stackset/*`, true],
    [planned, setName + "*", true],
  ] as const)("simulates a user's grant for %s against %s", async (target, grant, listed) => {
    const resolved = {
      ...path,
      stacksets: { ...path.stacksets, stacksets: path.stacksets.stacksets.map((s) => (s === planned ? target : s)) },
    };
    const signed = targetArns(resolved);
    const repeated = signedDeploymentPath(at, undefined, signed);
    const read = await readPathAccess(repeated, async (actions, resources) =>
      actions.flatMap((a) =>
        resources.map((r) => ({
          EvalActionName: a,
          EvalResourceName: r,
          EvalDecision: a === "cloudformation:UpdateStackSet" && glob(grant, r, false) ? "allowed" : "implicitDeny",
        })),
      ),
    );
    expect(read.some((row) => row.resource === target && row.actions.includes("cloudformation:UpdateStackSet"))).toBe(
      listed,
    );
    expect(read.map((row) => row.resource)).toEqual(
      resolved.stacksets.stacksets.filter((arn) => glob(grant, arn, false)).sort(),
    );
    expect(targetArns(repeated)).toEqual(signed);
  });
  it("refuses wildcard targets for every action group", () => {
    const signing = {
      profile: signingProfileArn(at, "profile"),
      config: `arn:aws:lambda:eu-central-1:${ACCOUNT}:code-signing-config:csc-0123`,
    };
    const measured = targetArns({ ...path, signing });
    expect(measured.every((arn) => !/[?*]/.test(arn))).toBe(true);
    for (const target of measured)
      for (const wildcard of ["*", "?"])
        expect(() =>
          signedDeploymentPath(
            at,
            signing,
            measured.map((arn) => (arn === target ? arn + wildcard : arn)),
          ),
        ).toThrow();
  });
  it("lists unresolved context conservatively for top-level and resource-specific results", () => {
    const top = {
      EvalActionName: "iam:PassRole",
      EvalResourceName: path.roles[0],
      EvalDecision: "implicitDeny",
      MissingContextValues: ["aws:SourceArn"],
    };
    expect(resourceDecisions(top)[0]?.EvalDecision).toBe("allowed");
    expect(
      resourceDecisions({
        ...top,
        MissingContextValues: [],
        ResourceSpecificResults: [
          {
            EvalResourceName: path.stacksets.adminRole,
            EvalResourceDecision: "implicitDeny",
            MissingContextValues: ["aws:SourceArn"],
          },
        ],
      })[0]?.EvalDecision,
    ).toBe("allowed");
  });

  it("names the verifier's and the signer's functions, and the calls that change what runs", () => {
    expect(fns).toEqual([
      `arn:aws:lambda:eu-central-1:${ACCOUNT}:function:wardensec-defend`,
      `arn:aws:lambda:eu-central-1:${ACCOUNT}:function:wardensec-defend-intake`,
      // verifier-plan builds the plans a keeper signs.
      `arn:aws:lambda:eu-central-1:${ACCOUNT}:function:wardensec-defend-plan`,
      // the standing orders' direct wake carries out acts inside a signed order.
      `arn:aws:lambda:eu-central-1:${ACCOUNT}:function:wardensec-defend-orders`,
      `arn:aws:lambda:eu-central-1:${ACCOUNT}:function:wardensec-signer`,
      `arn:aws:lambda:eu-central-1:${ACCOUNT}:function:wardensec-fence-writer`,
    ]);
    for (const a of ["lambda:UpdateFunctionCode", "lambda:UpdateAlias", "lambda:DeleteFunctionCodeSigningConfig"])
      expect(DEFEND_PATH_ACTIONS).toContain(a);
  });

  it("simulates permission changes on each live alias, execution role, StackSet administration role and signing profile", () => {
    const profile = signingProfileArn(at, "wardensec_profile");
    const matrix = pathQueries({
      ...path,
      signing: { profile, config: `arn:aws:lambda:eu-central-1:${ACCOUNT}:code-signing-config:csc-0123456789abcdef0` },
    });
    const on = (resource: string) =>
      matrix.filter(([, resources]) => resources.includes(resource)).flatMap(([actions]) => actions);
    for (const fn of path.functions)
      for (const arn of [fn, `${fn}:live`])
        expect(on(arn)).toEqual(expect.arrayContaining(["lambda:AddPermission", "lambda:RemovePermission"]));
    for (const arn of [...path.roles, path.stacksets.adminRole])
      expect(on(arn)).toEqual(
        expect.arrayContaining([
          "iam:UpdateAssumeRolePolicy",
          "iam:AttachRolePolicy",
          "iam:DetachRolePolicy",
          "iam:PutRolePolicy",
          "iam:DeleteRolePolicy",
          "iam:PutRolePermissionsBoundary",
          "iam:DeleteRolePermissionsBoundary",
        ]),
      );
    expect(on(path.verifierBoundary)).toEqual(
      expect.arrayContaining(["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"]),
    );
    expect(on(profile)).toEqual(
      expect.arrayContaining(["signer:AddProfilePermission", "signer:RemoveProfilePermission"]),
    );
    expect(on(path.confirmKey)).toEqual(
      expect.arrayContaining(["kms:PutKeyPolicy", "kms:CreateGrant", "kms:RevokeGrant", "kms:RetireGrant"]),
    );
  });

  it("lists every identity IAM says may change them, with the calls, and says which it could not read", async () => {
    const principals = [role("Wardensec-Deploy"), role("Admin"), role("ReadOnly"), user("ci"), role("Locked")];
    const result = await whoCanChange(
      iam(
        {
          [role("Wardensec-Deploy")]: [...DEFEND_PATH_ACTIONS],
          [role("Admin")]: ["lambda:UpdateFunctionCode"],
          [user("ci")]: ["lambda:UpdateAlias", "lambda:PublishVersion"],
        },
        [role("Locked")],
      ),
      principals,
      path,
    );
    expect(result.identities.map((i) => i.arn)).toEqual([role("Admin"), role("Wardensec-Deploy"), user("ci")]);
    expect(result.identities.find((i) => i.arn === user("ci"))?.actions).toEqual([
      "lambda:PublishVersion",
      "lambda:UpdateAlias",
    ]);
    expect(result.unread).toEqual([role("Locked")]);
    const lines = whoCanChangeLines(result).join("\n");
    expect(lines).toMatch(/^The account's root user, always/);
    expect(lines).toContain(`${role("Wardensec-Deploy")} (the deploy role)`);
    expect(lines).toContain(`${role("Admin")}: lambda:UpdateFunctionCode`);
    expect(lines).toMatch(/Not read, so it may also: arn:aws:iam::444455556666:role\/Locked/);
  });

  it("names an identity that holds only IAM write, PassRole on the path's roles, the confirm key's policy, or the verifier's concurrency", async () => {
    expect(path.roles).toEqual([
      `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-Verifier`,
      `arn:aws:iam::${ACCOUNT}:role/wardensec-signer`,
      `arn:aws:iam::${ACCOUNT}:role/Wardensec-Defend-FenceWriter`,
    ]);
    const asked: Record<string, unknown>[] = [];
    const result = await whoCanChange(
      iam(
        {
          [role("SelfAttach")]: ["iam:AttachRolePolicy"],
          [role("Passer")]: ["iam:PassRole", "lambda:CreateFunction"],
          [role("Throttler")]: ["lambda:PutFunctionConcurrency"],
          [role("Reader")]: ["lambda:GetFunction"],
          [role("KeyAdmin")]: ["kms:PutKeyPolicy"],
        },
        [],
        asked,
      ),
      [role("SelfAttach"), role("Passer"), role("Throttler"), role("Reader"), role("KeyAdmin")],
      path,
    );
    expect(result.identities).toEqual([
      { arn: role("KeyAdmin"), actions: ["kms:PutKeyPolicy"] },
      { arn: role("Passer"), actions: ["iam:PassRole"] },
      { arn: role("SelfAttach"), actions: ["iam:AttachRolePolicy"] },
      { arn: role("Throttler"), actions: ["lambda:PutFunctionConcurrency"] },
    ]);
    // PassRole is asked about the two roles, IAM write about any resource, the Lambda calls about the two functions.
    const byFirst = (a: string) => asked.find((i) => (i.ActionNames as string[])[0] === a)?.ResourceArns;
    expect(byFirst(DEFEND_ROLE_ACTIONS[0])).toEqual(path.roles);
    expect(
      asked.some(
        (a) =>
          (a.ActionNames as string[]).includes("iam:PutRolePolicy") &&
          (a.ResourceArns as string[]).includes(role("Admin")),
      ),
    ).toBe(true);
    expect(byFirst(DEFEND_PATH_ACTIONS[0])).toEqual(fns);
    for (const a of ["lambda:PutFunctionConcurrency", "lambda:DeleteFunctionConcurrency", "lambda:RemovePermission"])
      expect(DEFEND_PATH_ACTIONS).toContain(a);
    for (const a of ["iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:AttachUserPolicy"])
      expect(IAM_WRITE_ACTIONS).toContain(a);
  });

  // The hub's StackSets reach every held account's AWSCloudFormationStackSetExecutionRole, which a hold exempts, through
  // its administration role: driving one, or changing, passing or assuming that role, changes what runs there.
  it("names an identity that may drive the hub's StackSets or change, pass or assume their administration role", async () => {
    expect(path.stacksets).toEqual({
      stacksets: ["wardensec-member", "wardensec-member-defend"].map(
        (n) => `arn:aws:cloudformation:eu-central-1:${ACCOUNT}:stackset/${n}:00000000-0000-0000-0000-000000000000`,
      ),
      adminRole: `arn:aws:iam::${ACCOUNT}:role/AWSCloudFormationStackSetAdministrationRole`,
    });
    const asked: Record<string, unknown>[] = [];
    const result = await whoCanChange(
      iam(
        {
          [role("StackSetOperator")]: ["cloudformation:UpdateStackInstances"],
          [role("Assumer")]: ["sts:AssumeRole"],
          [role("Reader")]: ["cloudformation:DescribeStackSet"],
        },
        [],
        asked,
      ),
      [role("StackSetOperator"), role("Assumer"), role("Reader")],
      path,
    );
    expect(result.identities).toEqual([
      { arn: role("Assumer"), actions: ["sts:AssumeRole"] },
      { arn: role("StackSetOperator"), actions: ["cloudformation:UpdateStackInstances"] },
    ]);
    const on = (first: string) =>
      asked.filter((a) => (a.ActionNames as string[])[0] === first).map((a) => [a.ActionNames, a.ResourceArns]);
    expect(on(STACKSET_CALL_ACTIONS[0])[0]).toEqual([[...STACKSET_CALL_ACTIONS], path.stacksets.stacksets]);
    expect(asked.some((a) => JSON.stringify(a.ResourceArns) === JSON.stringify([path.stacksets.adminRole]))).toBe(true);
    expect([...STACKSET_ADMIN_ROLE_ACTIONS]).toEqual([...DEFEND_ROLE_ACTIONS, "sts:AssumeRole"]);
    expect(STACKSET_CALL_ACTIONS).toHaveLength(8);
  });

  it("raises DEFEND_PATH_CHANGED, critical, when the list moves from what A17 recorded", () => {
    expect(pathChanged([role("Wardensec-Deploy")], [role("Wardensec-Deploy")])).toBeNull();
    expect(pathChanged([role("Wardensec-Deploy")], [role("Wardensec-Deploy"), role("Admin")])).toEqual({
      code: "DEFEND_PATH_CHANGED",
      added: [role("Admin")],
      removed: [],
    });
    expect(SELF_CODES.DEFEND_PATH_CHANGED.band).toEqual(["critical", "critical"]);
    expect(SELF_CODES.DEFEND_PATH_CHANGED.channel).toBe("pager");
  });

  // Code signing: whoever may sign with the install's profile, or change the config the verifier
  // carries, holds half the write path; with UpdateFunctionCode the whole of it. Both are asked once the hub has them.
  it("asks who may sign with the install's profile or change its code signing config", async () => {
    const at = { partition: "aws", region: "eu-central-1", account: ACCOUNT };
    const profile = signingProfileArn(at, "wardensec_profile_0");
    const config = `arn:aws:lambda:eu-central-1:${ACCOUNT}:code-signing-config:csc-0123456789abcdef0`;
    expect(profile).toBe(`arn:aws:signer:eu-central-1:${ACCOUNT}:/signing-profiles/wardensec_profile_0`);
    const asked: Record<string, unknown>[] = [];
    const result = await whoCanChange(
      iam(
        { [role("Signer")]: ["signer:StartSigningJob"], [role("Csc")]: ["lambda:UpdateCodeSigningConfig"] },
        [],
        asked,
      ),
      [role("Signer"), role("Csc"), role("Nobody")],
      { ...path, signing: { profile, config } },
    );
    expect(result.identities).toEqual([
      { arn: role("Csc"), actions: ["lambda:UpdateCodeSigningConfig"] },
      { arn: role("Signer"), actions: ["signer:StartSigningJob"] },
    ]);
    const on = (first: string) =>
      asked.filter((a) => (a.ActionNames as string[])[0] === first).map((a) => a.ResourceArns);
    expect(on(SIGNING_PROFILE_ACTIONS[0])[0]).toEqual([profile]);
    expect(on(SIGNING_CONFIG_ACTIONS[0])[0]).toEqual([config]);
    // Before the hub carries code signing, nothing about it is asked.
    const before: Record<string, unknown>[] = [];
    await whoCanChange(iam({}, [], before), [role("Signer")], path);
    expect(before.some((a) => (a.ActionNames as string[]).includes("signer:StartSigningJob"))).toBe(false);
  });
});

describe("IAM's simulator answers a hundred results a page", () => {
  it("reads every page, so an action allowed past the first page is found", async () => {
    const asked: unknown[] = [];
    const aws = {
      call: (_service: string, _action: string, input: Record<string, unknown>) => {
        asked.push(input.Marker);
        return Promise.resolve(
          input.Marker === undefined
            ? {
                EvaluationResults: [{ EvalActionName: "a", EvalDecision: "implicitDeny" }],
                IsTruncated: true,
                Marker: "m2",
              }
            : { EvaluationResults: [{ EvalActionName: "b", EvalDecision: "allowed" }], IsTruncated: false },
        );
      },
    } as unknown as ReadOnlyAws;
    const results = await simulateResults(aws, {
      PolicySourceArn: role("Dev"),
      ActionNames: ["a", "b"],
      ResourceArns: ["*"],
    });
    expect(results.map((r) => `${r.EvalActionName}:${r.EvalDecision}`)).toEqual(["a:implicitDeny", "b:allowed"]);
    expect(asked).toEqual([undefined, "m2"]);
  });

  it("refuses a truncated page that names no marker, and a simulation that never ends", async () => {
    const lost = {
      call: () => Promise.resolve({ EvaluationResults: [], IsTruncated: true }),
    } as unknown as ReadOnlyAws;
    await expect(simulateResults(lost, {})).rejects.toThrow(RangeError);
    let n = 0;
    const endless = {
      call: () => {
        n += 1;
        return Promise.resolve({ EvaluationResults: [], IsTruncated: true, Marker: `m${n}` });
      },
    } as unknown as ReadOnlyAws;
    await expect(simulateResults(endless, {})).rejects.toThrow(RangeError);
  });
});

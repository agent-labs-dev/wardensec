import { describe, expect, it, vi } from "vitest";
import { AwsError, errorKind } from "../awslite/http.js";
import { serviceOptions } from "../testing/__fixtures__/awslite-fake.js";
import { fixtureDeploymentPath } from "../testing/defend-targets.js";
import { ACCOUNT, HeadWorld, REGION } from "./__fixtures__/head-world.js";
import { deploymentAccess, gateReadClients } from "./deployment-access.js";

const scope = { account: "111122223333", partition: "aws", region: "eu-west-1" };
const path = fixtureDeploymentPath(scope);
const role = { arn: `arn:aws:iam::${scope.account}:role/Wardensec-Deploy`, roleId: "AROA0000000000000001" };
const user = { arn: `arn:aws:iam::${scope.account}:user/engineering/Lee`, userId: "AIDA0000000000000002" };
const resource = path.functions[0] as string;
const action = "lambda:UpdateFunctionCode";

function policy(groupAllows: boolean, allowedAction = action, allowedResource = resource) {
  const simulate = vi.fn((principal: string, actions: readonly string[], resources: readonly string[]) =>
    Promise.resolve({
      items: actions.map((a) => ({
        EvalActionName: a,
        EvalResourceName: "*",
        EvalDecision: "implicitDeny",
        MissingContextValues: null,
        ResourceSpecificResults: resources.map((r) => ({
          EvalResourceName: r,
          MissingContextValues: null,
          EvalResourceDecision:
            a === allowedAction &&
            r === allowedResource &&
            (principal === role.arn || (principal === user.arn && groupAllows))
              ? "allowed"
              : "implicitDeny",
        })),
      })),
      next: null,
    }),
  );
  return {
    simulate,
    port: {
      listRoles: () =>
        Promise.resolve({
          items: [
            {
              ...role,
              roleName: "Wardensec-Deploy",
              path: "/",
              createDate: new Date(0),
              assumeRolePolicyDocument: null,
              description: null,
              maxSessionDuration: null,
              permissionsBoundaryArn: null,
              tags: [],
              lastUsedDate: null,
            },
          ],
          next: null,
        }),
      listUsers: () =>
        Promise.resolve({
          items: [
            {
              ...user,
              userName: "Lee",
              path: "/engineering/",
              createDate: new Date(0),
              permissionsBoundaryArn: null,
              tags: [],
              passwordLastUsed: null,
            },
          ],
          next: null,
        }),
      mayPassRole: () => Promise.resolve(false),
      simulatePathAccess: simulate,
    },
  };
}

describe("deployment IAM inventory", () => {
  const failure = (code: string) =>
    new AwsError("iam", "SimulatePrincipalPolicy", errorKind(400, code), 400, code, null);

  it("retries a throttled path page and pass-role check without dropping either result", async () => {
    const { port, simulate } = policy(true);
    const read = await deploymentAccess(port, path, scope);
    const roles = await port.listRoles();
    if (!roles.items[0]) throw new Error("missing deployment role");
    const other = { ...roles.items[0], arn: `${role.arn}Reader`, roleId: `${role.roleId}R` };
    const pass = vi.fn(async () => true).mockRejectedValueOnce(failure("Throttling"));
    simulate.mockClear().mockRejectedValueOnce(failure("ThrottlingException"));
    const seen = await deploymentAccess(
      {
        ...port,
        listRoles: async () => ({ items: [...roles.items, other], next: null }),
        mayPassRole: pass,
      },
      path,
      scope,
    );
    expect(seen.path_access).toEqual(read.path_access);
    expect(seen.deploy_assumers).toContainEqual({ arn: other.arn, unique_id: other.roleId });
    expect(
      simulate.mock.calls.filter((call) => JSON.stringify(call) === JSON.stringify(simulate.mock.calls[0])),
    ).toHaveLength(2);
    expect(pass).toHaveBeenCalledTimes(2);
  });

  it.each([
    ["ThrottlingException", 5],
    ["AccessDenied", 1],
  ] as const)("fails the inventory after bounded attempts on %s", async (code, attempts) => {
    vi.useFakeTimers();
    try {
      const { port, simulate } = policy(false);
      simulate.mockRejectedValue(failure(code));
      const result = expect(
        deploymentAccess({ ...port, listUsers: async () => ({ items: [], next: null }) }, path, scope),
      ).rejects.toMatchObject({ code });
      await vi.runAllTimersAsync();
      await result;
      expect(simulate).toHaveBeenCalledTimes(attempts);
    } finally {
      vi.useRealTimers();
    }
  });

  it("stops before any inventory reads when STS refuses the gate session", async () => {
    const transport = vi.fn((_request: { host: string }) => Promise.reject(new Error("STS refused measurement")));
    await expect(gateReadClients(serviceOptions(transport, { region: REGION }), scope)).rejects.toThrow();
    expect(transport).toHaveBeenCalled();
    for (const [request] of transport.mock.calls) expect(request.host).toBe(`sts.${REGION}.amazonaws.com`);
  });
  it("signs the inventory reads with the exact reader session", async () => {
    const w = new HeadWorld();
    const reader = await gateReadClients(serviceOptions(w.transport, { region: REGION }), {
      partition: "aws",
      account: ACCOUNT,
    });
    const form = new URLSearchParams(w.requests[0]?.body.toString("utf8"));
    expect(form.get("DurationSeconds")).toBe("900");
    expect(JSON.parse(form.get("Policy") ?? "null")).toEqual({
      Version: "2012-10-17",
      Statement: [
        { Effect: "Allow", Action: ["iam:ListRoles", "iam:ListUsers"], Resource: "*" },
        {
          Effect: "Allow",
          Action: "iam:SimulatePrincipalPolicy",
          Resource: [`arn:aws:iam::${ACCOUNT}:role/*`, `arn:aws:iam::${ACCOUNT}:user/*`],
        },
        {
          Effect: "Allow",
          Action: [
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
          Action: "sns:ListSubscriptionsByTopic",
          Resource: [
            `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-defend-confirm`,
            `arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`,
          ],
        },
      ],
    });
    await reader.iam.listRoles(null, null);
    await reader.iam.listUsers(null, null);
    await reader.ec2.describeRouteTables("vpc-0123456789abcdef0", null);
    await reader.subscriptions(`arn:aws:sns:${REGION}:${ACCOUNT}:wardensec-pager`, null);
    expect(w.operations()).toEqual([
      "AssumeRole",
      "ListRoles",
      "ListUsers",
      "DescribeRouteTables",
      "ListSubscriptionsByTopic",
    ]);
    expect(
      w.requests.slice(1).every((r) => r.headers.authorization?.includes("Credential=WDSTMEASUREEXAMPLE01/")),
    ).toBe(true);
  });
  it("includes the user's group-inherited decision for the specific function and keeps the role grant", async () => {
    const { port, simulate } = policy(true);
    const read = await deploymentAccess(port, path, scope);
    expect(read.path_access).toEqual([
      `${role.arn} ${role.roleId} ${resource} ${action}`,
      `${user.arn} ${user.userId} ${resource} ${action}`,
    ]);
    expect(read.deploy_assumers).toEqual([{ arn: role.arn, unique_id: role.roleId }]);
    expect(simulate.mock.calls.map(([principal]) => principal)).toContain(user.arn);
    expect((await deploymentAccess(policy(false).port, path, scope)).path_access).toEqual(read.path_access.slice(0, 1));
  });

  it("names the user and allocated StackSet in the signed access row", async () => {
    const arn = path.stacksets.stacksets[1]?.replace(
      "00000000-0000-0000-0000-000000000000",
      "12345678-0000-4000-8000-000000000001",
    );
    if (!arn) throw new Error("missing fixture StackSet");
    const pathWithId = {
      ...path,
      stacksets: { ...path.stacksets, stacksets: [path.stacksets.stacksets[0] as string, arn] },
    };
    const seen = await deploymentAccess(policy(true, "cloudformation:UpdateStackSet", arn).port, pathWithId, scope);
    expect(seen.path_access).toContain(`${user.arn} ${user.userId} ${arn} cloudformation:UpdateStackSet`);
    expect(
      (
        await deploymentAccess(
          policy(true, "cloudformation:UpdateStackSet", arn.replace("wardensec-member-defend", "other")).port,
          pathWithId,
          scope,
        )
      ).path_access,
    ).toEqual([]);
  });

  it("refuses the inventory if ListUsers is denied", async () => {
    const { port, simulate } = policy(false);
    await expect(
      deploymentAccess({ ...port, listUsers: () => Promise.reject(new Error("ListUsers denied")) }, path, scope),
    ).rejects.toThrow("ListUsers denied");
    expect(simulate).not.toHaveBeenCalled();
  });
});

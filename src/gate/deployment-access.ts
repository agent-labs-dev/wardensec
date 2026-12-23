import { randomInt } from "node:crypto";
import { collectPages, isThrottled } from "../awslite/protocol.js";
import { type Ec2Client, ec2Client } from "../awslite/svc/ec2.js";
import { type IamClient, iamClient } from "../awslite/svc/iam.js";
import type { ServiceOptions } from "../awslite/svc/service.js";
import { snsClient } from "../awslite/svc/sns.js";
import { stsClient } from "../awslite/svc/sts.js";
import { type DefendPath, readPathAccess } from "../defend/who-can-change.js";
import { deployRoleArnOf } from "../install/serial-window-authority.js";

type MeasurementClient = Pick<IamClient, "listRoles" | "listUsers" | "simulatePathAccess" | "mayPassRole">;

interface GateReadClients {
  readonly iam: MeasurementClient;
  readonly ec2: Pick<
    Ec2Client,
    | "describeNetworkInterfaces"
    | "describeVpcEndpoints"
    | "describeSubnets"
    | "describeInstances"
    | "describeManagedPrefixLists"
    | "getManagedPrefixListEntries"
    | "describeRouteTables"
    | "describeNatGateways"
  >;
  readonly subscriptions: ReturnType<typeof snsClient>["listSubscriptionsByTopic"];
}

/** One fresh session for bounded gate reads. The gate's own credentials only authorize the STS call. */
export async function gateReadClients(
  opts: ServiceOptions,
  at: { partition: string; account: string },
): Promise<GateReadClients> {
  const iamArn = `arn:${at.partition}:iam::${at.account}`;
  const session = await stsClient(opts).assumeRole({
    roleArn: `${iamArn}:role/wardensec/IAM`,
    roleSessionName: "wardensec-inventory",
    durationSeconds: 900,
    policy: JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        { Effect: "Allow", Action: ["iam:ListRoles", "iam:ListUsers"], Resource: "*" },
        { Effect: "Allow", Action: "iam:SimulatePrincipalPolicy", Resource: [`${iamArn}:role/*`, `${iamArn}:user/*`] },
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
          Resource: ["wardensec-defend-confirm", "wardensec-pager"].map(
            (name) => `arn:${at.partition}:sns:${opts.region}:${at.account}:${name}`,
          ),
        },
      ],
    }),
  });
  const readOptions = { ...opts, credentials: () => session.credentials };
  return {
    iam: iamClient(readOptions),
    ec2: ec2Client(readOptions),
    subscriptions: snsClient(readOptions).listSubscriptionsByTopic,
  };
}

// Retry only the throttled simulator page, preserving the listing, marker and all previous answers.
// Five attempts with exponential jitter cost at most six seconds of backoff per page.
async function simulate<T>(read: () => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await read();
    } catch (error) {
      if (!isThrottled(error) || attempt >= 4) throw error;
      const base = 200 * 2 ** attempt;
      await new Promise<void>((resolve) => setTimeout(resolve, randomInt(base, 2 * base + 1)));
    }
  }
}

/** IAM simulates each user with its group policies. A failed listing makes the whole read unavailable. */
export async function deploymentAccess(
  iam: MeasurementClient,
  path: DefendPath,
  scope: { account: string; partition: string; deployRoleSuffix?: "V2" },
) {
  const bounds = { maxPages: 20, maxItems: 20_000 };
  const [roles, users] = await Promise.all([
    collectPages((token) => iam.listRoles(null, token), bounds),
    collectPages((token) => iam.listUsers(null, token), bounds),
  ]);
  const principals = [
    ...roles.map((role) => ({ arn: role.arn, id: role.roleId })),
    ...users.map((user) => ({ arn: user.arn, id: user.userId })),
  ];
  const path_access: string[] = [];
  for (let i = 0; i < principals.length; i += 8) {
    const batch = await Promise.all(
      principals.slice(i, i + 8).map(async ({ arn, id }) => {
        const grants = await readPathAccess(path, (actions, resources) =>
          collectPages((token) => simulate(() => iam.simulatePathAccess(arn, actions, resources, token)), {
            maxPages: 100,
            maxItems: 10000,
          }),
        );
        return grants.map(({ resource, actions }) => `${arn} ${id} ${resource} ${actions.join(",")}`);
      }),
    );
    path_access.push(...batch.flat());
  }

  const target = deployRoleArnOf(scope);
  if (!roles.some((role) => role.arn === target)) throw new Error("The deployment role could not be read");
  const deploy_assumers: { arn: string; unique_id: string }[] = [];
  for (let i = 0; i < roles.length; i += 8) {
    const batch = roles.slice(i, i + 8);
    const allowed = await Promise.all(
      batch.map((role) => role.arn === target || simulate(() => iam.mayPassRole(role.arn, target))),
    );
    for (const [index, role] of batch.entries()) {
      if (allowed[index]) deploy_assumers.push({ arn: role.arn, unique_id: role.roleId });
    }
  }
  deploy_assumers.sort((a, b) => (a.unique_id < b.unique_id ? -1 : a.unique_id > b.unique_id ? 1 : 0));
  return { deploy_assumers, path_access: path_access.sort() };
}

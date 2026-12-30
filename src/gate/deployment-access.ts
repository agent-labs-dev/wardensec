import { randomInt } from "node:crypto";
import { setImmediate as nextTurn, setTimeout as pause } from "node:timers/promises";
import { collectPages, isThrottled, type Page } from "../awslite/protocol.js";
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

interface SimulatorPace {
  readonly now: () => number;
  readonly sleep: (ms: number, signal: AbortSignal) => Promise<void>;
  /** How long this inventory may go on repeating throttled calls. */
  readonly budgetMs: number;
}

/** IAM limits simulations for the whole account, so a few principals at a time read faster than many. */
const SIMULATIONS_AT_ONCE = 2;
const THROTTLE_BASE_MS = 500;
const THROTTLE_CAP_MS = 10_000;
const DEFAULT_PACE: SimulatorPace = {
  now: () => performance.now(),
  sleep: (ms, signal) => pause(ms, undefined, { signal }),
  // Inside the 15 minutes of the reader session and of the function.
  budgetMs: 8 * 60_000,
};

/**
 * Repeats a throttled simulator page alone. A throttle holds back every call of the inventory, longer each time until
 * one is answered. Any other error fails at once, and a failure ends every wait.
 */
function pacedSimulator({ now, sleep, budgetMs }: SimulatorPace, stop: AbortController) {
  const { signal } = stop;
  const until = now() + budgetMs;
  const stopped = new Promise<never>((_, reject) => {
    signal.addEventListener("abort", () => reject(signal.reason), { once: true });
  });
  stopped.catch(() => undefined);
  let resumeAt = 0;
  let waves = 0;
  let throttle: unknown;
  const fail = (error: unknown): never => {
    stop.abort(error);
    throw error;
  };
  return async function simulate<T>(read: () => Promise<T>): Promise<T> {
    for (let held = false; ; held = true) {
      signal.throwIfAborted();
      for (let wait = resumeAt - now(); wait > 0; wait = resumeAt - now()) {
        held = true;
        await Promise.race([sleep(wait, signal), stopped]);
        signal.throwIfAborted();
      }
      if (held && now() >= until) fail(throttle);
      const wave = waves;
      try {
        const answer = await read();
        if (wave === waves) waves = 0;
        await nextTurn();
        return answer;
      } catch (error) {
        if (!isThrottled(error)) fail(error);
        throttle = error;
        // Calls that were already on their way belong to the wave that the first refusal opened.
        if (wave === waves) {
          const base = Math.min(THROTTLE_CAP_MS, THROTTLE_BASE_MS * 2 ** waves);
          waves += 1;
          resumeAt = now() + randomInt(base, 2 * base + 1);
        }
        if (resumeAt >= until) fail(error);
      }
    }
  };
}

async function eachBounded<T, R>(items: readonly T[], read: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = [];
  let next = 0;
  const worker = async () => {
    while (next < items.length) {
      const at = next++;
      out[at] = await read(items[at] as T);
    }
  };
  await Promise.all(Array.from({ length: SIMULATIONS_AT_ONCE }, worker));
  return out;
}

/** IAM simulates each user with its group policies. A failed listing makes the whole read unavailable. */
export async function deploymentAccess(
  iam: MeasurementClient,
  path: DefendPath,
  scope: { account: string; partition: string; deployRoleSuffix?: "V2" },
  pace: Partial<SimulatorPace> = {},
) {
  const stop = new AbortController();
  const { signal } = stop;
  const orStop = <T>(work: Promise<T>): Promise<T> =>
    work.catch((error: unknown) => {
      stop.abort(error);
      throw error;
    });
  const simulate = pacedSimulator({ ...DEFAULT_PACE, ...pace }, stop);
  const bounds = { maxPages: 20, maxItems: 20_000 };
  const list = <T>(page: (token: string | null) => Promise<Page<T>>) =>
    orStop(
      collectPages(async (token) => {
        // The other listing may fail in the turn that brought the page before.
        if (token !== null) await nextTurn();
        signal.throwIfAborted();
        return page(token);
      }, bounds),
    );
  const [roles, users] = await Promise.all([
    list((token) => iam.listRoles(null, token, signal)),
    list((token) => iam.listUsers(null, token, signal)),
  ]);
  const principals = [
    ...roles.map((role) => ({ arn: role.arn, id: role.roleId })),
    ...users.map((user) => ({ arn: user.arn, id: user.userId })),
  ];
  const path_access = (
    await eachBounded(principals, async ({ arn, id }) => {
      const grants = await orStop(
        readPathAccess(path, (actions, resources) =>
          collectPages((token) => simulate(() => iam.simulatePathAccess(arn, actions, resources, token, signal)), {
            maxPages: 100,
            maxItems: 10000,
          }),
        ),
      );
      return grants.map(({ resource, actions }) => `${arn} ${id} ${resource} ${actions.join(",")}`);
    })
  ).flat();

  const target = deployRoleArnOf(scope);
  if (!roles.some((role) => role.arn === target)) throw new Error("The deployment role could not be read");
  const allowed = await eachBounded(
    roles,
    async (role) => role.arn === target || (await simulate(() => iam.mayPassRole(role.arn, target, signal))),
  );
  const deploy_assumers = roles
    .filter((_, index) => allowed[index])
    .map((role) => ({ arn: role.arn, unique_id: role.roleId }));
  deploy_assumers.sort((a, b) => (a.unique_id < b.unique_id ? -1 : a.unique_id > b.unique_id ? 1 : 0));
  return { deploy_assumers, path_access: path_access.sort() };
}

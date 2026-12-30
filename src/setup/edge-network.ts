import { AwsCallError } from "../install/aws-call.js";
import { discoverNetwork } from "../launch/address.js";
import { defaultNatGateway, routeTableFor } from "../launch/network.js";
import { Refusal } from "../launch/respond.js";
import type { SetupAws } from "./aws.js";

// A default node (m5.large) can hold 30 addresses for its pods, so a subnet under this may not carry one.
const LOW_SUBNET_ADDRESSES = 32;

/**
 * What to check before approving: `brief` on the approval screen, `sentence` in the saved plan and the full view.
 * `short` replaces the brief, by a count, where the screen has no room for every name.
 */
export interface SetupAdvice {
  readonly brief: string;
  readonly short?: string;
  /** What the check is about, in a word or three: all a crowded approval screen has room for. */
  readonly topic?: string;
  readonly sentence: string;
}

/** The subnets named for Warden's nodes: typed, or held by its cluster stack. Null when that stack was not read. */
export type NodeSubnets = readonly string[] | null;

export function nodeSubnetsOf(
  typed: string | undefined,
  stack: { Parameters?: readonly { ParameterKey?: string; ParameterValue?: string }[] | undefined } | false | null,
): NodeSubnets {
  if (typed === undefined && stack === null) return null;
  const held = stack ? stack.Parameters?.find((p) => p.ParameterKey === "NodeSubnetIds")?.ParameterValue : undefined;
  return (typed ?? held ?? "")
    .split(",")
    .map((id) => id.trim())
    .filter((id) => id !== "");
}

// Named node subnets are the ones checked, wherever in the VPC they are. With none named, the launch chooses from the
// cluster's own private subnets, so those are.
function addressAdvice(
  nodes: NodeSubnets,
  reads: Awaited<ReturnType<typeof discoverNetwork>>["reads"],
): SetupAdvice | null {
  const named = (nodes ?? []).map((id) => ({ id, free: reads.subnets.find((s) => s.id === id)?.free }));
  const checked =
    named.length > 0
      ? named
      : reads.clusterSubnets.filter((s) => defaultNatGateway(routeTableFor(s.id, reads.tables)) !== null);
  const low = checked.flatMap(({ id, free }) =>
    free !== undefined && free < LOW_SUBNET_ADDRESSES ? [`${id} (${free} free)`] : [],
  );
  const uncounted = named.flatMap(({ id, free }) => (free === undefined ? [id] : []));
  const brief = [
    ...(low.length === 0 ? [] : [`Few free addresses are left in ${low.join(", ")}.`]),
    ...(uncounted.length === 0 ? [] : [`Free addresses were not read in ${uncounted.join(", ")}.`]),
    ...(nodes === null ? ["Subnets of nodes Warden already runs were not checked."] : []),
  ];
  const lines = [
    ...(low.length === 0
      ? []
      : [
          `Few free addresses are left in ${low.join(", ")}. Warden's node group runs in ${named.length > 0 ? "the private subnets named for it" : "the cluster's private subnets"}, where each node and pod takes an address, and it can fail to start without them. Free some addresses, or name other private subnets, before you approve.`,
        ]),
    ...(uncounted.length === 0
      ? []
      : [
          `The free addresses of ${uncounted.join(", ")}, named for Warden's nodes, were not read. Check them before you approve.`,
        ]),
    ...(nodes === null
      ? [
          "Stack wardensec-cluster was not read, so if Warden's nodes already run in other subnets, the free addresses there were not checked.",
        ]
      : []),
  ];
  const open = low.length + uncounted.length;
  const short =
    open === 0
      ? "Addresses for Warden's nodes were not checked."
      : `Check free addresses in ${open} node ${open === 1 ? "subnet" : "subnets"}.`;
  return lines.length === 0 ? null : { brief: brief.join(" "), short, sentence: lines.join(" ") };
}

/** Whether the console's two subnets fit the cluster's network, and what to know of the addresses left for its nodes. */
export async function edgeNetworkRead(
  aws: SetupAws,
  name: string,
  config:
    | { vpcId?: string | undefined; subnetIds?: string[] | undefined; clusterSecurityGroupId?: string | undefined }
    | undefined,
  nodes: NodeSubnets,
): Promise<{ problem: string | null; advice: SetupAdvice | null }> {
  const stop = (problem: string) => ({ problem, advice: null });
  if (!config?.vpcId || !config.subnetIds?.length) {
    return stop(
      "A10 could not read the cluster’s VPC and control-plane subnets. Check the cluster, then run setup again.",
    );
  }
  try {
    const { reads } = await discoverNetwork(
      { aws },
      {
        name,
        resourcesVpcConfig: {
          vpcId: config.vpcId,
          subnetIds: config.subnetIds,
          ...(config.clusterSecurityGroupId === undefined
            ? {}
            : { clusterSecurityGroupId: config.clusterSecurityGroupId }),
        },
      },
    );
    return { problem: null, advice: addressAdvice(nodes, reads) };
  } catch (e) {
    if (e instanceof Refusal) return stop(`A10: ${e.sentence.replace("launch again", "run warden setup again")}`);
    if (e instanceof AwsCallError)
      return stop(
        `A10 could not read the cluster’s network (${e.service}:${e.action}, ${e.code}). Use a session that can read it, then run setup again.`,
      );
    throw e;
  }
}

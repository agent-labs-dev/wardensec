import { z } from "zod";
import type { Transport } from "../../awslite/http.js";
import { collectPages } from "../../awslite/protocol.js";
import { ec2Client } from "../../awslite/svc/ec2.js";
import {
  type AwsActionPair,
  type AwsCaller,
  type CredentialSnapshot,
  callAllListed,
  runtimeAwsCaller,
  type SdkLoader,
} from "../../install/aws-call.js";
import {
  ambiguousCloudFormationReply,
  CloudFormationOutcomeUnknown,
  cloudFormationPreEffectRefusal,
  readCloudFormationOutcome,
} from "../../install/cfn-reconciliation.js";
import { readStack } from "../../install/context.js";
import { canonTemplate } from "../../release/canon.js";
import { customerGroupReferences } from "../eks-network-approval.js";
import { embeddedNetworkStack, InstallNetwork } from "../eks-network-stack.js";
import { raiseSetupRefusal } from "../refusal.js";

const ACTIONS = [
  ["cloudformation", "CreateStack"],
  ["cloudformation", "DeleteStack"],
  ["cloudformation", "DescribeStacks"],
  ["cloudformation", "DescribeStackEvents"],
  ["cloudformation", "GetTemplate"],
  ["eks", "DescribeCluster"],
  ["ec2", "DescribeManagedPrefixLists"],
  ["ec2", "DescribeNetworkInterfaces"],
  ["ec2", "DescribeSubnets"],
  ["ec2", "DescribeRouteTables"],
  ["ec2", "DescribeNetworkAcls"],
  ["ec2", "DescribeSecurityGroupReferences"],
] as const satisfies readonly AwsActionPair[];

export function eksNetworkAdministrator(opts: {
  region: string;
  loader?: SdkLoader;
  credentials?: CredentialSnapshot;
}): AwsCaller {
  return runtimeAwsCaller({ ...opts, allow: ACTIONS });
}

type ReviewedNetwork = ReturnType<typeof embeddedNetworkStack>;
const GroupId = z.string().regex(/^sg-(?:[a-f0-9]{8}|[a-f0-9]{17})$/);
export const EmbeddedGroups = z.object({
  NodeSecurityGroupId: GroupId,
  HandsSecurityGroupId: GroupId,
  ConsoleSecurityGroupId: GroupId,
  AlbSecurityGroupId: GroupId,
  ChecksSecurityGroupId: GroupId,
  VerifierSecurityGroupId: GroupId.optional(),
});
export type EmbeddedGroups = z.infer<typeof EmbeddedGroups>;
const CreateStack = z.object({ StackId: z.string().min(1) });
const Original = z.object({ TemplateBody: z.string().min(1) });
const Events = z.object({
  StackEvents: z.array(
    z.object({
      ResourceType: z.string(),
      ResourceStatus: z.string(),
      PhysicalResourceId: z.string().optional(),
      ClientRequestToken: z.string().optional(),
    }),
  ),
});

export type AdministratorNetwork =
  | { readonly state: "absent" }
  | { readonly state: "pending"; readonly id: string }
  | { readonly state: "created"; readonly id: string; readonly groups: EmbeddedGroups };

const createToken = (reviewed: ReviewedNetwork) => `wardensec-network-${reviewed.sha256}`;

export async function readAdministratorNetwork(
  admin: AwsCaller,
  reviewed: ReviewedNetwork,
  reviewedStackId: string | null,
  removing = false,
): Promise<AdministratorNetwork> {
  const stack = await readStack(admin, reviewed.name, undefined, { conclusive: true });
  if (stack === null) return { state: "absent" };
  if (reviewedStackId === null) {
    const { StackEvents } = await callAllListed(
      admin,
      "cloudformation",
      "DescribeStackEvents",
      { StackName: stack.id },
      Events,
      "StackEvents",
    );
    const ours = StackEvents.some(
      (event) =>
        event.ResourceType === "AWS::CloudFormation::Stack" &&
        event.PhysicalResourceId === stack.id &&
        event.ResourceStatus === "CREATE_IN_PROGRESS" &&
        event.ClientRequestToken === createToken(reviewed),
    );
    if (!ours) throw new Error("The existing network stack has no matching creation receipt.");
  } else if (stack.id !== reviewedStackId) {
    throw new Error("The administrator network stack was replaced.");
  }
  const { TemplateBody } = await admin.call(
    "cloudformation",
    "GetTemplate",
    { StackName: stack.id, TemplateStage: "Original" },
    Original,
  );
  if (!canonTemplate(Buffer.from(TemplateBody)).equals(canonTemplate(Buffer.from(reviewed.template))))
    throw new Error("The administrator network stack differs from the reviewed template.");
  if (stack.status === "CREATE_IN_PROGRESS" || (removing && stack.status === "DELETE_IN_PROGRESS"))
    return { state: "pending", id: stack.id };
  if (stack.status !== "CREATE_COMPLETE" && !(removing && stack.status === "DELETE_FAILED"))
    throw new Error("The administrator network stack did not finish creating.");
  const groups = EmbeddedGroups.parse(stack.outputs);
  if (new Set(Object.values(groups)).size !== Object.keys(groups).length)
    throw new Error("The administrator network stack reused a security group across callers.");
  return { state: "created", id: stack.id, groups };
}

export function administratorNetworkCreateRequest(reviewed: ReviewedNetwork) {
  return { StackName: reviewed.name, TemplateBody: reviewed.template, ClientRequestToken: createToken(reviewed) };
}

export async function createAdministratorNetwork(
  admin: AwsCaller,
  reviewed: ReviewedNetwork,
  sleep = (ms: number) => new Promise<void>((done) => setTimeout(done, ms)),
  acknowledge?: (stackId: string) => void,
  claim?: (request: Readonly<Record<string, unknown>>) => boolean,
  discardRejected?: (request: Readonly<Record<string, unknown>>) => void,
) {
  const request = administratorNetworkCreateRequest(reviewed);
  const observe = () =>
    readCloudFormationOutcome({
      operation: "CreateStack",
      target: reviewed.name,
      sleep,
      async read() {
        const state = await readAdministratorNetwork(admin, reviewed, null);
        return state.state === "absent" ? null : { accepted: { StackId: state.id } };
      },
    });
  let created: z.infer<typeof CreateStack>;
  if (claim?.(request) === false) {
    created = await observe();
  } else {
    try {
      created = await admin.call("cloudformation", "CreateStack", request, CreateStack, { singleAttempt: true });
    } catch (error) {
      if (!ambiguousCloudFormationReply(error)) {
        if (cloudFormationPreEffectRefusal(error)) discardRejected?.(request);
        throw error;
      }
      created = await observe();
    }
  }
  try {
    acknowledge?.(created.StackId);
  } catch (error) {
    throw raiseSetupRefusal(
      "CFN_OUTCOME_UNKNOWN",
      "APPROVED",
      new CloudFormationOutcomeUnknown("CreateStack", reviewed.name, error),
    );
  }
  return created;
}

export const Cluster = z.object({
  cluster: z.object({
    arn: z.string(),
    status: z.literal("ACTIVE"),
    endpoint: z.string().min(1),
    resourcesVpcConfig: z.object({
      endpointPrivateAccess: z.literal(true),
      vpcId: z.string(),
      subnetIds: z.array(z.string()).min(1),
      clusterSecurityGroupId: z.string(),
    }),
  }),
});
const PrefixLists = z.object({
  PrefixLists: z.array(z.object({ PrefixListName: z.string(), OwnerId: z.string(), PrefixListId: z.string() })),
});

export async function readNetworkScope(
  admin: AwsCaller,
  input: { clusterArn: string; clusterName: string; installId: string; release: string; region: string },
) {
  const { cluster } = await admin.call("eks", "DescribeCluster", { name: input.clusterName }, Cluster);
  if (cluster.arn !== input.clusterArn) throw new Error("Cannot verify the private cluster identity.");
  const prefixName = `com.amazonaws.${input.region}.s3`;
  const { PrefixLists: lists } = await callAllListed(
    admin,
    "ec2",
    "DescribeManagedPrefixLists",
    { Filters: [{ Name: "prefix-list-name", Values: [prefixName] }] },
    PrefixLists,
    "PrefixLists",
  );
  const owned = lists.filter((list) => list.PrefixListName === prefixName && list.OwnerId === "AWS");
  if (owned.length !== 1 || !owned[0]) throw new Error("Cannot verify the regional S3 prefix list.");
  const scope = {
    installId: input.installId,
    release: input.release,
    clusterArn: cluster.arn,
    vpcId: cluster.resourcesVpcConfig.vpcId,
    apiGroup: cluster.resourcesVpcConfig.clusterSecurityGroupId,
    s3PrefixList: owned[0].PrefixListId,
    // The verifier belongs to the separately approved peered network, never to the Watch VPC.
    verifier: false,
  };
  return {
    ...embeddedNetworkStack(scope),
    scope,
    endpoint: cluster.endpoint,
    subnets: cluster.resourcesVpcConfig.subnetIds,
  };
}

export const EmbeddedNetworkReceipt = z.object({
  clusterArn: z.string().min(1),
  installId: z.string().regex(/^[a-z2-7]{8}$/),
  release: z.string().regex(/^[a-f0-9]{64}$/),
  vpcId: z.string().regex(/^vpc-[a-f0-9]{8,17}$/),
  apiGroup: GroupId,
  s3PrefixList: z.string().regex(/^pl-[a-f0-9]{8,17}$/),
  verifier: z.boolean(),
  stack: z.string().min(1),
  rules_verified_at: z.iso.datetime(),
  network_sha256: z.string().regex(/^[a-f0-9]{64}$/),
  groups: EmbeddedGroups,
  rules: z.array(
    z.object({
      caller: z.enum(["node", "hands", "verifier"]),
      source: GroupId,
      destination: GroupId,
      owner: z.string().regex(/^\d{12}$/),
      ruleId: z.string().regex(/^sgr-(?:[a-f0-9]{8}|[a-f0-9]{17})$/),
      direction: z.literal("ingress"),
      protocol: z.literal("tcp"),
      port: z.literal(443),
    }),
  ),
  endpoints: z.array(z.object({ interface: z.string(), address: z.string(), subnet: z.string() })).min(1),
  subnets: z.array(z.string().regex(/^subnet-[a-f0-9]{8,17}$/)).min(1),
});

export type EmbeddedNetworkReceipt = z.infer<typeof EmbeddedNetworkReceipt>;

export function verifiedNetworkReceipt(bytes: string, cluster: string, install: string, release: string) {
  try {
    const receipt = EmbeddedNetworkReceipt.parse(JSON.parse(bytes));
    if (receipt.clusterArn !== cluster || receipt.installId !== install || receipt.release !== release) return null;
    const reviewed = embeddedNetworkStack(receipt);
    const [, partition, , region, account] = cluster.split(":");
    if (
      receipt.network_sha256 !== reviewed.sha256 ||
      !receipt.stack.startsWith(`arn:${partition}:cloudformation:${region}:${account}:stack/${reviewed.name}/`) ||
      new Set(Object.values(receipt.groups)).size !== Object.keys(receipt.groups).length
    )
      return null;
    const owner = cluster.split(":")[4];
    const sources = {
      node: receipt.groups.NodeSecurityGroupId,
      hands: receipt.groups.HandsSecurityGroupId,
      ...(receipt.verifier && receipt.groups.VerifierSecurityGroupId
        ? { verifier: receipt.groups.VerifierSecurityGroupId }
        : {}),
    } as const;
    if (receipt.verifier !== (receipt.groups.VerifierSecurityGroupId !== undefined)) return null;
    const callers = new Set(receipt.rules.map((rule) => rule.caller));
    if (
      callers.size !== Object.keys(sources).length ||
      callers.size !== receipt.rules.length ||
      new Set(receipt.rules.map((rule) => rule.ruleId)).size !== receipt.rules.length
    )
      return null;
    for (const rule of receipt.rules)
      if (rule.source !== sources[rule.caller] || rule.destination !== receipt.apiGroup || rule.owner !== owner)
        return null;
    if (!receipt.endpoints.every((endpoint) => receipt.subnets.includes(endpoint.subnet))) return null;
    return receipt;
  } catch {
    return null;
  }
}

export function sameNetworkScope(original: InstallNetwork, current: InstallNetwork): boolean {
  return (
    embeddedNetworkStack({ ...original, release: current.release }).template === embeddedNetworkStack(current).template
  );
}

export function originalNetworkReview(
  template: string,
  partition: string,
  account: string,
  region: string,
  install: string,
) {
  try {
    const scope = InstallNetwork.parse(JSON.parse(template).Metadata);
    if (
      scope.installId !== install ||
      !scope.clusterArn.startsWith(`arn:${partition}:eks:${region}:${account}:cluster/`)
    )
      return null;
    const reviewed = embeddedNetworkStack(scope);
    return reviewed.template === template ? { ...reviewed, scope } : null;
  } catch {
    return null;
  }
}

export async function administratorNetworkSurvivors(
  credentials: CredentialSnapshot,
  region: string,
  vpc: string,
  account: string,
  install: string,
  groups: EmbeddedGroups,
  transport?: Transport,
) {
  const ec2 = ec2Client({ region, credentials: () => credentials, transport });
  const bounds = { maxPages: 64, maxItems: 4096 };
  const owned = new Set(Object.values(groups));
  const live = await collectPages(
    (token) => ec2.describeSecurityGroups({ filters: [{ name: "vpc-id", values: [vpc] }] }, token),
    bounds,
  );
  const foreign = [];
  const remaining = [];
  for (const group of live) {
    if (group.vpcId !== vpc) throw new Error("The security group inventory names another VPC.");
    if (owned.has(group.groupId)) {
      remaining.push(group.groupId);
      if (
        group.ownerId !== account ||
        !group.tags.some((tag) => tag.key === "wardensec:install" && tag.value === install) ||
        !group.tags.some((tag) => tag.key === "wardensec:network-owner" && tag.value === "administrator")
      )
        throw new Error("An administrator group differs from the original owner or install.");
    } else {
      const rules = await collectPages((token) => ec2.describeSecurityGroupRules(group.groupId, token), bounds);
      for (const rule of customerGroupReferences(rules, owned)) {
        foreign.push({
          ruleId: rule.ruleId,
          groupId: group.groupId,
          owner: group.ownerId,
          source: rule.referencedGroupId,
        });
      }
    }
  }
  const attached = await collectPages(
    (token) =>
      ec2.describeNetworkInterfaces(
        {
          filters: [
            { name: "vpc-id", values: [vpc] },
            { name: "group-id", values: [...owned] },
          ],
        },
        token,
      ),
    bounds,
  );
  if (attached.some((eni) => eni.vpcId !== vpc || !eni.groups.some((group) => owned.has(group.groupId))))
    throw new Error("The interface inventory differs from the reviewed network.");
  return { references: foreign, attachments: attached.map((eni) => eni.networkInterfaceId), groups: remaining };
}

export class NetworkStackServiceRole extends Error {
  constructor(arn: string) {
    super(
      `CloudFormation records service role ${arn} on the administrator network stack. Nothing was deleted. Review the role and stack in CloudFormation and have an account administrator remove the stack there.`,
    );
  }
}

export async function removeAdministratorNetwork(admin: AwsCaller, reviewed: ReviewedNetwork, stackId: string) {
  const live = await readStack(admin, reviewed.name, undefined, { conclusive: true });
  if (!live || live.id !== stackId || live.name !== reviewed.name)
    throw new Error("The reviewed network stack identity could not be verified.");
  if (live.roleArn !== undefined) throw new NetworkStackServiceRole(live.roleArn);
  await admin.call(
    "cloudformation",
    "DeleteStack",
    {
      StackName: stackId,
      ClientRequestToken: `wardensec-network-remove-${reviewed.sha256}`,
    },
    z.unknown(),
  );
}

export async function networkPeerReferences(admin: AwsCaller, groups: EmbeddedGroups) {
  const { SecurityGroupReferenceSet } = await admin.call(
    "ec2",
    "DescribeSecurityGroupReferences",
    {
      GroupId: Object.values(groups),
    },
    z.object({
      SecurityGroupReferenceSet: z.array(
        z.object({
          GroupId: GroupId,
          ReferencingVpcId: z.string().regex(/^vpc-[a-f0-9]{8,17}$/),
        }),
      ),
    }),
  );
  return SecurityGroupReferenceSet;
}

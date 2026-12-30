import { z } from "zod";
import { AwsError } from "../awslite/http.js";
import { list, num, opt, req, str, struct } from "../awslite/shape.js";
import { AwsCallError, type AwsCaller, callAllPages } from "./aws-call.js";
import { pendingKeyDeletion, type SignedClient } from "./retained.js";

// The tagging index is not the account: it lists a resource for a while after its deletion, and some services keep a
// deleted resource's record, tags and all. So each ARN the after-uninstall search finds is read from its own service,
// by its exact id, read-only, and is one of:
//   gone    the service has no such resource: the index is behind, and the ARN is reported as stale;
//   record  the service lists it in a state its API documents for a deleted resource or one being deleted, which AWS
//           erases by itself: NAT gateway, peering connection and VPC endpoint deleting or deleted; instance
//           shutting-down or terminated; volume deleting or deleted; KMS key PendingDeletion and a secret with a
//           DeletedDate (each with its date); ECS cluster INACTIVE, service DRAINING or INACTIVE, task STOPPED, task
//           signing profile Canceled; stack DELETE_COMPLETE;
//   stands  it exists in any other state (an INACTIVE task definition included: AWS keeps those until deleted), or the
//           search has no reader for its kind and takes the index's word;
//   unread  the read failed, was refused, or answered other than exactly this resource. Never guessed.
// Network interfaces, VPCs, subnets, security groups, internet gateways, route tables, addresses, log groups, user
// pools and certificates have no deleted state: each is gone or stands.

export type TagState =
  | { readonly is: "gone" | "stands" }
  | { readonly is: "record"; readonly state: string; readonly until?: number }
  /** `read`: the AWS CLI command that reads its state, for a person to run. */
  | {
      readonly is: "unread";
      readonly read: string;
      /** AWS refused the read for want of permission: not a server error, throttling or a lost connection. */
      readonly denied?: true;
    };

export interface StateReaders {
  /** The administrator's SDK caller, held to the uninstall's door. */
  readonly admin: AwsCaller;
  /** Signed awslite JSON clients for the services the SDK door has no client for (KMS, ECS, Secrets Manager, Logs). */
  readonly signed: SignedClient;
  readonly now: () => number;
}

const ARN = /^arn:(aws(?:-[a-z]+)*):([a-z0-9-]+):([a-z0-9-]*):([0-9]{12}):(.+)$/;
const STATE = /^[A-Za-z][A-Za-z_-]{0,31}$/;
const GONE: TagState = { is: "gone" };
const STANDS: TagState = { is: "stands" };

type Item = Record<string, unknown>;
const Items = (field: string) => z.object({ [field]: z.array(z.object({}).passthrough()) });

interface Ec2Kind {
  readonly id: RegExp;
  readonly key: string;
  readonly notFound: string;
  readonly cli: string;
  readonly flag: string;
  readonly state?: (o: Item) => unknown;
  readonly records?: readonly string[];
}

const DELETED = ["deleting", "deleted"];
const field = (o: Item, k: string): unknown => (typeof o[k] === "object" && o[k] !== null ? o[k] : {});
const EC2: Readonly<Record<string, Ec2Kind>> = {
  natgateway: {
    id: /^nat-[0-9a-f]{8,17}$/,
    key: "NatGatewayId",
    notFound: "NatGatewayNotFound InvalidNatGatewayID.NotFound",
    cli: "describe-nat-gateways",
    flag: "--nat-gateway-ids",
    state: (o) => o.State,
    records: DELETED,
  },
  "vpc-peering-connection": {
    id: /^pcx-[0-9a-f]{8,17}$/,
    key: "VpcPeeringConnectionId",
    notFound: "InvalidVpcPeeringConnectionID.NotFound",
    cli: "describe-vpc-peering-connections",
    flag: "--vpc-peering-connection-ids",
    state: (o) => (field(o, "Status") as Item).Code,
    records: DELETED,
  },
  "vpc-endpoint": {
    id: /^vpce-[0-9a-f]{8,17}$/,
    key: "VpcEndpointId",
    notFound: "InvalidVpcEndpointId.NotFound",
    cli: "describe-vpc-endpoints",
    flag: "--vpc-endpoint-ids",
    state: (o) => o.State,
    records: DELETED,
  },
  instance: {
    id: /^i-[0-9a-f]{8,17}$/,
    key: "InstanceId",
    notFound: "InvalidInstanceID.NotFound",
    cli: "describe-instances",
    flag: "--instance-ids",
    state: (o) => (field(o, "State") as Item).Name,
    records: ["shutting-down", "terminated"],
  },
  volume: {
    id: /^vol-[0-9a-f]{8,17}$/,
    key: "VolumeId",
    notFound: "InvalidVolume.NotFound",
    cli: "describe-volumes",
    flag: "--volume-ids",
    state: (o) => o.State,
    records: DELETED,
  },
  "network-interface": {
    id: /^eni-[0-9a-f]{8,17}$/,
    key: "NetworkInterfaceId",
    notFound: "InvalidNetworkInterfaceID.NotFound",
    cli: "describe-network-interfaces",
    flag: "--network-interface-ids",
  },
  vpc: {
    id: /^vpc-[0-9a-f]{8,17}$/,
    key: "VpcId",
    notFound: "InvalidVpcID.NotFound",
    cli: "describe-vpcs",
    flag: "--vpc-ids",
  },
  subnet: {
    id: /^subnet-[0-9a-f]{8,17}$/,
    key: "SubnetId",
    notFound: "InvalidSubnetID.NotFound",
    cli: "describe-subnets",
    flag: "--subnet-ids",
  },
  "security-group": {
    id: /^sg-[0-9a-f]{8,17}$/,
    key: "GroupId",
    notFound: "InvalidGroup.NotFound",
    cli: "describe-security-groups",
    flag: "--group-ids",
  },
  "internet-gateway": {
    id: /^igw-[0-9a-f]{8,17}$/,
    key: "InternetGatewayId",
    notFound: "InvalidInternetGatewayID.NotFound",
    cli: "describe-internet-gateways",
    flag: "--internet-gateway-ids",
  },
  "route-table": {
    id: /^rtb-[0-9a-f]{8,17}$/,
    key: "RouteTableId",
    notFound: "InvalidRouteTableID.NotFound",
    cli: "describe-route-tables",
    flag: "--route-table-ids",
  },
  "elastic-ip": {
    id: /^eipalloc-[0-9a-f]{8,17}$/,
    key: "AllocationId",
    notFound: "InvalidAllocationID.NotFound",
    cli: "describe-addresses",
    flag: "--allocation-ids",
  },
};

/** The items EC2 answers for one id, every page read. */
async function ec2Items(admin: AwsCaller, kind: string, id: string, region: string): Promise<readonly Item[]> {
  const at = { region };
  const all = (pages: readonly Item[], f: string) => pages.flatMap((p) => p[f] as Item[]);
  switch (kind) {
    case "natgateway":
      return all(
        await callAllPages(admin, "ec2", "DescribeNatGateways", { NatGatewayIds: [id] }, Items("NatGateways"), at),
        "NatGateways",
      );
    case "vpc-peering-connection":
      return all(
        await callAllPages(
          admin,
          "ec2",
          "DescribeVpcPeeringConnections",
          { VpcPeeringConnectionIds: [id] },
          Items("VpcPeeringConnections"),
          at,
        ),
        "VpcPeeringConnections",
      );
    case "vpc-endpoint":
      return all(
        await callAllPages(admin, "ec2", "DescribeVpcEndpoints", { VpcEndpointIds: [id] }, Items("VpcEndpoints"), at),
        "VpcEndpoints",
      );
    case "instance":
      // An instance sits in its reservation; a reservation that holds no list of them is not an answer.
      return all(
        await callAllPages(admin, "ec2", "DescribeInstances", { InstanceIds: [id] }, Items("Reservations"), at),
        "Reservations",
      ).flatMap((r) => (Array.isArray(r.Instances) ? (r.Instances as Item[]) : [{}]));
    case "volume":
      return all(
        await callAllPages(admin, "ec2", "DescribeVolumes", { VolumeIds: [id] }, Items("Volumes"), at),
        "Volumes",
      );
    case "network-interface":
      return all(
        await callAllPages(
          admin,
          "ec2",
          "DescribeNetworkInterfaces",
          { NetworkInterfaceIds: [id] },
          Items("NetworkInterfaces"),
          at,
        ),
        "NetworkInterfaces",
      );
    case "vpc":
      return all(await callAllPages(admin, "ec2", "DescribeVpcs", { VpcIds: [id] }, Items("Vpcs"), at), "Vpcs");
    case "subnet":
      return all(
        await callAllPages(admin, "ec2", "DescribeSubnets", { SubnetIds: [id] }, Items("Subnets"), at),
        "Subnets",
      );
    case "security-group":
      return all(
        await callAllPages(admin, "ec2", "DescribeSecurityGroups", { GroupIds: [id] }, Items("SecurityGroups"), at),
        "SecurityGroups",
      );
    case "internet-gateway":
      return all(
        await callAllPages(
          admin,
          "ec2",
          "DescribeInternetGateways",
          { InternetGatewayIds: [id] },
          Items("InternetGateways"),
          at,
        ),
        "InternetGateways",
      );
    case "route-table":
      return all(
        await callAllPages(admin, "ec2", "DescribeRouteTables", { RouteTableIds: [id] }, Items("RouteTables"), at),
        "RouteTables",
      );
    default:
      return all(
        [await admin.call("ec2", "DescribeAddresses", { AllocationIds: [id] }, Items("Addresses"), at)],
        "Addresses",
      );
  }
}

/** A state read from AWS, held to a plain word before anyone reads it. */
function stateWord(v: unknown): string {
  if (typeof v !== "string" || !STATE.test(v)) throw new Error("the state is not one AWS documents");
  return v;
}

/** One exactly identified item: its state, a record of a deleted resource, or a refusal. */
function judge(items: readonly Item[], key: string, id: string, k: Pick<Ec2Kind, "state" | "records">): TagState {
  if (items.length === 0) return GONE;
  const [only] = items;
  if (items.length !== 1 || only === undefined || only[key] !== id)
    throw new Error("the answer is not exactly this resource");
  if (k.state === undefined) return STANDS;
  const state = stateWord(k.state(only));
  return k.records?.includes(state.toLowerCase()) ? { is: "record", state } : STANDS;
}

const refusedPermission = (e: unknown): boolean =>
  e instanceof AwsCallError && e.httpStatus === 403 && /^AccessDenied(Exception)?$/.test(e.code);
const codeOf = (e: unknown): string | null => (e instanceof AwsCallError || e instanceof AwsError ? e.code : null);

interface Reader {
  readonly read: () => Promise<TagState>;
  /** The error codes that say the resource does not exist, space-separated. */
  readonly notFound: string;
  readonly command: string;
}

const EcsCluster = struct({
  clusters: opt(
    list(struct({ clusterArn: opt(str({ maxLength: 2048 })), status: opt(str({ maxLength: 64 })) }), { maxItems: 1 }),
  ),
  failures: opt(list(struct({ reason: opt(str({ maxLength: 256 })) }), { maxItems: 1 })),
});
const EcsTaskDefinition = struct({
  taskDefinition: req(
    struct({ taskDefinitionArn: opt(str({ maxLength: 2048 })), status: req(str({ maxLength: 64 })) }),
  ),
});
const EcsTasks = struct({
  tasks: opt(
    list(struct({ taskArn: opt(str({ maxLength: 2048 })), lastStatus: opt(str({ maxLength: 64 })) }), { maxItems: 1 }),
  ),
  failures: opt(list(struct({ reason: opt(str({ maxLength: 256 })) }), { maxItems: 1 })),
});
const EcsServices = struct({
  services: opt(
    list(struct({ serviceArn: opt(str({ maxLength: 2048 })), status: opt(str({ maxLength: 64 })) }), { maxItems: 1 }),
  ),
  failures: opt(list(struct({ reason: opt(str({ maxLength: 256 })) }), { maxItems: 1 })),
});
const Secret = struct({ ARN: opt(str({ maxLength: 2048 })), DeletedDate: opt(num()) });
const LogGroups = struct({
  logGroups: req(list(struct({ logGroupName: req(str({ maxLength: 512 })) }), { maxItems: 50 })),
  nextToken: opt(str({ maxLength: 4096 })),
});
const ECS = "AmazonEC2ContainerServiceV20141113";
const MAX_LOG_PAGES = 50;

/** One answer of ECS's describe calls, held to the ARN asked: the item's status, or null when ECS says it is missing. */
function ecsOne(
  items: readonly { readonly arn?: string | null; readonly status?: string | null }[] | null | undefined,
  failures: readonly { readonly reason?: string | null }[] | null | undefined,
  arn: string,
): string | null {
  const [only] = items ?? [];
  if (only === undefined) {
    if (failures?.[0]?.reason === "MISSING") return null;
    throw new Error("ECS did not describe the resource");
  }
  if (only.arn != null && only.arn !== arn) throw new Error("the answer is not exactly this resource");
  return stateWord(only.status);
}

const ecsState = (status: string | null, records: readonly string[]): TagState =>
  status === null ? GONE : records.includes(status) ? { is: "record", state: status } : STANDS;

function readerOf(x: StateReaders, arn: string, service: string, resource: string, region: string): Reader | null {
  const cli = (command: string) => `aws ${command.replace("{r}", `--region ${region}`)}`;
  if (service === "ec2") {
    const [kind = "", id = "", ...rest] = resource.split("/");
    const k = EC2[kind];
    if (k === undefined || rest.length > 0 || !k.id.test(id)) return null;
    return {
      read: async () => judge(await ec2Items(x.admin, kind, id, region), k.key, id, k),
      notFound: k.notFound,
      command: cli(`ec2 ${k.cli} {r} ${k.flag} ${id}`),
    };
  }
  if (service === "kms" && /^key\/[A-Za-z0-9-]{1,64}$/.test(resource))
    return {
      read: async () => {
        const date = await pendingKeyDeletion(await x.signed("kms", "TrentService", region), arn, x.now);
        return date === null ? STANDS : { is: "record", state: "PendingDeletion", until: date };
      },
      notFound: "NotFoundException",
      command: cli(`kms describe-key {r} --key-id ${arn}`),
    };
  if (service === "secretsmanager" && /^secret:[A-Za-z0-9/_+=.@-]{1,512}$/.test(resource))
    return {
      read: async () => {
        const sm = await x.signed("secretsmanager", "secretsmanager", region);
        const { value } = await sm.call("DescribeSecret", { SecretId: arn }, Secret);
        if (value.ARN != null && value.ARN !== arn) throw new Error("the answer is not exactly this secret");
        if (value.DeletedDate == null) return STANDS;
        const until = value.DeletedDate * 1000;
        if (!Number.isFinite(until)) throw new Error("the secret's deletion date could not be read");
        return { is: "record", state: "deleted", until };
      },
      notFound: "ResourceNotFoundException",
      command: cli(`secretsmanager describe-secret {r} --secret-id ${arn}`),
    };
  if (service === "ecs") {
    const [type = "", ...rest] = resource.split("/");
    if (!rest.every((p) => /^[A-Za-z0-9_.:-]{1,255}$/.test(p))) return null;
    const ecs = () => x.signed("ecs", ECS, region);
    if (type === "cluster" && rest.length === 1)
      return {
        read: async () => {
          const { value } = await (await ecs()).call("DescribeClusters", { clusters: [arn] }, EcsCluster);
          const items = value.clusters?.map((c) => ({ arn: c.clusterArn, status: c.status }));
          return ecsState(ecsOne(items, value.failures, arn), ["INACTIVE"]);
        },
        notFound: "ClusterNotFoundException",
        command: cli(`ecs describe-clusters {r} --clusters ${arn}`),
      };
    if (type === "task-definition" && rest.length === 1)
      return {
        read: async () => {
          const { value } = await (await ecs()).call(
            "DescribeTaskDefinition",
            { taskDefinition: arn },
            EcsTaskDefinition,
          );
          // Deregistration and deletion are separate ECS operations. The removal receipt promises zero
          // revisions of the recorded families, so even DELETE_IN_PROGRESS must still appear in the tally.
          const t = value.taskDefinition;
          return ecsState(ecsOne([{ arn: t.taskDefinitionArn, status: t.status }], [], arn), []);
        },
        notFound: "",
        command: cli(`ecs describe-task-definition {r} --task-definition ${arn}`),
      };
    if (type === "task" && rest.length === 2)
      return {
        read: async () => {
          const { value } = await (await ecs()).call("DescribeTasks", { cluster: rest[0], tasks: [arn] }, EcsTasks);
          const items = value.tasks?.map((t) => ({ arn: t.taskArn, status: t.lastStatus }));
          const status = ecsOne(items, value.failures, arn);
          return ecsState(status === "DELETED" ? null : status, ["STOPPED"]);
        },
        notFound: "ClusterNotFoundException",
        command: cli(`ecs describe-tasks {r} --cluster ${rest[0]} --tasks ${arn}`),
      };
    if (type === "service" && rest.length === 2)
      return {
        read: async () => {
          const r = await (await ecs()).call("DescribeServices", { cluster: rest[0], services: [arn] }, EcsServices);
          const items = r.value.services?.map((s) => ({ arn: s.serviceArn, status: s.status }));
          return ecsState(ecsOne(items, r.value.failures, arn), ["DRAINING", "INACTIVE"]);
        },
        notFound: "ClusterNotFoundException",
        command: cli(`ecs describe-services {r} --cluster ${rest[0]} --services ${arn}`),
      };
    return null;
  }
  if (service === "logs" && /^log-group:[A-Za-z0-9._/#-]{1,512}(?::\*)?$/.test(resource)) {
    const name = resource.slice("log-group:".length).replace(/:\*$/, "");
    return {
      read: async () => {
        const logs = await x.signed("logs", "Logs_20140328", region);
        const tokens = new Set<string>();
        let next: string | undefined;
        for (let page = 0; page < MAX_LOG_PAGES; page++) {
          const input = { logGroupNamePrefix: name, limit: 50, ...(next ? { nextToken: next } : {}) };
          const { value } = await logs.call("DescribeLogGroups", input, LogGroups);
          if (value.logGroups.some((g) => g.logGroupName === name)) return STANDS;
          next = value.nextToken ?? undefined;
          if (!next) return GONE;
          if (tokens.has(next)) break;
          tokens.add(next);
        }
        throw new Error("the log groups could not be read to the end");
      },
      notFound: "ResourceNotFoundException",
      command: cli(`logs describe-log-groups {r} --log-group-name-prefix ${name}`),
    };
  }
  if (service === "cognito-idp" && /^userpool\/[a-z0-9-]+_[A-Za-z0-9]+$/.test(resource)) {
    const id = resource.slice("userpool/".length);
    return {
      read: async () => {
        const r = await x.admin.call(
          "cognito-idp",
          "DescribeUserPool",
          { UserPoolId: id },
          z.object({ UserPool: z.object({ Id: z.string() }) }),
          { region },
        );
        if (r.UserPool.Id !== id) throw new Error("the answer is not exactly this user pool");
        return STANDS;
      },
      notFound: "ResourceNotFoundException",
      command: cli(`cognito-idp describe-user-pool {r} --user-pool-id ${id}`),
    };
  }
  if (service === "signer" && /^\/signing-profiles\/[A-Za-z0-9_]{2,64}$/.test(resource)) {
    const name = resource.slice("/signing-profiles/".length);
    return {
      read: async () => {
        const r = await x.admin.call(
          "signer",
          "GetSigningProfile",
          { profileName: name },
          z.object({ arn: z.string(), status: z.string() }),
          { region },
        );
        if (r.arn !== arn) throw new Error("the answer is not exactly this signing profile");
        const state = stateWord(r.status);
        return state === "Canceled" ? { is: "record", state } : STANDS;
      },
      notFound: "ResourceNotFoundException",
      command: cli(`signer get-signing-profile {r} --profile-name ${name}`),
    };
  }
  if (service === "cloudformation" && /^stack\/[A-Za-z][A-Za-z0-9-]{0,127}\/[0-9a-f-]{36}$/.test(resource))
    return {
      read: async () => {
        const pages = await callAllPages(
          x.admin,
          "cloudformation",
          "DescribeStacks",
          { StackName: arn },
          z.object({ Stacks: z.array(z.object({ StackId: z.string(), StackStatus: z.string() })) }),
          { region },
        );
        const stacks = pages.flatMap((p) => p.Stacks);
        if (stacks.length !== 1 || stacks[0]?.StackId !== arn) throw new Error("the answer is not exactly this stack");
        const state = stateWord(stacks[0].StackStatus);
        return state === "DELETE_COMPLETE" ? { is: "record", state } : STANDS;
      },
      notFound: "ValidationError",
      command: cli(`cloudformation describe-stacks {r} --stack-name ${arn}`),
    };
  if (service === "acm" && /^certificate\/[0-9a-f-]{36}$/.test(resource))
    return {
      read: async () => {
        const r = await x.admin.call(
          "acm",
          "DescribeCertificate",
          { CertificateArn: arn },
          z.object({ Certificate: z.object({ CertificateArn: z.string() }) }),
          { region },
        );
        if (r.Certificate.CertificateArn !== arn) throw new Error("the answer is not exactly this certificate");
        return STANDS;
      },
      notFound: "ResourceNotFoundException",
      command: cli(`acm describe-certificate {r} --certificate-arn ${arn}`),
    };
  return null;
}

/**
 * What one ARN the tag search lists really is, read from its own service in its own account and Region. An ARN of
 * another partition, account or Region than the place it was listed in is not read, and stands.
 */
export async function tagState(
  x: StateReaders,
  arn: string,
  place: { readonly account: string; readonly region: string; readonly partition: string },
): Promise<TagState> {
  const bucket = /^arn:(aws(?:-[a-z]+)*):s3:::([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])$/.exec(arn);
  if (bucket?.[1] === place.partition && bucket[2] !== undefined) {
    try {
      await x.admin.call(
        "s3",
        "GetBucketTagging",
        { Bucket: bucket[2], ExpectedBucketOwner: place.account },
        z.object({}),
        { region: place.region },
      );
      return STANDS;
    } catch (error) {
      const code = codeOf(error);
      // A bucket without tags answers NoSuchTagSet: it stands all the same.
      return code === "NoSuchBucket"
        ? GONE
        : code === "NoSuchTagSet"
          ? STANDS
          : {
              is: "unread",
              read: `aws s3api get-bucket-tagging --region ${place.region} --bucket ${bucket[2]} --expected-bucket-owner ${place.account}`,
              ...(refusedPermission(error) ? { denied: true } : {}),
            };
    }
  }
  const m = ARN.exec(arn);
  if (m === null || m[1] !== place.partition || m[3] !== place.region || m[4] !== place.account) return STANDS;
  const reader = readerOf(x, arn, m[2] as string, m[5] as string, place.region);
  if (reader === null) return STANDS;
  try {
    return await reader.read();
  } catch (e) {
    const code = codeOf(e);
    return code !== null && reader.notFound.split(" ").includes(code) ? GONE : { is: "unread", read: reader.command };
  }
}

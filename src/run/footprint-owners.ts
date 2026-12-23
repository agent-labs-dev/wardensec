import { DescribeAddressesCommand, DescribeInstancesCommand, type EC2Client, type Instance } from "@aws-sdk/client-ec2";
import { DescribeTasksCommand, type ECSClient } from "@aws-sdk/client-ecs";
import { DescribeNodegroupCommand, type EKSClient, type Nodegroup } from "@aws-sdk/client-eks";
import { parseArn, type TaggedResource } from "../footprint/live.js";
import type { AwsPlace } from "../footprint/record.js";
import { scanRead, scanReadPass } from "./scan-read.js";

// A sweep can see the same group through both the stack and several instances. Share one EKS answer per place and
// physical id. The cluster template binds min, max and desired size to NodeCount, even while nodes are being replaced.
export function footprintNodeGroups(eks: (place: AwsPlace) => EKSClient) {
  const reads = new Map<string, Promise<Nodegroup | undefined>>();
  return (place: AwsPlace, id: string) => {
    const parts = /^([A-Za-z0-9][A-Za-z0-9_-]{0,99})\/([A-Za-z0-9][A-Za-z0-9_-]{0,62})$/.exec(id);
    if (!parts) return Promise.resolve(undefined);
    const key = `${place.account}/${place.region}/${id}`;
    let read = reads.get(key);
    if (!read) {
      read = scanReadPass("footprint_eks_nodegroup", () =>
        eks(place).send(
          new DescribeNodegroupCommand({
            clusterName: parts[1],
            nodegroupName: parts[2],
          }),
        ),
      ).then((result) => result.nodegroup);
      reads.set(key, read);
    }
    return read;
  };
}

/** Resolve physical IDs that the tag listing alone cannot relate to a declared resource. */
export async function footprintOwners(
  place: AwsPlace,
  arns: readonly string[],
  clients: {
    ec2: () => EC2Client;
    ecs: () => ECSClient;
    eks: () => EKSClient;
    nodeGroup?: ReturnType<typeof footprintNodeGroups>;
  },
  onFailure?: (api: string, error: unknown) => void,
): Promise<TaggedResource[]> {
  const rows = new Map<string, TaggedResource>(arns.map((arn) => [arn, { arn }]));
  const tasks: string[] = [];
  const instances = new Map<string, string>();
  const addresses = new Map<string, string>();
  for (const arn of arns) {
    const a = parseArn(arn);
    if (a?.account !== place.account || a.region !== place.region) continue;
    if (a.service === "ecs" && /^task\/wardensec\/[a-f0-9]{32}$/.test(a.resource)) tasks.push(arn);
    if (a.service === "ec2" && /^instance\/i-[a-f0-9]{8,17}$/.test(a.resource))
      instances.set(a.resource.slice("instance/".length), arn);
    if (a.service === "ec2" && /^elastic-ip\/eipalloc-[a-f0-9]+$/.test(a.resource)) {
      addresses.set(a.resource.slice("elastic-ip/".length), arn);
    }
  }
  const unread = (arn: string) => rows.set(arn, { arn, ownershipUnread: true });
  const ids = [...addresses.keys()];
  for (let i = 0; i < ids.length; i += 100) {
    for (const id of ids.slice(i, i + 100)) unread(addresses.get(id) as string);
    const addrRead = await scanRead("footprint_ec2_addresses", () =>
      clients
        .ec2()
        .send(new DescribeAddressesCommand({ Filters: [{ Name: "allocation-id", Values: ids.slice(i, i + 100) }] })),
    );
    if (addrRead.kind === "gap") {
      onFailure?.("ec2:DescribeAddresses", addrRead.gap.error);
    }
    const result = addrRead.kind === "ok" ? addrRead.value : null;
    for (const address of result?.Addresses ?? []) {
      const arn = addresses.get(address.AllocationId ?? "");
      if (arn && address.PublicIp) rows.set(arn, { arn, publicIp: address.PublicIp });
    }
  }
  let incomplete = false;
  const ec2Arn = (kind: string, id: string) =>
    `arn:${parseArn(arns[0] ?? "")?.partition ?? "aws"}:ec2:${place.region}:${place.account}:${kind}/${id}`;
  // The Auto Scaling groups EKS reports for a node group, read once per group: "gone" when EKS knows no such group,
  // "unread" when it did not answer.
  const nodeGroup = clients.nodeGroup ?? footprintNodeGroups(clients.eks);
  const groups = new Map<string, Promise<ReadonlySet<string> | "gone" | "unread">>();
  const groupsOf = (cluster: string, group: string) => {
    const key = `${cluster}/${group}`;
    let read = groups.get(key);
    if (read === undefined) {
      read = scanRead("footprint_eks_nodegroup", () => nodeGroup(place, key)).then(
        (r): ReadonlySet<string> | "gone" | "unread" => {
          if (r.kind === "ok") {
            return new Set((r.value?.resources?.autoScalingGroups ?? []).flatMap((g) => (g.name ? [g.name] : [])));
          }
          if (r.kind === "gap") {
            if ((r.gap.error as { name?: string })?.name === "ResourceNotFoundException") return "gone";
            onFailure?.("eks:DescribeNodegroup", r.gap.error);
          }
          return "unread";
        },
      );
      groups.set(key, read);
    }
    return read;
  };
  // An EKS managed node group's instance belongs to the group when the Auto Scaling group that launched it, which AWS
  // alone writes into the reserved tag aws:autoscaling:groupName, is one EKS reports for the group the instance's eks:
  // tags name. The eks: tags are ordinary tags anyone who can tag the instance can set, so they only say which group to
  // ask about. A volume or interface it launched with is the group's only when it is deleted with the instance
  // (DeleteOnTermination): one that outlives the group is not promised to go with it. A group EKS did not answer for
  // leaves the instance unread, never clean.
  const ownInstance = async (instance: Instance) => {
    const arn = instances.get(instance.InstanceId ?? "");
    const tag = (key: string) => instance.Tags?.find((t) => t.Key === key)?.Value;
    const cluster = tag("eks:cluster-name");
    const group = tag("eks:nodegroup-name");
    const launchedBy = tag("aws:autoscaling:groupName");
    if (!arn) return;
    rows.set(arn, { arn });
    if (
      !cluster ||
      !group ||
      !launchedBy ||
      !/^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(cluster) ||
      !/^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$/.test(group)
    )
      return;
    const asgs = await groupsOf(cluster, group);
    if (asgs === "unread") {
      rows.set(arn, { arn, ownershipUnread: true, unreadNodeGroup: `${cluster}/${group}` });
      return;
    }
    if (asgs === "gone" || !asgs.has(launchedBy)) return;
    const nodeGroupOwner = `${cluster}/${group}`;
    rows.set(arn, { arn, nodeGroupOwner });
    const children = [
      ...(instance.BlockDeviceMappings ?? []).flatMap((m) =>
        m.Ebs?.DeleteOnTermination === true && m.Ebs.VolumeId && /^vol-[a-f0-9]+$/.test(m.Ebs.VolumeId)
          ? [ec2Arn("volume", m.Ebs.VolumeId)]
          : [],
      ),
      ...(instance.NetworkInterfaces ?? []).flatMap((n) =>
        n.Attachment?.DeleteOnTermination === true &&
        n.NetworkInterfaceId &&
        /^eni-[a-f0-9]+$/.test(n.NetworkInterfaceId)
          ? [ec2Arn("network-interface", n.NetworkInterfaceId)]
          : [],
      ),
    ];
    for (const child of children) if (rows.has(child)) rows.set(child, { arn: child, nodeGroupOwner });
  };
  const describe = async (ids: readonly string[]): Promise<Instance[] | unknown> => {
    const res = await scanRead("footprint_ec2_instances", () =>
      clients.ec2().send(new DescribeInstancesCommand({ InstanceIds: [...ids] })),
    );
    if (res.kind === "ok") return (res.value.Reservations ?? []).flatMap((v) => v.Instances ?? []);
    if (res.kind === "gap") {
      if ((res.gap.error as { name?: string })?.name !== "InvalidInstanceID.NotFound") {
        onFailure?.("ec2:DescribeInstances", res.gap.error);
      }
      return res.gap.error;
    }
    return [];
  };
  const instanceIds = [...instances.keys()];
  for (let i = 0; i < instanceIds.length; i += 100) {
    const batch = instanceIds.slice(i, i + 100);
    for (const id of batch) unread(instances.get(id) as string);
    let read = await describe(batch);
    // One id EC2 does not know refuses the whole call: each is then read alone, and one that is gone stays unowned.
    if (!Array.isArray(read) && (read as { name?: string })?.name === "InvalidInstanceID.NotFound") {
      read = [];
      for (const id of batch) {
        const one = await describe([id]);
        if (Array.isArray(one)) (read as Instance[]).push(...one);
        else if ((one as { name?: string })?.name === "InvalidInstanceID.NotFound")
          rows.set(instances.get(id) as string, { arn: instances.get(id) as string });
      }
    }
    for (const instance of Array.isArray(read) ? read : []) await ownInstance(instance);
  }
  incomplete ||= instanceIds.some((id) => rows.get(instances.get(id) as string)?.ownershipUnread === true);
  for (let i = 0; i < tasks.length; i += 100) {
    const batch = tasks.slice(i, i + 100);
    for (const arn of batch) unread(arn);
    const taskRead = await scanRead("footprint_ecs_tasks", () =>
      clients.ecs().send(new DescribeTasksCommand({ cluster: "wardensec", tasks: batch })),
    );
    if (taskRead.kind === "gap") {
      onFailure?.("ecs:DescribeTasks", taskRead.gap.error);
    }
    const result = taskRead.kind === "ok" ? taskRead.value : null;
    for (const task of result?.tasks ?? []) {
      const arn = task.taskArn;
      if (!arn || !batch.includes(arn) || !task.taskDefinitionArn) continue;
      const taskOwner = { cluster: "wardensec", definition: task.taskDefinitionArn };
      rows.set(arn, { arn, taskOwner });
      for (const attachment of task.attachments ?? []) {
        if (attachment.type !== "ElasticNetworkInterface") continue;
        const id = attachment.details?.find((d) => d.name === "networkInterfaceId")?.value;
        if (!id || !/^eni-[a-f0-9]+$/.test(id)) continue;
        const eni = `arn:${parseArn(arn)?.partition}:ec2:${place.region}:${place.account}:network-interface/${id}`;
        if (rows.has(eni)) rows.set(eni, { arn: eni, taskOwner });
      }
    }
    incomplete ||= batch.some((arn) => rows.get(arn)?.ownershipUnread === true);
  }
  if (incomplete) {
    for (const row of rows.values()) {
      const a = parseArn(row.arn);
      if (
        a?.service === "ec2" &&
        a.account === place.account &&
        a.region === place.region &&
        (a.resource.startsWith("network-interface/") || a.resource.startsWith("volume/")) &&
        !row.taskOwner &&
        !row.nodeGroupOwner
      )
        unread(row.arn);
    }
  }
  return [...rows.values()];
}

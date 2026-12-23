import { taskRules } from "../actions/ecs.js";
import { ECS_GROUP_TAG, sameNetwork, type TaskNetwork, taskNetwork, taskOf } from "../actions/table.js";
import { Answer, answerOf, type Clock, type Hand, type Obj, readBackLoop } from "./common.js";

export const TASK_OPS = ["isolate_task_rules", "restore_task_rules"] as const;
type Tags = readonly { key: string; value: string }[];
type Page<T> = Promise<{ items: readonly T[]; next: string | null }>;
interface Owned {
  ownerId: string | null;
  vpcId: string | null;
  tags: Tags;
}
export interface EcsIsolationApi {
  describeTask(
    cluster: string,
    arn: string,
  ): Promise<{
    taskArn: string;
    clusterArn: string;
    taskDefinitionArn: string;
    lastStatus: string;
    desiredStatus: string;
    group: string;
    tags: readonly { key: string; value: string | null }[];
    attachments: readonly { type: string; status: string; details: readonly { name: string; value: string }[] }[];
  } | null>;
  describeNetworkInterfaces(
    query: { ids: string[] } | { filters: { name: "group-id"; values: string[] }[] },
    token: string | null,
  ): Page<
    Owned & {
      networkInterfaceId: string;
      status: string | null;
      description: string | null;
      privateIpAddress: string | null;
      groups: readonly { groupId: string }[];
    }
  >;
  describeSecurityGroups(
    query: { ids: string[] },
    token: null,
  ): Page<Owned & { groupId: string; groupName: string; ingressEntries: number; egressEntries: number }>;
  describeSecurityGroupRules(
    group: string,
    token: string | null,
  ): Page<{
    ruleId: string;
    groupId: string;
    tags?: Tags;
    description?: string;
    isEgress: boolean;
    ipProtocol: string;
    fromPort: number | null;
    toPort: number | null;
    cidrIpv4: string | null;
    cidrIpv6: string | null;
    prefixListId: string | null;
    referencedGroupId: string | null;
  }>;
  modifyTaskRules(group: string, rules: ReturnType<typeof taskRules>): Promise<string | null>;
}
type Reader = Omit<EcsIsolationApi, "modifyTaskRules">;
function refuse(): never {
  throw new Answer("TaskNetworkUnproven");
}
const reserved = /(?:^|[^a-z])warden|^aws:cloudformation:|^kubernetes\.io\/|^eks:|^terraform/i;
const fenced = (tags: readonly { key: string; value: string | null }[]) =>
  tags.some((t) => reserved.test(t.key) || reserved.test(t.value ?? ""));

function optedIn(tags: readonly { key: string; value: string }[] | undefined, id: string) {
  return (
    tags?.filter((x) => x.key === ECS_GROUP_TAG).length === 1 &&
    tags.some((x) => x.key === ECS_GROUP_TAG && x.value === id) &&
    !fenced(tags.filter((x) => x.key !== ECS_GROUP_TAG))
  );
}

export async function attachedTask(reader: Reader, target: Obj) {
  const t = taskOf(target) ?? refuse();
  const task = await reader.describeTask(t.cluster, t.arn);
  if (task === null) return null;
  if (task.taskArn !== t.arn || task.clusterArn !== `${t.prefix}:cluster/${t.cluster}`) refuse();
  // Only the terminal state proves loss of the pinned task. A requested stop can still be in flight.
  if (task.lastStatus === "STOPPED") return null;
  const [attachment] = task.attachments;
  const ids = attachment?.details.filter((x) => x.name === "networkInterfaceId") ?? [];
  const family = task.group.slice(7);
  if (
    task.lastStatus !== "RUNNING" ||
    task.desiredStatus !== "RUNNING" ||
    fenced(task.tags) ||
    !/^family:[A-Za-z0-9_-]{1,255}$/.test(task.group) ||
    reserved.test(family) ||
    task.taskDefinitionArn !==
      t.prefix + ":task-definition/" + family + ":" + task.taskDefinitionArn.split(":").pop() ||
    !/:[1-9][0-9]{0,9}$/.test(task.taskDefinitionArn) ||
    task.attachments.length !== 1 ||
    attachment?.type !== "ElasticNetworkInterface" ||
    attachment.status !== "ATTACHED" ||
    ids.length !== 1 ||
    !/^eni-[0-9a-f]{17}$/.test(ids[0]?.value ?? "")
  )
    refuse();
  return { ...t, eni: ids[0]?.value ?? refuse() };
}

// Filtered EC2 pages may be empty before the last match. Require a complete listing even at the item limit.
async function filtered<T>(maxItems: number, read: (token: string | null) => Page<T>): Promise<T[]> {
  const items: T[] = [];
  const seen = new Set<string>();
  let token: string | null = null;
  for (let page = 0; page < 10; page++) {
    const result = await read(token);
    if (items.length + result.items.length > maxItems) refuse();
    items.push(...result.items);
    token = result.next;
    if (token === null) return items;
    if (!token || seen.has(token)) refuse();
    seen.add(token);
  }
  return refuse();
}

export async function readTaskNetwork(reader: Reader, target: Obj) {
  const t = await attachedTask(reader, target);
  if (!t) throw new Answer("TargetIdentityMissing");
  const first = await reader.describeNetworkInterfaces({ ids: [t.eni] }, null);
  const id = first.items[0]?.groups[0]?.groupId;
  if (first.next !== null || first.items.length !== 1 || first.items[0]?.networkInterfaceId !== t.eni || !id) refuse();
  const [eni] = await filtered(1, (token) =>
    reader.describeNetworkInterfaces({ filters: [{ name: "group-id", values: [id] }] }, token),
  );
  if (
    !eni ||
    eni.networkInterfaceId !== t.eni ||
    eni.ownerId !== target.account ||
    eni.status !== "in-use" ||
    !eni.vpcId ||
    eni.groups.length !== 1 ||
    eni.groups[0]?.groupId !== id ||
    fenced(eni.tags) ||
    reserved.test(eni.description ?? "")
  )
    refuse();
  const groups = await reader.describeSecurityGroups({ ids: [id] }, null);
  const [group] = groups.items;
  if (
    groups.next !== null ||
    groups.items.length !== 1 ||
    !group ||
    group.groupId !== id ||
    group.ownerId !== target.account ||
    group.vpcId !== eni.vpcId ||
    group.groupName === "default" ||
    reserved.test(group.groupName) ||
    !optedIn(group.tags, t.id)
  )
    refuse();
  const rules = await filtered(2, (token) => reader.describeSecurityGroupRules(id, token));
  const ingress = rules.find((x) => !x.isEgress);
  const egress = rules.find((x) => x.isEgress);
  if (
    !ingress ||
    ingress.ipProtocol !== "tcp" ||
    group.ingressEntries !== 1 ||
    group.egressEntries !== (egress ? 1 : 0) ||
    rules.length !== 1 + group.egressEntries ||
    (egress &&
      (egress.ipProtocol !== "-1" ||
        (egress.fromPort !== null && egress.fromPort !== -1) ||
        (egress.toPort !== null && egress.toPort !== -1))) ||
    rules.some(
      (x) =>
        x.groupId !== id ||
        !optedIn(x.tags, t.id) ||
        x.description !== undefined ||
        x.cidrIpv6 !== null ||
        x.prefixListId !== null ||
        x.referencedGroupId !== null ||
        (x.cidrIpv4 !== "0.0.0.0/0" && x.cidrIpv4 !== `${eni.privateIpAddress}/32`),
    )
  )
    refuse();
  const network =
    taskNetwork({
      GroupId: id,
      InterfaceId: t.eni,
      Address: eni.privateIpAddress,
      IngressId: ingress.ruleId,
      FromPort: ingress.fromPort,
      ToPort: ingress.toPort,
      EgressId: egress?.ruleId ?? null,
    }) ?? refuse();
  const held = rules.filter((x) => x.cidrIpv4 === `${network.Address}/32`).length;
  return { network, isolated: held > 0, full: held === rules.length };
}

interface Ports extends Clock {
  readonly reader: Reader;
  readonly target: Obj;
  readonly writer: (call: Obj) => Pick<EcsIsolationApi, "modifyTaskRules">;
  readonly protectedResource: (id: string) => boolean;
}

export function taskHand(p: Ports): Hand {
  function checked(c: Obj) {
    const n = taskNetwork(c.params);
    const undo = c.op === "restore_task_rules";
    if (
      !taskOf(p.target) ||
      !n ||
      c.account !== p.target.account ||
      c.region !== p.target.region ||
      c.resource_arn !== p.target.arn ||
      (!undo && c.op !== "isolate_task_rules")
    )
      throw new Answer("TaskBindingInvalid");
    return { n, undo };
  }
  async function current(n: TaskNetwork) {
    const live = await readTaskNetwork(p.reader, p.target);
    if (!sameNetwork(n, live.network)) throw new Answer("TaskNetworkChanged");
    if ([n.InterfaceId, n.GroupId, n.IngressId, n.EgressId].some((id) => id !== null && p.protectedResource(id)))
      throw new Answer("ProtectedTarget");
    return live;
  }
  async function effect(c: Obj) {
    const { n, undo } = checked(c);
    const live = await current(n);
    return undo ? !live.isolated : live.full;
  }
  return {
    async prior(_h, draft) {
      const { n, undo } = checked({ ...draft });
      if (undo) return undefined;
      if ((await current(n)).isolated) throw new Answer("TaskNetworkChanged");
      return n;
    },
    async call(_h, c) {
      try {
        const { n, undo } = checked(c);
        if (!undo && !sameNetwork(n, c.recorded_prior)) throw new Answer("TaskPriorChanged");
        const { isolated } = await current(n);
        if (isolated !== undo) return { outcome: undo ? "already" : "TaskNetworkChanged" };
        const request = await p.writer(c).modifyTaskRules(n.GroupId, taskRules(n, undo));
        if (undo && !(await readBackLoop(p, [c], effect))) throw new Error("Task restoration unconfirmed");
        return request === null ? { outcome: "ok" } : { outcome: "ok", aws_request_id: request };
      } catch (e) {
        return answerOf(e, false, () => false);
      }
    },
    async observe(_h, c) {
      // A partial isolation still needs cleanup. Only complete isolation passes forward read-back.
      const { n, undo } = checked(c);
      return (await current(n)).isolated !== undo ? "effect" : "none";
    },
    inverse(_h, c) {
      const { n, undo } = checked(c);
      if (undo || !sameNetwork(n, c.recorded_prior)) throw new Answer("TaskPriorChanged");
      return {
        item: Number(c.item),
        step: Number(c.step),
        op: "restore_task_rules",
        account: String(c.account),
        region: String(c.region),
        resource_arn: String(c.resource_arn),
        params: n,
      };
    },
    readBack(_h, forward) {
      return readBackLoop(p, forward, effect);
    },
  };
}

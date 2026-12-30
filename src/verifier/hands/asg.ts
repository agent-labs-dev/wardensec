// The Auto Scaling hands for instance isolation, and the reclaim caveats.
//
// - **Standby** (`enter_standby`). It takes the instance out of every Auto Scaling termination path (health
//   replacement, scale-in, zone rebalancing) and out of its load balancers. It runs only for an instance in a group
//   (`when: in_asg`); outside one, or already in Standby, it is `already`. Above the group's minimum it decrements the
//   desired capacity; at the minimum it does not, and the group launches a replacement (`asg_replacement_launched`).
//   Its prior is `{ AutoScalingGroupName, LifecycleState }` (both null outside a group).
// - **Revert** (`exit_standby`) only for an instance Warden put in Standby: in a group when recorded, not already
//   in Standby then, and still in Standby now, and only when the host reads, right before the write, as running with its
//   recorded network and metadata (`host`), since someone may have changed what an earlier sweep restored. After it the
//   group is one larger until its scaling policy settles it, so a group already at its maximum size answers
//   `AsgAtMaxSize` until a person raises it.
// - **Draining.** An instance stays `EnteringStandby` while its load balancers drain. It has left service, so the
//   forward step is in place; its undo answers `StandbyPending`, never `already`, or it would stay in standby.
// - **Reclaim caveats** (`isolationCaveats`, pure). A managed node group with node auto repair on (its service-linked
//   role is bound by no SCP), or a node provisioner's ownership tag, is `node_may_be_reclaimed`: the class is raised
//   to critical and standing orders are refused. A cluster node goes NotReady and its pods are rescheduled.
//
// Auto Scaling has no dry run (src/awslite/svc/autoscaling.ts). Errors and read-back are common.ts's.

import type { Json } from "../../authority/kernel/strictjson.js";
import type { Caveat } from "../actions/table.js";
import type { CallAnswer, CallDraft, HostState } from "../reconcile.js";
import { answerOf, type Clock, type Hand, type Obj, readBackLoop, retryRead } from "./common.js";
import { instanceIdOf } from "./ec2.js";

interface Page<T> {
  readonly items: readonly T[];
  readonly next: string | null;
}

/** The Auto Scaling calls the hands make, restated from src/awslite/svc/autoscaling.ts. */
export interface AsgApi {
  describeAutoScalingInstances(
    instanceIds: readonly string[],
    token: string | null,
  ): Promise<Page<{ readonly instanceId: string; readonly groupName: string; readonly lifecycleState: string }>>;
  describeAutoScalingGroups(
    groupNames: readonly string[],
    token: string | null,
  ): Promise<
    Page<{
      readonly groupName: string;
      readonly groupArn?: string | null;
      readonly minSize: number;
      readonly maxSize: number;
      readonly desiredCapacity: number;
    }>
  >;
  enterStandby(groupName: string, instanceId: string, shouldDecrementDesiredCapacity: boolean): Promise<unknown>;
  exitStandby(groupName: string, instanceId: string): Promise<unknown>;
}

export interface AsgHandPorts extends Clock {
  /** A client in `observe` mode: priors, live state and read-back. */
  readonly reader: AsgApi;
  /** The client for one call, signed with the credentials of the session its intent recorded. */
  readonly writer: (call: Obj) => AsgApi;
  /** The signed target instance id, used when a step's resource ARN names its Auto Scaling group. */
  readonly instanceId?: string;
  /** The isolated host as its undo left it (reconcile.ts `Hands.host`), read now. */
  readonly host: (act_hash: string, item: number) => Promise<HostState | null>;
}

export const ASG_OPS = Object.freeze(["enter_standby", "exit_standby"] as const);

export type AsgHand = Hand;

interface Membership {
  readonly group: string;
  readonly state: string;
}

/** Out of service, or leaving it while its load balancers drain. */
const inStandby = (state: Json | undefined): boolean => state === "Standby" || state === "EnteringStandby";

const MAX_PAGES = 10;
const ASG_ARN =
  /^arn:aws(?:-[a-z]+)*:autoscaling:[a-z0-9-]{1,32}:[0-9]{12}:autoScalingGroup:[^:]+:autoScalingGroupName\/(.+)$/;

async function all<T>(fetch: (token: string | null) => Promise<Page<T>>): Promise<T[]> {
  const out: T[] = [];
  let token: string | null = null;
  for (let page = 0; page < MAX_PAGES; page++) {
    const p: Page<T> = await fetch(token);
    out.push(...p.items);
    token = p.next;
    if (token === null) return out;
  }
  throw new Error("too many pages");
}

export function asgHand(ports: AsgHandPorts): AsgHand {
  function targetOf(call: Obj): { readonly id: string; readonly group: string | null; readonly arn: string | null } {
    const raw = String(call.resource_arn);
    const group = ASG_ARN.exec(raw)?.[1] ?? null;
    if (group !== null) {
      if (ports.instanceId === undefined || !/^i-[0-9a-f]{8,17}$/.test(ports.instanceId)) {
        throw new RangeError("BadResource");
      }
      return { id: ports.instanceId, group, arn: raw };
    }
    return { id: instanceIdOf(call), group: null, arn: null };
  }

  async function membership(api: AsgApi, id: string): Promise<Membership | null> {
    const m = (await all((t) => api.describeAutoScalingInstances([id], t))).find((x) => x.instanceId === id);
    return m === undefined ? null : { group: m.groupName, state: m.lifecycleState };
  }

  async function groupOf(api: AsgApi, name: string) {
    return (await all((t) => api.describeAutoScalingGroups([name], t))).find((x) => x.groupName === name);
  }

  async function run(act_hash: string, call: Obj): Promise<CallAnswer> {
    const op = String(call.op);
    const { id, group, arn } = targetOf(call);
    // Reads go through the observe session; the step session holds only its one write.
    const r = ports.reader;
    const w = ports.writer(call);
    const already: CallAnswer = { outcome: "already" };
    const m = await membership(r, id);
    if (op === "enter_standby") {
      if (arn !== null) {
        if (m === null) return already;
        if (m.group !== group) return { outcome: "AsgMismatch" };
        const g = await groupOf(r, m.group);
        if (g === undefined) return { outcome: "NoSuchGroup" };
        if (g.groupArn !== arn) return { outcome: "AsgMismatch" };
        if (inStandby(m.state)) return already;
        await w.enterStandby(m.group, id, g.desiredCapacity > g.minSize);
        return { outcome: "ok" };
      }
      if (m === null || inStandby(m.state)) return already;
      const g = await groupOf(r, m.group);
      if (g === undefined) return { outcome: "NoSuchGroup" };
      // At the minimum the group must launch a replacement: decrementing would be refused.
      await w.enterStandby(m.group, id, g.desiredCapacity > g.minSize);
      return { outcome: "ok" };
    }
    if (op !== "exit_standby") return { outcome: "NotAnAsgOp" };
    const prior = call.recorded_prior as { AutoScalingGroupName?: Json; LifecycleState?: Json } | null | undefined;
    if (prior === null || prior === undefined || !Object.hasOwn(prior, "AutoScalingGroupName")) {
      return { outcome: "NoRecordedPrior" };
    }
    // Only an instance Warden put in Standby, in the group it was in, and only while it is still there.
    if (prior.AutoScalingGroupName === null || inStandby(prior.LifecycleState)) return already;
    if (group !== null && prior.AutoScalingGroupName !== group) return { outcome: "AsgMismatch" };
    if (m === null || m.group !== prior.AutoScalingGroupName || !inStandby(m.state)) return already;
    const g = await groupOf(r, m.group);
    if (arn !== null && g?.groupArn !== arn) return { outcome: "AsgMismatch" };
    // It cannot return until its connections have drained, nor while the group is full: a later sweep tries again.
    if (m.state !== "Standby") return { outcome: "StandbyPending" };
    if (g !== undefined && g.desiredCapacity >= g.maxSize) return { outcome: "AsgAtMaxSize" };
    // A stale EC2 read must settle under this intent before a changed restore stops the undo.
    const host = await retryRead(
      ports,
      "RestoreUnverified",
      async () => (await ports.host(act_hash, Number(call.item))) ?? "RestoreUnverified",
    );
    if (host !== "ready") return { outcome: host };
    await w.exitStandby(m.group, id);
    return { outcome: "ok" };
  }

  async function effect(api: AsgApi, call: Obj): Promise<boolean> {
    if (String(call.op) !== "enter_standby") throw new RangeError("not a forward Auto Scaling op");
    const { id, group, arn } = targetOf(call);
    const m = await membership(api, id);
    if (arn !== null) {
      if (m === null) return true;
      if (m.group !== group || !inStandby(m.state)) return false;
      const g = await groupOf(api, m.group);
      return g !== undefined && g.groupArn === arn;
    }
    return m === null || inStandby(m.state);
  }

  return Object.freeze({
    async prior(_act_hash: string, draft: CallDraft): Promise<Json | undefined> {
      if (draft.op !== "enter_standby") return undefined;
      const { id, arn } = targetOf(draft as unknown as Obj);
      const m = await membership(ports.reader, id);
      return {
        AutoScalingGroupName: m?.group ?? null,
        LifecycleState: m?.state ?? null,
        ...(arn === null ? {} : { InstanceId: id }),
      };
    },

    async call(act_hash: string, call: Obj): Promise<CallAnswer> {
      try {
        return await run(act_hash, call);
      } catch (e) {
        // A malformed instance ARN is the hand's own answer; nothing else is ever read as gone.
        return answerOf(e, String(call.op) === "exit_standby", () => false);
      }
    },

    async observe(_act_hash: string, call: Obj): Promise<"effect" | "none"> {
      return (await effect(ports.reader, call)) ? "effect" : "none";
    },

    inverse(_act_hash: string, forward: Obj): CallDraft | null {
      if (String(forward.op) !== "enter_standby") throw new RangeError("not a forward Auto Scaling op");
      const prior = forward.recorded_prior;
      return {
        item: forward.item as number,
        step: forward.step as number,
        op: "exit_standby",
        account: String(forward.account),
        region: String(forward.region),
        resource_arn: String(forward.resource_arn),
        params: {},
        ...(prior === undefined ? {} : { recorded_prior: prior }),
      };
    },

    readBack(_act_hash: string, forward: readonly Obj[]): Promise<boolean> {
      return readBackLoop(ports, forward, (c) => effect(ports.reader, c));
    },
  });
}

// ---- Reclaim caveats.

/** Tag keys by which a node provisioner marks the instances it owns and may replace. */
export const PROVISIONER_TAG_KEYS: readonly string[] = Object.freeze([
  "karpenter.sh/nodepool",
  "karpenter.sh/provisioner-name",
]);
export const CLUSTER_TAG = /^(kubernetes\.io\/cluster\/.+|eks:cluster-name|eks:nodegroup-name)$/;

export interface IsolationFacts {
  /** The instance's Auto Scaling group, read in observe mode; null outside one. */
  readonly asg: { readonly min: number; readonly desired: number } | null;
  /** The managed node group the instance belongs to (`eks:DescribeNodegroup`); null when none. */
  readonly node_group: { readonly auto_repair: boolean } | null;
  readonly instance_tags: readonly { readonly key: string; readonly value: string }[];
}

export interface IsolationReclaim {
  /** In the action row's order. */
  readonly caveats: readonly Caveat[];
  /** The cited-inventory facts that raise the class (judge/class.ts). */
  readonly cluster_node: boolean;
  readonly node_may_be_reclaimed: boolean;
  /** A standing order may not isolate an instance something else may reclaim. */
  readonly standing_allowed: boolean;
}

export function isolationCaveats(f: IsolationFacts): IsolationReclaim {
  const keys = f.instance_tags.map((t) => t.key);
  const cluster_node = f.node_group !== null || keys.some((k) => CLUSTER_TAG.test(k));
  const node_may_be_reclaimed =
    f.node_group?.auto_repair === true || keys.some((k) => PROVISIONER_TAG_KEYS.includes(k));
  const caveats: Caveat[] = [];
  if (f.asg !== null && f.asg.desired <= f.asg.min) caveats.push("asg_replacement_launched");
  if (node_may_be_reclaimed) caveats.push("node_may_be_reclaimed");
  if (cluster_node) caveats.push("pods_will_be_rescheduled");
  return Object.freeze({
    caveats: Object.freeze(caveats),
    cluster_node,
    node_may_be_reclaimed,
    standing_allowed: !node_may_be_reclaimed,
  });
}

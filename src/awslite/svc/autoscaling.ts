import type { Page } from "../protocol.js";
import { ProtocolInputError } from "../protocol.js";
import { queryClient } from "../query.js";
import { bool, int, list, opt, req, str, struct } from "../shape.js";
import { checkPattern, checkToken, clientOptions, malformedAnswer, type ServiceOptions } from "./service.js";

// Auto Scaling (query): the reads the Defend act role's `ReadEc2` statement allows and the two writes its `Standby`
// statement allows: put one instance into Standby and take it out again.

const VERSION = "2011-01-01";
const SERVICE = "autoscaling";

const GROUP_NAME = /^[\x21-\x7e]([\x20-\x7e]{0,253}[\x21-\x7e])?$/;
const INSTANCE_ID = /^i-[0-9a-f]{8,17}$/;
const ACTIVITY_ID = /^[0-9a-f-]{1,64}$/;
const MAX_GROUPS = 100;

export interface AutoScalingInstance {
  readonly instanceId: string;
  readonly groupName: string;
  readonly availabilityZone: string;
  readonly lifecycleState: string;
  readonly healthStatus: string;
  readonly protectedFromScaleIn: boolean;
}

export interface AutoScalingGroup {
  readonly groupName: string;
  readonly groupArn: string | null;
  readonly minSize: number;
  readonly maxSize: number;
  readonly desiredCapacity: number;
  readonly instances: readonly { readonly instanceId: string; readonly lifecycleState: string }[];
  readonly tags: readonly { readonly key: string; readonly value: string }[];
}

export interface Activity {
  readonly activityId: string;
  readonly groupName: string;
  readonly statusCode: string;
}

export interface StandbyWritten {
  readonly activities: readonly Activity[];
  readonly requestId: string | null;
}

export interface AutoScalingClient {
  describeAutoScalingInstances(
    instanceIds: readonly string[],
    token: string | null,
  ): Promise<Page<AutoScalingInstance>>;
  describeAutoScalingGroups(groupNames: readonly string[], token: string | null): Promise<Page<AutoScalingGroup>>;
  enterStandby(groupName: string, instanceId: string, shouldDecrementDesiredCapacity: boolean): Promise<StandbyWritten>;
  exitStandby(groupName: string, instanceId: string): Promise<StandbyWritten>;
}

const Text = (max: number) => str({ maxLength: max });
const Token = opt(str({ maxLength: 8192 }));

const INSTANCE = struct({
  InstanceId: req(str({ pattern: INSTANCE_ID })),
  AutoScalingGroupName: req(str({ pattern: GROUP_NAME })),
  AvailabilityZone: req(Text(64)),
  LifecycleState: req(Text(64)),
  HealthStatus: req(Text(32)),
  ProtectedFromScaleIn: req(bool()),
});

const GROUP = struct({
  AutoScalingGroupName: req(str({ pattern: GROUP_NAME })),
  AutoScalingGroupARN: opt(Text(1600)),
  MinSize: req(int()),
  MaxSize: req(int()),
  DesiredCapacity: req(int()),
  Instances: opt(
    list(struct({ InstanceId: req(str({ pattern: INSTANCE_ID })), LifecycleState: req(Text(64)) }), {
      maxItems: 10_000,
    }),
  ),
  Tags: opt(list(struct({ Key: req(Text(128)), Value: opt(Text(256)) }), { maxItems: 64 })),
});

const ACTIVITIES = struct({
  Activities: opt(
    list(
      struct({
        ActivityId: req(str({ pattern: ACTIVITY_ID })),
        AutoScalingGroupName: req(str({ pattern: GROUP_NAME })),
        StatusCode: req(Text(64)),
      }),
      { maxItems: 100 },
    ),
  ),
});

export function autoScalingClient(opts: ServiceOptions): AutoScalingClient {
  const client = queryClient({ ...clientOptions(SERVICE, opts), version: VERSION, flavor: "query" });
  const groupName = (v: string): string => checkPattern(v, GROUP_NAME, "Auto Scaling group name");
  const instanceId = (v: string): string => checkPattern(v, INSTANCE_ID, "instance id");

  function names<T>(v: readonly T[], check: (x: T) => string, what: string): string[] {
    if (!Array.isArray(v) || v.length < 1 || v.length > MAX_GROUPS)
      throw new ProtocolInputError(`${what} are too few or too many`);
    const out = v.map(check);
    if (new Set(out).size !== out.length) throw new ProtocolInputError(`${what} repeat`);
    return out;
  }

  async function standby(
    operation: "EnterStandby" | "ExitStandby",
    group: string,
    input: Record<string, string | boolean | string[]>,
  ): Promise<StandbyWritten> {
    const r = await client.call(operation, input, ACTIVITIES);
    const activities = (r.value.Activities ?? []).map((a) => {
      if (a.AutoScalingGroupName !== group) throw malformedAnswer(SERVICE, operation, r);
      return { activityId: a.ActivityId, groupName: a.AutoScalingGroupName, statusCode: a.StatusCode };
    });
    return { activities, requestId: r.requestId };
  }

  return {
    async describeAutoScalingInstances(instanceIds, token) {
      const asked = names(instanceIds, instanceId, "instance ids");
      const r = await client.call(
        "DescribeAutoScalingInstances",
        { InstanceIds: asked, NextToken: checkToken(token) },
        struct({ AutoScalingInstances: req(list(INSTANCE, { maxItems: MAX_GROUPS })), NextToken: Token }),
      );
      const wanted = new Set(asked);
      const items = r.value.AutoScalingInstances.map((i) => {
        if (!wanted.has(i.InstanceId)) throw malformedAnswer(SERVICE, "DescribeAutoScalingInstances", r);
        return {
          instanceId: i.InstanceId,
          groupName: i.AutoScalingGroupName,
          availabilityZone: i.AvailabilityZone,
          lifecycleState: i.LifecycleState,
          healthStatus: i.HealthStatus,
          protectedFromScaleIn: i.ProtectedFromScaleIn,
        };
      });
      return { items, next: r.value.NextToken };
    },

    async describeAutoScalingGroups(groupNames, token) {
      const asked = names(groupNames, groupName, "Auto Scaling group names");
      const r = await client.call(
        "DescribeAutoScalingGroups",
        { AutoScalingGroupNames: asked, NextToken: checkToken(token) },
        struct({ AutoScalingGroups: req(list(GROUP, { maxItems: MAX_GROUPS })), NextToken: Token }),
      );
      const wanted = new Set(asked);
      const items = r.value.AutoScalingGroups.map((g) => {
        if (!wanted.has(g.AutoScalingGroupName)) throw malformedAnswer(SERVICE, "DescribeAutoScalingGroups", r);
        return {
          groupName: g.AutoScalingGroupName,
          groupArn: g.AutoScalingGroupARN,
          minSize: g.MinSize,
          maxSize: g.MaxSize,
          desiredCapacity: g.DesiredCapacity,
          instances: (g.Instances ?? []).map((i) => ({ instanceId: i.InstanceId, lifecycleState: i.LifecycleState })),
          tags: (g.Tags ?? []).map((t) => ({ key: t.Key, value: t.Value ?? "" })),
        };
      });
      return { items, next: r.value.NextToken };
    },

    async enterStandby(group, instance, decrement) {
      if (typeof decrement !== "boolean")
        throw new ProtocolInputError("ShouldDecrementDesiredCapacity is true or false");
      const g = groupName(group);
      return await standby("EnterStandby", g, {
        InstanceIds: [instanceId(instance)],
        AutoScalingGroupName: g,
        ShouldDecrementDesiredCapacity: decrement,
      });
    },

    async exitStandby(group, instance) {
      const g = groupName(group);
      return await standby("ExitStandby", g, { InstanceIds: [instanceId(instance)], AutoScalingGroupName: g });
    },
  };
}

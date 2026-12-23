import type { ChartRelease } from "../context.js";
import {
  ECS_SERVICES,
  type EcsClusterFacts,
  EcsReadFailure,
  type EcsReadiness,
  type EcsServiceFacts,
  type EcsTaskFacts,
} from "../ecs-ready.js";
import { ACCOUNT, NODE_SUBNET, NOW, PUBLIC_SUBNET, REGION } from "./estate.js";
export const RUNTIME = "wardensec-ecs";
const INDEX = `sha256:${"1".repeat(64)}`;
export const PLATFORM = `sha256:${"2".repeat(64)}`;
export const OTHER = `sha256:${"9".repeat(64)}`;
export const minutesAgo = (n: number): Date => new Date(NOW.getTime() - n * 60_000);
export const td = (family: string, revision = 3): string =>
  `arn:aws:ecs:${REGION}:${ACCOUNT}:task-definition/${family}:${revision}`;
const FAMILIES = [...ECS_SERVICES, "wardensec-scanner"] as const;

let counter = 0;
const taskArn = (): string =>
  `arn:aws:ecs:${REGION}:${ACCOUNT}:task/wardensec/${(++counter).toString(16).padStart(32, "0")}`;

export function task(family: string, over: Partial<EcsTaskFacts> = {}): EcsTaskFacts {
  return {
    arn: taskArn(),
    taskDefinition: td(family),
    lastStatus: "RUNNING",
    createdAt: minutesAgo(30),
    startedAt: minutesAgo(29),
    stoppedAt: null,
    stoppedReason: null,
    stopCode: null,
    containers: [{ exitCode: null, reason: null, imageDigest: PLATFORM }],
    ...over,
  };
}

export function stopped(family: string, ago: number, over: Partial<EcsTaskFacts> = {}): EcsTaskFacts {
  return task(family, {
    lastStatus: "STOPPED",
    createdAt: minutesAgo(ago + 1),
    startedAt: minutesAgo(ago + 1),
    stoppedAt: minutesAgo(ago),
    stopCode: "EssentialContainerExited",
    containers: [{ exitCode: 0, reason: null, imageDigest: PLATFORM }],
    ...over,
  });
}

export function service(name: string, over: Partial<EcsServiceFacts> = {}): EcsServiceFacts {
  const count = name === "wardensec-lane" || name === "wardensec-preview" ? 1 : 2;
  return {
    name,
    status: "ACTIVE",
    taskDefinition: td(name),
    desired: count,
    running: count,
    pending: 0,
    deployments: [
      { status: "PRIMARY", rolloutState: "COMPLETED", rolloutReason: null, taskDefinition: td(name), failed: 0 },
    ],
    events: [],
    ...over,
  };
}

export interface World {
  cluster: EcsClusterFacts | null;
  services: EcsServiceFacts[];
  running: EcsTaskFacts[];
  stopped: EcsTaskFacts[];
  definitions: Map<string, string>;
  failing: Set<string>;
}

export function healthy(): World {
  const running = [
    task("wardensec-console"),
    task("wardensec-console"),
    task("wardensec-egress"),
    task("wardensec-egress"),
    task("wardensec-lane"),
    task("wardensec-preview"),
  ];
  return {
    cluster: { name: "wardensec", status: "ACTIVE" },
    services: ECS_SERVICES.map((s) => service(s)),
    running,
    // A scan every five minutes, each one ending by itself with exit 0.
    stopped: [stopped("wardensec-scanner", 2), stopped("wardensec-scanner", 7)],
    definitions: new Map(FAMILIES.map((f) => [f, td(f)])),
    failing: new Set(),
  };
}

export function reader(world: World): EcsReadiness & { calls: string[] } {
  const calls: string[] = [];
  const fail = (what: string): void => {
    calls.push(what);
    if (world.failing.has(what)) throw new EcsReadFailure("your session may not read ECS");
  };
  const tasks = (desired: string) => (desired === "RUNNING" ? world.running : world.stopped);
  const done = <T>(what: string, value: T): Promise<T> => {
    try {
      fail(what);
      return Promise.resolve(value);
    } catch (e) {
      return Promise.reject(e);
    }
  };
  return {
    calls,
    describeCluster: () => done("describeCluster", world.cluster),
    describeServices: () => done("describeServices", world.services),
    listTasks: (_cluster, _token, filter) =>
      done(`listTasks ${filter.desired}`, { items: tasks(filter.desired).map((t) => t.arn), next: null }),
    describeTasks: (_cluster, arns) =>
      Promise.resolve([...world.running, ...world.stopped].filter((t) => arns.includes(t.arn))),
    stackTaskDefinitions: () => done("stackTaskDefinitions", world.definitions),
  };
}

export const RELEASE: ChartRelease = { name: "1.2.3", index: INDEX, platforms: [PLATFORM], configs: [] };

export interface RuntimeFacts {
  status?: string;
  parameters?: Record<string, string>;
  settledMinutesAgo?: number;
}

export function runtimeAnswer(over: RuntimeFacts): unknown {
  const parameters: Record<string, string> = {
    Workload: "on",
    FootprintSize: "standard",
    ImageDigest: INDEX,
    ...over.parameters,
  };
  const settled = minutesAgo(over.settledMinutesAgo ?? 60);
  return {
    Stacks: [
      {
        StackId: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${RUNTIME}/3f9a1c2e-1111-4222-8333-444455556666`,
        StackName: RUNTIME,
        StackStatus: over.status ?? "CREATE_COMPLETE",
        CreationTime: settled,
        Parameters: Object.entries(parameters).map(([ParameterKey, ParameterValue]) => ({
          ParameterKey,
          ParameterValue,
        })),
        Outputs: [
          { OutputKey: "ClusterName", OutputValue: "wardensec" },
          { OutputKey: "AppSubnetIds", OutputValue: `${NODE_SUBNET},subnet-0aaaaaaaaaaaaaaaa` },
          { OutputKey: "ProxySubnetId", OutputValue: PUBLIC_SUBNET },
          { OutputKey: "VpcId", OutputValue: "vpc-0123456789abcdef0" },
        ],
      },
    ],
  };
}

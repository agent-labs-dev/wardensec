import type { ReleaseText } from "../release/text.js";
import { STACK_NAMES } from "./contract.js";
import { ECS_R11 } from "./ecs-copy.js";
import {
  ECS_CLUSTER,
  ECS_SERVICES,
  type EcsReadiness,
  type EcsServiceFacts,
  type EcsTaskFacts,
  ecsDeploymentParts,
  expectedCount,
  guarded,
  STABILITY_DEFAULT_WINDOW_MS,
  stackPhase,
  verifyServiceStability,
} from "./ecs-ready.js";
import { footprintSizeOf } from "./footprint-size.js";
import { type ImagesPolicyRead, narrowedTo, type ReleaseImage } from "./kube/images-policy.js";
import { firstFinding } from "./row-parts.js";

interface RuntimeStack {
  readonly status: string;
  readonly parameters: Readonly<Record<string, string>>;
  readonly outputs: Readonly<Record<string, string>>;
}

export interface EcsAlarmSummary {
  readonly name: string;
  readonly state: string;
  readonly reason?: string | undefined;
}

export interface EcsBootstrapProof {
  readonly stack: () => Promise<RuntimeStack | null>;
  readonly reads: Omit<EcsReadiness, "describeCluster">;
  readonly region: string;
  readonly now: Date | (() => Date);
  readonly release: Pick<ReleaseText, "release" | "image">;
  readonly sleep?: ((ms: number) => Promise<void>) | undefined;
  readonly pollMs?: number | undefined;
  readonly windowMs?: number | undefined;
  readonly requiredSamples?: number | undefined;
  readonly minUptimeMs?: number | undefined;
  readonly restartWindowMs?: number | undefined;
  readonly restartThreshold?: number | undefined;
  readonly alarms?: (() => Promise<readonly EcsAlarmSummary[]>) | undefined;
}

type BootstrapProof =
  | ({ hosting: "ecs" } & EcsBootstrapProof)
  | { hosting: "eks"; readPolicy: () => Promise<ImagesPolicyRead>; image: ReleaseImage };

/** A refusal reason, or null when the last install step is proved and the window may close. */
export async function bootstrapCloseProof(proof: BootstrapProof): Promise<string | null> {
  if (proof.hosting === "eks") {
    const seen = narrowedTo(await proof.readPolicy(), proof.image);
    return seen.narrowed ? null : seen.why;
  }

  const stackName = STACK_NAMES.runtime;
  const live = await guarded(proof.stack);
  if (!live.read) return ECS_R11.unread("the ECS stack could not be read");
  const stack = live.value;
  if (stack === null) return ECS_R11.noStack(stackName);
  const phase = stackPhase(stack.status);
  if (phase === "building") return ECS_R11.building(stackName, stack.status);
  if (phase === "broken") return ECS_R11.broken(stackName, stack.status);
  if (stack.parameters.Workload !== "on") return ECS_R11.tasksOff(stackName);
  const size = footprintSizeOf(stack.parameters.FootprintSize);
  if (size === null) return "the ECS stack's footprint size is not known";

  const cluster = stack.outputs.ClusterName ?? ECS_CLUSTER;
  const definitions = await guarded(() => proof.reads.stackTaskDefinitions());
  if (!definitions.read) return ECS_R11.unread(definitions.why);

  const clock = proof.now;
  const now = typeof clock === "function" ? clock : () => clock;
  const canPoll = proof.sleep !== undefined || proof.windowMs !== undefined;
  const windowMs = proof.windowMs ?? (canPoll ? STABILITY_DEFAULT_WINDOW_MS : 0);
  const requiredSamples = proof.requiredSamples ?? (canPoll ? undefined : 1);
  const services: EcsServiceFacts[] = [];
  const running: EcsTaskFacts[] = [];
  const stopped: EcsTaskFacts[] = [];

  for (const name of ECS_SERVICES) {
    const stability = await verifyServiceStability(
      proof.reads,
      { cluster, service: name, desired: expectedCount(name, size) },
      {
        windowMs,
        ...(proof.pollMs === undefined ? {} : { pollMs: proof.pollMs }),
        ...(requiredSamples === undefined ? {} : { requiredSamples }),
        ...(proof.minUptimeMs === undefined ? {} : { minUptimeMs: proof.minUptimeMs }),
        ...(proof.restartWindowMs === undefined ? {} : { restartWindowMs: proof.restartWindowMs }),
        ...(proof.restartThreshold === undefined ? {} : { restartThreshold: proof.restartThreshold }),
        now,
        ...(proof.sleep === undefined ? {} : { sleep: proof.sleep }),
      },
    );
    if (stability.status !== "healthy") return stability.summary;
    services.push(stability.serviceFacts);
    running.push(...stability.runningTasks);
    stopped.push(...stability.stoppedTasks);
  }

  if (proof.alarms !== undefined) {
    const alarmRead = await guarded(proof.alarms);
    if (!alarmRead.read) return ECS_R11.unread(alarmRead.why);
    const active = alarmRead.value.filter((a) => a.state === "ALARM");
    if (active.length > 0) {
      const names = active.map((a) => (a.reason ? `${a.name} (${a.reason})` : a.name)).join(", ");
      return `CloudWatch alarm active: ${names}.`;
    }
  }

  return (
    firstFinding(
      ecsDeploymentParts({
        stackName,
        cluster,
        size,
        region: proof.region,
        now: now(),
        definitions: definitions.value,
        services,
        running,
        stopped,
        stackImage: stack.parameters.ImageDigest ?? "",
        release: {
          name: proof.release.release,
          index: proof.release.image.index,
          platforms: Object.values(proof.release.image.platforms).map((p) => p.manifest),
        },
      }),
    )?.summary ?? null
  );
}

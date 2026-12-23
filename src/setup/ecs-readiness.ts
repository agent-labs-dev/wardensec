import { z } from "zod";
import type { Transport } from "../awslite/http.js";
import type { Credentials } from "../awslite/sigv4.js";
import { type EcsReadyClient, ecsReadyClient } from "../awslite/svc/ecs-ready.js";
import { isRefusal } from "../awslite/svc/service.js";
import type { SdkLoader } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import {
  detectServiceRestarts,
  ECS_TASK_DEFINITIONS,
  EcsReadFailure,
  type EcsReadiness,
  familyOf,
  RESTART_LOOP_THRESHOLD,
  RESTART_WINDOW_MS,
  type ServiceRestartSummary,
  type ServiceStabilityResult,
  STABILITY_DEFAULT_POLL_MS,
  STABILITY_DEFAULT_WINDOW_MS,
  STABILITY_MIN_UPTIME_MS,
  STABILITY_REQUIRED_SAMPLES,
  type StabilityTarget,
  type StabilityWindow,
  serviceLogGroup,
  verifyServiceStability,
} from "../install/ecs-ready.js";

export {
  detectServiceRestarts,
  RESTART_LOOP_THRESHOLD,
  RESTART_WINDOW_MS,
  type ServiceRestartSummary,
  type ServiceStabilityResult,
  STABILITY_DEFAULT_POLL_MS,
  STABILITY_DEFAULT_WINDOW_MS,
  STABILITY_MIN_UPTIME_MS,
  STABILITY_REQUIRED_SAMPLES,
  type StabilityTarget,
  type StabilityWindow,
  serviceLogGroup,
  verifyServiceStability,
};

import { StackResourceId } from "../install/stack-resource-id.js";
import { setupCredentialSource } from "./gate-client.js";
import { type DescribesStackResources, describeEachResource } from "./stack-reads.js";

// What the install checklist reads of a Fargate install with setup's own session: the cluster, the services, the
// tasks, and the task definitions the stack made. Every read is a read; a failure becomes a closed reason the rows turn
// into "not read", never ECS's own words and never a claim.

const Resource = z.object({
  StackResources: z
    .array(
      z.object({
        ResourceType: z.string().optional(),
        PhysicalResourceId: StackResourceId.optional(),
      }),
    )
    .optional(),
});

export interface EcsReadinessOptions {
  region: string;
  /** The session's own credentials; absent, the provider chain answers once. */
  credentials?: Credentials | undefined;
  aws: DescribesStackResources;
  transport?: Transport | undefined;
  loader?: SdkLoader | undefined;
}

export function ecsReadiness(opts: EcsReadinessOptions): EcsReadiness {
  let client: Promise<EcsReadyClient> | undefined;
  const ready = (): Promise<EcsReadyClient> => {
    client ??= (async () => {
      const credentials = opts.credentials ?? (await setupCredentialSource(opts.loader)());
      return ecsReadyClient({
        region: opts.region,
        credentials: () => credentials,
        ...(opts.transport === undefined ? {} : { transport: opts.transport }),
      });
    })();
    return client;
  };
  const closed = async <T>(read: (c: EcsReadyClient) => Promise<T>): Promise<T> => {
    try {
      return await read(await ready());
    } catch (e) {
      if (e instanceof EcsReadFailure) throw e;
      throw new EcsReadFailure(
        isRefusal(e) ? "your session may not read ECS" : "ECS did not answer the read as expected",
      );
    }
  };
  return {
    describeCluster: (cluster) => closed((c) => c.describeCluster(cluster)),
    describeServices: (cluster, names) => closed((c) => c.describeServices(cluster, names)),
    listTasks: (cluster, token, filter) => closed((c) => c.listTasks(cluster, token, filter)),
    describeTasks: (cluster, arns) => closed((c) => c.describeTasks(cluster, arns)),
    stackTaskDefinitions: async () => {
      let answers: (z.infer<typeof Resource> | null)[];
      try {
        answers = await describeEachResource(
          opts.aws,
          ECS_TASK_DEFINITIONS.map((logicalId) => ({ stack: STACK_NAMES.runtime, logicalId })),
          Resource,
        );
      } catch {
        throw new EcsReadFailure("CloudFormation did not list the stack's task definitions");
      }
      const found = new Map<string, string>();
      for (const answer of answers) {
        for (const r of answer?.StackResources ?? []) {
          if (r.ResourceType === "AWS::ECS::TaskDefinition" && r.PhysicalResourceId !== undefined) {
            found.set(familyOf(r.PhysicalResourceId), r.PhysicalResourceId);
          }
        }
      }
      return found;
    },
  };
}

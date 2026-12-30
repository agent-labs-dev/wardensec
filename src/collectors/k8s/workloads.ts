import { z } from "zod";
import type { ApiName } from "../../model/index.js";
import type { ItemDraft, KindSpec, RunCtx } from "./collect.js";
import { nsKey } from "./keys.js";
import { K8sObject, reduceMeta, resourceType, stableId, tokenOr, truncate } from "./meta.js";
import { PodSpec, reducePodSpec } from "./podspec.js";

// k8s.workload: Deployments, StatefulSets, DaemonSets (apps/v1) and CronJobs (batch/v1).

const Template = z.looseObject({
  metadata: z.looseObject({ labels: z.record(z.string(), z.string()).optional() }).optional(),
  spec: PodSpec.optional(),
});

const AppsWorkload = K8sObject.extend({
  spec: z
    .looseObject({
      replicas: z.number().int().optional(),
      paused: z.boolean().optional(),
      template: Template.optional(),
      updateStrategy: z.looseObject({ type: z.string().optional() }).optional(),
      strategy: z.looseObject({ type: z.string().optional() }).optional(),
    })
    .optional(),
  status: z
    .looseObject({
      observedGeneration: z.number().optional(),
      replicas: z.number().optional(),
      readyReplicas: z.number().optional(),
      availableReplicas: z.number().optional(),
      numberReady: z.number().optional(),
      desiredNumberScheduled: z.number().optional(),
    })
    .optional(),
});
type AppsWorkload = z.infer<typeof AppsWorkload>;

const CronJob = K8sObject.extend({
  spec: z
    .looseObject({
      schedule: z.string().optional(),
      suspend: z.boolean().optional(),
      concurrencyPolicy: z.string().optional(),
      jobTemplate: z
        .looseObject({
          spec: z
            .looseObject({
              backoffLimit: z.number().optional(),
              activeDeadlineSeconds: z.number().optional(),
              template: Template.optional(),
            })
            .optional(),
        })
        .optional(),
    })
    .optional(),
  status: z.looseObject({ lastScheduleTime: z.string().optional() }).optional(),
});
type CronJob = z.infer<typeof CronJob>;

/** The `node-group` value of a nodeSelector or a node's labels, or null when it names none. */
export function nodeGroupOf(selector: unknown): string | null {
  if (selector === null || typeof selector !== "object" || Array.isArray(selector)) return null;
  const v = (selector as Record<string, unknown>)["node-group"];
  return typeof v === "string" && v !== "" ? v : null;
}

function workloadDraft(
  kind: string,
  apiVersion: string,
  obj: K8sObject,
  template: z.infer<typeof Template> | undefined,
  ctx: RunCtx,
): ItemDraft {
  const r = reduceMeta(obj.metadata, ctx.policy);
  const spec = reducePodSpec(template?.spec ?? PodSpec.parse({}), ctx.policy, "material.template");
  Object.assign(r.untrusted, spec.untrusted);
  Object.assign(r.fingerprints, spec.fingerprints);
  r.material.workload_kind = kind;
  r.material.template = spec.material;
  // the node group the template is placed on (its `node-group` nodeSelector, which the chart renders), as raw text for
  // the self-check's node row; never a label or a log value.
  const group = nodeGroupOf((template?.spec as { nodeSelector?: unknown } | undefined)?.nodeSelector);
  if (group !== null) r.untrusted["material.template.node_group"] = truncate(group);
  // The namespace join key (keys.ts), volatile so it never moves the material hash: V-031 lets a workload stand in for
  // a pod group only within one namespace.
  if (obj.metadata.namespace !== undefined) r.volatile.join = { ns: nsKey(ctx.policy, obj.metadata.namespace) };
  // Warden's own namespace, where only Warden's gate may write (the chart's admission guard): V-001 reads a digest there
  // as Warden's own release pin. Volatile, so it never moves the material hash.
  if (obj.metadata.namespace === ctx.self.namespace) r.volatile.is_self = true;
  return {
    ...r,
    kind: "k8s.workload",
    resource_type: resourceType(apiVersion, kind),
    stable_id: stableId(ctx.scope.cluster, kind, obj.metadata.name, obj.metadata.namespace),
    asset_class: "none",
  };
}

function appsSpec(kind: "Deployment" | "StatefulSet" | "DaemonSet", plural: string): KindSpec<AppsWorkload> {
  return {
    kind: "k8s.workload",
    api: `k8s:apps/v1/${plural}` as ApiName,
    path: `/apis/apps/v1/${plural}`,
    schema: AppsWorkload,
    reduce(obj, _page, ctx) {
      const d = workloadDraft(kind, "apps/v1", obj, obj.spec?.template, ctx);
      if (kind !== "DaemonSet") d.material.replicas = obj.spec?.replicas ?? 1;
      d.material.paused = obj.spec?.paused ?? false;
      d.material.strategy = tokenOr(obj.spec?.strategy?.type ?? obj.spec?.updateStrategy?.type, "unset");
      d.volatile.observed_generation = obj.status?.observedGeneration ?? 0;
      d.volatile.ready = obj.status?.readyReplicas ?? obj.status?.numberReady ?? 0;
      return d;
    },
  };
}

export const deploymentsSpec = appsSpec("Deployment", "deployments");
export const statefulSetsSpec = appsSpec("StatefulSet", "statefulsets");
export const daemonSetsSpec = appsSpec("DaemonSet", "daemonsets");

export const cronJobsSpec: KindSpec<CronJob> = {
  kind: "k8s.workload",
  api: "k8s:batch/v1/cronjobs",
  path: "/apis/batch/v1/cronjobs",
  schema: CronJob,
  reduce(obj, _page, ctx) {
    const d = workloadDraft("CronJob", "batch/v1", obj, obj.spec?.jobTemplate?.spec?.template, ctx);
    if (obj.spec?.schedule !== undefined) d.untrusted["material.schedule"] = truncate(obj.spec.schedule);
    d.material.suspend = obj.spec?.suspend ?? false;
    d.material.concurrency_policy = tokenOr(obj.spec?.concurrencyPolicy, "Allow");
    d.material.backoff_limit = obj.spec?.jobTemplate?.spec?.backoffLimit ?? 6;
    d.material.active_deadline_seconds = obj.spec?.jobTemplate?.spec?.activeDeadlineSeconds ?? null;
    if (obj.status?.lastScheduleTime !== undefined)
      d.volatile.last_schedule_time = tokenOr(obj.status.lastScheduleTime, "invalid");
    return d;
  },
};

import { type ChartFiles, renderChartLite, yamlDocuments } from "../chart/render-lite.js";
import type { PLATFORMS } from "./text.js";

/** Release prerequisite, not a task definition or a claim of runnable ECS support. Derive the process contracts from
 * the shipped chart, not a second hand-maintained set of scanner/console commands. Deployment must resolve the named
 * installation bindings and replace Kubernetes-only identity/config/lease ports before it can start these tasks. */
export function ecsWorkloadsBytes(
  chart: ChartFiles,
  image: { index: string; platforms: Record<(typeof PLATFORMS)[number], { manifest: string; config: string }> },
): Buffer {
  const variants = ["standard", "small"].map((size) => {
    const values = yamlDocuments(chart.valuesYaml, "values.yaml")[0] as {
      footprint: { size: string };
      image: { ref: string };
    };
    values.footprint.size = size;
    values.image.ref = `registry.invalid/wardensec@${image.index}`;
    const rendered = renderChartLite(chart, values).objects;
    // YAML structures are copied intact to preserve command, health, resource, config and scheduling parity.
    const expected: Record<string, [string, string]> = {
      wardensec: ["CronJob", "wardensec"],
      "wardensec-preview": ["Deployment", "wardensec"],
      "wardensec-lane": ["Deployment", "wardensec"],
      "wardensec-console": ["Deployment", "wardensec-console"],
      "wardensec-egress": ["Deployment", "wardensec-egress"],
    };
    const names = new Set([
      "wardensec-default-deny",
      ...Object.keys(expected).map((n) => (n === "wardensec" ? "wardensec-scanner" : n)),
    ]);
    const network = rendered.filter((n) => n.kind === "NetworkPolicy");
    if (network.length !== names.size || network.some((n) => !names.delete((n.metadata as { name: string }).name)))
      throw new Error("ECS workloads: missing or ambiguous network policy set");
    const deny = network.find((n) => (n.metadata as { name: string }).name === "wardensec-default-deny");
    if (JSON.stringify((deny?.spec as { podSelector: unknown })?.podSelector) !== "{}")
      throw new Error("ECS workloads: default deny selector changed");
    if (
      rendered.some((n) =>
        ["Pod", "StatefulSet", "DaemonSet", "Job", "ReplicaSet", "ReplicationController"].includes(String(n.kind)),
      )
    )
      throw new Error("ECS workloads: unsupported workload lifecycle");
    const seen = new Set<string>();
    const workloads = rendered
      .filter((o) => o.kind === "Deployment" || o.kind === "CronJob")
      .map((o) => {
        const obj = o as {
          kind: string;
          metadata: { name: string };
          spec: {
            replicas?: number;
            strategy?: unknown;
            template: { metadata: { labels: { app: string } }; spec: { serviceAccountName: string } };
            jobTemplate: {
              spec: { template: { metadata: { labels: { app: string } }; spec: { serviceAccountName: string } } };
            };
          };
        };
        const cron = obj.kind === "CronJob";
        const podTemplate = cron ? obj.spec.jobTemplate.spec.template : obj.spec.template;
        const {
          spec: pod,
          metadata: {
            labels: { app },
          },
        } = podTemplate;
        const name = obj.metadata.name;
        if (app !== name) throw new Error("ECS workloads: workload labels do not match network policy");
        const process = pod as typeof pod & { containers?: { image?: string }[]; initContainers?: unknown[] };
        if (
          process.containers?.length !== 1 ||
          process.containers[0]?.image !== values.image.ref ||
          process.initContainers?.length
        )
          throw new Error("ECS workloads: process image is not the signed release image");
        const sa = pod.serviceAccountName;
        const identities = rendered.filter(
          (n) => n.kind === "ServiceAccount" && (n.metadata as { name: string }).name === sa,
        );
        if (
          identities.length !== 1 ||
          (identities[0]?.metadata as { annotations?: Record<string, unknown> })?.annotations?.[
            "eks.amazonaws.com/role-arn"
          ] !== undefined
        )
          throw new Error(`ECS workloads: missing or ambiguous role association ${sa}`);
        if (seen.has(name) || expected[name]?.[0] !== obj.kind || expected[name]?.[1] !== sa)
          throw new Error(`ECS workloads: unexpected workload/lifecycle/role ${name}`);
        seen.add(name);
        const policyName = name === "wardensec" ? "wardensec-scanner" : name;
        const policies = rendered.filter(
          (n) =>
            n.kind === "NetworkPolicy" &&
            (n.metadata as { name: string }).name !== "wardensec-default-deny" &&
            ((n.metadata as { name: string }).name === policyName ||
              (n.spec as { podSelector?: { matchLabels?: { app?: string } } }).podSelector?.matchLabels?.app === name),
        );
        const policy = policies[0];
        if (
          policies.length !== 1 ||
          !policy ||
          (policy.metadata as { name: string }).name !== policyName ||
          JSON.stringify((policy.spec as { podSelector: unknown }).podSelector) !==
            JSON.stringify({ matchLabels: { app: name } })
        )
          throw new Error(`ECS workloads: missing or ambiguous network policy for ${name}`);
        const { jobTemplate, ...schedule } = obj.spec;
        const { template: _template, ...job } = jobTemplate?.spec ?? {};
        if (!["wardensec", "wardensec-console", "wardensec-egress"].includes(sa))
          throw new Error(`ECS workloads: unknown identity ${sa}`);
        return {
          name,
          lifecycle: cron ? "scheduled-task" : "service",
          taskRoleBinding: sa === "wardensec-egress" ? null : name,
          taskRoleBoundary: sa === "wardensec-egress" ? null : sa === "wardensec-console" ? "console" : "observation",
          sourceRole:
            sa === "wardensec-egress"
              ? null
              : sa === "wardensec-console"
                ? "Wardensec-Console"
                : "Wardensec-Hub-ReadOnly",
          scheduling: cron ? { ...schedule, job } : { replicas: obj.spec.replicas, strategy: obj.spec.strategy },
          sourcePod: pod,
          networkPolicy: policies[0],
        };
      });
    if (seen.size !== Object.keys(expected).length)
      throw new Error("ECS workloads: expected scanner, preview, lane, console and egress");
    return { size, workloads };
  });
  return Buffer.from(
    `${JSON.stringify(
      {
        v: 1,
        runtime: "ecs",
        kind: "workload-prerequisite",
        deployable: false,
        artifacts: { image_index: image.index, platforms: image.platforms },
        authority: {
          executionRole: "image-pull-and-logs-only",
          taskRoleTrust: "ecs-tasks.amazonaws.com; installation/account scoped by deployment adapter",
          separateTaskPerWorkload: true,
          excluded: ["gate", "signer", "verifier", "notary", "fence-writer", "witness"],
        },
        placement: {
          networkMode: "awsvpc",
          assignPublicIp: false,
          ingress: "deny except console edge:8080 and workload-to-egress:3128",
          egress: "deny except resolved DNS, AWS endpoints/S3 and allowlisted proxy",
          kubernetesApi: "only separately enrolled watched clusters",
        },
        installationBindingsRequired: [
          "image repository (retain signed digest)",
          "install id and generation",
          "private subnets and per-boundary security groups",
          "per-boundary task roles and separate execution role",
          "verified config/log-config/egress allowlist digests",
          "secret-purpose references (no plaintext)",
          "state prefixes and retention",
          "edge target group and endpoint inventory",
        ],
        adapterPrerequisites: [
          "verified config and secret materialization without Kubernetes mounts",
          "runtime identity and health readback",
          "scanner and preview no-overlap enforcement with deadlines",
          "replace lane Kubernetes Lease with generation-bound task lease",
          "replace cluster-local proxy/DNS and Pod Identity endpoint",
          "gate-authorized deployment, adoption and lifecycle",
        ],
        // sourcePod and networkPolicy are the existing EKS process contract, not ECS resources or resolved install config.
        sourceContract:
          "shipped chart defaults with digest-pinned release image; documentation addresses are unresolved bindings",
        variants,
      },
      null,
      1,
    )}\n`,
  );
}

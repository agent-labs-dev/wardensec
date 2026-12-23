import { isObject } from "../install/kube/address.js";

import node from "../model/embedded-node.json" with { type: "json" };

const fields = (value: unknown): Record<string, unknown> => (isObject(value) ? value : {});

export const EKS_POD_CAPACITY = `Warden runs up to 8 pods normally and up to ${node.peakPods} during a node drain or rollout.`;

function placement(
  template: Record<string, unknown>,
  labels: Record<string, string>,
  group: string,
): "off" | "unread" | `eligible ${string}` {
  const tolerations = Array.isArray(template.tolerations) ? template.tolerations.map(fields) : [];
  const tolerates = tolerations.find(
    (t) =>
      (t.effect === undefined || t.effect === "" || t.effect === "NoSchedule") &&
      (t.operator === "Exists"
        ? t.key === undefined || t.key === "" || t.key === "dedicated"
        : t.key === "dedicated" && t.value === group),
  );
  if (tolerates === undefined) return "off";
  const selectors = Object.entries(fields(template.nodeSelector));
  if (selectors.some(([key, value]) => Object.hasOwn(labels, key) && labels[key] !== value)) return "off";
  const affinity = fields(template.affinity);
  if (
    selectors.some(([key]) => !Object.hasOwn(labels, key)) ||
    template.nodeName ||
    (template.schedulerName && template.schedulerName !== "default-scheduler") ||
    fields(affinity.nodeAffinity).requiredDuringSchedulingIgnoredDuringExecution !== undefined ||
    fields(affinity.podAffinity).requiredDuringSchedulingIgnoredDuringExecution !== undefined ||
    fields(affinity.podAntiAffinity).requiredDuringSchedulingIgnoredDuringExecution !== undefined
  )
    return "unread";
  if (typeof tolerates.key !== "string" || tolerates.key === "")
    return tolerates.effect === "NoSchedule" ? "eligible every NoSchedule taint" : "eligible every taint";
  return `eligible ${tolerates.operator === "Exists" ? `${tolerates.key} with any value` : `${tolerates.key}=${group}`}`;
}

export interface NodeForecastData {
  nodes: readonly unknown[];
  daemonSets: readonly unknown[];
}

export function nodeForecastLines(params: Readonly<Record<string, string>>, estate: NodeForecastData | null): string[] {
  const group = params.NodeGroupName ?? "wardensec";
  const ami = params.AmiType ?? "BOTTLEROCKET_x86_64";
  const instances = params.InstanceTypes ?? node.instanceType;
  const count = params.NodeCount ?? String(node.nodeCount);
  const lines = [
    `Warden nodes: ${count} × ${instances}, ${ami}. Taint dedicated=${group}:NoSchedule.`,
    "Requires VPC CNI pod security groups in standard enforcing mode.",
    EKS_POD_CAPACITY,
  ];
  if (estate === null)
    return [...lines, "DaemonSet placement could not be read. Check it as a cluster administrator before approving."];
  const labels = {
    "node-group": group,
    "kubernetes.io/os": "linux",
    "kubernetes.io/arch": ami.includes("ARM_64") ? "arm64" : "amd64",
    "node.kubernetes.io/exclude-from-external-load-balancers": "true",
    ...(!instances.includes(",") ? { "node.kubernetes.io/instance-type": instances } : {}),
  };
  const results = { eligible: [] as string[], off: [] as string[], unread: [] as string[] };
  for (const raw of estate.daemonSets) {
    const ds = fields(raw);
    const { name, namespace } = fields(ds.metadata);
    if (
      typeof name !== "string" ||
      typeof namespace !== "string" ||
      !/^[a-z0-9.-]+$/.test(name) ||
      !/^[a-z0-9.-]+$/.test(namespace)
    )
      continue;
    const template = fields(fields(fields(ds.spec).template).spec);
    const result = placement(template, labels, group);
    if (result === "off" || result === "unread") results[result].push(`${namespace}/${name}`);
    else results.eligible.push(`${namespace}/${name} (tolerates ${result.slice(9)})`);
  }
  if (
    estate.nodes.some((node) => {
      const image = fields(fields(fields(node).status).nodeInfo).osImage;
      return typeof image === "string" && !image.startsWith("Bottlerocket");
    })
  )
    lines.push("Existing nodes use a different OS. Check that eligible DaemonSets support Bottlerocket.");
  for (const [key, label] of [
    ["eligible", "Eligible DaemonSets"],
    ["off", "Kept off"],
    ["unread", "Placement depends on cluster state"],
  ] as const)
    lines.push(`${label}: ${results[key].sort().join(", ") || "none"}.`);
  if (results.eligible.length > 0)
    lines.push("Each eligible DaemonSet runs one pod on every Warden node, beside Warden's own pods.");
  return lines;
}

import { z } from "zod";
import type { KindSpec } from "./collect.js";
import { K8sObject, reduceMeta, resourceType, stableId, tokens, truncate } from "./meta.js";
import { nodeKernelOf, nodeOsOf } from "./nodeos.js";

// k8s.namespace and k8s.node (`k8s` core lists). Nodes feed (>= 1 node) and the dedicated-node check.

const PSA = z.enum(["privileged", "baseline", "restricted"]);
function psaLevel(v: string | undefined): string {
  return v !== undefined && PSA.safeParse(v).success ? v : "unset";
}

const PSA_VERSION = /^(latest|v1\.[0-9]{1,3})$/;
function psaVersion(v: string | undefined): string {
  if (v === undefined) return "unset";
  return PSA_VERSION.test(v) ? v : "invalid";
}

const Namespace = K8sObject.extend({
  status: z.looseObject({ phase: z.string().optional() }).optional(),
});

export const namespacesSpec: KindSpec<z.infer<typeof Namespace>> = {
  kind: "k8s.namespace",
  api: "k8s:core/v1/namespaces",
  path: "/api/v1/namespaces",
  schema: Namespace,
  reduce(ns, _page, ctx) {
    const r = reduceMeta(ns.metadata, ctx.policy);
    const labels = ns.metadata.labels ?? {};
    r.material.system_namespace = ["kube-system", "kube-public", "kube-node-lease", "default"].includes(
      ns.metadata.name,
    );
    r.material.psa_enforce = psaLevel(labels["pod-security.kubernetes.io/enforce"]);
    r.material.psa_enforce_version = psaVersion(labels["pod-security.kubernetes.io/enforce-version"]);
    r.material.psa_audit = psaLevel(labels["pod-security.kubernetes.io/audit"]);
    r.material.psa_warn = psaLevel(labels["pod-security.kubernetes.io/warn"]);
    r.material.is_self = ns.metadata.name === ctx.self.namespace;
    r.volatile.phase = enumOr(["Active", "Terminating"], ns.status?.phase, "Unknown");
    return {
      ...r,
      kind: "k8s.namespace",
      resource_type: resourceType("v1", "Namespace"),
      stable_id: stableId(ctx.scope.cluster, "Namespace", ns.metadata.name),
    };
  },
};

const Node = K8sObject.extend({
  spec: z
    .looseObject({
      providerID: z.string().optional(),
      unschedulable: z.boolean().optional(),
      taints: z.array(z.looseObject({ key: z.string(), value: z.string().optional(), effect: z.string() })).optional(),
    })
    .optional(),
  status: z
    .looseObject({
      nodeInfo: z
        .looseObject({
          kubeletVersion: z.string().optional(),
          osImage: z.string().optional(),
          kernelVersion: z.string().optional(),
          containerRuntimeVersion: z.string().optional(),
          operatingSystem: z.string().optional(),
          architecture: z.string().optional(),
        })
        .optional(),
      conditions: z.array(z.looseObject({ type: z.string(), status: z.string() })).optional(),
    })
    .optional(),
});

const PROVIDER_ID = /^aws:\/\/\/[a-z0-9-]+\/(i-[0-9a-f]{8,17})$/;
const KUBELET_VERSION = /^v[0-9]+\.[0-9]+\.[0-9]+(-[a-z0-9.-]{1,32})?$/;
const RUNTIME = /^(containerd|cri-o|docker):\/\/([0-9]+\.[0-9]+\.[0-9]+([-+][a-z0-9.-]{1,32})?)$/;
const CAPACITY_TYPE = ["ON_DEMAND", "SPOT", "CAPACITY_BLOCK"] as const;
const OS = ["linux", "windows"] as const;
const ARCH = ["amd64", "arm64"] as const;

function enumOr(values: readonly string[], v: string | undefined, fallback: string): string {
  if (v === undefined) return fallback;
  return values.includes(v) ? v : "invalid";
}

export const nodesSpec: KindSpec<z.infer<typeof Node>> = {
  kind: "k8s.node",
  api: "k8s:core/v1/nodes",
  path: "/api/v1/nodes",
  schema: Node,
  reduce(node, _page, ctx) {
    const r = reduceMeta(node.metadata, ctx.policy);
    const info = node.status?.nodeInfo;
    const labels = node.metadata.labels ?? {};
    const pid = node.spec?.providerID;
    const kubelet = info?.kubeletVersion;
    r.material.kubelet_version =
      kubelet === undefined ? "unknown" : KUBELET_VERSION.test(kubelet) ? kubelet : "invalid";
    const runtime = info?.containerRuntimeVersion === undefined ? null : RUNTIME.exec(info.containerRuntimeVersion);
    r.material.container_runtime =
      runtime?.[1] ?? (info?.containerRuntimeVersion === undefined ? "unknown" : "invalid");
    r.material.container_runtime_version = runtime?.[2] ?? "unknown";
    r.material.os = enumOr(OS, info?.operatingSystem, "unknown");
    r.material.arch = enumOr(ARCH, info?.architecture, "unknown");
    r.material.bottlerocket = /bottlerocket/i.test(info?.osImage ?? "");
    // The distro kernel identity: distro, release, variant and flavour come from closed tables by byte equality
    // (nodeos.ts); the node's own osImage and kernelVersion are kept only as untrusted handles, "reported by the node".
    const os = nodeOsOf(info?.osImage);
    const kernel = nodeKernelOf(os, info?.kernelVersion);
    r.material.os_distro = os.distro ?? (info?.osImage === undefined ? "unknown" : "other");
    r.material.os_family_member = os.member ?? "unknown";
    r.material.os_release = os.release ?? "unknown";
    r.material.os_variant = os.variant ?? "unset";
    r.material.kernel_identity = kernel?.name ?? "unknown";
    r.material.kernel_flavour = kernel?.flavour ?? "unset";
    if (info?.osImage !== undefined) r.untrusted["material.os_image"] = truncate(info.osImage);
    if (info?.kernelVersion !== undefined) r.untrusted["material.kernel_version"] = truncate(info.kernelVersion);
    const instanceId = pid === undefined ? undefined : PROVIDER_ID.exec(pid)?.[1];
    r.material.instance_id_h = pid !== undefined && instanceId !== undefined ? ctx.policy.keyring.hash(pid) : null;
    if (instanceId?.length === 10 || instanceId?.length === 19)
      r.volatile.ec2_instance_id_h = ctx.policy.keyring.hash(instanceId);
    r.material.fargate = pid !== undefined && /fargate/i.test(pid);
    r.material.unschedulable = node.spec?.unschedulable ?? false;
    r.material.taint_effects = tokens((node.spec?.taints ?? []).map((t) => t.effect));
    (node.spec?.taints ?? []).forEach((t, i) => {
      r.untrusted[`material.taints[${i}].key`] = truncate(t.key);
      if (t.value !== undefined) r.untrusted[`material.taints[${i}].value`] = truncate(t.value);
    });
    const nodeGroup = labels["eks.amazonaws.com/nodegroup"];
    if (nodeGroup !== undefined) r.untrusted["material.nodegroup"] = truncate(nodeGroup);
    r.material.capacity_type = enumOr(CAPACITY_TYPE, labels["eks.amazonaws.com/capacityType"], "unset");
    r.material.dedicated_wardensec = labels["node-group"] === "wardensec";
    // the node's group label as raw text, which the self-check compares with the scan CronJob's nodeSelector.
    const group = labels["node-group"];
    if (group !== undefined && group !== "") r.untrusted["material.node_group"] = truncate(group);
    r.volatile.ready = (node.status?.conditions ?? []).some((c) => c.type === "Ready" && c.status === "True");
    return {
      ...r,
      kind: "k8s.node",
      resource_type: resourceType("v1", "Node"),
      stable_id: stableId(ctx.scope.cluster, "Node", node.metadata.name),
    };
  },
};

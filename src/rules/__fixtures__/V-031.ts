import type { z } from "zod";
import type { EvidenceRecord, JsonValue } from "../../model/index.js";
import { eidFor, sha256Hex } from "../../model/index.js";
import { TITLES } from "../core/V-031.js";
import type { RuleCtxInput } from "../ctx.js";
import type { RuleFixture } from "../fixtures.js";
import {
  ACCOUNT,
  ahashOf,
  baseInput,
  CLUSTER,
  healthyReceipts,
  NOW,
  nextHandle,
  REGION2,
  RUN_ID,
  receipt,
} from "./estate.js";

// V-031 scenario builders and the fixtures/rules/V-031/* files they generate (tools/gen-rule-fixtures.ts). Records are
// shaped as collectors/k8s/podspec.ts reduces them: booleans for the node's namespaces and privilege, the verdict on
// each hostPath as a count, and `run_as_root` as true, false or null (the spec says nothing). Nothing here names a
// real estate.
export const RULE_ID = "V-031";
const h = (v: string) => sha256Hex(v).slice(0, 32);

export interface CtrOpts {
  image?: string;
  privileged?: boolean;
  // true: runAsUser 0; false: runAsUser set to something else; undefined: the container says nothing.
  root?: boolean;
}

export interface PostureOpts {
  containers?: CtrOpts[];
  init?: CtrOpts[];
  hostNetwork?: boolean;
  hostPid?: boolean;
  hostIpc?: boolean;
  // hostPath volumes the collector judged sensitive; undefined: a reader from before the leaf.
  sensitiveMounts?: number | null;
  hostPaths?: number;
  podRoot?: boolean;
  system?: boolean;
  owner?: string;
  // The namespace (default "apps", or kube-system with `system`); its join key is the name itself here.
  namespace?: string;
  // A pod group's controller kind; "Pod" is a pod made by hand. Default ReplicaSet.
  controller?: string;
}

const container = (name: string, i: number, c: CtrOpts): Record<string, JsonValue> => ({
  image_h: h(`image|${c.image ?? name}|${i}`),
  env: [],
  privileged: c.privileged ?? false,
  run_as_root: c.root ?? null,
  caps_add: [],
});

// One k8s.pod group or k8s.workload template as the collectors emit it, in the default namespace "apps" or kube-system.
export function postureRecord(kind: "k8s.pod" | "k8s.workload", name: string, o: PostureOpts = {}): EvidenceRecord {
  const pod = kind === "k8s.pod";
  const ns = o.namespace ?? (o.system === true ? "kube-system" : "apps");
  const controller = o.controller ?? "ReplicaSet";
  const stableId = `${CLUSTER}/${pod ? `Pod:${controller}` : "Deployment"}/${ns}/${name}`;
  const containers = (o.containers ?? [{}]).map((c, i) => container(name, i, c));
  const spec: Record<string, JsonValue> = {
    service_account_default: true,
    automount_sa_token: null,
    host_network: o.hostNetwork ?? false,
    host_pid: o.hostPid ?? false,
    host_ipc: o.hostIpc ?? false,
    pod_run_as_root: o.podRoot ?? null,
    containers,
    init_containers: (o.init ?? []).map((c, i) => container(`${name}-init`, i, c)),
    ephemeral_containers: 0,
    fingerprint_count: 0,
  };
  if (o.sensitiveMounts !== null) {
    spec.volumes = {
      secret: 0,
      config_map: 0,
      host_path: o.hostPaths ?? o.sensitiveMounts ?? 0,
      host_path_sensitive: o.sensitiveMounts ?? 0,
      projected_sa_token: 0,
      other: 0,
    };
  }
  const material: Record<string, JsonValue> = {
    ...(pod ? { controller_kind: controller } : { workload_kind: "Deployment" }),
    system_namespace: o.system === true,
    ...(o.owner === undefined ? {} : { owner_kind: o.owner }),
    [pod ? "spec" : "template"]: spec,
    ...(pod ? { running_digest_ids: [], running_digests_truncated: false } : {}),
  };
  return {
    eid: eidFor(kind, ACCOUNT, REGION2, stableId),
    ahash: ahashOf(material, {}),
    vhash: sha256Hex(`v|${stableId}`),
    kind,
    source: {
      api: pod ? "k8s:core/v1/pods" : "k8s:apps/v1/deployments",
      account: ACCOUNT,
      region: REGION2,
      cluster: CLUSTER,
      page: 1,
      response_sha256: sha256Hex(`page|${stableId}`),
      request: { limit: 500 },
    },
    resource: { type: pod ? "v1/Pod" : "apps/v1/Deployment", stable_id_h: h(stableId), handle: nextHandle() },
    observed_at: NOW,
    material,
    volatile: pod ? { pod_count: 2, running_digests: [], join: { ns } } : { uid: `uid-${stableId}`, join: { ns } },
    untrusted: { "material.name": "STR#3101" },
    fingerprints: {},
    asset_class: "none",
    collector_run_id: RUN_ID,
  };
}

export function v031Input(evidence: EvidenceRecord[], over: Partial<RuleCtxInput> = {}): RuleCtxInput {
  return baseInput({ evidence, receipts: healthyReceipts(), ...over });
}

export function exposedEstate(): EvidenceRecord[] {
  return [
    postureRecord("k8s.workload", "agent", { containers: [{ privileged: true }] }),
    // Its running pods are the same posture: filed once, on the template.
    postureRecord("k8s.pod", "agent", { containers: [{ privileged: true }] }),
    postureRecord("k8s.workload", "builder", { init: [{ privileged: true }] }),
    postureRecord("k8s.workload", "net-tool", { hostNetwork: true }),
    postureRecord("k8s.workload", "proc-reader", { hostPid: true, hostIpc: true }),
    postureRecord("k8s.workload", "docker-proxy", { sensitiveMounts: 1, hostPaths: 2 }),
  ];
}

export function rootEstate(): EvidenceRecord[] {
  return [
    postureRecord("k8s.workload", "web", { podRoot: true }),
    postureRecord("k8s.pod", "web", { podRoot: true }),
    // The container's own user wins over the pod's: one root container, one not.
    postureRecord("k8s.workload", "mixed", {
      podRoot: true,
      containers: [{ image: "proxy", root: false }, { image: "worker" }],
    }),
    // A pod made by hand from the image of a legitimate workload, with a privileged spec the workload never had.
    postureRecord("k8s.pod", "debug", { containers: [{ image: "web", privileged: true }] }),
  ];
}

export function quietEstate(): EvidenceRecord[] {
  return [
    postureRecord("k8s.workload", "cni", { system: true, containers: [{ privileged: true }], hostNetwork: true }),
    postureRecord("k8s.pod", "cni", { system: true, containers: [{ privileged: true }], hostNetwork: true }),
    postureRecord("k8s.workload", "api", { containers: [{ root: false }], podRoot: false }),
    postureRecord("k8s.workload", "silent", { containers: [{}] }),
    postureRecord("k8s.workload", "logs", { sensitiveMounts: 0, hostPaths: 1 }),
    // A ReplicaSet's template and its pods belong to the Deployment above them.
    postureRecord("k8s.workload", "owned", { owner: "Deployment", containers: [{ privileged: true }] }),
    postureRecord("k8s.pod", "owned", { containers: [{ privileged: true }] }),
    // A reader from before the host-mount verdict: undecided on that check, never judged.
    postureRecord("k8s.workload", "old-reader", { sensitiveMounts: null }),
  ];
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V031_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-031/pos/privileged-host-namespaces-and-mounts.json",
    fixture: {
      name: "two privileged templates (one an init container), two sharing the node's namespaces and a sensitive host mount",
      rule_id: RULE_ID,
      kind: "positive",
      input: v031Input(exposedEstate()),
      expect: {
        findings: 5,
        severities: {
          "check=privileged": "high",
          "host_pid=true": "high",
          "host_network=true": "medium",
          "check=host_mount": "high",
        },
        titles: [TITLES.PRIVILEGED, TITLES.HOST_NAMESPACE, TITLES.HOST_MOUNT],
        facts: [
          { check: "privileged", privileged_containers: 1, workload_kind: "template" },
          { check: "host_namespace", host_pid: false, host_ipc: false, host_network: true },
          { check: "host_namespace", host_pid: true, host_ipc: true, host_network: false },
          { check: "host_mount", sensitive_mounts: 1 },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-031/pos/root-containers-and-hand-made-pod.json",
    fixture: {
      name: "root by pod setting, the container's own user winning, and a hand-made privileged pod",
      rule_id: RULE_ID,
      kind: "positive",
      input: v031Input(rootEstate()),
      expect: {
        findings: 3,
        severities: { "check=root": "medium", "check=privileged": "high" },
        titles: [TITLES.ROOT, TITLES.PRIVILEGED],
        facts: [
          { check: "root", root_containers: 1, workload_kind: "template" },
          { check: "privileged", workload_kind: "pod" },
        ],
      },
    },
  },
  {
    path: "fixtures/rules/V-031/neg/system-namespace-non-root-and-unreadable.json",
    fixture: {
      name: "kube-system, non-root, an unstated user, a harmless mount, an owned template and a reader without the verdict",
      rule_id: RULE_ID,
      kind: "negative",
      input: v031Input(quietEstate()),
      expect: { findings: 0 },
    },
  },
  {
    path: "fixtures/rules/V-031/empty/k8s-receipt-failed.json",
    fixture: {
      name: "k8s FAILED: the rule is UNOBSERVED, never clean, even with a privileged template in hand",
      rule_id: RULE_ID,
      kind: "empty",
      input: baseInput({
        evidence: exposedEstate(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "k8s"),
          receipt("k8s", { status: "FAILED", reason: "AccessDenied", cluster: CLUSTER }),
        ],
      }),
      expect: { findings: 0, unobserved: true, skipped: true },
    },
  },
];

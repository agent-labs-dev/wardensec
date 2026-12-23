import { z } from "zod";
import { DaemonSetFault } from "../../model/daemonset-health.js";
import type { JsonValue } from "../../model/index.js";
import type { ItemDraft, KindSpec, RunCtx } from "./collect.js";
import { nsKey, saKey } from "./keys.js";
import {
  controllerIdentity,
  imageDigest,
  isSystemNamespace,
  K8sObject,
  liveContainerStatuses,
  reduceMeta,
  resourceType,
  stableId,
  tokenOr,
} from "./meta.js";
import { PodSpec, reducePodSpec } from "./podspec.js";

// k8s.pod: live pods collapsed onto their controller identity (I3: fleets by image, never by name) so replicas and
// rollouts do not churn eids.

const Pod = K8sObject.extend({
  spec: PodSpec.optional(),
  status: z
    .looseObject({
      phase: z.string().optional(),
      conditions: z
        .array(z.looseObject({ type: z.string(), status: z.string(), reason: z.string().optional() }))
        .optional(),
      initContainerStatuses: z
        .array(
          z.looseObject({
            state: z
              .looseObject({
                waiting: z.looseObject({ reason: z.string().optional() }).optional(),
                terminated: z
                  .looseObject({ reason: z.string().optional(), exitCode: z.number().optional() })
                  .optional(),
              })
              .optional(),
          }),
        )
        .optional(),
      containerStatuses: z
        .array(
          z.looseObject({
            name: z.string(),
            image: z.string().optional(),
            imageID: z.string().optional(),
            state: z.looseObject({ waiting: z.looseObject({ reason: z.string().optional() }).optional() }).optional(),
          }),
        )
        .optional(),
    })
    .optional(),
});
type Pod = z.infer<typeof Pod>;

// The most digests one group reports; past it the set is cut at the sorted bound and `running_digests_truncated` says so.
export const MAX_RUNNING_DIGESTS = 64;

interface DigestUse {
  pods: number;
  nodes: Set<string>;
  // The smallest status image string seen for this digest (deterministic across list order).
  image: string | undefined;
}

interface Group {
  draft: ItemDraft;
  pods: number;
  kube_system: boolean;
  digests: Map<string, DigestUse>;
}

// A finished pod serves nothing; every other pod's containers count, crash-looping ones included.
const FINISHED_PHASES: ReadonlySet<string> = new Set(["Succeeded", "Failed"]);

function noteDigests(g: Group, pod: Pod): void {
  if (FINISHED_PHASES.has(pod.status?.phase ?? "")) return;
  const node = pod.spec?.nodeName;
  const seen = new Set<string>();
  for (const s of liveContainerStatuses(pod.status, pod.spec)) {
    const digest = imageDigest(s.imageID);
    if (digest === undefined) continue;
    const use = g.digests.get(digest) ?? { pods: 0, nodes: new Set<string>(), image: undefined };
    g.digests.set(digest, use);
    if (!seen.has(digest)) {
      seen.add(digest);
      use.pods += 1;
      if (typeof node === "string" && node !== "") use.nodes.add(node);
    }
    const image = s.image?.slice(0, 1024);
    if (image !== undefined && image !== "" && (use.image === undefined || image < use.image)) use.image = image;
  }
}

export interface PodCounts {
  total: number;
  kube_system: number;
}

function daemonSetFault(pod: Pod): DaemonSetFault | null {
  const owner = pod.metadata.ownerReferences?.find((o) => o.controller === true);
  if (owner?.kind !== "DaemonSet" || pod.metadata.deletionTimestamp != null) return null;
  const ready = pod.status?.conditions?.find((c) => c.type === "Ready");
  if (ready?.status === "True") return null;
  const init = pod.status?.initContainerStatuses?.find(
    (c) => c.state?.waiting?.reason !== undefined || (c.state?.terminated?.exitCode ?? 0) !== 0,
  );
  const waiting = pod.status?.containerStatuses?.find((c) => c.state?.waiting?.reason !== undefined);
  const reason = tokenOr(
    init?.state?.waiting?.reason ?? init?.state?.terminated?.reason ?? waiting?.state?.waiting?.reason ?? ready?.reason,
    "NotReady",
  );
  const fault = DaemonSetFault.safeParse({ namespace: pod.metadata.namespace, name: owner.name, reason });
  return fault.success ? fault.data : null;
}

// Per-run state: groups keyed by stable id and the inputs; reset by `podsSpecFor` for each run.
export function podsSpecFor(
  counts: PodCounts,
  observeFault?: (node: string, fault: DaemonSetFault) => void,
): KindSpec<Pod> {
  const groups = new Map<string, Group>();
  return {
    kind: "k8s.pod",
    api: "k8s:core/v1/pods",
    path: "/api/v1/pods",
    schema: Pod,
    reduce(pod: Pod, _page, ctx: RunCtx) {
      counts.total += 1;
      const node = pod.spec?.nodeName;
      if (observeFault !== undefined && typeof node === "string" && node !== "") {
        const fault = daemonSetFault(pod);
        if (fault !== null) {
          observeFault(node, {
            namespace:
              ctx.policy.scan("material.namespace", fault.namespace) === undefined ? fault.namespace : "name-withheld",
            name: ctx.policy.scan("material.owner_name", fault.name) === undefined ? fault.name : "name-withheld",
            reason: ctx.policy.scan("status.reason", fault.reason) === undefined ? fault.reason : "NotReady",
          });
        }
      }
      const system = isSystemNamespace(pod.metadata.namespace);
      if (pod.metadata.namespace === "kube-system") counts.kube_system += 1;
      const ctl = controllerIdentity(pod.metadata);
      const id = stableId(ctx.scope.cluster, `Pod:${ctl.kind}`, ctl.name, pod.metadata.namespace);
      const existing = groups.get(id);
      if (existing !== undefined) {
        existing.pods += 1;
        delete existing.draft.untrusted["volatile.pod_name"];
        delete existing.draft.volatile.pod_identity_h;
        noteDigests(existing, pod);
        return undefined;
      }
      const r = reduceMeta(pod.metadata, ctx.policy);
      delete r.untrusted["material.name"];
      delete r.untrusted["material.owner_name"];
      delete r.material.owner_kind;
      r.untrusted["material.controller_name"] = ctl.name;
      const spec = reducePodSpec(pod.spec ?? PodSpec.parse({}), ctx.policy, "material.spec");
      Object.assign(r.untrusted, spec.untrusted);
      Object.assign(r.fingerprints, spec.fingerprints);
      const material: Record<string, JsonValue> = {
        ...r.material,
        controller_kind: tokenOr(ctl.kind, "Unknown"),
        system_namespace: system,
        spec: spec.material,
      };
      const draft: ItemDraft = {
        kind: "k8s.pod",
        resource_type: resourceType("v1", "Pod"),
        stable_id: id,
        material,
        volatile: {
          ...r.volatile,
          phase: tokenOr(pod.status?.phase, "Unknown"),
          // The namespace join key (keys.ts): V-031 matches the group to a workload of the same namespace only.
          ...(pod.metadata.namespace === undefined ? {} : { join: { ns: nsKey(ctx.policy, pod.metadata.namespace) } }),
          // Warden's own namespace (workloads.ts says why).
          ...(pod.metadata.namespace === ctx.self.namespace ? { is_self: true } : {}),
          // The service account the pods run as, spelled as the account's own record and a Pod Identity association
          // spell it: the vulnerability ranking joins the group to the role the account holds. Naming none is `default`.
          ...(pod.metadata.namespace === undefined
            ? {}
            : {
                runs_as: saKey(
                  ctx.policy,
                  pod.metadata.namespace,
                  pod.spec?.serviceAccountName ?? pod.spec?.serviceAccount ?? "default",
                ).name,
              }),
        },
        untrusted: r.untrusted,
        fingerprints: r.fingerprints,
        asset_class: "none",
      };
      // A controller's name is not a pod's. Keep a live singleton's name behind a handle, bound to its UID.
      const { namespace, name, uid, deletionTimestamp } = pod.metadata;
      if (namespace && uid && deletionTimestamp == null && pod.status?.phase === "Running") {
        draft.untrusted["volatile.pod_name"] = name;
        draft.volatile.pod_identity_h = ctx.policy.keyring.hash(
          `${ctx.scope.account}/${ctx.scope.region}/${id}/${name}/${uid}`,
        );
      }
      const g: Group = { draft, pods: 1, kube_system: pod.metadata.namespace === "kube-system", digests: new Map() };
      noteDigests(g, pod);
      groups.set(id, g);
      return undefined;
    },
    finish() {
      const out: ItemDraft[] = [];
      for (const g of groups.values()) {
        g.draft.volatile.pod_count = g.pods;
        const sorted = [...g.digests].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
        const kept = sorted.slice(0, MAX_RUNNING_DIGESTS);
        g.draft.material.running_digest_ids = kept.map(([d]) => d);
        g.draft.material.running_digests_truncated = sorted.length > kept.length;
        g.draft.volatile.running_digests = kept.map(([digest, u]) => ({ digest, pods: u.pods, nodes: u.nodes.size }));
        kept.forEach(([, u], i) => {
          if (u.image !== undefined) g.draft.untrusted[`volatile.running_digests[${i}].image`] = u.image;
        });
        out.push(g.draft);
      }
      groups.clear();
      return out;
    },
  };
}

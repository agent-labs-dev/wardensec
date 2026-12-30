import { z } from "zod";
import { parseUnknown } from "../../json/parse.js";
import { DaemonSetFault } from "../../model/daemonset-health.js";
import { type JsonValue, sha256Hex } from "../../model/index.js";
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
import { type Container, PodSpec, type PodSpecReduction, reducePodSpec } from "./podspec.js";

// k8s.pod: live pods collapsed onto their controller identity (I3: fleets by image, never by name) so replicas and
// rollouts do not churn eids. The first pod's spec stands on the controller's own record; a pod that runs another spec
// (a debug container added to one replica, a pod edited by hand) gets a record beside it, one per distinct spec.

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

// The most distinct specs one controller reports, its own record included; past it `specs_truncated` says so. A spec
// with an ephemeral container is a person's session in a running pod, and is kept whatever the count.
export const MAX_POD_SPECS = 8;

interface DigestUse {
  pods: number;
  nodes: Set<string>;
  // The smallest status image string seen for this digest (deterministic across list order).
  image: string | undefined;
}

interface Variant {
  draft: ItemDraft;
  pods: number;
}

interface Group {
  draft: ItemDraft;
  // The base record's spec, then each other spec by its key, in list order.
  spec: string;
  variants: Map<string, Variant>;
  // The key of each raw spec already reduced, by its digest, so a thousand equal replicas are scanned once.
  reduced: Map<string, string>;
  truncated: boolean;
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
    // An image pulled by digest has no tag to be named by, and the kubelet then reports its id as the image.
    const named = s.image?.startsWith("sha256:") ? s.imageID?.replace("docker-pullable://", "") : s.image;
    const image = named?.slice(0, 1024);
    if (image !== undefined && image !== "" && (use.image === undefined || image < use.image)) use.image = image;
  }
}

// What reducePodSpec reads of a spec, without the names a node or a volume mount gives each replica.
function rawSpecDigest(spec: PodSpec): string {
  const container = ({ name, image, command, args, env, envFrom, securityContext }: Container) => ({
    name,
    image,
    command,
    args,
    env,
    envFrom,
    securityContext,
  });
  return sha256Hex(
    JSON.stringify([
      spec.serviceAccountName ?? spec.serviceAccount,
      spec.automountServiceAccountToken,
      [spec.hostNetwork, spec.hostPID, spec.hostIPC, spec.securityContext],
      [spec.containers, spec.initContainers, spec.ephemeralContainers].map((c) => c?.map(container)),
      spec.volumes?.map(({ name: _, ...volume }) => volume),
    ]),
  );
}

// One spec's identity within its controller: everything the record judges but the image reference, which a rollout
// changes on every pod and `running_digests` already lists.
function specKey(spec: PodSpecReduction, runsAs: JsonValue | undefined): string {
  return JSON.stringify([
    parseUnknown(JSON.stringify(spec.material, (k, v: unknown) => (k === "image_h" ? undefined : v))),
    spec.fingerprints,
    runsAs ?? null,
  ]);
}

const hasEphemeral = (pod: Pod): boolean => (pod.spec?.ephemeralContainers?.length ?? 0) > 0;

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
      const raw = pod.spec ?? PodSpec.parse({});
      const digest = rawSpecDigest(raw);
      const existing = groups.get(id);
      if (existing !== undefined) {
        existing.pods += 1;
        delete existing.draft.untrusted["volatile.pod_name"];
        delete existing.draft.volatile.pod_identity_h;
        noteDigests(existing, pod);
        const seen = existing.reduced.get(digest);
        if (seen !== undefined) {
          const variant = existing.variants.get(seen);
          if (variant !== undefined) variant.pods += 1;
          return undefined;
        }
        if (FINISHED_PHASES.has(pod.status?.phase ?? "")) return undefined;
      }
      const r = reduceMeta(pod.metadata, ctx.policy);
      delete r.untrusted["material.name"];
      delete r.untrusted["material.owner_name"];
      delete r.material.owner_kind;
      r.untrusted["material.controller_name"] = ctl.name;
      const spec = reducePodSpec(raw, ctx.policy, "material.spec");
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
      const key = specKey(spec, draft.volatile.runs_as);
      if (existing !== undefined) {
        const variant = existing.variants.get(key);
        const full = existing.variants.size + 1 >= MAX_POD_SPECS && !hasEphemeral(pod);
        if (key !== existing.spec && variant === undefined && full) {
          existing.truncated = true;
          return undefined;
        }
        existing.reduced.set(digest, key);
        if (variant !== undefined) variant.pods += 1;
        else if (key !== existing.spec) {
          draft.stable_id = `${id}/spec-${sha256Hex(key).slice(0, 16)}`;
          existing.variants.set(key, { draft, pods: 1 });
        }
        return undefined;
      }
      // A controller's name is not a pod's. Keep a live singleton's name behind a handle, bound to its UID.
      const { namespace, name, uid, deletionTimestamp } = pod.metadata;
      if (namespace && uid && deletionTimestamp == null && pod.status?.phase === "Running") {
        draft.untrusted["volatile.pod_name"] = name;
        draft.volatile.pod_identity_h = ctx.policy.keyring.hash(
          `${ctx.scope.account}/${ctx.scope.region}/${id}/${name}/${uid}`,
        );
      }
      const g: Group = {
        draft,
        spec: key,
        variants: new Map(),
        reduced: new Map([[digest, key]]),
        truncated: false,
        pods: 1,
        kube_system: pod.metadata.namespace === "kube-system",
        digests: new Map(),
      };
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
        if (g.truncated) g.draft.material.specs_truncated = true;
        out.push(g.draft);
        // The controller's record holds every running image, so a spec's own record repeats none of them.
        for (const { draft, pods } of g.variants.values()) {
          draft.volatile.pod_count = pods;
          draft.material.running_digest_ids = [];
          draft.material.running_digests_truncated = false;
          draft.volatile.running_digests = [];
          out.push(draft);
        }
      }
      groups.clear();
      return out;
    },
  };
}

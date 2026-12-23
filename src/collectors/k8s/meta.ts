import { z } from "zod";
import type { FieldPolicy } from "../../fieldpolicy/index.js";
import type { FieldPath, Fingerprint, JsonValue, KeyedHash } from "../../model/index.js";
import { MAX_UNTRUSTED_CHARS } from "./types.js";

// ObjectMeta reduction shared by every kind: names, labels, annotation keys and owner names are untrusted strings;
// annotation values are content-bearing (last-applied-configuration carries whole specs) and surface only as
// fingerprints; uid/creationTimestamp are volatile unless the kind treats identity as material (ServiceAccounts).

export const ObjectMeta = z.looseObject({
  name: z.string().min(1),
  namespace: z.string().optional(),
  uid: z.string().optional(),
  creationTimestamp: z.string().optional(),
  labels: z.record(z.string(), z.string()).optional(),
  annotations: z.record(z.string(), z.string()).optional(),
  ownerReferences: z
    .array(
      z.looseObject({
        kind: z.string(),
        name: z.string(),
        uid: z.string().optional(),
        controller: z.boolean().optional(),
      }),
    )
    .optional(),
});
export type ObjectMeta = z.infer<typeof ObjectMeta>;

export const K8sObject = z.looseObject({
  apiVersion: z.string().optional(),
  kind: z.string().optional(),
  metadata: ObjectMeta,
});
export type K8sObject = z.infer<typeof K8sObject>;

export interface Reduction {
  material: Record<string, JsonValue>;
  volatile: Record<string, JsonValue>;
  untrusted: Record<FieldPath, string>;
  fingerprints: Record<FieldPath, Fingerprint>;
}

export function emptyReduction(): Reduction {
  return { material: {}, volatile: {}, untrusted: {}, fingerprints: {} };
}

export function merge(into: Reduction, from: Reduction): Reduction {
  Object.assign(into.material, from.material);
  Object.assign(into.volatile, from.volatile);
  Object.assign(into.untrusted, from.untrusted);
  Object.assign(into.fingerprints, from.fingerprints);
  return into;
}

export function truncate(s: string): string {
  return s.length > MAX_UNTRUSTED_CHARS ? s.slice(0, MAX_UNTRUSTED_CHARS) : s;
}

export const SYSTEM_NAMESPACES: ReadonlySet<string> = new Set(["kube-system", "kube-public", "kube-node-lease"]);
export function isSystemNamespace(ns: string | undefined): boolean {
  return ns !== undefined && SYSTEM_NAMESPACES.has(ns);
}

// "<cluster>/<Kind>/<namespace>/<name>"; cluster-scoped objects carry no namespace segment.
export function stableId(cluster: string, kind: string, name: string, namespace?: string): string {
  return namespace === undefined ? `${cluster}/${kind}/${name}` : `${cluster}/${kind}/${namespace}/${name}`;
}

// "<group>/<version>/<Kind>", a Token: "v1/Pod", "apps/v1/Deployment".
export function resourceType(apiVersion: string, kind: string): string {
  return `${apiVersion}/${kind}`;
}

const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$/;
export function isoOrUndefined(s: string | undefined): string | undefined {
  return s !== undefined && ISO.test(s) ? s : undefined;
}

const IAM_ARN = /^arn:aws[a-z-]*:iam::[0-9]{12}:(role|user)\/[\w+=,.@/-]{1,512}$/;
// Format-validated IAM ARN → keyed hash; anything else is not an identifier and stays out of material.
export function iamArnHash(policy: FieldPolicy, arn: string | undefined): KeyedHash | undefined {
  return arn !== undefined && IAM_ARN.test(arn) ? policy.keyring.hash(arn) : undefined;
}

// The scanner container of the Job template (charts/wardensec/templates/cronjobs.yaml), by name: the baseline digest
// cross-check (run/steps/scope.ts) and the deployment self-check (selfcheck/deployment.ts) both read that one
// container, so an injected sidecar or a re-ordered status list cannot pass for another image.
export const SCANNER_CONTAINER = "container";

const DIGEST = /sha256:[0-9a-f]{64}/;
export function imageDigest(imageId: string | undefined): string | undefined {
  const m = imageId === undefined ? null : DIGEST.exec(imageId);
  return m === null ? undefined : m[0];
}

export interface LiveContainerStatus {
  // Untrusted (written by the kubelet).
  image?: string;
  imageID?: string;
}

const statusList = (v: unknown): LiveContainerStatus[] =>
  Array.isArray(v)
    ? v.flatMap((c): LiveContainerStatus[] => {
        if (typeof c !== "object" || c === null) return [];
        const o = c as { image?: unknown; imageID?: unknown };
        return [
          {
            ...(typeof o.image === "string" ? { image: o.image } : {}),
            ...(typeof o.imageID === "string" ? { imageID: o.imageID } : {}),
          },
        ];
      })
    : [];

// The statuses of every container a live pod runs: the app containers (crash-looping ones included), native sidecars
// (init containers with restartPolicy Always, k8s 1.29+) and any init container still running, and every ephemeral
// (debug) container.
export function liveContainerStatuses(status: unknown, spec?: unknown): LiveContainerStatus[] {
  if (typeof status !== "object" || status === null) return [];
  const s = status as {
    phase?: unknown;
    containerStatuses?: unknown;
    initContainerStatuses?: unknown;
    ephemeralContainerStatuses?: unknown;
  };
  if (s.phase === "Succeeded" || s.phase === "Failed") return [];
  const sidecars = new Set<string>();
  const inits = typeof spec === "object" && spec !== null ? (spec as { initContainers?: unknown }).initContainers : [];
  if (Array.isArray(inits))
    for (const c of inits) {
      if (typeof c !== "object" || c === null) continue;
      const o = c as { name?: unknown; restartPolicy?: unknown };
      if (typeof o.name === "string" && o.restartPolicy === "Always") sidecars.add(o.name);
    }
  const init = Array.isArray(s.initContainerStatuses)
    ? s.initContainerStatuses.filter((c: unknown) => {
        if (typeof c !== "object" || c === null) return false;
        const o = c as { name?: unknown; state?: unknown };
        const running = typeof o.state === "object" && o.state !== null && "running" in o.state;
        return running || (typeof o.name === "string" && sidecars.has(o.name));
      })
    : [];
  return [...statusList(s.containerStatuses), ...statusList(init), ...statusList(s.ephemeralContainerStatuses)];
}

// The sorted, unique digests a pod's containers run, from the kubelet's image ids; a finished pod runs none.
export function runningDigestIds(status: unknown, spec?: unknown): string[] {
  const out = new Set<string>();
  for (const c of liveContainerStatuses(status, spec)) {
    const d = imageDigest(c.imageID);
    if (d !== undefined) out.add(d);
  }
  return [...out].sort();
}

// Sorted label/annotation pairs under `<prefix>.labels[i].key/value`; the sort keeps ahash stable across runs.
function sortedEntries(rec: Record<string, string> | undefined): [string, string][] {
  return Object.entries(rec ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
}

export interface MetaOptions {
  identityMaterial?: boolean;
}

export function reduceMeta(meta: ObjectMeta, policy: FieldPolicy, prefix = "material", o: MetaOptions = {}): Reduction {
  const r = emptyReduction();
  r.untrusted[`${prefix}.name`] = truncate(meta.name);
  if (meta.namespace !== undefined) {
    r.untrusted[`${prefix}.namespace`] = truncate(meta.namespace);
    r.material.system_namespace = isSystemNamespace(meta.namespace);
  }
  // A label value (<= 63 chars) goes through the same detectors as an annotation value: a credential-shaped label
  // survives only as a fingerprint, never as a side-table string.
  const labels = sortedEntries(meta.labels);
  labels.forEach(([k, v], i) => {
    r.untrusted[`${prefix}.labels[${i}].key`] = truncate(k);
    const fp = policy.scan(`${prefix}.labels[${i}].value`, v, k);
    if (fp !== undefined) r.fingerprints[`${prefix}.labels[${i}].value`] = fp;
    else r.untrusted[`${prefix}.labels[${i}].value`] = truncate(v);
  });
  r.material.labels_count = labels.length;
  const annotations = sortedEntries(meta.annotations);
  annotations.forEach(([k, v], i) => {
    r.untrusted[`${prefix}.annotations[${i}].key`] = truncate(k);
    const fp = policy.scan(`${prefix}.annotations[${i}].value`, v, k);
    if (fp !== undefined) r.fingerprints[`${prefix}.annotations[${i}].value`] = fp;
  });
  r.material.annotations_count = annotations.length;
  const owner = meta.ownerReferences?.find((o) => o.controller === true) ?? meta.ownerReferences?.[0];
  if (owner !== undefined) {
    r.material.owner_kind = tokenOr(owner.kind, "Unknown");
    r.untrusted[`${prefix}.owner_name`] = truncate(owner.name);
  }
  const identity: Record<string, JsonValue> = {};
  if (meta.uid !== undefined) identity.uid = tokenOr(meta.uid, "invalid");
  const created = isoOrUndefined(meta.creationTimestamp);
  if (created !== undefined) identity.created_at = created;
  Object.assign(o.identityMaterial === true ? r.material : r.volatile, identity);
  return r;
}

const TOKEN = /^[A-Za-z0-9_.:/*+=-]{1,128}$/;
// Keeps an enum-like scalar; anything else becomes the fallback so material never carries free text.
export function tokenOr(v: string | undefined, fallback: string): string {
  return v !== undefined && TOKEN.test(v) ? v : fallback;
}

export function tokens(values: readonly string[] | undefined): string[] {
  return (values ?? []).map((v) => tokenOr(v, "invalid")).sort();
}

// The controller identity a pod's name churns under (I3: fleets by image, never by name): ReplicaSet names carry the
// pod-template-hash suffix, CronJob Jobs a schedule-time suffix; strip both so replicas collapse.
export function controllerIdentity(meta: ObjectMeta): { kind: string; name: string } {
  const owner = meta.ownerReferences?.find((o) => o.controller === true) ?? meta.ownerReferences?.[0];
  if (owner === undefined) return { kind: "Pod", name: meta.name };
  if (owner.kind === "ReplicaSet") {
    const hash = meta.labels?.["pod-template-hash"];
    if (hash !== undefined && owner.name.endsWith(`-${hash}`)) {
      return { kind: "Deployment", name: owner.name.slice(0, -(hash.length + 1)) };
    }
    return { kind: "ReplicaSet", name: owner.name };
  }
  if (owner.kind === "Job") {
    const m = /^(.+)-[0-9]{8,}$/.exec(owner.name);
    if (m?.[1] !== undefined) return { kind: "CronJob", name: m[1] };
  }
  return { kind: owner.kind, name: owner.name };
}

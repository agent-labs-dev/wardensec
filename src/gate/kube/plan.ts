import { createHash } from "node:crypto";
import { listOutgoingGeneration, policyChecked } from "../../install/kube/admission-generations.js";
import { type Hex64, type KubeObjectPlan, type KubePlan, kubePlanSha256 } from "../../install/kube/chart-records.js";
import {
  type DryRunOutcome,
  FIELD_MANAGER,
  type KubeClient,
  KubeClientError,
  type KubeKind,
  type KubeObject,
  type KubeRef,
  managerName,
  objectPath,
  refOf,
} from "../../install/kube/client.js";
import { LBC_WEBHOOK } from "../../install/kube/controllers.js";
import { DEFEND_ACCESS, defendAccessIndex, KUBE_UID } from "../../install/kube/identity.js";
import { prerequisiteOfKind } from "../../install/kube/prerequisites.js";
import { kubeDetail, statusRefusal } from "../../install/kube/status-words.js";
import { canonicalJson, type Json } from "../../release/canon.js";
import type { GateCode } from "../api.js";
import {
  type AdmissionClock,
  admissionDeadline,
  observedSelection,
  selectedGenerations,
  systemClock,
} from "./admission-observed.js";
import { adoptionFields, type CreationFields, creationFields, creationFieldsDigest } from "./ownership-fields.js";
import { type OwnershipLog, ownershipObjectName } from "./ownership-notice.js";

// The hands' dry run and the NOT DECLARED gate. For every rendered
// object, in apply order, the hands GET the live object and dry-run a server-side apply of the render. Every admission
// controller runs, the guard, the images policy and any foreign mutating webhook included, and nothing is stored. The
// dry-run result is then compared with the render:
//
// - NOT DECLARED: a field in the result the render did not set, and that is not on the closed per-kind list
//   KUBE_SERVER_DEFAULTED, stops the plan (GATE_KUBE_UNDECLARED), naming every such field with the manager that holds
//   it and how it wrote. So does a rendered value the result changed or dropped: whoever did it, the object would not
//   run as signed. A sidecar, an environment variable or a volume a webhook injects is caught here, before anything is
//   applied. The one exception besides the defaults is the metadata a resource's own controller adds, the finalizer
//   the External Secrets Operator puts on an ExternalSecret, owner references and the annotation keys under a controller's own domain (KUBE_CONTROLLER_WRITES).
// - A dry run refused by admission or validation, or a field-manager conflict, is GATE_KUBE_REFUSED; the server's
//   text travels only as `fenced`. A kind the cluster does not serve, when a cluster prerequisite serves it (the
//   External Secrets Operator, the AWS Load Balancer Controller), is GATE_KUBE_PREREQUISITE in that prerequisite's
//   fixed sentence, once.
// - When the apply will change a live images policy (a release it does not admit yet), the Deployments' and CronJobs'
//   dry run waits for the apply, after the union's policy is written: the live policy would refuse them. They pass the same NOT DECLARED gate there before they are written.
// - Objects of the render's namespaced kinds that live in the namespace and are not in the render are NOT OURS and
//   never touched; superseded content-addressed ConfigMaps the gate applied are LEFT IN PLACE (counted).
//
// The plan is RFC 8785 canonical JSON; its SHA-256 is kube_plan_sha256, which the head and the hands recompute.
// Every path is the gate's own rendering of a position; keys that came from the cluster are JSON-quoted and the path
// is bounded, so attacker-chosen text never forms a label or a format (Principle 10).

export { type Hex64, type KubeObjectPlan, type KubePlan, kubePlanSha256 } from "../../install/kube/chart-records.js";

export interface KubeRefusal {
  code: Extract<
    GateCode,
    | "GATE_KUBE_UNDECLARED"
    | "GATE_KUBE_REFUSED"
    | "GATE_KUBE_FOREIGN_MANAGER"
    | "GATE_KUBE_PREREQUISITE"
    | "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE"
  >;
  detail: string;
}

export class KubeCreatePreviewError extends Error {
  constructor(readonly refusal: KubeRefusal) {
    super(refusal.detail);
  }
}

export type KubeDryRunResult =
  | { ok: true; plan: KubePlan; kube_plan_sha256: Hex64 }
  | { ok: false; plan: KubePlan; kube_plan_sha256: Hex64; refusals: KubeRefusal[]; fenced: string[] };

// ---- apply order -------------------------------------------------------------------------------------------------

// 3.14 step 6: Namespace; wardensec-images; wardensec-guard; RBAC; ServiceAccounts; immutable ConfigMaps;
// NetworkPolicies; Services; TargetGroupBindings; Deployments; CronJobs. The chart's other kinds take the slot their
// dependencies need: the quota with the namespace, the secret objects after their service account, the disruption
// budgets before the workloads they cover.
const RANK: Readonly<Record<KubeKind, number>> = Object.freeze({
  Namespace: 0,
  ValidatingAdmissionPolicy: 1, // the images policy at 1 and 2, the guard at 3 and 4: see rankOf
  ValidatingAdmissionPolicyBinding: 2,
  ResourceQuota: 5,
  ClusterRole: 6,
  ClusterRoleBinding: 7,
  Role: 8,
  RoleBinding: 9,
  SecurityGroupPolicy: 9,
  ServiceAccount: 10,
  SecretStore: 11,
  ExternalSecret: 12,
  ConfigMap: 13,
  NetworkPolicy: 14,
  Service: 15,
  TargetGroupBinding: 16,
  PodDisruptionBudget: 17,
  Deployment: 18,
  CronJob: 19,
});

export function rankOf(ref: KubeRef): number {
  const r = RANK[ref.kind];
  const admission = ref.kind === "ValidatingAdmissionPolicy" || ref.kind === "ValidatingAdmissionPolicyBinding";
  if (admission && !ref.name.startsWith("wardensec-images")) return r + 2;
  return r;
}

function compareRefs(a: KubeRef, b: KubeRef): number {
  const r = rankOf(a) - rankOf(b);
  if (r !== 0) return r;
  const k = (x: KubeRef) => `${x.kind}\u0000${x.namespace ?? ""}\u0000${x.name}`;
  return k(a) < k(b) ? -1 : k(a) > k(b) ? 1 : 0;
}

// ---- the cluster administrator's objects --------------------------------------------------------------------------

/**
 * The kinds the cluster administrator's reviewed access manifest creates (src/setup/eks-access.ts) and the gate only
 * reads: every role and binding of the chart and the admission policies' bindings. The gate holds get and list on
 * them and no write, bind or escalate (charts/wardensec/templates/rbac.yaml), so a live one is compared with the render
 * and any difference refuses the plan; it is never dry-run or written.
 */
export const ADMINISTRATOR_KINDS: ReadonlySet<KubeKind> = new Set<KubeKind>([
  "ClusterRole",
  "ClusterRoleBinding",
  "Role",
  "RoleBinding",
  "ValidatingAdmissionPolicyBinding",
]);

const listed = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const record = (v: unknown): Record<string, unknown> => (isObject(v) ? v : {});

/** What grants access in one administrator object: its rules, role and subjects, or its binding's spec. */
export function accessView(object: KubeObject): Json {
  const rule = (r: unknown) => {
    const x = record(r);
    const out: Record<string, unknown> = {};
    for (const k of ["apiGroups", "resources", "resourceNames", "nonResourceURLs", "verbs"]) {
      if (listed(x[k]).length > 0) out[k] = x[k];
    }
    return out;
  };
  const subject = (v: unknown) => {
    const x = record(v);
    return {
      kind: x.kind ?? null,
      name: x.name ?? null,
      namespace: x.namespace ?? null,
      apiGroup: x.kind === "ServiceAccount" || x.apiGroup === "" ? null : (x.apiGroup ?? null),
    };
  };
  return asJson({
    rules: listed(object.rules).map(rule),
    aggregationRule: object.aggregationRule ?? null,
    roleRef: object.roleRef ?? null,
    subjects: listed(object.subjects).map(subject),
    spec: object.kind === "ValidatingAdmissionPolicyBinding" ? (object.spec ?? null) : null,
  });
}

// ---- server-defaulted fields -------------------------------------------------------------------------------------

/**
 * What the server may put at a defaulted path when the render leaves it out. A list of the only values the API
 * server's defaulting gives it (a webhook that writes anything else is NOT DECLARED), a function of the object and
 * the field's parent when the default depends on a sibling, or ALLOCATED for a value the server allocates (uid,
 * resourceVersion, clusterIP, the deployment revision, status), matched by path alone.
 */
export const ALLOCATED = "allocated" as const;
type DefaultCtx = { readonly root: KubeObject; readonly parent: Record<string, unknown> | null };
export type DefaultValue = typeof ALLOCATED | readonly unknown[] | ((ctx: DefaultCtx) => readonly unknown[]);
type Defaulted = readonly (readonly [string, DefaultValue])[];

// The image rule of SetDefaults_Container: Always for :latest or an untagged image, else IfNotPresent.
const pullPolicy = ({ parent }: DefaultCtx): readonly unknown[] => {
  const image = parent !== null && typeof parent.image === "string" ? parent.image : "";
  if (image.includes("@")) return ["IfNotPresent"];
  const last = image.slice(image.lastIndexOf("/") + 1);
  return !last.includes(":") || last.endsWith(":latest") ? ["Always"] : ["IfNotPresent"];
};

// The deprecated alias of serviceAccountName, which the API server sets equal to it.
const serviceAccountAlias = ({ parent }: DefaultCtx): readonly unknown[] => [parent?.serviceAccountName];

const POD = (p: string): Defaulted => [
  [`${p}.metadata.creationTimestamp`, [null]],
  [`${p}.spec.serviceAccount`, serviceAccountAlias],
  [`${p}.spec.dnsPolicy`, ["ClusterFirst"]],
  [`${p}.spec.restartPolicy`, ["Always"]],
  [`${p}.spec.schedulerName`, ["default-scheduler"]],
  [`${p}.spec.terminationGracePeriodSeconds`, [30]],
  [`${p}.spec.containers[*].terminationMessagePath`, ["/dev/termination-log"]],
  [`${p}.spec.containers[*].terminationMessagePolicy`, ["File"]],
  [`${p}.spec.containers[*].imagePullPolicy`, pullPolicy],
  [`${p}.spec.volumes[*].configMap.defaultMode`, [420]],
  [`${p}.spec.volumes[*].projected.defaultMode`, [420]],
  [`${p}.spec.volumes[*].projected.sources[*].downwardAPI.items[*].fieldRef.apiVersion`, ["v1"]],
];
const PROBES = (p: string): Defaulted =>
  ["livenessProbe", "readinessProbe"].flatMap((probe) =>
    (
      [
        ["timeoutSeconds", 1],
        ["successThreshold", 1],
        ["failureThreshold", 3],
      ] as const
    ).map(([f, v]) => [`${p}.spec.containers[*].${probe}.${f}`, [v]] as const),
  );

const nsName = ({ root }: DefaultCtx): readonly unknown[] => [
  typeof root.metadata === "object" && root.metadata !== null ? (root.metadata as { name?: unknown }).name : undefined,
];

/**
 * Fields the API server (and, for TargetGroupBinding and ExternalSecret, the controller that serves the kind) sets
 * on the chart's objects when the render leaves them out, with the value it sets: the closed per-kind list of 3.14
 * step 4. It is derived from the fixture `__fixtures__/apiserver-defaults.ts` and checked against it both ways
 * (plan.test.ts). Until the first cloud run records the real set, a field missing here, or a
 * value other than the listed default, errs toward stopping.
 * `*` applies to every kind: server-owned metadata and status, never part of a render.
 */
export const KUBE_SERVER_DEFAULT_VALUES: Readonly<Record<KubeKind | "*", Defaulted>> = Object.freeze({
  "*": [
    ["metadata.uid", ALLOCATED],
    ["metadata.resourceVersion", ALLOCATED],
    ["metadata.generation", ALLOCATED],
    ["metadata.creationTimestamp", ALLOCATED],
    ["metadata.managedFields", ALLOCATED],
    ["status", ALLOCATED],
  ],
  Namespace: [
    ['metadata.labels["kubernetes.io/metadata.name"]', nsName],
    ["spec.finalizers", [["kubernetes"]]],
  ],
  Service: [
    ["spec.clusterIP", ALLOCATED],
    ["spec.clusterIPs", ALLOCATED],
    ["spec.ipFamilies", [["IPv4"], ["IPv6"]]],
    ["spec.ipFamilyPolicy", ["SingleStack"]],
    ["spec.internalTrafficPolicy", ["Cluster"]],
    ["spec.sessionAffinity", ["None"]],
  ],
  ValidatingAdmissionPolicy: [
    ["spec.matchConstraints.matchPolicy", ["Equivalent"]],
    ["spec.matchConstraints.namespaceSelector", [{}]],
    ["spec.matchConstraints.objectSelector", [{}]],
    ["spec.matchConstraints.resourceRules[*].scope", ["*"]],
  ],
  ValidatingAdmissionPolicyBinding: [],
  Deployment: [
    ['metadata.annotations["deployment.kubernetes.io/revision"]', ALLOCATED],
    ["spec.progressDeadlineSeconds", [600]],
    ...POD("spec.template"),
    ...PROBES("spec.template"),
  ],
  // The chart sets a Job's restartPolicy itself, so the server never defaults it there.
  CronJob: [
    ["spec.jobTemplate.metadata.creationTimestamp", [null]],
    ...POD("spec.jobTemplate.spec.template").filter(([p]) => !p.endsWith(".spec.restartPolicy")),
  ],
  ExternalSecret: [],
  TargetGroupBinding: [["spec.targetGroupProtocol", ["HTTP"]]],
  ResourceQuota: [],
  ServiceAccount: [],
  ConfigMap: [],
  ClusterRole: [],
  ClusterRoleBinding: [],
  Role: [],
  RoleBinding: [],
  SecretStore: [["spec.provider.aws.sessionTagsPolicy", ["None"]]],
  NetworkPolicy: [],
  PodDisruptionBudget: [],
  SecurityGroupPolicy: [],
});

/**
 * Plain booleans the API server never writes when false (Go `bool` with omitempty), so a rendered `false` there comes
 * back absent and means the same. Any other rendered value the result drops is NOT DECLARED.
 */
const HOST_NAMESPACES = ["hostNetwork", "hostPID", "hostIPC"] as const;
export const KUBE_SERVER_OMITS_FALSE: ReadonlySet<string> = new Set(
  ["spec.template.spec", "spec.jobTemplate.spec.template.spec"].flatMap((p) => HOST_NAMESPACES.map((k) => `${p}.${k}`)),
);

/** The defaulted paths per kind (KUBE_SERVER_DEFAULT_VALUES without the values). */
export const KUBE_SERVER_DEFAULTED: Readonly<Record<KubeKind | "*", readonly string[]>> = Object.freeze(
  Object.fromEntries(
    Object.entries(KUBE_SERVER_DEFAULT_VALUES).map(([k, list]) => [k, list.map(([p]) => p)]),
  ) as unknown as Record<KubeKind | "*", readonly string[]>,
);

// One pattern has one default across kinds (the `*` metadata, the shared pod template paths).
const DEFAULT_OF: ReadonlyMap<string, DefaultValue> = new Map(
  Object.values(KUBE_SERVER_DEFAULT_VALUES).flatMap((list) => list.map(([p, v]) => [p, v] as const)),
);

/** Whether a value the server set at a defaulted path is the default it would set; unknown paths never are. */
function isServerDefault(p: string, value: unknown, root: KubeObject, parent: unknown): boolean {
  const spec = DEFAULT_OF.get(p);
  if (spec === undefined) return false;
  if (spec === ALLOCATED) return true;
  const values = typeof spec === "function" ? spec({ root, parent: isObject(parent) ? parent : null }) : spec;
  return values.some((v) => deepEqual(v, value));
}

// ---- paths -------------------------------------------------------------------------------------------------------

type Seg = { readonly key: string } | { readonly index: number; readonly name: string | null; readonly el: unknown };

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MAX_PATH = 512;
const MAX_DEPTH = 64;
const MAX_FINDINGS = 64;

function keyText(k: string): string {
  return IDENT.test(k) ? `.${k}` : `[${JSON.stringify(k)}]`;
}

/** The display path: list elements by `name` when the list is keyed by name, else by index. */
export function pathText(segs: readonly Seg[]): string {
  let out = "";
  for (const s of segs) {
    if ("key" in s) out += keyText(s.key);
    else out += s.name === null ? `[${s.index}]` : `[name=${JSON.stringify(s.name)}]`;
  }
  out = out.startsWith(".") ? out.slice(1) : out;
  return out.length > MAX_PATH ? `${out.slice(0, MAX_PATH - 3)}...` : out;
}

/** The pattern form: every list element is `[*]`. */
function patternText(segs: readonly Seg[]): string {
  let out = "";
  for (const s of segs) out += "key" in s ? keyText(s.key) : "[*]";
  return out.startsWith(".") ? out.slice(1) : out;
}

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function isEmpty(v: unknown): boolean {
  return (
    v === null ||
    v === undefined ||
    (Array.isArray(v) && v.length === 0) ||
    (isObject(v) && Object.keys(v).length === 0)
  );
}

function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => deepEqual(x, b[i]));
  if (isObject(a) && isObject(b)) {
    const ka = Object.keys(a);
    if (ka.length !== Object.keys(b).length) return false;
    return ka.every((k) => Object.hasOwn(b, k) && deepEqual(a[k], b[k]));
  }
  return false;
}

// A list is keyed by name when every element on both sides is an object with a distinct string name.
function nameKeyed(...lists: unknown[][]): boolean {
  for (const list of lists) {
    const names = new Set<string>();
    for (const el of list) {
      if (!isObject(el) || typeof el.name !== "string" || names.has(el.name)) return false;
      names.add(el.name);
    }
  }
  return true;
}

// ---- field managers ----------------------------------------------------------------------------------------------

// How deep a fieldsV1 tree follows the path: `f:<key>` for a field, `k:{...}` (the element holds every listed
// key with that value) or `v:<json>` for a list element.
function coveredDepth(fields: unknown, segs: readonly Seg[]): number {
  let node = fields;
  let depth = 0;
  for (const s of segs) {
    if (!isObject(node)) return depth;
    let next: unknown;
    if ("key" in s) next = node[`f:${s.key}`];
    else {
      for (const [k, v] of Object.entries(node)) {
        if (k.startsWith("k:")) {
          let sel: unknown;
          try {
            sel = JSON.parse(k.slice(2));
          } catch {
            continue;
          }
          if (
            isObject(sel) &&
            isObject(s.el) &&
            Object.entries(sel).every(([sk, sv]) => deepEqual((s.el as Record<string, unknown>)[sk], sv))
          ) {
            next = v;
            break;
          }
        } else if (k.startsWith("v:")) {
          try {
            if (deepEqual(JSON.parse(k.slice(2)), s.el)) {
              next = v;
              break;
            }
          } catch {
            // Not a JSON value: no element matches it.
          }
        }
      }
    }
    if (next === undefined) return depth;
    node = next;
    depth++;
  }
  return depth;
}

/** A manager's entries that reach deepest along the path, and how deep; none when no entry reaches into it. */
function holdersAt(result: KubeObject, segs: readonly Seg[]): { depth: number; entries: Record<string, unknown>[] } {
  const meta = isObject(result.metadata) ? result.metadata : {};
  const entries = Array.isArray(meta.managedFields) ? meta.managedFields : [];
  let best = 0;
  let held: Record<string, unknown>[] = [];
  for (const e of entries) {
    if (!isObject(e)) continue;
    const d = coveredDepth(e.fieldsV1, segs);
    if (d === 0) continue;
    if (d > best) {
      best = d;
      held = [];
    }
    if (d === best) held.push(e);
  }
  return { depth: best, entries: held };
}

/** The managers whose owned fields reach deepest along the path, sorted and joined; the gate's own words if none. */
export function managersOf(result: KubeObject, segs: readonly Seg[]): string {
  const names = new Set(holdersAt(result, segs).entries.map((e) => managerName(e.manager)));
  return names.size === 0 ? "(no field manager)" : [...names].sort().join(",");
}

/** The same holders with how each wrote (`Apply`, `Update`), for a refusal that names them: `a (Apply), b (Update)`. */
function holdersText(result: KubeObject, segs: readonly Seg[]): string {
  const ops = new Map<string, Set<string>>();
  for (const e of holdersAt(result, segs).entries) {
    const name = managerName(e.manager);
    const op = e.operation === "Apply" || e.operation === "Update" ? e.operation : "unknown operation";
    ops.set(name, (ops.get(name) ?? new Set()).add(op));
  }
  if (ops.size === 0) return "(no field manager)";
  return [...ops]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([name, o]) => `${name} (${[...o].sort().join(", ")})`)
    .join(", ");
}

// ---- controller territory: the metadata a resource's own controller adds -------------------------------------------

/**
 * The controller-writes catalogue: one table of the metadata a resource's own controller holds on the objects it
 * serves, written by an update (never a server-side apply) to the main resource under the controller's own field
 * manager. An entry names the objects it serves (an API group, `*` for every group, and optionally a kind), the
 * manager(s), and what they may hold: `metadata.finalizers`, `metadata.ownerReferences`, and the annotation keys in
 * `annotations`, each of which must sit under the controller's own `domain` prefix. Anything else a manager writes
 * (a spec field, an annotation outside its domain, an annotation under the gate's or a stranger's domain) is NOT
 * DECLARED: annotations can steer behaviour, so a controller is excused only for its own bookkeeping.
 *
 * - external-secrets: the External Secrets Operator's cleanup finalizer on every ExternalSecret it reconciles.
 * - kube-controller-manager: `foregroundDeletion` and owner references on any object, and the Deployment revision
 *   annotation (recorded under the status subresource today, which is set aside separately).
 * - controller (the AWS Load Balancer Controller): on a TargetGroupBinding, the `elbv2.k8s.aws/resources` finalizer
 *   and its checkpoint annotations, written together by one update; on a Service, `service.k8s.aws/resources`.
 * - controller (the VPC CNI network policy controller): `networking.k8s.aws/resources` on a NetworkPolicy.
 *
 * Any other controller that owns nothing but finalizers and/or owner references is judged by controllerOnlyMetadata.
 */
export interface ControllerWrites {
  /** The API group the entry serves (`""` is the core group), or `*` for every group. */
  readonly group: string;
  /** The kind the entry serves; absent means every kind in the group. */
  readonly kind?: string;
  /** The field-manager names the controller writes under. */
  readonly managers: readonly string[];
  readonly finalizers: boolean;
  readonly ownerReferences: boolean;
  /** The annotation domain prefix (ending `/`) the controller owns; every key in `annotations` starts with it. */
  readonly domain: string;
  /** The exact annotation keys the controller may hold. */
  readonly annotations: readonly string[];
}

export const KUBE_CONTROLLER_WRITES: readonly ControllerWrites[] = Object.freeze([
  {
    group: "external-secrets.io",
    managers: ["external-secrets"],
    finalizers: true,
    ownerReferences: true,
    domain: "externalsecrets.external-secrets.io/",
    annotations: [],
  },
  {
    group: "*",
    managers: ["kube-controller-manager"],
    finalizers: true,
    ownerReferences: true,
    domain: "deployment.kubernetes.io/",
    annotations: ["deployment.kubernetes.io/revision"],
  },
  {
    group: "elbv2.k8s.aws",
    kind: "TargetGroupBinding",
    managers: ["controller"],
    finalizers: true,
    ownerReferences: false,
    domain: "elbv2.k8s.aws/",
    annotations: ["elbv2.k8s.aws/checkpoint", "elbv2.k8s.aws/checkpoint-timestamp"],
  },
  {
    group: "networking.k8s.io",
    kind: "NetworkPolicy",
    managers: ["controller"],
    finalizers: true,
    ownerReferences: false,
    domain: "networking.k8s.aws/",
    annotations: [],
  },
  {
    group: "",
    kind: "Service",
    managers: ["controller"],
    finalizers: true,
    ownerReferences: false,
    domain: "service.k8s.aws/",
    annotations: [],
  },
]);

/** The metadata a controller adds to the object it serves; the overlay never declares either, so neither is a delivery. */
const CONTROLLER_METADATA: readonly string[] = ["finalizers", "ownerReferences"];

/** Whether a fieldsV1 tree owns nothing but `metadata.finalizers` and/or `metadata.ownerReferences`. */
function controllerOnlyMetadata(fields: unknown): boolean {
  if (!isObject(fields)) return false;
  const top = Object.keys(fields).filter((k) => k !== ".");
  if (top.length !== 1 || top[0] !== "f:metadata") return false;
  const meta = fields["f:metadata"];
  if (!isObject(meta)) return false;
  const keys = Object.keys(meta).filter((k) => k !== ".");
  return keys.length > 0 && keys.every((k) => CONTROLLER_METADATA.some((m) => k === `f:${m}`));
}

/** The catalogue entries that name this manager for an object of the given group and kind. */
function controllerEntries(manager: unknown, group: string, kind: string): ControllerWrites[] {
  if (typeof manager !== "string") return [];
  return KUBE_CONTROLLER_WRITES.filter(
    (c) =>
      c.managers.includes(manager) &&
      (c.group === "*" || c.group === group) &&
      (c.kind === undefined || c.kind === kind),
  );
}

function isMainUpdate(e: Record<string, unknown>): boolean {
  return e.operation === "Update" && e.subresource === undefined && e.manager !== FIELD_MANAGER;
}

/**
 * Whether a managedFields entry is a controller's own write of its finalizers or owner references: an update (never a
 * server-side apply, the way a delivery writes) to the main resource, by a controller the catalogue names for the
 * object, or by a manager that owns nothing but finalizers and owner references. A stranger that owns anything else
 * is not excused.
 */
function isControllerWrite(e: Record<string, unknown>, group: string, kind: string, field: string): boolean {
  if (!isMainUpdate(e)) return false;
  const listed = controllerEntries(e.manager, group, kind);
  if (listed.some((c) => (field === "finalizers" ? c.finalizers : c.ownerReferences))) return true;
  return controllerOnlyMetadata(e.fieldsV1);
}

/** Whether a managedFields entry is a controller's own write of the annotation `key`, in the controller's domain. */
function isControllerAnnotation(e: Record<string, unknown>, group: string, kind: string, key: string): boolean {
  return (
    isMainUpdate(e) &&
    controllerEntries(e.manager, group, kind).some((c) => key.startsWith(c.domain) && c.annotations.includes(key))
  );
}

/**
 * Whether the finding at `segs` is metadata the render left out and only controllers hold: `metadata.finalizers`,
 * `metadata.ownerReferences`, or one annotation key (`metadata.annotations[key]`). Every manager at the deepest reach
 * must be a controller write for it: one stranger's server-side apply, or a field no manager owns, keeps it refused.
 * A value the render declares is judged as any declared value.
 */
function isControllerMetadata(rendered: KubeObject, result: KubeObject, segs: readonly Seg[]): boolean {
  const [a, b, c] = segs;
  if (a === undefined || b === undefined || !("key" in a) || !("key" in b) || a.key !== "metadata") return false;
  const meta = isObject(rendered.metadata) ? rendered.metadata : {};
  const held = holdersAt(result, segs);
  if (held.depth !== segs.length || held.entries.length === 0) return false;
  const apiVersion = typeof result.apiVersion === "string" ? result.apiVersion : "";
  const group = apiVersion.includes("/") ? apiVersion.slice(0, apiVersion.indexOf("/")) : "";
  const kind = typeof result.kind === "string" ? result.kind : "";
  if (segs.length === 2 && CONTROLLER_METADATA.includes(b.key)) {
    if (!isEmpty(meta[b.key])) return false;
    return held.entries.every((e) => isControllerWrite(e, group, kind, b.key));
  }
  if (segs.length === 3 && b.key === "annotations" && c !== undefined && "key" in c) {
    const declared = isObject(meta.annotations) ? meta.annotations : {};
    if (Object.hasOwn(declared, c.key)) return false;
    return held.entries.every((e) => isControllerAnnotation(e, group, kind, c.key));
  }
  return false;
}

// ---- one delivery per install ----------------------------------------------------------------------------

/**
 * Delivery tools that write by an update rather than a server-side apply: Helm, a client-side `kubectl apply` (which
 * GitOps controllers fall back to) and the common controllers. An update by anything else (a controller filling status,
 * a webhook) is what NOT DECLARED judges field by field.
 */
export const DELIVERY_MANAGERS: readonly string[] = Object.freeze([
  "argocd-application-controller",
  "argocd-controller",
  "helm",
  "helm-controller",
  "kubectl-client-side-apply",
  "kustomize-controller",
]);

/**
 * The Kubernetes control plane's own status writers: the API server's controller for ValidatingAdmissionPolicy
 * (`validatingadmissionpolicy-status`, which applies type-checking results and observedGeneration to every policy
 * within seconds of its creation) and the kube-controller-manager (Deployment, Job and CronJob status). The
 * ValidatingAdmissionPolicyBinding has no status and the API server writes none there.
 */
export const KUBE_STATUS_WRITERS: readonly string[] = Object.freeze([
  "kube-controller-manager",
  "validatingadmissionpolicy-status",
]);

/**
 * Whether a managedFields entry is a status write, not a delivery: the server records it under the `status`
 * subresource (any manager, whatever its operation), or it is a known control-plane status writer on an entry that
 * predates subresource recording and owns only `status`. A manager that owns any other field is never a status
 * write, so a stranger holding a spec field stays foreign.
 */
function isStatusWrite(e: Record<string, unknown>, name: string): boolean {
  if (e.subresource === "status") return true;
  if (e.subresource !== undefined || !KUBE_STATUS_WRITERS.includes(name) || !isObject(e.fieldsV1)) return false;
  const keys = Object.keys(e.fieldsV1);
  return keys.length > 0 && keys.every((k) => k === "f:status");
}

/**
 * The managers that deliver this live object besides the gate: every server-side apply by another manager, and every
 * update by a known delivery tool. Each install has one delivery: a non-empty answer stops the gate before it writes,
 * whether or not the fields would conflict. A manager that wrote only the `status` subresource (the API server's own
 * controllers) delivers nothing, however it wrote. Names pass managerName's closed shape.
 */
export function foreignManagers(live: KubeObject | null): string[] {
  if (live === null) return [];
  const meta = isObject(live.metadata) ? live.metadata : {};
  const entries = Array.isArray(meta.managedFields) ? meta.managedFields : [];
  const out = new Set<string>();
  for (const e of entries) {
    if (!isObject(e) || e.manager === FIELD_MANAGER) continue;
    const name = managerName(e.manager);
    if (isStatusWrite(e, name)) continue;
    if (e.operation === "Apply" || DELIVERY_MANAGERS.includes(name)) out.add(name);
  }
  return [...out].sort().slice(0, 8);
}

export const foreignManagerDetail = (ref: { kind: string; name: string }, managers: readonly string[]): string =>
  kubeDetail(
    `${ref.kind} ${ref.name} is delivered by another field manager (${managers.join(", ")}); one delivery per install`,
  );

// ---- the NOT DECLARED comparison ---------------------------------------------------------------------------------

const ABSENT = Symbol("absent");

/** An undeclared field: its path, the managers that hold it, and the same with how each wrote it. */
export interface UndeclaredHeld {
  readonly path: string;
  readonly manager: string;
  readonly held: string;
}

/**
 * Every position where the dry-run result departs from the render: a field the render did not set and the kind's
 * KUBE_SERVER_DEFAULTED list does not name, or a rendered value changed or dropped. Each is reported once, at its
 * highest position. `metadata.finalizers`, `metadata.ownerReferences` and annotation keys that only controllers hold
 * (KUBE_CONTROLLER_WRITES, isControllerMetadata) are left aside, as server-defaulted fields are.
 */
export function findUndeclared(
  kind: KubeKind,
  rendered: KubeObject,
  result: KubeObject,
  defaulted: Readonly<Record<KubeKind | "*", readonly string[]>> = KUBE_SERVER_DEFAULTED,
  allowAdditionalFields = false,
): UndeclaredHeld[] {
  const allowed = new Set([...defaulted["*"], ...defaulted[kind]]);
  const allowedList = [...allowed];
  const under = (p: string) => allowedList.some((a) => a.startsWith(`${p}.`) || a.startsWith(`${p}[`));
  const found: Seg[][] = [];
  const report = (segs: Seg[]) => {
    if (found.length < MAX_FINDINGS) found.push(segs);
  };

  const walk = (r: unknown, d: unknown, segs: Seg[], parent: unknown = null): void => {
    if (found.length >= MAX_FINDINGS) return;
    if (segs.length > MAX_DEPTH) {
      report(segs);
      return;
    }
    const p = patternText(segs);
    if (r === ABSENT) {
      if (allowAdditionalFields) return;
      // A defaulted path passes only with the default the server gives it: a webhook that writes another value
      // there (a rogue schedulerName, dnsPolicy Default) is NOT DECLARED like any other field.
      if (allowed.has(p) && isServerDefault(p, d, result, parent)) return;
      const last = segs[segs.length - 1];
      const element = last !== undefined && !("key" in last);
      // The annotation map is judged key by key, so a refusal names the key and a controller's own keys pass.
      if (!element && (under(p) || p === "metadata.annotations") && isObject(d)) {
        for (const k of Object.keys(d)) walk(ABSENT, d[k], [...segs, { key: k }], d);
        return;
      }
      // A whole list or list element the render did not set (a sidecar, a volume) is reported at its own position:
      // defaulting fills fields inside elements the render declared, it does not add elements.
      report(segs);
      return;
    }
    if (isObject(r) && isObject(d)) {
      for (const k of Object.keys(d)) walk(Object.hasOwn(r, k) ? r[k] : ABSENT, d[k], [...segs, { key: k }], d);
      for (const k of Object.keys(r)) {
        if (Object.hasOwn(d, k) || isEmpty(r[k])) continue;
        const at = [...segs, { key: k }];
        if (!(r[k] === false && KUBE_SERVER_OMITS_FALSE.has(patternText(at)))) report(at);
      }
      return;
    }
    if (Array.isArray(r) && Array.isArray(d)) {
      if (allowAdditionalFields) {
        if (r.length !== d.length) report(segs);
        else for (const [i, el] of r.entries()) walk(el, d[i], [...segs, { index: i, name: null, el }]);
        return;
      }
      if (nameKeyed(r, d)) {
        const byName = new Map(r.map((el) => [(el as { name: string }).name, el]));
        const seen = new Set<string>();
        d.forEach((el, i) => {
          const name = (el as { name: string }).name;
          seen.add(name);
          walk(byName.has(name) ? byName.get(name) : ABSENT, el, [...segs, { index: i, name, el }]);
        });
        r.forEach((el, i) => {
          const name = (el as { name: string }).name;
          if (!seen.has(name)) report([...segs, { index: i, name, el }]);
        });
        return;
      }
      d.forEach((el, i) => {
        walk(i < r.length ? r[i] : ABSENT, el, [...segs, { index: i, name: null, el }]);
      });
      for (let i = d.length; i < r.length; i++) {
        if (!isEmpty(r[i])) report([...segs, { index: i, name: null, el: r[i] }]);
      }
      return;
    }
    if (!deepEqual(r, d)) report(segs);
  };

  walk(rendered, result, []);
  const out = found
    .filter((segs) => !isControllerMetadata(rendered, result, segs))
    .map((segs) => ({ path: pathText(segs), manager: managersOf(result, segs), held: holdersText(result, segs) }));
  const unique = new Map(out.map((u) => [`${u.path}\u0000${u.held}`, u]));
  return [...unique.values()].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
}

export function matchesDeclaredFields(ref: KubeRef, rendered: KubeObject, live: KubeObject): boolean {
  return findUndeclared(ref.kind, rendered, live, KUBE_SERVER_DEFAULTED, true).length === 0;
}

/** The four ConfigMaps named by their content; a newborn of one is never adopted (its name follows its bytes). */
export const CONTENT_ADDRESSED_CONFIG = /^wardensec-(?:config|log-config|egress-config|release)-[0-9a-f]{16}$/;

/**
 * Whether a newborn of this object may be offered for adoption. Setup and the Gate both ask this one question: any
 * other newborn keeps the refusal with the delete-by-UID instruction.
 */
export function adoptableNewborn(ref: Pick<KubeRef, "kind" | "name">): boolean {
  return gateCreated(ref) && !(ref.kind === "ConfigMap" && CONTENT_ADDRESSED_CONFIG.test(ref.name));
}

/** Objects the Gate creates; the Namespace, the admission objects and the access objects are the administrator's. */
export function gateCreated(ref: Pick<KubeRef, "kind">): boolean {
  return (
    ref.kind !== "Namespace" &&
    ref.kind !== "ValidatingAdmissionPolicy" &&
    ref.kind !== "ValidatingAdmissionPolicyBinding" &&
    !ADMINISTRATOR_KINDS.has(ref.kind as KubeKind)
  );
}

/** The UID of an object this install created whose creation ownership was never handed over; null otherwise. */
export function unfinishedCreateUid(ref: KubeRef, desired: KubeObject, live: KubeObject): string | null {
  const { uid, managedFields } = record(live.metadata);
  if (
    typeof uid !== "string" ||
    !KUBE_UID.test(uid) ||
    !Array.isArray(managedFields) ||
    !managedFields.some(
      (entry) =>
        isObject(entry) && entry.manager === FIELD_MANAGER && entry.operation === "Update" && !entry.subresource,
    ) ||
    managedFields.some((entry) => isObject(entry) && entry.manager === FIELD_MANAGER && entry.operation === "Apply") ||
    foreignManagers(live).length > 0 ||
    !matchesDeclaredFields(ref, desired, live)
  )
    return null;
  return uid;
}

/**
 * The ownership proof of such an object: a forced dry run of the signed object, which stores nothing, must change no
 * field and leave no other manager, and the live object's own entry must cover what the apply would own.
 */
export async function adoptionProof(
  client: Pick<KubeClient, "dryRunApply">,
  ref: KubeRef,
  desired: KubeObject,
  live: KubeObject,
): Promise<{ proof: CreationFields; fields: Hex64; dry: Hex64 } | null> {
  try {
    const claimed = await client.dryRunApply(desired, "claim");
    if (
      !claimed.ok ||
      record(claimed.object.metadata).uid !== record(live.metadata).uid ||
      foreignManagers(claimed.object).length > 0 ||
      findUndeclared(ref.kind, desired, claimed.object).length > 0 ||
      changedPaths(withoutControllerMetadata(live, desired), withoutControllerMetadata(claimed.object, desired))
        .length > 0
    )
      return null;
    const proof = adoptionFields(desired, claimed.object, live);
    return proof && { proof, fields: creationFieldsDigest(proof), dry: dryRunResultSha256(claimed.object, desired) };
  } catch {
    return null;
  }
}

function unfinishedCreate(ref: KubeRef, desired: KubeObject, live: KubeObject, log?: OwnershipLog): KubeRefusal | null {
  const uid = unfinishedCreateUid(ref, desired, live);
  if (uid === null) return null;
  const options = JSON.stringify({ apiVersion: "v1", kind: "DeleteOptions", preconditions: { uid } });
  log?.({ object: ref, attempt: 0, outcome: "create_receipt_missing" });
  return {
    code: "GATE_KUBE_REFUSED",
    detail: kubeDetail(
      `${ownershipObjectName(ref)} (UID ${uid}) has unfinished creation ownership. An earlier setup run may have stopped before recording it. ` +
        `Have the cluster administrator run: \`printf '%s\\n' '${options}' | kubectl delete --raw '${objectPath(ref)}' -f -\`. ` +
        "Then run warden setup go again.",
    ),
  };
}

/** What the plan records of a finding: the path and the managers, as before. */
export function undeclaredFields(
  kind: KubeKind,
  rendered: KubeObject,
  result: KubeObject,
  defaulted: Readonly<Record<KubeKind | "*", readonly string[]>> = KUBE_SERVER_DEFAULTED,
): { path: string; manager: string }[] {
  return findUndeclared(kind, rendered, result, defaulted).map(({ path, manager }) => ({ path, manager }));
}

const MAX_NAMED = 8;

/** The refusal for undeclared fields: every path (the first eight, then a count) with its holder and how it wrote. */
export function undeclaredDetail(ref: { kind: string; name: string }, found: readonly UndeclaredHeld[]): string {
  const named = found.slice(0, MAX_NAMED).map((u) => `${u.path} held by ${u.held}`);
  const more = found.length > MAX_NAMED ? `; and ${found.length - MAX_NAMED} more` : "";
  return kubeDetail(`${ref.kind} ${ref.name}: ${found.length} field(s) NOT DECLARED: ${named.join("; ")}${more}`);
}

// ---- MODIFY: what the apply would change on the live object -------------------------------------------------------

const VOLATILE_META = new Set(["uid", "resourceVersion", "generation", "creationTimestamp", "managedFields"]);
const MAX_CHANGED = 256;

/** Leaf paths where the live object and the dry-run result differ, server-owned metadata and status aside. */
export function changedPaths(live: KubeObject, result: KubeObject): string[] {
  const out = new Set<string>();
  const add = (segs: Seg[]) => {
    if (out.size < MAX_CHANGED) out.add(pathText(segs));
  };
  const walk = (a: unknown, b: unknown, segs: Seg[]): void => {
    if (out.size >= MAX_CHANGED || deepEqual(a, b)) return;
    if (segs.length > MAX_DEPTH) {
      add(segs);
      return;
    }
    if (isObject(a) && isObject(b)) {
      for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
        if (segs.length === 0 && k === "status") continue;
        const top = segs.length === 1 ? segs[0] : undefined;
        if (top !== undefined && "key" in top && top.key === "metadata" && VOLATILE_META.has(k)) continue;
        walk(Object.hasOwn(a, k) ? a[k] : ABSENT, Object.hasOwn(b, k) ? b[k] : ABSENT, [...segs, { key: k }]);
      }
      return;
    }
    if (Array.isArray(a) && Array.isArray(b) && nameKeyed(a, b)) {
      const byName = new Map(a.map((el) => [(el as { name: string }).name, el]));
      const names = new Set<string>();
      b.forEach((el, i) => {
        const name = (el as { name: string }).name;
        names.add(name);
        walk(byName.has(name) ? byName.get(name) : ABSENT, el, [...segs, { index: i, name, el }]);
      });
      a.forEach((el, i) => {
        const name = (el as { name: string }).name;
        if (!names.has(name)) add([...segs, { index: i, name, el }]);
      });
      return;
    }
    add(segs);
  };
  walk(live, result, []);
  return [...out].sort();
}

// ---- hashing -----------------------------------------------------------------------------------------------------

function sha256(text: string): Hex64 {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function asJson(v: unknown): Json {
  return JSON.parse(JSON.stringify(v)) as Json;
}

/**
 * The catalogue's annotation keys for an object of this group and kind, whichever manager wrote them: the keys a
 * controller keeps current on its own schedule (a checkpoint, a revision), so the same desired state reads differently
 * from one second to the next.
 */
function controllerAnnotationKeys(group: string, kind: string): Set<string> {
  const keys = new Set<string>();
  for (const c of KUBE_CONTROLLER_WRITES) {
    if ((c.group === "*" || c.group === group) && (c.kind === undefined || c.kind === kind)) {
      for (const k of c.annotations) keys.add(k);
    }
  }
  return keys;
}

/**
 * A live object, or the API server's dry-run answer over it, without the metadata the object's own controller holds
 * (KUBE_CONTROLLER_WRITES: finalizers, owner references and the catalogue's annotation keys) wherever the render does
 * not declare it. The gate judges those fields by who wrote them (NOT DECLARED); what the plan classifies and hashes is
 * the declared state, so it must not depend on what a controller has written yet or last (a rewritten checkpoint
 * annotation moved the hash, and could flip an object between modify and unchanged).
 */
export function withoutControllerMetadata(object: KubeObject, rendered: KubeObject): KubeObject {
  const copy = asJson(object) as Record<string, Json>;
  const meta = copy.metadata;
  if (!isObject(meta)) return copy as KubeObject;
  const declared = isObject(rendered.metadata) ? rendered.metadata : {};
  for (const field of CONTROLLER_METADATA) if (isEmpty(declared[field])) delete meta[field];
  if (isObject(meta.annotations)) {
    const apiVersion = typeof rendered.apiVersion === "string" ? rendered.apiVersion : "";
    const group = apiVersion.includes("/") ? apiVersion.slice(0, apiVersion.indexOf("/")) : "";
    const owned = isObject(declared.annotations) ? declared.annotations : {};
    for (const key of controllerAnnotationKeys(group, typeof rendered.kind === "string" ? rendered.kind : "")) {
      if (!Object.hasOwn(owned, key)) delete meta.annotations[key];
    }
    if (Object.keys(meta.annotations).length === 0) delete meta.annotations;
  }
  return copy as KubeObject;
}

/** The server-owned metadata a read carries and a controller or the API server moves without the desired state moving. */
const SERVER_META = ["uid", "creationTimestamp", "resourceVersion", "generation", "managedFields", "selfLink"] as const;

// The dry-run result as it is hashed: what the approver read is the declared state, so everything live that a
// controller or the server moves between two dry runs of the same render is left out: the server's identity and
// version stamps, the managed-field entries, the status, and the controllers' own metadata. A defaulted or rewritten
// declared field is kept: it is the answer the apply is gated on. A stranger's write is not hashed away: NOT DECLARED
// and the foreign-manager gate judge the full answer, before and again at the apply.
export function dryRunResultSha256(result: KubeObject, rendered: KubeObject): Hex64 {
  const copy = withoutControllerMetadata(result, rendered) as Record<string, Json>;
  delete copy.status;
  const meta = copy.metadata;
  if (isObject(meta)) for (const k of SERVER_META) delete meta[k];
  return sha256(canonicalJson(copy));
}

// ---- the dry run -------------------------------------------------------------------------------------------------

export interface KubeDryRunInput {
  readonly previousRelease?: string;
  readonly predecessorRef?: string;
  readonly client: Pick<KubeClient, "get" | "list" | "dryRunApply">;
  /** The rendered chart (src/chart/render.ts), any order. */
  readonly rendered: readonly KubeObject[];
  /** The chart's namespace, where NOT OURS is looked for. */
  readonly namespace: string;
  readonly cluster_arn: string;
  readonly delivery: KubePlan["delivery"];
  readonly release_sha256: Hex64;
  readonly values_sha256: Hex64;
  readonly keeper_values: KubePlan["keeper_values"];
  readonly ownershipLog?: OwnershipLog;
  readonly observeVersion?: (ref: KubeRef, version: string) => void;
  /** The clock and the deadline the namespace admission wait shares with the rest of its invocation. */
  readonly admission?: { readonly clock: AdmissionClock; readonly deadline: number };
}

const CONTENT_ADDRESSED = /-[0-9a-f]{16}$/;
/** The kinds whose pods the images policy admits. */
export const WORKLOAD_KINDS: ReadonlySet<string> = new Set(["Deployment", "CronJob"]);
export const IMAGES_POLICY = "wardensec-images";
export const isImagesPolicy = (ref: { kind: string; name: string }): boolean =>
  ref.kind === "ValidatingAdmissionPolicy" && ref.name === IMAGES_POLICY;

/**
 * A kind the cluster does not serve: a kind a cluster prerequisite serves is that
 * prerequisite's fixed sentence, GATE_KUBE_PREREQUISITE; any other kind is GATE_KUBE_REFUSED in the client's words.
 * Never null for a `not_served` answer.
 */
export function notServedRefusal(kind: string, step: "dry run" | "apply", name: string): KubeRefusal {
  const p = prerequisiteOfKind(kind);
  if (p !== null) return { code: "GATE_KUBE_PREREQUISITE", detail: p.sentence };
  return { code: "GATE_KUBE_REFUSED", detail: `the ${step} of ${kind} ${name}: the cluster does not serve ${kind}` };
}

const FORBIDDEN_RESOURCE = /^[a-z][a-z0-9.-]{0,252} "[a-z0-9][a-z0-9.-]{0,252}" is forbidden: /;
const IMAGES_DENIAL =
  /^ValidatingAdmissionPolicy 'wardensec-images' with binding 'wardensec-images' denied request(?::|$)/;

/**
 * A dry run or apply the cluster refused, in the gate's own words: a kind the cluster does not serve is
 * notServedRefusal's; a load balancer controller webhook the API server could not call is that controller installed
 * and not answering, recognised by the webhook without naming it; anything else is GATE_KUBE_REFUSED naming the
 * step, the kind and the name, with a fixed reason. Server text selects a diagnosis and stays inside the executor.
 */
export function outcomeRefusal(
  ref: { kind: string; name: string },
  step: "dry run" | "apply",
  out: Extract<DryRunOutcome, { ok: false }>,
): KubeRefusal {
  if (out.why === "not_served") return notServedRefusal(ref.kind, step, ref.name);
  if (out.why === "webhook_unreachable" && out.webhook !== null && LBC_WEBHOOK.test(out.webhook)) {
    return {
      code: "GATE_KUBE_LBC_WEBHOOK_UNREACHABLE",
      detail: `The admission request was ${statusRefusal(out.status)} because the AWS Load Balancer Controller did not answer.`,
    };
  }
  // Kubernetes controls the Status text. Recognize fixed refusal categories without printing any of it.
  let what = statusRefusal(out.status);
  if (out.why === "conflict") what = "a field manager conflict";
  if (out.status === 403) {
    const refusal = out.fenced.replace(FORBIDDEN_RESOURCE, "");
    if (WORKLOAD_KINDS.has(ref.kind) && IMAGES_DENIAL.test(refusal)) {
      what = "Warden's images policy refused the workload (403 Forbidden)";
    } else if (/^admission webhook "[^"]+" denied the request:/.test(refusal)) {
      what = "an admission webhook refused the object (403 Forbidden)";
    }
  }
  return {
    code: "GATE_KUBE_REFUSED",
    detail: `the ${step} of ${ref.kind} ${ref.name}: ${what}`,
  };
}

/**
 * Dry-runs every rendered object in apply order and builds the KubePlan. Refusals are collected for every object, so
 * the card shows them all; the plan is executable only when there are none. A request that cannot be made or
 * answered (no route, token refused, server error) throws KubeClientError: no plan is better than a partial one.
 */
export async function kubeDryRun(input: KubeDryRunInput): Promise<KubeDryRunResult> {
  const items = input.rendered.map((obj) => ({ ref: refOf(obj), obj }));
  const ids = new Set<string>();
  for (const { ref } of items) {
    const id = `${ref.kind}/${ref.namespace ?? ""}/${ref.name}`;
    if (ids.has(id)) throw new KubeClientError("KUBE_BAD_OBJECT", `the render holds ${ref.kind} ${ref.name} twice`);
    ids.add(id);
  }
  const defend = items.filter(({ ref }) => defendAccessIndex(ref) >= 0);
  if (defend.length && defend.length !== DEFEND_ACCESS.length)
    throw new KubeClientError("KUBE_BAD_OBJECT", "incomplete Defend access manifest");
  items.sort((a, b) => compareRefs(a.ref, b.ref));

  const objects: KubeObjectPlan[] = [];
  const refusals: KubeRefusal[] = [];
  let namespaceLive = false;
  // True when the render's Namespace does not exist yet: its namespaced objects cannot be dry-run before it is applied.
  let namespaceCreated = false;
  // True when the apply will change the live images policy: it does not admit the render's workloads yet, so their
  // dry run waits for the union's policy, at the apply.
  let imagesChange = false;
  let consoleTargetChange = false;
  const admission = input.admission ?? { clock: systemClock, deadline: admissionDeadline(systemClock) };
  const administratorAdmission = items.some(
    ({ ref }) => ref.kind === "ValidatingAdmissionPolicy" && ref.name === "wardensec-guard-shared",
  );
  for (const [order, { ref, obj }] of items.entries()) {
    const live = await input.client.get(ref);
    const version = record(live?.metadata).resourceVersion;
    const versioned = typeof version === "string" && version !== "";
    if (versioned) input.observeVersion?.(ref, version);
    const others = foreignManagers(live);
    if (others.length > 0) {
      refusals.push({ code: "GATE_KUBE_FOREIGN_MANAGER", detail: foreignManagerDetail(ref, others) });
    }
    if (ref.kind === "Namespace" && ref.name === input.namespace) {
      namespaceLive = live !== null;
      namespaceCreated = live === null;
      const annotations = record(record(live?.metadata).annotations);
      const desiredArn = record(record(obj.metadata).annotations)["wardensec.ai/console-target-arn"];
      consoleTargetChange =
        administratorAdmission &&
        typeof desiredArn === "string" &&
        desiredArn !== "" &&
        !annotations["wardensec.ai/console-target-arn"];
      if (administratorAdmission)
        imagesChange = annotations["wardensec.ai/scanner-generation"] !== input.release_sha256;
    }
    const uid = record(live?.metadata).uid;
    const liveUid =
      input.delivery === "setup" && input.previousRelease === undefined && typeof uid === "string" && KUBE_UID.test(uid)
        ? uid
        : undefined;
    const base: KubeObjectPlan = {
      apiVersion: ref.apiVersion,
      kind: ref.kind,
      namespace: ref.namespace,
      name: ref.name,
      order,
      action: live === null ? "create" : "unchanged",
      ...(liveUid === undefined ? {} : { live_uid: liveUid }),
      changed_paths: [],
      undeclared: [],
      rendered_sha256: sha256(canonicalJson(asJson(obj))),
      dry_run_sha256: null,
    };
    if (defendAccessIndex(ref) >= 0 && (!live || !policyChecked(live) || findUndeclared(ref.kind, obj, live).length)) {
      refusals.push({ code: "GATE_KUBE_REFUSED", detail: `${ref.kind} ${ref.name} is missing, changed or not ready.` });
      objects.push(base);
      continue;
    }
    if (live !== null && liveUid !== undefined && gateCreated(ref) && unfinishedCreateUid(ref, obj, live) === liveUid) {
      // A newborn whose creation receipt was lost: offered for a new approval, bound to its UID, never adopted by name.
      const proof = adoptableNewborn(ref) ? await adoptionProof(input.client, ref, obj, live) : null;
      if (proof === null) {
        refusals.push(unfinishedCreate(ref, obj, live, input.ownershipLog) as KubeRefusal);
        objects.push(base);
      } else {
        objects.push({ ...base, action: "adopt", creation_fields_sha256: proof.fields, dry_run_sha256: proof.dry });
      }
      continue;
    }
    if (imagesChange && WORKLOAD_KINDS.has(ref.kind)) {
      const missing = live === null ? null : unfinishedCreate(ref, obj, live, input.ownershipLog);
      if (missing) refusals.push(missing);
      objects.push(missing ? base : { ...base, action: live === null ? "create" : "modify" });
      continue;
    }
    if (
      (ref.kind === "ValidatingAdmissionPolicy" ||
        (ref.kind === "ValidatingAdmissionPolicyBinding" && ref.name === "wardensec-guard-shared")) &&
      administratorAdmission
    ) {
      const expected = listOutgoingGeneration(
        obj,
        input.previousRelease && input.predecessorRef
          ? { sha256: input.previousRelease, image: input.predecessorRef }
          : undefined,
      );
      if (!live || findUndeclared(ref.kind, expected, live).length) {
        refusals.push({
          code: "GATE_KUBE_REFUSED",
          detail: "The shared admission policy or binding differs from the administrator-approved manifest.",
        });
      }
      objects.push({ ...base, action: "unchanged", dry_run_sha256: live && dryRunResultSha256(live, obj) });
      continue;
    }
    if (live !== null && ADMINISTRATOR_KINDS.has(ref.kind)) {
      const held = accessView(live);
      if (canonicalJson(held) !== canonicalJson(accessView(obj))) {
        refusals.push({
          code: "GATE_KUBE_REFUSED",
          detail: kubeDetail(
            `${ref.kind} ${ref.name} differs from the reviewed cluster access manifest; your cluster administrator applies that manifest again`,
          ),
        });
      }
      objects.push({ ...base, dry_run_sha256: sha256(canonicalJson(held)) });
      continue;
    }
    const reportCreate = (
      refusal: KubeRefusal,
      outcome:
        | "create_preview_refused"
        | "create_preview_unread"
        | "create_ownership_unproved" = "create_preview_refused",
    ) => {
      if (live !== null) return refusal;
      input.ownershipLog?.({ object: ref, attempt: 0, outcome });
      const name = ownershipObjectName(ref);
      const displayed = `${ref.kind} ${ref.name}`;
      const detail = refusal.detail.includes(displayed)
        ? refusal.detail.replace(displayed, name)
        : `${refusal.detail} Object ${name}.`;
      return { ...refusal, detail: kubeDetail(detail) };
    };
    const dryRun = async (operation: "create" | "apply") => {
      try {
        return await input.client.dryRunApply(
          versioned ? { ...obj, metadata: { ...record(obj.metadata), resourceVersion: version } } : obj,
          operation,
        );
      } catch (error) {
        if (live !== null) throw error;
        throw new KubeCreatePreviewError(
          reportCreate(
            {
              code: "GATE_KUBE_REFUSED",
              detail: "The cluster did not confirm the create dry run. Run warden setup go again.",
            },
            "create_preview_unread",
          ),
        );
      }
    };
    const observed =
      ref.kind === "Namespace" && ref.name === input.namespace && live !== null
        ? await observedSelection(input.client, admission.clock, admission.deadline, selectedGenerations(obj), () =>
            dryRun("apply"),
          )
        : { answer: await dryRun(live === null ? "create" : "apply") };
    if ("unobserved" in observed) {
      refusals.push({ code: "GATE_KUBE_REFUSED", detail: observed.unobserved });
      objects.push(base);
      continue;
    }
    const dry = observed.answer;
    if (!dry.ok) {
      const missing =
        dry.why === "conflict" && live !== null ? unfinishedCreate(ref, obj, live, input.ownershipLog) : null;
      if (missing) {
        refusals.push(missing);
        objects.push(base);
        continue;
      }
      if (
        consoleTargetChange &&
        ref.kind === "TargetGroupBinding" &&
        ref.namespace === input.namespace &&
        ref.name === "wardensec-console" &&
        dry.why === "refused" &&
        dry.status === 403 &&
        dry.admission?.policy === "wardensec-guard" &&
        dry.admission.binding === "wardensec-guard" &&
        /^(?:Warden policy wardensec-guard: )?a Warden target group is bound only from wardensec,/.test(
          dry.admission.message,
        )
      ) {
        objects.push({ ...base, action: live === null ? "create" : "modify" });
        continue;
      }
      if (dry.why === "namespace_missing" && live === null && namespaceCreated && ref.namespace === input.namespace) {
        objects.push(base);
        continue;
      }
      const refusal = outcomeRefusal(ref, "dry run", dry);
      if (live === null || refusal.code === "GATE_KUBE_REFUSED") {
        refusals.push(reportCreate(refusal));
      } else if (!refusals.some((r) => r.code === refusal.code && r.detail === refusal.detail)) {
        refusals.push(refusal);
      }
      objects.push(base);
      continue;
    }
    const found = findUndeclared(ref.kind, obj, dry.object);
    const responseManagers = foreignManagers(dry.object);
    let createFields: string | undefined;
    if (live === null && found.length === 0 && responseManagers.length === 0) {
      const apply = await dryRun("apply");
      const proof =
        apply.ok &&
        foreignManagers(apply.object).length === 0 &&
        findUndeclared(ref.kind, obj, apply.object).length === 0
          ? creationFields(obj, apply.object, dry.object)
          : null;
      if (!proof) {
        refusals.push(
          reportCreate(
            {
              code: "GATE_KUBE_REFUSED",
              detail: `${ref.kind} ${ref.name} creation ownership could not be verified. Run warden setup go again.`,
            },
            "create_ownership_unproved",
          ),
        );
      } else {
        createFields = creationFieldsDigest(proof);
      }
    }
    if (responseManagers.length && !others.length && !found.length)
      refusals.push(
        reportCreate({ code: "GATE_KUBE_FOREIGN_MANAGER", detail: foreignManagerDetail(ref, responseManagers) }),
      );
    const undeclared = found.map(({ path, manager }) => ({ path, manager }));
    const changed =
      live === null
        ? []
        : changedPaths(withoutControllerMetadata(live, obj), withoutControllerMetadata(dry.object, obj));
    const action = live === null ? "create" : changed.length > 0 ? "modify" : "unchanged";
    objects.push({
      ...base,
      action,
      ...(createFields === undefined ? {} : { creation_fields_sha256: createFields }),
      changed_paths: changed,
      ...(ref.kind === "NetworkPolicy" && action === "modify" && live && Array.isArray(record(live.spec).egress)
        ? { live_egress_sha256: sha256(canonicalJson(asJson(record(live.spec).egress))) }
        : {}),
      undeclared,
      dry_run_sha256: dryRunResultSha256(dry.object, obj),
    });
    imagesChange ||= isImagesPolicy(ref) && action === "modify";
    if (undeclared.length > 0) {
      refusals.push(reportCreate({ code: "GATE_KUBE_UNDECLARED", detail: undeclaredDetail(ref, found) }));
    }
  }

  const notOurs: KubePlan["not_ours"] = [];
  let leftInPlace = 0;
  if (namespaceLive) {
    const kinds = [...new Set(items.filter((i) => i.ref.namespace === input.namespace).map((i) => i.ref.kind))].sort();
    for (const kind of kinds) {
      const ours = new Set(items.filter((i) => i.ref.kind === kind).map((i) => i.ref.name));
      for (const o of await input.client.list(kind, input.namespace)) {
        if (ours.has(o.name)) continue;
        if (kind === "ConfigMap" && CONTENT_ADDRESSED.test(o.name) && o.managers.includes(FIELD_MANAGER)) leftInPlace++;
        else notOurs.push({ kind, name: o.name });
      }
    }
  }
  notOurs.sort((a, b) => (a.kind === b.kind ? (a.name < b.name ? -1 : 1) : a.kind < b.kind ? -1 : 1));

  const plan: KubePlan = {
    v: 2,
    cluster_arn: input.cluster_arn,
    delivery: input.delivery,
    release_sha256: input.release_sha256,
    values_sha256: input.values_sha256,
    keeper_values: [...input.keeper_values].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
    objects,
    not_ours: notOurs,
    left_in_place: leftInPlace,
  };
  const kube_plan_sha256 = kubePlanSha256(plan);
  if (refusals.length > 0) return { ok: false, plan, kube_plan_sha256, refusals: refusals.slice(0, 64), fenced: [] };
  return { ok: true, plan, kube_plan_sha256 };
}

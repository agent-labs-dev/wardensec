import type { DecommissionView } from "../../authority/kernel/fold.js";
import { heldFirst, keepControllersFor } from "../../footprint/uninstall-controllers.js";
import { decommissionRunId } from "../../footprint/uninstall-id.js";
import { isNamespaceInventory, type NamespaceInventory } from "../../footprint/uninstall-namespace.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import { type WindowRefusal, WindowSettling } from "../../install/deploy-window.js";
import {
  RETRY_PENDING,
  RETRY_UNREAD,
  RetryPersistenceUnavailable,
  RetrySubmissionPending,
} from "../../install/ecs-retry-fence.js";
import { isObject, KUBE_KINDS, KubeClientError, type KubeKind, type KubeRef } from "../../install/kube/address.js";
import {
  DEFEND_ACCESS,
  defendAccessIndex,
  inRemovalSnapshot,
  KUBE_CLUSTER,
  kubeIdentity,
  namespaceDefaultAccount,
  chartObjectKey as objectKey,
} from "../../install/kube/identity.js";
import {
  checkRemovalWindow,
  type RemovalEvidence,
  RemovalWindowEnded,
  readRemovalEvidence,
} from "../../install/removal-evidence.js";
import { REMOVAL_STACK_MISMATCH, RemovalStackMismatch } from "../../install/removal-stack-binding.js";
import { RETIRE_STACK_ORDER, type RemovalTargets, withRemovalStacks } from "../../install/removal-target.js";
import { WRITER_FREEZE_MS } from "../../install/writer-freeze-limit.js";
import { redactString } from "../../redact/log-text.js";
import { AttemptRefusal } from "./freeze-attempt.js";
import { type KubeDeleter, type LiveKubeObject, type NamespacedObject, RetireReadError } from "./kube.js";

// The retire functions: the only gate code that deletes. Two handlers of
// the gate zip, each with its own role: `retire` (not in a VPC: DeleteStack on the hub stacks, U04) and `retire-kube`
// (in the hands' VPC placement, Kubernetes group wardensec-retire: U02). The head receives the decommission, step
// and approved targets. The kube half gets the approved chart objects and the two hub commitments (IAM is outside its placement),
// which it folds with as the head does, so a forged value folds as genesis_mismatch and gains its caller nothing. Each
// acts only when its own fold finds that decommission in force (signed, past its lock, inside its window, never after
// `expires`) for the running release. One keeper's decommission is in force only after its 1-hour solo lock; from then
// the removal is expected, so it is quiet rather than refused. Without one, the uninstall still works through the
// administrator's own session, and pages as tampering, which is what the watchers are for.
//
// This tree cannot reach the apply path or the hands' client, and the apply path cannot reach it
// (src/gate/import-graph.test.ts): a bug in one cannot do the other's verb. Base, its deploy policies, gate and org are
// never retired here. Every answer is the gate's own words: stack names and the chart's object names from fixed tables,
// counts for what a LIST found.

export type Hex64 = string;

export const RETIRE_STEPS = Object.freeze(["cluster", "stacks", "store"] as const);
export const FREEZE_WRITERS = "freeze-writers";
/**
 * the kube half's one read, asked only by the head before the stacks step: whether approved Kubernetes cleanup is complete (the
 * head is not in the cluster's VPC). It deletes nothing and is not a step a caller may name.
 */
export const RETIRE_PROBE = "namespace";
export const INSPECT_CLUSTER = "inspect-cluster";
export const RETIRE_BATCH_PAUSED = "The install service paused between stack deletions to close the deployment window.";
export const RETIRE_AWS_FAILURE = "an AWS request failed; run this step again";
export const VERIFY_CLUSTER = "verify-cluster";
const RETIRE_CHART = "chart-identities";
export type RetireStep =
  | (typeof RETIRE_STEPS)[number]
  | typeof FREEZE_WRITERS
  | typeof RETIRE_PROBE
  | typeof INSPECT_CLUSTER
  | typeof VERIFY_CLUSTER
  | typeof RETIRE_CHART;

/** The retire functions' closed refusal codes. */
export const RETIRE_CODES = Object.freeze([
  "RETIRE_REQUEST_INVALID",
  REMOVAL_STACK_MISMATCH,
  "RETIRE_FOLD_DEGRADED",
  "RETIRE_NOT_DECOMMISSIONED",
  "RETIRE_STEP_UNAVAILABLE",
  "RETIRE_DELETE_FAILED",
  "RETIRE_INCOMPLETE",
  "RETIRE_KUBE_TIMEOUT",
  "RETIRE_WRITER_UNVERIFIED",
  "RETIRE_ATTEMPT_REPLACED",
  "RETIRE_KUBE_RENDER_UNREAD",
  "RETIRE_KUBE_METADATA_UNREAD",
  // a step asked before the one it follows has finished (stacks while the namespace exists, the store while a hub stack
  // exists).
  "RETIRE_OUT_OF_ORDER",
  // the deploy window a stack delete runs in: ten leases live or thirty window tags (run the step again later), its
  // policies not read back attached (run it again), or IAM refusing a window call (the retire role's window grant).
  "RETIRE_DEPLOY_WINDOW_BUSY",
  "RETIRE_DEPLOY_NOT_SETTLED",
  "RETIRE_DEPLOY_WINDOW_REFUSED",
] as const);
export type RetireCode = (typeof RETIRE_CODES)[number];

export interface RetireRequest {
  /** The exact stack IDs the person approved, by name (null: no such stack); the head deletes no other incarnation. */
  readonly targets?: RemovalTargets;
  readonly runtime_after_hub?: true;
  readonly freeze_deadline?: number;
  readonly attempt?: string;
  readonly evidence?: RemovalEvidence;
  readonly kube_cluster?: string;
  readonly kube_objects?: readonly string[];
  readonly decommission_ref: Hex64;
  readonly step: RetireStep;
}

/**
 * A stack the request names is not the approved incarnation of this install's stack (another ID, owner or role), or
 * the approved IDs are absent or differ from the first approved set. Running the step again reads the same thing.
 * `sentence`, when given, is the answer's own words naming the stack (from the fixed table, never the estate's text).
 */
export class RetireObservationIncomplete extends Error {}

export class RetireTargetError extends Error {
  constructor(
    message: string,
    readonly sentence: string | null = null,
  ) {
    super(message);
  }
}

export type RetireResponse =
  | { ok: true; step: RetireStep; done: string[]; namespace?: NamespaceInventory; data?: unknown }
  | { ok: false; step: RetireStep | null; code: RetireCode; detail: string; done: string[] };

/** The hub role's two commitment tags as the head read them (null when the tag is absent). */
export interface RetireCommitments {
  readonly genesis: Hex64 | null;
  readonly recovery: Hex64 | null;
}

/** The kube half's request: the head's two fields plus the commitments the head's own fold was anchored on. */
export interface RetireKubeRequest extends RetireRequest {
  readonly kube_kept?: readonly string[];
  readonly commitments: RetireCommitments;
}

/**
 * What the retire reads before acting: its own fold's decommissions at its clock, the running release, and the
 * commitments the fold was anchored on.
 */
export interface RetireState {
  readonly decommissions: readonly (DecommissionView & { readonly recordedMs?: number })[];
  readonly running_release_sha256: Hex64;
  readonly commitments: RetireCommitments;
}

const HEX64 = /^[0-9a-f]{64}$/;

/** The request, strictly: a hash, one of `steps`, and optionally the approved stack IDs. Nothing in it is echoed. */
export function parseRetireRequest(raw: unknown, steps: readonly RetireStep[] = RETIRE_STEPS): RetireRequest | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  if (
    Object.keys(raw).some(
      (key) =>
        ![
          "decommission_ref",
          "step",
          "targets",
          "kube_cluster",
          "kube_objects",
          "evidence",
          "runtime_after_hub",
          "freeze_deadline",
          "attempt",
        ].includes(key),
    )
  )
    return null;
  const { decommission_ref, step, targets, kube_cluster, kube_objects, evidence, runtime_after_hub, freeze_deadline } =
    raw as Record<string, unknown>;
  const attempt = (raw as Record<string, unknown>).attempt;
  if (attempt !== undefined && (typeof attempt !== "string" || !/^[0-9a-f]{32}$/.test(attempt))) return null;
  if (
    freeze_deadline !== undefined &&
    (step !== FREEZE_WRITERS ||
      typeof freeze_deadline !== "number" ||
      !Number.isSafeInteger(freeze_deadline) ||
      freeze_deadline <= 0)
  )
    return null;
  if (runtime_after_hub !== undefined && (runtime_after_hub !== true || step !== "stacks")) return null;
  if (kube_cluster !== undefined && (typeof kube_cluster !== "string" || !KUBE_CLUSTER.test(kube_cluster))) return null;
  if (
    kube_objects !== undefined &&
    (!Array.isArray(kube_objects) || kube_objects.length > 512 || !kube_objects.every(kubeIdentity))
  )
    return null;
  if (typeof decommission_ref !== "string" || !HEX64.test(decommission_ref)) return null;
  if (typeof step !== "string" || !(steps as readonly string[]).includes(step)) return null;
  if (
    targets !== undefined &&
    (targets === null ||
      typeof targets !== "object" ||
      Array.isArray(targets) ||
      Object.keys(targets).length !== withRemovalStacks(RETIRE_STACK_ORDER, targets).length ||
      Object.keys(targets).length > 80 ||
      !withRemovalStacks(RETIRE_STACK_ORDER, targets).every(
        (name) =>
          Object.hasOwn(targets, name) &&
          (Reflect.get(targets, name) === null || typeof Reflect.get(targets, name) === "string"),
      ))
  )
    return null;
  const proof =
    evidence === undefined
      ? null
      : readRemovalEvidence(evidence, withRemovalStacks(RETIRE_STACK_ORDER, targets as object | undefined));
  if (evidence !== undefined && proof === null) return null;
  return {
    decommission_ref,
    ...(attempt === undefined ? {} : { attempt }),
    ...(runtime_after_hub ? { runtime_after_hub } : {}),
    ...(freeze_deadline === undefined ? {} : { freeze_deadline }),
    ...(proof === null ? {} : { evidence: proof }),
    step: step as RetireStep,
    ...(targets === undefined ? {} : { targets: targets as RemovalTargets }),
    ...(kube_cluster === undefined ? {} : { kube_cluster }),
    ...(kube_objects === undefined ? {} : { kube_objects: kube_objects as string[] }),
  };
}

const hexOrNull = (v: unknown): v is Hex64 | null => v === null || (typeof v === "string" && HEX64.test(v));

/** The kube half's request, strictly: the head's two fields and `commitments` with exactly its two hex-or-null values. */
export function parseRetireKubeRequest(raw: unknown, steps: readonly RetireStep[]): RetireKubeRequest | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  const { commitments, kube_kept, ...rest } = raw as Record<string, unknown>;
  const head = parseRetireRequest(rest, steps);
  if (head === null || typeof commitments !== "object" || commitments === null || Array.isArray(commitments)) {
    return null;
  }
  if (Object.keys(commitments).sort().join() !== "genesis,recovery") return null;
  const { genesis, recovery } = commitments as Record<string, unknown>;
  if (!hexOrNull(genesis) || !hexOrNull(recovery)) return null;
  if (
    kube_kept !== undefined &&
    (!Array.isArray(kube_kept) || kube_kept.length > 512 || !kube_kept.every(kubeIdentity))
  )
    return null;
  return { ...head, ...(kube_kept === undefined ? {} : { kube_kept }), commitments: { genesis, recovery } };
}

/** Whether the named decommission is in force for the running release; the refusal is the gate's own words. */
export function decommissionInForce(state: RetireState, ref: Hex64): { ok: true } | { ok: false; detail: string } {
  const d = state.decommissions.find((v) => v.body_sha256 === ref);
  if (d === undefined) return { ok: false, detail: "the ledger holds no effective decommission by that hash" };
  if (d.release_sha256 !== state.running_release_sha256) {
    return { ok: false, detail: "the decommission names another release than the running one" };
  }
  if (d.status === "waiting") return { ok: false, detail: "the decommission is still in its lock" };
  if (d.status === "scheduled") return { ok: false, detail: "the decommission is not in force yet" };
  if (d.status === "ended") return { ok: false, detail: "the decommission has ended" };
  return { ok: true };
}

export function checkRetireWindow(state: RetireState, ref: string, now: () => number = Date.now) {
  checkRemovalWindow(now(), state.decommissions.find((row) => row.body_sha256 === ref)?.until_ms);
}

// ---- U04: the hub stacks -----------------------------------------------------------------------------------------

/**
 * Never deleted by the retire functions: the base, the deploy role's policies beside it, the release store (which U04b
 * empties, then the administrator deletes after the gate) and the gate go in U05 under the administrator, org by the
 * org tree.
 */
export const NEVER_RETIRED: readonly string[] = Object.freeze([
  STACK_NAMES.base,
  BASE_DEPLOY_STACK,
  APPLIER_STACK,
  BOUNDARIES_STACK,
  SIGN_IN_STACK,
  RELEASE_STACK,
  STACK_NAMES.gate,
  STACK_NAMES.org,
]);

export { RETIRE_STACK_ORDER };

/**
 * The stack deletes, under Wardensec-Deploy (retire/wiring.ts). `delete` waits for the end and says if it deleted;
 * `pending` when the delete is still running as the invocation nears its end (a re-run waits it out).
 */
export interface RetireStacks {
  /** Close a lease handed off by a settled delete even when the next authorization fails. */
  finishPass?(): Promise<void>;
  exists(name: string): Promise<boolean>;
  /** A window refusal means the delete was never asked: nothing changed. */
  delete(
    name: string,
    confirmAttempt: () => Promise<void>,
  ): Promise<boolean | "pending" | { readonly window: WindowRefusal } | RetireSettlement>;
}

export interface RetireSettlement {
  readonly failure: "RETIRE_DELETE_FAILED" | "RETIRE_INCOMPLETE";
  readonly detail: string;
}

const WINDOW_CODES: Readonly<Record<WindowRefusal["code"], RetireCode>> = Object.freeze({
  GATE_DEPLOY_WINDOW_BUSY: "RETIRE_DEPLOY_WINDOW_BUSY",
  GATE_DEPLOY_NOT_SETTLED: "RETIRE_DEPLOY_NOT_SETTLED",
  GATE_DEPLOY_WINDOW_REFUSED: "RETIRE_DEPLOY_WINDOW_REFUSED",
});

async function retireStacks(
  stacks: RetireStacks,
  beforeWrite: () => void,
  confirmAttempt: () => Promise<void>,
  targets?: RemovalTargets,
): Promise<RetireResponse> {
  const done: string[] = [];
  for (const name of withRemovalStacks(RETIRE_STACK_ORDER, targets)) {
    // The order is a constant; this holds the line if it is ever edited.
    if (NEVER_RETIRED.includes(name)) throw new Error(`${name} is never retired`);
    if (!(await stacks.exists(name))) continue;
    if (name === STACK_NAMES.runtime)
      return {
        ok: false,
        step: "stacks",
        code: "RETIRE_INCOMPLETE",
        detail: "Continue the approved runtime removal after the hub.",
        done,
      };
    try {
      beforeWrite();
    } catch {
      return {
        ok: false,
        step: "stacks",
        code: "RETIRE_NOT_DECOMMISSIONED",
        detail: "The signed removal window ended.",
        done,
      };
    }
    await confirmAttempt();
    const deleted = await stacks.delete(name, confirmAttempt);
    if (typeof deleted === "object" && "failure" in deleted)
      return { ok: false, step: "stacks", code: deleted.failure, detail: deleted.detail, done };
    if (typeof deleted === "object") {
      const detail = `${name} was not deleted: ${deleted.window.detail}; nothing was changed`;
      return { ok: false, step: "stacks", code: WINDOW_CODES[deleted.window.code], detail, done };
    }
    if (deleted === "pending") {
      const detail = `${name} is still deleting; run this step again`;
      return { ok: false, step: "stacks", code: "RETIRE_INCOMPLETE", detail, done };
    }
    if (!deleted) {
      return { ok: false, step: "stacks", code: "RETIRE_DELETE_FAILED", detail: `${name} did not delete`, done };
    }
    done.push(`stack ${name}`);
  }
  // Read again at the end: the step never answers ok while a stack of this install stands under one of these names.
  for (const name of withRemovalStacks(RETIRE_STACK_ORDER, targets)) {
    if (await stacks.exists(name)) {
      const detail = `${name} still stands; run this step again`;
      return { ok: false, step: "stacks", code: "RETIRE_INCOMPLETE", detail, done };
    }
  }
  return { ok: true, step: "stacks", done };
}

// ---- U02: the cluster --------------------------------------------------------------------------------------------

export const RETIRE_NAMESPACE = "wardensec";
export const RETIRE_LABEL = "app.kubernetes.io/part-of=wardensec";

/** The namespaced kinds, workloads first, reverse of the apply order (src/gate/kube/plan.ts). */
export const NAMESPACED_ORDER: readonly KubeKind[] = Object.freeze([
  "CronJob",
  "Deployment",
  "PodDisruptionBudget",
  "TargetGroupBinding",
  "Service",
  "NetworkPolicy",
  "ConfigMap",
  "ExternalSecret",
  "SecretStore",
  "ServiceAccount",
  "RoleBinding",
  "Role",
  "ResourceQuota",
] as const);

const ref = (kind: KubeKind, name: string, namespace: string | null = null): KubeRef =>
  Object.freeze({ apiVersion: KUBE_KINDS[kind].apiVersion, kind, namespace, name });

/**
 * Revoke Defend grants before their guard. Other cluster objects are read for administrator cleanup.
 */
export const CLUSTER_SCOPED_ORDER: readonly KubeRef[] = Object.freeze([
  ...[...DEFEND_ACCESS].reverse(),
  ref("ClusterRoleBinding", "wardensec-gate"),
  ref("ClusterRoleBinding", "wardensec-breakglass"),
  ref("ClusterRoleBinding", "wardensec-installer-read"),
  ref("ClusterRoleBinding", "wardensec-reader"),
  ref("ClusterRole", "wardensec-gate"),
  ref("ClusterRole", "wardensec-installer-read"),
  ref("ClusterRole", "wardensec-reader"),
  ref("ValidatingAdmissionPolicyBinding", "wardensec-images"),
  ref("ValidatingAdmissionPolicy", "wardensec-images"),
  ref("ValidatingAdmissionPolicyBinding", "wardensec-guard-connect"),
  ref("ValidatingAdmissionPolicy", "wardensec-guard-connect"),
  ref("ValidatingAdmissionPolicyBinding", "wardensec-guard"),
  ref("ValidatingAdmissionPolicy", "wardensec-guard"),
]);

const namespaceRef = ref("Namespace", RETIRE_NAMESPACE);

export interface RetireKubeDeps {
  readonly now?: () => number;
  readonly install: string;
  readonly cluster: string;
  readonly clusterArn?: string;
  readonly chartRefs?: (installed: readonly KubeRef[]) => Promise<readonly KubeRef[]>;
  readonly state: (commitments: RetireCommitments) => Promise<RetireState | null>;
  readonly kube: Pick<KubeDeleter, "contents" | "get" | "delete" | "freeze">;
  readonly sleep: (ms: number) => Promise<void>;
  readonly maxPolls?: number;
}

function owns(object: LiveKubeObject, install: string): boolean {
  return object.part === "wardensec" && object.install === install;
}

const upgradeFirst =
  "Kubernetes ownership could not be read. If the removal permissions are missing, upgrade the install first.";

const readback = (o: { group: string; plural: string; name: string }) =>
  o.group === "rbac.authorization.k8s.io" &&
  o.name === "retire" &&
  (o.plural === "roles" || o.plural === "rolebindings");
function namespaceInventory(
  objects: Awaited<ReturnType<KubeDeleter["contents"]>>,
  install: string,
  present = true,
): NamespaceInventory {
  const ours = (o: LiveKubeObject) => owns(o, install);
  const grants = objects.filter((o) => ours(o) && readback(o));
  return {
    present,
    total: objects.length,
    warden: objects.filter(ours).length,
    role: grants.some((o) => o.plural === "roles"),
    binding: grants.some((o) => o.plural === "rolebindings"),
    others: heldFirst(
      objects
        .filter((o) => !grants.includes(o))
        .map((o) => `${o.plural}/${redactString(o.name) === o.name ? o.name : "withheld"}`),
      16,
    ),
  };
}

function workloadUIDs(approved: readonly string[]): Set<string> {
  return new Set(
    approved.flatMap((identity) => {
      const [, kind, , , uid] = identity.split("/");
      return uid !== undefined && (kind === "CronJob" || kind === "Deployment") ? [uid] : [];
    }),
  );
}

/** Keep ReplicaSet UIDs after they disappear, so a lagging Pod still holds the wait. */
function workloadPending(
  remaining: readonly NamespacedObject[],
  roots: ReadonlySet<string>,
  sets: Set<string>,
  hasCronJob: boolean,
  unverified = new Set<string>(),
) {
  const knownParents = new Set(
    remaining
      .filter((o) => (o.group === "apps" && o.plural === "replicasets") || (o.group === "batch" && o.plural === "jobs"))
      .map((o) => o.uid),
  );
  for (const object of remaining) {
    if (
      ((object.group === "apps" && object.plural === "replicasets") ||
        (object.group === "batch" && object.plural === "jobs")) &&
      object.owners?.some(({ uid }) => roots.has(uid))
    )
      sets.add(object.uid);
  }
  unverified.clear();
  for (const o of remaining) {
    if (
      o.group === "" &&
      o.plural === "pods" &&
      o.owners?.some(
        ({ uid, kind }) =>
          !roots.has(uid) &&
          !sets.has(uid) &&
          !knownParents.has(uid) &&
          ((hasCronJob && kind === "Job") || (roots.size > 0 && kind === "ReplicaSet")),
      )
    )
      unverified.add(`pods/${redactString(o.name) === o.name ? o.name : "withheld"}`);
  }
  return remaining.filter(
    (object) =>
      roots.has(object.uid) ||
      sets.has(object.uid) ||
      (object.group === "" &&
        object.plural === "pods" &&
        object.owners?.some(({ uid }) => roots.has(uid) || sets.has(uid))),
  );
}

function namespacedObjects(contents: readonly NamespacedObject[]) {
  return NAMESPACED_ORDER.flatMap((kind) => {
    const { apiVersion, plural } = KUBE_KINDS[kind];
    const group = apiVersion.includes("/") ? apiVersion.split("/")[0] : "";
    return contents
      .filter((object) => object.group === group && object.plural === plural)
      .map((live) => ({ ref: ref(kind, live.name, RETIRE_NAMESPACE), live }));
  });
}

function approvedIdentities(approved: readonly string[], cluster: string): Map<string, string> | null {
  const identities = new Map<string, string>();
  for (const identity of approved) {
    const [targetCluster, kind, namespace, name, uid] = identity.split("/");
    const key = `${kind}/${namespace}/${name}`;
    if (targetCluster !== cluster || uid === undefined || identities.has(key)) return null;
    identities.set(key, uid);
  }
  return identities;
}

export function displayObject(identity: string): string {
  const [, kind, , name = ""] = identity.split("/");
  return `${kind}/${redactString(name) === name ? name : "withheld"}`;
}

function existedAt(created: string | undefined, recorded: number): boolean {
  if (!created || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(created)) return false;
  const ms = Date.parse(created);
  // Kubernetes and the ledger can report only whole seconds. A tie cannot establish which came first.
  return (
    Number.isFinite(ms) &&
    new Date(ms).toISOString().slice(0, 19) === created.slice(0, 19) &&
    ms < Math.floor(recorded / 1000) * 1000
  );
}

function pinnedRefs(objects: readonly string[]): KubeRef[] {
  return objects.map((id) => {
    const [, kind, namespace, name = ""] = id.split("/");
    const r = ref(kind as KubeKind, name, namespace || null);
    if (
      !(r.namespace === RETIRE_NAMESPACE
        ? NAMESPACED_ORDER.includes(r.kind)
        : CLUSTER_SCOPED_ORDER.some((item) => objectKey(item) === objectKey(r)))
    )
      throw new KubeClientError("KUBE_BAD_RESPONSE", "object outside the removal inventory");
    return r;
  });
}

async function confirmOmissions(
  kube: RetireKubeDeps["kube"],
  pins: readonly KubeRef[],
  contents: readonly NamespacedObject[],
) {
  const listed = new Set(namespacedObjects(contents).map((row) => objectKey(row.ref)));
  for (const r of pins) {
    if (r.namespace && !listed.has(objectKey(r)) && (await kube.get(r)))
      throw new RetireReadError(`${r.kind}/${r.name}`);
  }
}

function replacement(r: KubeRef, live: LiveKubeObject, identities: ReadonlyMap<string, string>) {
  const expected = identities.get(objectKey(r));
  return expected !== undefined && expected !== live.uid;
}

function replacedSentence(r: KubeRef): string {
  const name = redactString(r.name) === r.name ? r.name.slice(0, 150) : "withheld";
  return `Kept Kubernetes resources: ${r.kind} ${name} was replaced since approval.`;
}

class ReplacedObject extends Error {}
class CleanupTimeout extends Error {
  constructor(readonly pending: readonly string[]) {
    super("Kubernetes cleanup timed out");
  }
}
// The timeout's detail crosses two readers that accept only letters, digits and "., /-" (readKubeAnswer and
// install/uninstall-ports-model.ts), so these words keep to that.
const HELD_BY = " held by finalizer ";

/** An object the cluster still holds, and the finalizers it waits on once its deletion was asked for. */
export const pendingObject = (o: Pick<NamespacedObject, "plural" | "name" | "terminating" | "finalizers">): string =>
  `${o.plural}/${o.name}${o.terminating && o.finalizers?.length ? `${HELD_BY}${o.finalizers.join(" and ")}` : ""}`;

// Both readers refuse a timeout's detail over 32,768 characters, and with it everything the detail says. These two
// lists are its only parts that grow with the cluster, so each is cut to a length that leaves the rest ample room.
const PENDING_MAX = 16_000;
const UNVERIFIED_MAX = 8_000;

/** The items that fit in `max` characters, in order, then how many were left out. */
function listed(items: readonly string[], max: number): string {
  let length = 0;
  const shown: string[] = [];
  for (const item of items) {
    length += item.length + 2;
    if (length > max) break;
    shown.push(item);
  }
  const left = items.length - shown.length;
  return left ? [...shown, `and ${left} more ${left === 1 ? "object" : "objects"}`].join(", ") : shown.join(", ");
}

export function cleanupTimeoutDetail(pending: readonly string[], unverified: readonly string[]): string {
  const held = pending.filter((o) => o.includes(HELD_BY));
  const finalizers = held.flatMap((o) => o.slice(o.indexOf(HELD_BY) + HELD_BY.length).split(" and "));
  // Objects a finalizer holds are the ones a person can act on, so a cut list keeps them first.
  const objects = listed([...held, ...pending.filter((o) => !o.includes(HELD_BY))], PENDING_MAX);
  const parents = unverified.length ? `. Parent could not be verified for ${listed(unverified, UNVERIFIED_MAX)}.` : "";
  const guidance = held.length ? `${parents ? "" : "."} ${keepControllersFor(finalizers)}.` : "";
  return `Kubernetes cleanup timed out after 3 minutes. Still present: ${objects}${parents}${guidance}`;
}

function readFailure(e: unknown, fallback: string) {
  if (e instanceof RetireReadError) {
    const name = redactString(e.subject) === e.subject ? e.subject : "withheld";
    return `Kubernetes could not verify ${name}. ${e.code === "KUBE_FORBIDDEN" ? upgradeFirst : "The removal stopped."}`;
  }
  return e instanceof KubeClientError && e.code === "KUBE_FORBIDDEN" ? upgradeFirst : fallback;
}

async function retireCluster(
  deps: RetireKubeDeps,
  approved: readonly string[],
  kept: readonly string[],
  beforeWrite: () => void,
  freezeOnly: boolean,
  freezeDeadline?: number,
): Promise<RetireResponse> {
  const step = freezeOnly ? FREEZE_WRITERS : "cluster";
  const done: string[] = [];
  const fail = (code: RetireCode, detail: string): RetireResponse => ({
    ok: false,
    step,
    code,
    detail,
    done: [...done],
  });
  const identities = approvedIdentities(approved, deps.cluster);
  if (identities === null)
    return fail("RETIRE_REQUEST_INVALID", "The Kubernetes approval did not identify this cluster's objects.");
  const now = deps.now ?? Date.now;
  const deadline = Math.min(now() + (freezeOnly ? WRITER_FREEZE_MS : 180_000), freezeDeadline ?? Infinity);
  const unverified = new Set<string>();
  const wait = async (read: () => Promise<string[]>) => {
    for (let poll = 0; ; poll++) {
      const pending = await read();
      beforeWrite();
      if (!pending.length) return;
      if (now() >= deadline || poll >= (deps.maxPolls ?? (freezeOnly ? WRITER_FREEZE_MS / 2000 : 90)))
        throw new CleanupTimeout(pending.map((name) => (redactString(name) === name ? name : "withheld")));
      await deps.sleep(Math.min(2000, deadline - now()));
    }
  };
  try {
    const excluded = new Set(kept);
    const ns = await deps.kube.get(namespaceRef);
    const pins = pinnedRefs(approved);
    const kinds = pins.map((r) => r.kind);
    const contents = ns === null && !kinds.length ? [] : await deps.kube.contents(RETIRE_NAMESPACE, kinds);
    await confirmOmissions(deps.kube, pins, contents);
    const namespaced = namespacedObjects(contents).filter(({ live }) => !readback(live));
    const targets: { ref: KubeRef; live: LiveKubeObject }[] = [];
    for (const { ref: r, live } of namespaced) {
      if (live === null || excluded.has(`${deps.cluster}/${objectKey(r)}/${live.uid}`)) continue;
      const expected = identities.get(objectKey(r));
      if (replacement(r, live, identities)) return fail("RETIRE_INCOMPLETE", replacedSentence(r));
      if (namespaceDefaultAccount(r)) continue;
      if (expected === live.uid && owns(live, deps.install)) targets.push({ ref: r, live });
      else if (expected !== undefined || r.namespace === null || owns(live, deps.install))
        return fail("RETIRE_INCOMPLETE", "Kept Kubernetes resources without verified ownership or approval.");
    }
    const defend: typeof targets = [];
    if (pins.some((r) => defendAccessIndex(r) >= 0)) {
      for (const ref of CLUSTER_SCOPED_ORDER.filter((r) => defendAccessIndex(r) >= 0)) {
        const live = await deps.kube.get(ref);
        if (live === null) continue;
        if (
          identities.get(objectKey(ref)) !== live.uid ||
          !owns(live, deps.install) ||
          excluded.has(`${deps.cluster}/${objectKey(ref)}/${live.uid}`)
        )
          return fail("RETIRE_INCOMPLETE", "Defend access differs from the approved removal inventory.");
        defend.push({ ref, live });
      }
    }
    const roots = workloadUIDs(approved);
    const sets = new Set<string>();
    const hasCronJob = approved.some((identity) => identity.split("/")[1] === "CronJob");

    workloadPending(contents, roots, sets, hasCronJob, unverified);
    const workloads = targets.filter(({ ref: r }) => r.kind === "Deployment" || r.kind === "CronJob");
    const writer = "Warden workload inventory";
    const readWriters = (kind: "CronJob" | "Deployment") =>
      Promise.all(
        workloads
          .filter(({ ref }) => ref.kind === kind)
          .map(async ({ ref, live }) => {
            const name = `${ref.kind}/${ref.name}`;
            const check = () => {
              beforeWrite();
              if (now() >= deadline) throw new CleanupTimeout([name]);
            };
            try {
              return (await deps.kube.freeze(ref, live.uid, deps.install, check)) ? null : name;
            } catch (error) {
              if (error instanceof RemovalWindowEnded || error instanceof CleanupTimeout) throw error;
              throw new RetireReadError(name, error);
            }
          }),
      );
    try {
      await wait(async () => {
        const pending = [...(await readWriters("CronJob")), ...(await readWriters("Deployment"))].filter(
          (name) => name !== null,
        );
        const current = ns === null ? [] : await deps.kube.contents(RETIRE_NAMESPACE, kinds);
        await confirmOmissions(deps.kube, pins, current);
        for (const { ref, live } of namespacedObjects(current)) {
          if (
            (ref.kind === "Deployment" || ref.kind === "CronJob") &&
            (owns(live, deps.install) || identities.has(objectKey(ref))) &&
            !roots.has(live.uid)
          )
            pending.push(`${ref.kind}/${ref.name}`);
        }
        const descendants = workloadPending(current, roots, sets, hasCronJob, unverified);
        for (const object of current) {
          if (
            (object.plural === "pods" || object.plural === "jobs") &&
            !object.terminal &&
            (owns(object, deps.install) || object.writerServiceAccount || descendants.includes(object))
          )
            pending.push(`${object.plural}/${object.name}`);
        }
        return pending;
      });
    } catch (error) {
      if (error instanceof RemovalWindowEnded) throw error;
      const pending =
        error instanceof CleanupTimeout
          ? (error.pending[0] ?? writer)
          : error instanceof RetireReadError
            ? error.subject
            : writer;
      const subject = redactString(pending).slice(0, 140);
      return fail(
        "RETIRE_WRITER_UNVERIFIED",
        `Could not verify that ${subject} stopped, so check the workload and retirement permissions and run uninstall again.`,
      );
    }
    if (freezeOnly) return { ok: true, step, done };
    const remove = async ({ ref: r, live }: (typeof targets)[number]) => {
      const current = await deps.kube.get(r);
      if (current === null) return;
      if (current.uid !== live.uid) throw new ReplacedObject(replacedSentence(r));
      if (!owns(current, deps.install)) throw new Error("ownership changed");
      if (current.terminating) return;
      try {
        beforeWrite();
        if ((await deps.kube.delete(r, current.uid, current.version, beforeWrite)) === "deleted" && done.length < 60)
          done.push(r.namespace === null ? `${r.kind} ${r.name}` : `${r.kind} x1`);
      } catch (e) {
        const after = await deps.kube.get(r);
        if (after && after.uid !== live.uid) throw new ReplacedObject(replacedSentence(r));
        throw e;
      }
    };
    for (const target of workloads) await remove(target);
    let remaining = contents;
    const waitForNamespace = async (requested: ReadonlySet<string>) => {
      if (ns === null) return;
      await wait(async () => {
        remaining = await deps.kube.contents(RETIRE_NAMESPACE, kinds);
        const pending = new Set(
          workloadPending(remaining, roots, sets, hasCronJob, unverified).filter((o) => !o.terminal),
        );
        return remaining.filter((o) => pending.has(o) || requested.has(o.uid)).map(pendingObject);
      });
    };
    if (roots.size) await waitForNamespace(new Set());

    const requested = new Set<string>();
    for (const target of targets) {
      if (target.ref.namespace === null || roots.has(target.live.uid)) continue;
      await remove(target);
      requested.add(target.live.uid);
    }
    await waitForNamespace(requested);

    for (const target of defend) {
      if (target.ref.kind.startsWith("ValidatingAdmissionPolicy")) {
        for (const grant of DEFEND_ACCESS.filter((r) => r.kind.startsWith("ClusterRole"))) {
          if (await deps.kube.get(grant)) return fail("RETIRE_INCOMPLETE", "Defend access is still present.");
        }
      }
      await remove(target);
      await wait(async () => {
        const current = await deps.kube.get(target.ref);
        if (!current) return [];
        if (current.uid !== target.live.uid) throw new ReplacedObject(replacedSentence(target.ref));
        return [target.ref.kind];
      });
    }

    await confirmOmissions(deps.kube, pins, remaining);
    for (const { ref: r, live } of namespacedObjects(remaining)) {
      if (replacement(r, live, identities)) return fail("RETIRE_INCOMPLETE", replacedSentence(r));
    }
    beforeWrite();
    return {
      ok: true,
      step: "cluster",
      done,
      namespace: {
        ...namespaceInventory(remaining, deps.install, ns !== null),
        ...(kept.length ? { keptAfterSignature: kept.map(displayObject) } : {}),
        ...(unverified.size ? { unverifiedParents: [...unverified].sort() } : {}),
      },
    };
  } catch (e) {
    if (e instanceof RemovalWindowEnded) return fail("RETIRE_NOT_DECOMMISSIONED", "The signed removal window ended.");
    if (e instanceof CleanupTimeout)
      return fail("RETIRE_KUBE_TIMEOUT", cleanupTimeoutDetail(e.pending, [...unverified].sort()));
    if (e instanceof ReplacedObject) return fail("RETIRE_INCOMPLETE", e.message);
    return fail(
      "RETIRE_DELETE_FAILED",
      readFailure(e, "A Kubernetes request could not be verified. The removal stopped."),
    );
  }
}

// ---- the handlers ------------------------------------------------------------------------------------------------

type Admitted<R> = { ok: true; request: R; state: RetireState } | { ok: false; response: RetireResponse };

async function admitted<R extends RetireRequest>(
  request: R | null,
  state: (request: R) => Promise<RetireState | null>,
): Promise<Admitted<R>> {
  if (request === null) {
    const detail = "the request is not one the uninstall takes";
    return { ok: false, response: { ok: false, step: null, code: "RETIRE_REQUEST_INVALID", detail, done: [] } };
  }
  let s: RetireState | null;
  try {
    s = await state(request);
  } catch {
    s = null;
  }
  if (s === null) {
    const detail = "the ledger could not be folded";
    return {
      ok: false,
      response: { ok: false, step: request.step, code: "RETIRE_FOLD_DEGRADED", detail, done: [] },
    };
  }
  const d = decommissionInForce(s, request.decommission_ref);
  if (!d.ok) {
    return {
      ok: false,
      response: { ok: false, step: request.step, code: "RETIRE_NOT_DECOMMISSIONED", detail: d.detail, done: [] },
    };
  }
  return { ok: true, request, state: s };
}

export interface RetireDeps {
  readonly now?: () => number;
  readonly state: () => Promise<RetireState | null>;
  readonly stacks: RetireStacks;
  readonly verifyAttempt: (run: string, ref: string, id: string | undefined, confirmed: boolean) => Promise<void>;
  /** The stacks port bound to the request's approved stack IDs; absent, `stacks` (by name). */
  readonly bindStacks?: (
    targets: RemovalTargets | undefined,
    evidence: RemovalEvidence | undefined,
    check: () => void,
    decommission: string,
    objects: readonly string[] | undefined,
    cluster: string | undefined,
    inspect: (ids: readonly string[]) => Promise<readonly string[]>,
    step: RetireStep,
    commitments: RetireCommitments,
    approvalRun?: string,
    approval?: DecommissionView,
  ) => Promise<
    RetireStacks & { kube_kept?: readonly string[]; kube_objects: readonly string[]; kube_cluster: string | null }
  >;
  /**
   * Invokes wardensec-gate-retire-kube:live with one JSON payload and returns its JSON answer; null on an install with
   * no cluster (ECS), whose gate stack makes no retire-kube: the cluster step has nothing to remove and the stacks step
   * no namespace to wait for.
   */
  readonly invokeKube: ((payload: string) => Promise<string>) | null;
}

const DONE_ITEM = /^[A-Za-z]{1,64} [a-z0-9][-a-z0-9.]{0,252}$|^[A-Za-z]{1,64} x[0-9]{1,5}$/;
const KUBE_STEPS: readonly RetireStep[] = ["cluster", FREEZE_WRITERS, RETIRE_PROBE, VERIFY_CLUSTER, INSPECT_CLUSTER];

/** The kube half's answer as the head takes it: the step asked, its closed refusals, or nothing. */
function readKubeAnswer(text: string, step: RetireStep): RetireResponse | null {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch {
    return null;
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) return null;
  const o = v as Record<string, unknown>;
  const done = o.done;
  if (!Array.isArray(done) || done.length > 64 || !done.every((x) => typeof x === "string" && DONE_ITEM.test(x))) {
    return null;
  }
  const keys = Object.keys(o).sort().join();
  if (o.ok === true && o.step === step) {
    if (
      step === INSPECT_CLUSTER &&
      keys === "data,done,ok,step" &&
      !done.length &&
      Array.isArray(o.data) &&
      o.data.length <= 512 &&
      o.data.every((v) => v === "pin" || v === "keep")
    )
      return { ok: true, step, data: o.data, done };
    if (step === VERIFY_CLUSTER) {
      if (
        (keys !== "data,done,ok,step" &&
          !(keys === "data,done,namespace,ok,step" && isNamespaceInventory(o.namespace))) ||
        !Array.isArray(o.data) ||
        o.data.length > 512 ||
        !o.data.every(
          (status) => status === "gone" || status === "present" || status === "kept-grant" || status === "replaced",
        ) ||
        !(done.length === 0 || (done.length === 1 && done[0] === "Cleanup pending"))
      )
        return null;
      return {
        ok: true,
        step,
        done,
        data: o.data,
        ...(isNamespaceInventory(o.namespace) ? { namespace: o.namespace } : {}),
      };
    }
    if (keys === "done,ok,step") return { ok: true, step, done };
    if (keys === "done,namespace,ok,step" && isNamespaceInventory(o.namespace))
      return { ok: true, step, done, namespace: o.namespace };
  }
  if (
    o.ok === false &&
    keys === "code,detail,done,ok,step" &&
    o.step === step &&
    (RETIRE_CODES as readonly unknown[]).includes(o.code) &&
    typeof o.detail === "string" &&
    (/^[ -~]{0,256}$/.test(o.detail) ||
      (o.code === "RETIRE_KUBE_TIMEOUT" &&
        o.detail.length <= 32768 &&
        /^Kubernetes cleanup timed out after 3 minutes\. Still present: [a-zA-Z0-9., /-]+$/.test(o.detail)))
  ) {
    return { ok: false, step, code: o.code as RetireCode, detail: o.detail, done };
  }
  return null;
}

/** Stacks whose deletion takes the cluster's reach with it: while one stands, verify the Kubernetes cleanup first. */
const BEFORE_THE_CLUSTER: readonly string[] = Object.freeze([
  STACK_NAMES.edge,
  STACK_NAMES.address,
  STACK_NAMES.defend,
  STACK_NAMES.cluster,
]);

/** `retire`: the head of the retire path. The cluster step goes to the kube half, which re-checks for itself. */
export function createRetire(deps: RetireDeps): (event: unknown) => Promise<RetireResponse> {
  const invoke = deps.invokeKube;
  const kube = async (
    request: RetireRequest & Pick<RetireKubeRequest, "kube_kept">,
    s: RetireState,
    step: RetireStep,
  ): Promise<RetireResponse | null> => {
    // No cluster: nothing is in one, so the cluster step is done and the namespace probe finds none.
    if (invoke === null) return { ok: true, step, done: [] };
    const payload: RetireKubeRequest = {
      decommission_ref: request.decommission_ref,
      step,
      commitments: s.commitments,
      ...(step !== FREEZE_WRITERS || request.freeze_deadline === undefined
        ? {}
        : { freeze_deadline: request.freeze_deadline }),
      ...(request.kube_kept?.length ? { kube_kept: request.kube_kept } : {}),
      ...(request.kube_cluster === undefined ? {} : { kube_cluster: request.kube_cluster }),
      ...(request.kube_objects === undefined ? {} : { kube_objects: request.kube_objects }),
    };
    try {
      return readKubeAnswer(await invoke(JSON.stringify(payload)), step);
    } catch {
      return null;
    }
  };
  const outOfOrder = (step: RetireStep, detail: string): RetireResponse => ({
    ok: false,
    step,
    code: "RETIRE_OUT_OF_ORDER",
    detail,
    done: [],
  });
  // Not a fault a re-run clears: the stacks standing are not the ones the person approved for this install.
  const unbound = (step: RetireStep, sentence: string | null): RetireResponse => ({
    ok: false,
    step,
    code: "RETIRE_STEP_UNAVAILABLE",
    detail: sentence ?? "a stack is not the one approved for this install, so the uninstall left it as it is",
    done: [],
  });
  return async (event) => {
    const a = await admitted(
      parseRetireRequest(event, [...RETIRE_STEPS, FREEZE_WRITERS, VERIFY_CLUSTER, INSPECT_CLUSTER]),
      () => deps.state(),
    );
    if (!a.ok) return a.response;
    const { request, state } = a;
    const beforeWrite = () => checkRetireWindow(state, request.decommission_ref, deps.now);
    try {
      beforeWrite();
      const approvalRecord = state.decommissions.find((r) => r.body_sha256 === request.decommission_ref);
      if (!approvalRecord) return unbound(request.step, "The original removal approval could not be read.");
      const approvalRun = decommissionRunId(approvalRecord);
      const confirmAttempt = async (confirmed = true) => {
        await deps.verifyAttempt(approvalRun, request.decommission_ref, request.attempt, confirmed);
        beforeWrite();
      };
      if (request.attempt || request.step === "cluster" || request.step === "stacks" || request.step === FREEZE_WRITERS)
        await confirmAttempt(request.step === "cluster" || request.step === "stacks");
      const inspect = async (ids: readonly string[]) => {
        if (!ids.length) return [];
        const answer = await kube({ ...request, kube_objects: ids }, state, INSPECT_CLUSTER);
        if (!answer?.ok || !Array.isArray(answer.data) || answer.data.length !== ids.length)
          throw new RetireTargetError(
            "unread creation times",
            answer && !answer.ok ? answer.detail : "The approved Kubernetes objects could not be read.",
          );
        const states = answer.data;
        return ids.filter((_, index) => states[index] === "keep");
      };
      if (request.step === INSPECT_CLUSTER)
        return { ok: true, step: INSPECT_CLUSTER, done: [], data: await inspect(request.kube_objects ?? []) };
      if (request.step === VERIFY_CLUSTER) {
        if (!invoke || !deps.bindStacks || request.kube_objects !== undefined || request.kube_cluster !== undefined)
          return unbound(VERIFY_CLUSTER, "The cluster check requires an existing retirement manifest.");
        // Without a first cluster declaration the EKS port can only reopen a manifest. Refuse any attempted write as well.
        const readOnly = () => {
          throw new RetireTargetError("missing manifest", "The original retirement manifest could not be read.");
        };
        const stored = await deps.bindStacks(
          request.targets,
          request.evidence,
          readOnly,
          request.decommission_ref,
          undefined,
          undefined,
          inspect,
          VERIFY_CLUSTER,
          state.commitments,
          approvalRun,
          approvalRecord,
        );
        if (!stored.kube_cluster) return unbound(VERIFY_CLUSTER, "The original retirement manifest names no cluster.");
        const result = await kube(
          {
            step: VERIFY_CLUSTER,
            decommission_ref: request.decommission_ref,
            kube_cluster: stored.kube_cluster,
            kube_objects: stored.kube_objects,
            kube_kept: stored.kube_kept,
          },
          state,
          VERIFY_CLUSTER,
        );
        beforeWrite();
        if (result && !result.ok) return result;
        if (!result || !Array.isArray(result.data) || result.data.length !== stored.kube_objects.length)
          return outOfOrder(VERIFY_CLUSTER, "The approved Kubernetes cleanup could not be verified.");
        const states = result.data;
        return {
          ...result,
          data: [
            ...stored.kube_objects.map((id, i) => [id, states[i]]),
            ...(stored.kube_kept ?? []).map((id) => [id, "after-signature"]),
          ],
        };
      }
      const bound = await deps.bindStacks?.(
        request.targets,
        request.evidence,
        beforeWrite,
        request.decommission_ref,
        request.kube_objects,
        request.kube_cluster,
        inspect,
        request.step,
        state.commitments,
        approvalRun,
        approvalRecord,
      );
      const stacks = bound ?? deps.stacks;
      const pinned = bound
        ? {
            decommission_ref: request.decommission_ref,
            step: request.step,
            ...(request.freeze_deadline === undefined ? {} : { freeze_deadline: request.freeze_deadline }),
            kube_objects: bound.kube_objects,
            kube_kept: bound.kube_kept,
            ...(bound.kube_cluster ? { kube_cluster: bound.kube_cluster } : {}),
          }
        : request;
      if (request.step === FREEZE_WRITERS)
        return (
          (await kube(pinned, state, FREEZE_WRITERS)) ??
          outOfOrder(FREEZE_WRITERS, "The workload freeze could not be read. Run uninstall again.")
        );
      if (request.step === "store") {
        return {
          ok: false,
          step: "store",
          code: "RETIRE_STEP_UNAVAILABLE",
          detail: "The release bucket and repositories were kept. This request did not bind their physical identities.",
          done: [],
        };
      }
      if (request.step === "stacks") {
        // U02 before U04: namespaced cleanup must be verified while the cluster can still be reached. Once the stacks that take the
        // cluster's reach are gone, an earlier run passed this check.
        let standing = false;
        for (const name of BEFORE_THE_CLUSTER) standing ||= await stacks.exists(name);
        if (standing) {
          const probe = await kube(pinned, state, RETIRE_PROBE);
          if (probe && !probe.ok && probe.code === "RETIRE_INCOMPLETE") return { ...probe, step: "stacks" };
          if (probe === null || !probe.ok) {
            return outOfOrder("stacks", "the cluster step's outcome could not be read; run the cluster step first");
          }
          if (probe.done.length > 0)
            return outOfOrder("stacks", "approved Kubernetes cleanup is incomplete; run the cluster step first");
        }
        try {
          return await retireStacks(stacks, beforeWrite, confirmAttempt, request.targets);
        } finally {
          await stacks.finishPass?.();
        }
      }
      return (
        (await kube(pinned, state, "cluster")) ?? {
          ok: false,
          step: "cluster",
          code: "RETIRE_DELETE_FAILED",
          detail: "the uninstall's kube half gave no answer the head takes",
          done: [],
        }
      );
    } catch (e) {
      if (e instanceof RemovalWindowEnded)
        return {
          ok: false,
          step: request.step,
          code: "RETIRE_NOT_DECOMMISSIONED",
          detail: "The signed removal window ended.",
          done: [],
        };
      if (e instanceof RetryPersistenceUnavailable || e instanceof RetrySubmissionPending)
        return {
          ok: false,
          step: request.step,
          code: "RETIRE_INCOMPLETE",
          detail: e instanceof RetrySubmissionPending ? RETRY_PENDING : RETRY_UNREAD,
          done: [],
        };
      if (e instanceof AttemptRefusal)
        return {
          ok: false,
          step: request.step,
          code: e.code === "RETIRE_ATTEMPT_LIVE" ? "RETIRE_WRITER_UNVERIFIED" : e.code,
          detail: e.message,
          done: [],
        };
      if (e instanceof RetireObservationIncomplete)
        return { ok: false, step: request.step, code: "RETIRE_INCOMPLETE", detail: e.message, done: [] };
      if (e instanceof RemovalStackMismatch)
        return { ok: false, step: request.step, code: REMOVAL_STACK_MISMATCH, detail: e.message, done: [] };
      if (e instanceof RetireTargetError) return unbound(request.step, e.sentence);
      if (request.step === "stacks" && e instanceof WindowSettling)
        return { ok: false, step: request.step, code: "RETIRE_INCOMPLETE", detail: e.message, done: [] };
      return { ok: false, step: request.step, code: "RETIRE_DELETE_FAILED", detail: RETIRE_AWS_FAILURE, done: [] };
    }
  };
}

/** `retire-kube`: the cluster step (U02), after its own check of the decommission; and the head's namespace probe. */
export function createRetireKube(deps: RetireKubeDeps): (event: unknown) => Promise<RetireResponse> {
  return async (event) => {
    if (isObject(event) && event.op === RETIRE_CHART) {
      const fail = (code: RetireCode): RetireResponse => ({
        ok: false,
        step: RETIRE_CHART,
        code,
        detail: upgradeFirst,
        done: [],
      });
      const { release, commitments } = event;
      if (
        Object.keys(event).length !== 3 ||
        typeof release !== "string" ||
        !HEX64.test(release) ||
        !isObject(commitments) ||
        Object.keys(commitments).length !== 2 ||
        !hexOrNull(commitments.genesis) ||
        !hexOrNull(commitments.recovery) ||
        deps.chartRefs === undefined ||
        deps.clusterArn === undefined
      )
        return fail("RETIRE_REQUEST_INVALID");
      const state = await deps
        .state({ genesis: commitments.genesis, recovery: commitments.recovery })
        .catch(() => null);
      if (state?.running_release_sha256 !== release) return fail("RETIRE_FOLD_DEGRADED");
      try {
        const namespace = await deps.kube.get(namespaceRef);
        const contents = namespace === null ? [] : await deps.kube.contents(RETIRE_NAMESPACE);
        const scoped = await Promise.all(
          CLUSTER_SCOPED_ORDER.map(async (r) => ({ ref: r, live: await deps.kube.get(r) })),
        );
        const liveRows = [...namespacedObjects(contents), ...scoped];
        // A later administrator review can add Defend after the last chart apply. Only a measured render
        // authorizes retirement here. Otherwise eks-access-remove checks the administrator's separate UIDs.
        const installed = liveRows.flatMap(({ ref: r, live }) =>
          live && owns(live, deps.install) && defendAccessIndex(r) < 0 ? [r] : [],
        );
        const refs = await deps.chartRefs(installed).catch(() => null);
        if (refs === null) return fail("RETIRE_KUBE_RENDER_UNREAD");
        const live = new Map(liveRows.map((row) => [objectKey(row.ref), row.live]));
        const names = new Set(refs.map(objectKey));
        if (names.size !== refs.length) return fail("RETIRE_KUBE_RENDER_UNREAD");
        const objects = [];
        for (const r of refs) {
          if (!inRemovalSnapshot(r)) continue;
          const object = live.get(objectKey(r));
          if (!live.has(objectKey(r)) && (await deps.kube.get(r))) throw new Error("chart listing incomplete");
          if (object && !owns(object, deps.install)) throw new Error("chart object ownership unverified");
          objects.push({ ...r, uid: object?.uid ?? null });
        }
        return { ok: true, step: RETIRE_CHART, done: [], data: { cluster: deps.clusterArn, release, objects } };
      } catch {
        return fail("RETIRE_KUBE_METADATA_UNREAD");
      }
    }
    const a = await admitted(parseRetireKubeRequest(event, KUBE_STEPS), (r) => deps.state(r.commitments));
    if (!a.ok) return a.response;
    if (a.request.kube_cluster !== undefined && a.request.kube_cluster !== deps.cluster)
      return {
        ok: false,
        step: a.request.step,
        code: "RETIRE_REQUEST_INVALID",
        detail: "The approved cluster differs from this cluster.",
        done: [],
      };

    try {
      if (a.request.step === INSPECT_CLUSTER) {
        const ids = a.request.kube_objects ?? [];
        const recorded = a.state.decommissions.find((d) => d.body_sha256 === a.request.decommission_ref)?.recordedMs;
        if (recorded === undefined || !Number.isSafeInteger(recorded) || !approvedIdentities(ids, deps.cluster))
          throw new Error("unread decision time or identities");
        const states = [];
        for (const [i, r] of pinnedRefs(ids).entries()) {
          const current = await deps.kube.get(r);
          const id = ids[i];
          if (!id) throw new Error("missing object identity");
          if (current && !id.endsWith(`/${current.uid}`))
            return {
              ok: false,
              step: INSPECT_CLUSTER,
              code: "RETIRE_INCOMPLETE",
              detail: replacedSentence(r),
              done: [],
            };
          states.push(current && existedAt(current.creationTimestamp, recorded) ? "pin" : "keep");
        }
        return { ok: true, step: INSPECT_CLUSTER, data: states, done: [] };
      }
      if (a.request.step === RETIRE_PROBE || a.request.step === VERIFY_CLUSTER) {
        const ns = await deps.kube.get(namespaceRef);
        const pins = pinnedRefs(a.request.kube_objects ?? []);
        const remaining =
          ns === null && !pins.length
            ? []
            : await deps.kube.contents(
                RETIRE_NAMESPACE,
                pins.map((r) => r.kind),
              );
        await confirmOmissions(deps.kube, pins, remaining);
        const identities = approvedIdentities(a.request.kube_objects ?? [], deps.cluster);
        if (identities === null)
          return { ok: false, step: a.request.step, code: "RETIRE_REQUEST_INVALID", detail: "", done: [] };
        const scoped = await Promise.all(
          CLUSTER_SCOPED_ORDER.map(async (r) => ({ ref: r, live: await deps.kube.get(r) })),
        );
        if (
          a.request.step === VERIFY_CLUSTER &&
          [...identities.keys()].some(
            (key) => !key.includes(`/${RETIRE_NAMESPACE}/`) && !scoped.some(({ ref }) => objectKey(ref) === key),
          )
        )
          return {
            ok: false,
            step: VERIFY_CLUSTER,
            code: "RETIRE_REQUEST_INVALID",
            detail: "A pinned object is outside the cleanup inventory.",
            done: [],
          };
        const namespaced = namespacedObjects(remaining);
        const kept = new Set(
          namespaced.filter(({ live }) => readback(live) && owns(live, deps.install)).map(({ ref }) => objectKey(ref)),
        );
        const states = new Map([...identities.keys()].map((key) => [key, "gone"]));
        for (const { ref: r, live } of [...namespaced, ...scoped]) {
          const key = objectKey(r);
          if (live && replacement(r, live, identities)) {
            if (a.request.step === VERIFY_CLUSTER) {
              states.set(key, "replaced");
              continue;
            }
            return {
              ok: false,
              step: a.request.step,
              code: "RETIRE_INCOMPLETE",
              detail: replacedSentence(r),
              done: [],
            };
          }
          if (live && states.has(key))
            states.set(
              key,
              (r.namespace === null && defendAccessIndex(r) < 0) || kept.has(key) ? "kept-grant" : "present",
            );
        }
        const data = [...states.values()];
        const excluded = new Set(a.request.kube_kept ?? []);
        const pending = namespaced.some(
          ({ ref, live }) =>
            !excluded.has(`${deps.cluster}/${objectKey(ref)}/${live.uid}`) &&
            owns(live, deps.install) &&
            !readback(live) &&
            !namespaceDefaultAccount(ref),
        );
        checkRetireWindow(a.state, a.request.decommission_ref, deps.now);
        return {
          ok: true,
          step: a.request.step,
          ...(a.request.step === VERIFY_CLUSTER
            ? {
                data,
                ...(excluded.size
                  ? {
                      namespace: {
                        ...namespaceInventory(remaining, deps.install, ns !== null),
                        keptAfterSignature: [...excluded].map(displayObject),
                      },
                    }
                  : {}),
              }
            : {}),
          done:
            pending ||
            data.includes("present") ||
            data.includes("replaced") ||
            workloadPending(
              remaining,
              workloadUIDs(a.request.kube_objects ?? []),
              new Set(),
              a.request.kube_objects?.some((identity) => identity.split("/")[1] === "CronJob") ?? false,
            ).length
              ? ["Cleanup pending"]
              : [],
        };
      }
      return await retireCluster(
        deps,
        a.request.kube_objects ?? [],
        a.request.kube_kept ?? [],
        () => checkRetireWindow(a.state, a.request.decommission_ref, deps.now),
        a.request.step === FREEZE_WRITERS,
        a.request.freeze_deadline,
      );
    } catch (e) {
      if (e instanceof RemovalWindowEnded)
        return {
          ok: false,
          step: a.request.step,
          code: "RETIRE_NOT_DECOMMISSIONED",
          detail: "The signed removal window ended.",
          done: [],
        };
      const detail = readFailure(e, "The Kubernetes namespace could not be verified.");
      return { ok: false, step: a.request.step, code: "RETIRE_DELETE_FAILED", detail, done: [] };
    }
  };
}

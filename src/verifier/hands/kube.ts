import { createHash } from "node:crypto";
import { ACT12_MARK } from "../judge/plan.js";
import { readTarget } from "../parse.js";
import { Answer, type Clock, type Hand, type Obj } from "./common.js";
import { inverseOf, object, protectedTarget, quarantine, requireState, same, verifiedWrites } from "./containment.js";
import type { KubeApi } from "./kube-api.js";

const fieldManager = "wardensec-defend";
const policyVersion = "networking.k8s.io/v1";
const dedicatedKeys = ["dedicated", "node-group", "eks.amazonaws.com/nodegroup", "wardensec.ai/node-group"];
type Reader = Pick<KubeApi, "getObject">;

// A legacy label can be restored. A token already isolating this Pod belongs to a different action.
function restorableLabel(uid: string, value: unknown): boolean {
  return (
    value === null ||
    (typeof value === "string" && !(value.startsWith(`${uid}-`) && /^[0-9a-f]{12}$/.test(value.slice(uid.length + 1))))
  );
}

function location(target: Obj) {
  const t = readTarget(target);
  requireState(t.cloud === "k8s" && !protectedTarget(t), "ProtectedTarget");
  const ns = `namespaces/${t.namespace}`;
  const policyPath = `/apis/${policyVersion}/${ns}/networkpolicies`;
  const path =
    t.kind === "Node"
      ? `/api/v1/nodes/${t.name}`
      : t.kind === "Pod"
        ? `/api/v1/${ns}/pods/${t.name}`
        : `/apis/batch/v1/${ns}/cronjobs/${t.name}`;
  return { path, policyPath };
}

// A field left at true can belong to another controller. Missing or shared ownership cannot authorize an undo.
function ownsField(managed: unknown, field: string): boolean {
  if (!Array.isArray(managed)) return false;
  let ours = false;
  for (const entry of managed) {
    if (!object(entry) || !object(entry.fieldsV1) || entry.fieldsType !== "FieldsV1") return false;
    const spec = entry.fieldsV1["f:spec"];
    if (spec === undefined) continue;
    if (!object(spec)) return false;
    const value = spec[`f:${field}`];
    if (value === undefined) continue;
    if (!object(value) || entry.manager !== fieldManager || entry.operation !== "Update" || entry.subresource)
      return false;
    ours = true;
  }
  return ours;
}

async function resource(reader: Reader, t: Obj, nodeGroupHash: string | undefined) {
  const obj = await reader.getObject(location(t).path);
  if (!obj) return null;
  const { metadata: m, spec } = obj;
  requireState(
    object(m) &&
      object(spec) &&
      obj.kind === t.kind &&
      obj.apiVersion === (t.kind === "CronJob" ? "batch/v1" : "v1") &&
      m.name === t.name &&
      m.namespace === t.namespace &&
      typeof m.uid === "string" &&
      typeof m.resourceVersion === "string" &&
      m.resourceVersion.length &&
      !m.deletionTimestamp,
    "KubernetesObjectUnread",
  );
  const labels = m.labels ?? {};
  requireState(object(labels), "KubernetesObjectUnread");
  if (t.kind === "Node") {
    const reserved = (key: unknown, value: unknown) =>
      dedicatedKeys.includes(String(key)) &&
      (typeof value !== "string" ||
        /^wardensec/i.test(value) ||
        !nodeGroupHash ||
        createHash("sha256").update(value).digest("hex") === nodeGroupHash);
    requireState(
      !Object.entries(labels).some(([k, v]) => reserved(k, v)) &&
        (spec.taints === undefined ||
          (Array.isArray(spec.taints) && spec.taints.every((x) => object(x) && !reserved(x.key, x.value)))),
      "ProtectedTarget",
    );
  }
  const field = t.kind === "Node" ? "unschedulable" : "suspend";
  const value = t.kind === "Pod" ? labels[quarantine] : spec[field];
  requireState(
    value === undefined || typeof value === (t.kind === "Pod" ? "string" : "boolean"),
    "KubernetesObjectUnread",
  );
  return { uid: m.uid, resourceVersion: m.resourceVersion, field, value: value ?? null, managed: m.managedFields };
}

export async function kubeIdentity(reader: Reader, t: Obj, nodeGroupHash: string | undefined) {
  return (await resource(reader, t, nodeGroupHash))?.uid ?? null;
}

interface Ports extends Clock {
  target: Obj;
  nodeGroupHash: string | undefined;
  reader: Reader;
  writer: (call: Obj) => Pick<KubeApi, "write">;
}

export function kubeHand(p: Ports): Hand {
  const t = p.target;
  const { path, policyPath } = location(t);
  const [, , , region, account] = String(t.cluster_arn).split(":");
  const pin = async () => {
    const r = await resource(p.reader, t, p.nodeGroupHash);
    requireState(r, "TargetIdentityMissing");
    requireState(r.uid === t.uid, "TargetIdentityChanged");
    return r;
  };
  function plan(h: string, c: Obj) {
    const pod = t.kind === "Pod";
    const node = t.kind === "Node";
    const policy = pod && c.step === 0;
    const op = policy ? "ensure_quarantine_policy" : pod ? "label_pod" : node ? "cordon_node" : "suspend_cronjob";
    const inverse = pod ? "unlabel_pod" : node ? "restore_node" : "restore_cronjob";
    const undo = c.op === inverse;
    const marker = `${t.uid}-${ACT12_MARK}`;
    const name = `wardensec-quarantine-${marker}`;
    const params: Obj = policy
      ? { Namespace: String(t.namespace), Name: name }
      : pod
        ? { Key: quarantine, Value: marker }
        : node
          ? { Unschedulable: true }
          : { Suspend: true };
    requireState(
      (undo || c.op === op) &&
        c.step === (pod && !policy ? 1 : 0) &&
        c.resource_arn === t.cluster_arn &&
        c.account === account &&
        c.region === region &&
        same(c.params, undo ? {} : params) &&
        /^[a-f0-9]{64}$/.test(h),
    );
    const value = marker.replace(ACT12_MARK, h.slice(0, 12));
    const labels = { [quarantine]: value };
    const policyName = name.replace(ACT12_MARK, h.slice(0, 12));
    const policyObject = {
      apiVersion: policyVersion,
      kind: "NetworkPolicy",
      metadata: {
        name: policyName,
        namespace: String(t.namespace),
        labels,
        ownerReferences: [{ apiVersion: "v1", kind: "Pod", name: String(t.name), uid: String(t.uid) }],
      },
      spec: { podSelector: { matchLabels: labels }, policyTypes: ["Ingress", "Egress"] },
    };
    return { undo, inverse, policy, policyObject, policyUrl: `${policyPath}/${policyName}`, value: pod ? value : true };
  }
  async function readPolicy(q: ReturnType<typeof plan>) {
    const live = await p.reader.getObject(q.policyUrl);
    if (!live) return null;
    const m = live.metadata;
    const want = q.policyObject.metadata;
    requireState(
      live.apiVersion === policyVersion &&
        live.kind === "NetworkPolicy" &&
        object(m) &&
        m.name === want.name &&
        m.namespace === want.namespace &&
        same(m.labels, want.labels) &&
        same(m.ownerReferences, want.ownerReferences) &&
        (!m.deletionTimestamp || q.undo) &&
        (m.finalizers === undefined ||
          same(m.finalizers, []) ||
          same(m.finalizers, ["networking.k8s.aws/resources"])) &&
        typeof m.uid === "string" &&
        m.uid.length &&
        typeof m.resourceVersion === "string" &&
        m.resourceVersion.length &&
        same(live.spec, q.policyObject.spec),
      "QuarantinePolicyChanged",
    );
    return { uid: m.uid, resourceVersion: m.resourceVersion, terminating: !!m.deletionTimestamp };
  }
  async function state(h: string, c: Obj) {
    const q = plan(h, c);
    const prior = c.recorded_prior;
    requireState(
      object(prior) &&
        prior.Uid === t.uid &&
        prior.Value !== undefined &&
        (t.kind === "Pod"
          ? restorableLabel(String(t.uid), prior.Value)
          : prior.Value === null || typeof prior.Value === "boolean"),
      "PriorUnread",
    );
    const r = await pin();
    const policy = t.kind === "Pod" ? await readPolicy(q) : null;
    const current = q.policy ? policy !== null : r.value;
    const after = q.policy ? true : q.value;
    const before = q.policy ? false : prior.Value;
    requireState(current === before || current === after, "TargetChanged");
    const to = q.undo ? before : after;
    if (q.undo && t.kind !== "Pod" && current !== to) requireState(ownsField(r.managed, r.field), "TargetChanged");
    return {
      done: current === to,
      async send() {
        if (!q.undo && !q.policy && t.kind === "Pod" && !policy) throw new Answer("QuarantinePolicyMissing");
        if (t.kind !== "Pod" && !q.undo)
          requireState(Array.isArray(r.managed) && r.managed.length, "FieldOwnershipUnread");
        const writer = p.writer(c);
        if (q.policy) {
          requireState(r.value === prior.Value || (!q.undo && r.value === q.value), "QuarantineLabelConflict");
          if (q.undo) {
            requireState(policy);
            if (policy.terminating) return;
            await writer.write("DELETE", q.policyUrl, {
              apiVersion: "v1",
              kind: "DeleteOptions",
              preconditions: { uid: policy.uid, resourceVersion: policy.resourceVersion },
            });
          } else await writer.write("POST", policyPath, q.policyObject);
        } else {
          const metadata = { uid: r.uid, resourceVersion: r.resourceVersion };
          await writer.write(
            "PATCH",
            `${path}?fieldManager=${fieldManager}`,
            t.kind === "Pod"
              ? { metadata: { ...metadata, labels: { [quarantine]: to } } }
              : { metadata, spec: { [r.field]: to } },
          );
        }
      },
    };
  }
  return {
    ...verifiedWrites(p, "Kubernetes", state),
    async prior(h, draft) {
      const q = plan(h, { ...draft });
      requireState(!q.undo);
      const r = await pin();
      if (t.kind === "Pod") {
        requireState(restorableLabel(r.uid, r.value), "QuarantineLabelConflict");
        requireState(((await readPolicy(q)) !== null) === !q.policy, "QuarantinePolicyConflict");
      }
      return { Uid: r.uid, Value: r.value };
    },
    inverse(h, c) {
      const q = plan(h, c);
      requireState(!q.undo);
      return inverseOf(c, q.inverse);
    },
  };
}

export async function observeKube(reader: Reader, t: Obj, nodeGroupHash: string | undefined): Promise<Obj | null> {
  const r = await resource(reader, t, nodeGroupHash);
  if (!r || r.uid !== t.uid) return null;
  if (t.kind === "Pod") return restorableLabel(r.uid, r.value) ? { quarantine_label: r.value } : null;
  if (r.value !== true && (!Array.isArray(r.managed) || !r.managed.length)) return null;
  return { [r.field]: r.value };
}

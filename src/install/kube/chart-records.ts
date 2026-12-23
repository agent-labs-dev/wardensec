import { createHash } from "node:crypto";
import { canonicalJson, type Json } from "../../release/canon.js";
import type { KubeObject } from "./address.js";
import { CLUSTER_KEY, parseClusterRecord } from "./cluster-record.js";
import { KUBE_UID } from "./identity.js";
export type Hex64 = string;

export interface KubeObjectPlan {
  apiVersion: string;
  kind: string;
  namespace: string | null;
  name: string;
  order: number;
  /** adopt: an object this install created whose ownership record was never written; bound to its UID. */
  action: "create" | "modify" | "unchanged" | "adopt";
  live_uid?: string;
  /** Bind an egress edit to the live rule list, which Kubernetes diffs as one atomic array. */
  live_egress_sha256?: Hex64;
  creation_fields_sha256?: Hex64;
  changed_paths: string[];
  /** Must be empty to apply. */
  undeclared: { path: string; manager: string }[];
  rendered_sha256: Hex64;
  /** Null only when the object's namespace does not exist yet: the dry run then runs at apply, after the
   * Namespace and before this object is written, with the same NOT DECLARED gate.
   */
  dry_run_sha256: Hex64 | null;
}

export interface KubePlan {
  v: 2;
  cluster_arn: string;
  delivery: "setup" | "helm" | "gitops";
  release_sha256: Hex64;
  values_sha256: Hex64;
  keeper_values: { name: string; value_sha256: Hex64; record_ref: string | null }[];
  objects: KubeObjectPlan[];
  not_ours: { kind: string; name: string }[];
  left_in_place: number;
}

export const RENDERS_PREFIX = "gate/renders/";
export const KUBE_PLANS_PREFIX = "gate/plans/";

const HEX = /^[0-9a-f]{64}$/;
export const renderKey = (sha: Hex64): string => {
  if (!HEX.test(sha)) throw new Error("renderKey: not a render hash");
  return `${RENDERS_PREFIX}${sha}.json`;
};
export const kubePlanKey = (sha: Hex64): string => {
  if (!HEX.test(sha)) throw new Error("kubePlanKey: not a plan hash");
  return `${KUBE_PLANS_PREFIX}${sha}.json`;
};

export const APPLIED_PREFIX = "gate/applied/";
/** The bytes of `gate/applied/<sha>.json`: the head writes them once a union completed; the hands read them. */
export const unionRecordBytes = (sha: Hex64): Uint8Array =>
  new TextEncoder().encode(`{"kube_plan_sha256":"${sha}","phase":"union"}`);
export const appliedKey = (kube_plan_sha256: Hex64): string => `${APPLIED_PREFIX}${kube_plan_sha256}.json`;

/** What the head writes to `gate/renders/<render_sha256>.json` (3.14 step 3). */
export interface GateRender {
  v: 1;
  cluster_arn: string;
  namespace: string;
  delivery: KubePlan["delivery"];
  release_sha256: Hex64;
  previous_release_sha256?: Hex64;
  values_sha256: Hex64;
  keeper_values: KubePlan["keeper_values"];
  objects: KubeObject[];
}

/** What the head writes to `gate/plans/<kube_plan_sha256>.json`. */
export interface GateKubePlanRecord {
  v: 1;
  render_sha256: Hex64;
  plan: KubePlan;
}

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const exactly = (o: Record<string, unknown>, keys: readonly string[]) =>
  Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));

const MAX_OBJECTS = 512;
const isHex = (v: unknown): v is string => typeof v === "string" && HEX.test(v);
const isStr = (v: unknown, max = 1024): v is string => typeof v === "string" && v.length > 0 && v.length <= max;
const isDelivery = (v: unknown): v is KubePlan["delivery"] => v === "setup" || v === "helm" || v === "gitops";
const isKeeperValues = (v: unknown): v is KubePlan["keeper_values"] =>
  Array.isArray(v) &&
  v.length <= 256 &&
  v.every(
    (k) =>
      isRecord(k) &&
      exactly(k, ["name", "value_sha256", "record_ref"]) &&
      isStr(k.name, 128) &&
      isHex(k.value_sha256) &&
      (k.record_ref === null || isStr(k.record_ref, 256)),
  );

function parseJson(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    return undefined;
  }
}

export function parseRender(bytes: Uint8Array): GateRender | null {
  const v = parseJson(bytes);
  if (
    !isRecord(v) ||
    !exactly(v, [
      "v",
      "cluster_arn",
      "namespace",
      "delivery",
      "release_sha256",
      "values_sha256",
      "keeper_values",
      "objects",
      ...(Object.hasOwn(v, "previous_release_sha256") ? ["previous_release_sha256"] : []),
    ]) ||
    v.v !== 1 ||
    !isStr(v.cluster_arn, 256) ||
    !isStr(v.namespace, 63) ||
    !isDelivery(v.delivery) ||
    !isHex(v.release_sha256) ||
    (v.previous_release_sha256 !== undefined && !isHex(v.previous_release_sha256)) ||
    !isHex(v.values_sha256) ||
    !isKeeperValues(v.keeper_values) ||
    !Array.isArray(v.objects) ||
    v.objects.length < 1 ||
    v.objects.length > MAX_OBJECTS ||
    !v.objects.every(isRecord)
  ) {
    return null;
  }
  return v as unknown as GateRender;
}

const OBJECT_PLAN_KEYS = [
  "apiVersion",
  "kind",
  "namespace",
  "name",
  "order",
  "action",
  "changed_paths",
  "undeclared",
  "rendered_sha256",
  "dry_run_sha256",
] as const;

function isObjectPlan(o: unknown): boolean {
  return (
    isRecord(o) &&
    exactly(o, [
      ...OBJECT_PLAN_KEYS,
      ...(Object.hasOwn(o, "live_uid") ? ["live_uid"] : []),
      ...(Object.hasOwn(o, "live_egress_sha256") ? ["live_egress_sha256"] : []),
      ...(Object.hasOwn(o, "creation_fields_sha256") ? ["creation_fields_sha256"] : []),
    ]) &&
    (o.live_egress_sha256 === undefined ||
      (o.kind === "NetworkPolicy" && o.action === "modify" && isHex(o.live_egress_sha256))) &&
    (o.creation_fields_sha256 === undefined ||
      ((o.action === "create" || o.action === "adopt") && isHex(o.creation_fields_sha256))) &&
    (o.action !== "adopt" || (o.live_uid !== undefined && o.creation_fields_sha256 !== undefined)) &&
    (o.live_uid === undefined || (typeof o.live_uid === "string" && KUBE_UID.test(o.live_uid))) &&
    isStr(o.apiVersion, 128) &&
    isStr(o.kind, 64) &&
    (o.namespace === null || isStr(o.namespace, 63)) &&
    isStr(o.name, 253) &&
    Number.isInteger(o.order) &&
    (o.action === "create" || o.action === "modify" || o.action === "unchanged" || o.action === "adopt") &&
    Array.isArray(o.changed_paths) &&
    o.changed_paths.every((p) => typeof p === "string") &&
    Array.isArray(o.undeclared) &&
    o.undeclared.every((u) => isRecord(u) && typeof u.path === "string" && typeof u.manager === "string") &&
    isHex(o.rendered_sha256) &&
    (o.dry_run_sha256 === null || isHex(o.dry_run_sha256))
  );
}

export function parseKubePlanRecord(bytes: Uint8Array): GateKubePlanRecord | null {
  const v = parseJson(bytes);
  if (!isRecord(v) || !exactly(v, ["v", "render_sha256", "plan"]) || v.v !== 1 || !isHex(v.render_sha256)) return null;
  const p = v.plan;
  if (
    !isRecord(p) ||
    !exactly(p, [
      "v",
      "cluster_arn",
      "delivery",
      "release_sha256",
      "values_sha256",
      "keeper_values",
      "objects",
      "not_ours",
      "left_in_place",
    ]) ||
    p.v !== 2 ||
    !isStr(p.cluster_arn, 256) ||
    !isDelivery(p.delivery) ||
    !isHex(p.release_sha256) ||
    !isHex(p.values_sha256) ||
    !isKeeperValues(p.keeper_values) ||
    !Array.isArray(p.objects) ||
    p.objects.length > MAX_OBJECTS ||
    !p.objects.every(isObjectPlan) ||
    !Array.isArray(p.not_ours) ||
    !p.not_ours.every((n) => isRecord(n) && typeof n.kind === "string" && typeof n.name === "string") ||
    !Number.isInteger(p.left_in_place)
  ) {
    return null;
  }
  return v as unknown as GateKubePlanRecord;
}

export function kubePlanSha256(plan: KubePlan): Hex64 {
  return createHash("sha256")
    .update(canonicalJson(JSON.parse(JSON.stringify(plan)) as Json), "utf8")
    .digest("hex");
}

/** Only a completed union whose plan and render match the cluster record can be a baseline. */
export async function readAppliedChart(
  read: (key: string, maxBytes: number) => Promise<Uint8Array>,
  clusterArn: string,
): Promise<GateRender> {
  const cluster = parseClusterRecord(await read(CLUSTER_KEY, 64 * 1024));
  const hash = cluster?.controllers?.kube_plan_sha256;
  if (
    !hash ||
    cluster?.cluster_arn !== clusterArn ||
    !Buffer.from(await read(appliedKey(hash), 1024)).equals(unionRecordBytes(hash))
  )
    throw new Error("no completed chart apply");
  const record = parseKubePlanRecord(await read(kubePlanKey(hash), 4 * 1024 * 1024));
  if (!record || kubePlanSha256(record.plan) !== hash || record.plan.cluster_arn !== clusterArn)
    throw new Error("applied chart plan unread");
  const bytes = await read(renderKey(record.render_sha256), 8 * 1024 * 1024);
  const render = parseRender(bytes);
  if (
    createHash("sha256").update(bytes).digest("hex") !== record.render_sha256 ||
    !render ||
    render.cluster_arn !== clusterArn ||
    render.release_sha256 !== record.plan.release_sha256 ||
    render.delivery !== record.plan.delivery ||
    render.namespace !== "wardensec" ||
    render.values_sha256 !== record.plan.values_sha256
  )
    throw new Error("applied chart render unread");
  return render;
}

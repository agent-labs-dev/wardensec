import { createHash } from "node:crypto";
import type { Transport } from "../../awslite/http.js";
import { AwsError } from "../../awslite/http.js";
import { lambdaCredentialSource, lambdaRegion } from "../../awslite/lambda.js";
import { s3Client } from "../../awslite/s3.js";
import { configSha16 } from "../../chart/sha16.js";
import { endpointOf, type KubeEndpoint, kubeTransport } from "../../install/kube/address.js";
import { declaresPolicyVariables } from "../../install/kube/admission-generations.js";
import {
  type GateKubePlanRecord,
  type GateRender,
  kubePlanKey,
  parseKubePlanRecord,
  parseRender,
  renderKey,
} from "../../install/kube/chart-records.js";
import { KubeClient, KubeClientError, type KubeObject, type KubeRef, refOf } from "../../install/kube/client.js";
import { CLUSTER_KEY, type GateClusterRecord, parseClusterRecord } from "../../install/kube/cluster-record.js";
import {
  type ApplyChange,
  type ControllerMeasurement,
  type MeasuredRef,
  measureControllers,
} from "../../install/kube/controllers.js";
import { deploymentReason } from "../../install/kube/status-words.js";
import { clusterOfArn, tokenSource } from "../../install/kube/token.js";
import { builtInRootBytes } from "../../release/builtin-root.js";
import { canonicalJson, type Json } from "../../release/canon.js";
import { installImageRepositoryUri, usesInstallImage } from "../../release/image-source.js";
import type { ReleaseText } from "../../release/text.js";
import { type GateResponse, refused } from "../api.js";
import { cacheRepositoryOf, isCachedRef } from "../pullthrough.js";
import { verifyStocked } from "../release-load.js";
import {
  appliedKey,
  type HandsApplyAnswer,
  HandsApplyRequest,
  IMAGES_POLICY,
  imagesBySa,
  type KubeApplyCode,
  type KubeApplyPhase,
  type KubeApplyRefusal,
  kubeApply,
  readKubeBirths,
  unionRecordBytes,
} from "./apply.js";
import { type KubeBirth, ownCreatedObjects } from "./ownership.js";
import { logOwnership, ownershipObjectName } from "./ownership-notice.js";
import {
  type Hex64,
  KubeCreatePreviewError,
  type KubeDryRunInput,
  type KubeObjectPlan,
  type KubePlan,
  kubeDryRun,
  kubePlanSha256,
} from "./plan.js";
import {
  deploymentPullFailure,
  ROLLOUT_COMPONENTS,
  ROLLOUT_SCHEDULES,
  type RolloutProof,
  rolloutCensus,
  scannerWorkerPodUids,
  scheduleDifference,
  scheduledAtRelease,
  scheduleHolding,
  strayScanWorkload,
} from "./rollout.js";

// The hands. They take no object from a request. Their request is one of four closed shapes:
//
//   {op: "dryrun", render_sha256} | {op: "apply", kube_plan_sha256, phase} | {op: "read", what: KubeReadKey}
//   | {op: "settle", kube_plan_sha256}
//
// and everything else comes from objects under the release bucket's `gate/` prefix, which only Wardensec-Gate may
// write (bucket policy GatePrefixByGate, write-once):
//
// - `gate/renders/<render_sha256>.json`: the rendered set the head wrote (3.14 step 3), named by the SHA-256 of its
//   exact bytes. The hands hash what they read and refuse a render that does not hash to its name.
// - `gate/plans/<kube_plan_sha256>.json`: `{v, render_sha256, plan}`, the KubePlan the head wrote and the render it
//   was planned from. The plan must recompute to its name (RFC 8785, SHA-256).
// - `gate/cluster.json`: the cluster's endpoint and CA as the head read them with eks:DescribeCluster (the hands' role
//   has no EKS read). The CA becomes the only trusted root of the hands' TLS, and the record must name the hands' own
//   cluster.
//
// Before any request reaches the cluster, a dryrun or an apply re-derives: the render names the hands' own cluster and the chart
// namespace; the release it names re-verifies from the stocked bytes against the root built into this code
// (verifyStocked: root chain and release signatures, read-only); the render's invariants hold against that release:
// every workload runs one image, an index digest equal to the release's `image index` line, the images policy's
// literal holds only that reference and every workload's ServiceAccount, and the guard's copy of the literal is the
// same. A dry run then re-runs every admission controller; an apply re-runs it again (kubeApply) and recomputes the
// plan hash. Any difference is GATE_KUBE_PLAN_FOREIGN and nothing is written. A narrow re-derives exactly as a union
// does (the plan, its render, the release and the invariants), so it never applies a render the union did not.
//
// `settle`, after an apply, reads the plan's own SecretStore, ExternalSecrets and TargetGroupBindings until their
// controllers have answered or the wait is spent (install/kube/controllers.ts), and writes nothing.
//
// `read` serves the sweep's fixed GETs: the admission objects, and the pod template of every Deployment and CronJob in
// the namespace; and, for adoption, `service.kubernetes` (the API server's ClusterIP and its EndpointSlice's addresses,
// which the chart's egress pins take) and `console` (the console Deployment's rollout status, which console health is
// judged on). Each answer is a fixed projection of the fields named. It writes nothing. Server text never becomes a
// label or a format (Principle 10): refusal details are the hands' own words with the render's kinds and names; the
// client's codes are its own.

export const HANDS_NAMESPACE = "wardensec";
export {
  type GateKubePlanRecord,
  type GateRender,
  KUBE_PLANS_PREFIX,
  kubePlanKey,
  parseKubePlanRecord,
  parseRender,
  RENDERS_PREFIX,
  renderKey,
} from "../../install/kube/chart-records.js";

const HEX = /^[0-9a-f]{64}$/;
const MAX_RENDER_BYTES = 8 * 1024 * 1024;
const MAX_PLAN_BYTES = 4 * 1024 * 1024;
const MAX_CLUSTER_BYTES = 64 * 1024;

const MAX_READ_OBJECTS = 64;

export { CLUSTER_KEY, type GateClusterRecord, parseClusterRecord };

// ---- the request union -------------------------------------------------------------------------------------------

/** The fixed reads, a closed set: the sweep's and adoption's. */
export const KUBE_READ_KEYS = Object.freeze([
  "admission",
  "rollout.access",
  "workloads",
  "service.kubernetes",
  "lane.priority",
  "console",
  "egress",
  "lane",
] as const);
export type KubeReadKey = (typeof KUBE_READ_KEYS)[number];

export type HandsRequest =
  | { op: "dryrun"; render_sha256: Hex64 }
  | HandsApplyRequest
  | { op: "read"; what: KubeReadKey; release_sha256?: Hex64 }
  | { op: "settle"; kube_plan_sha256: Hex64 }
  | { op: "ownership"; kube_plan_sha256: Hex64 }
  | { op: "rollout"; release_sha256: Hex64 }
  | { op: "rollout.prepare"; render_sha256: Hex64 };

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const exactly = (o: Record<string, unknown>, keys: readonly string[]) =>
  Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));

/** The hands' request, strictly: hashes, a phase or a closed read key, and nothing else. Null for anything else. */
export function parseHandsRequest(v: unknown): HandsRequest | null {
  if (!isRecord(v)) return null;
  if (v.op === "dryrun") {
    return exactly(v, ["op", "render_sha256"]) && typeof v.render_sha256 === "string" && HEX.test(v.render_sha256)
      ? { op: "dryrun", render_sha256: v.render_sha256 }
      : null;
  }
  if (v.op === "apply") {
    const a = HandsApplyRequest.safeParse(v);
    return a.success ? a.data : null;
  }
  if (v.op === "settle" || v.op === "ownership") {
    return exactly(v, ["op", "kube_plan_sha256"]) &&
      typeof v.kube_plan_sha256 === "string" &&
      HEX.test(v.kube_plan_sha256)
      ? { op: v.op, kube_plan_sha256: v.kube_plan_sha256 }
      : null;
  }
  if (
    v.op === "rollout" &&
    exactly(v, ["op", "release_sha256"]) &&
    typeof v.release_sha256 === "string" &&
    HEX.test(v.release_sha256)
  ) {
    return { op: v.op, release_sha256: v.release_sha256 };
  }
  if (
    v.op === "rollout.prepare" &&
    exactly(v, ["op", "render_sha256"]) &&
    typeof v.render_sha256 === "string" &&
    HEX.test(v.render_sha256)
  ) {
    return { op: v.op, render_sha256: v.render_sha256 };
  }
  if (v.op === "read") {
    if (exactly(v, ["op", "what"]) && (KUBE_READ_KEYS as readonly unknown[]).includes(v.what)) {
      return { op: "read", what: v.what as KubeReadKey };
    }
    return exactly(v, ["op", "what", "release_sha256"]) &&
      (v.what === "console" || v.what === "egress" || v.what === "lane") &&
      typeof v.release_sha256 === "string" &&
      HEX.test(v.release_sha256)
      ? { op: "read", what: v.what, release_sha256: v.release_sha256 }
      : null;
  }
  return null;
}

// ---- the gate-written objects ------------------------------------------------------------------------------------

const sha256 = (b: Uint8Array | string) => createHash("sha256").update(b).digest("hex");
// ---- the render's invariants -------------------------------------------------------------------------------------

/** References are image index digests only (src/install/values.ts ImageRef). */
const IMAGE_REF = /^[a-z0-9.-]+(:[0-9]+)?\/[a-z0-9._/-]+@sha256:[0-9a-f]{64}$/;
const GUARD_POLICY = "wardensec-guard";

function podSpecOf(obj: KubeObject, kind: string): Record<string, unknown> | null {
  const spec = obj.spec;
  if (!isRecord(spec)) return null;
  if (kind === "Deployment") return isRecord(spec.template) && isRecord(spec.template.spec) ? spec.template.spec : null;
  if (kind === "CronJob") {
    const jt = spec.jobTemplate;
    const t = isRecord(jt) && isRecord(jt.spec) ? jt.spec.template : null;
    return isRecord(t) && isRecord(t.spec) ? t.spec : null;
  }
  return null;
}

const CONTAINER_LISTS = ["containers", "initContainers", "ephemeralContainers"] as const;

/**
 * The manifest invariants the hands hold a render to before it reaches the cluster (3.14 step 2, re-run by the hands
 * in step 6): the hands' own cluster and namespace, one image index digest equal to the release's `image index` line
 * for every workload container, and the images policy's literal (and the guard's copy of it) holding exactly that
 * reference for every workload's ServiceAccount. Each issue is the hands' own words with the render's kinds and
 * names, which refOf has checked against the closed kind table and the DNS name rules.
 */
export function renderIssues(
  render: GateRender,
  imageIndex: string,
  clusterArn: string,
  imageRepository: string,
): string[] {
  const issues: string[] = [];
  if (render.cluster_arn !== clusterArn) issues.push("the render names another cluster than the executor'");
  if (render.namespace !== HANDS_NAMESPACE) issues.push("the render names another namespace than the chart's");
  if (render.objects.some(declaresPolicyVariables)) issues.push("a policy declares unsupported admission variables");
  const refs: KubeRef[] = [];
  for (const obj of render.objects) {
    try {
      refs.push(refOf(obj));
    } catch (e) {
      issues.push(
        `an object of the render is outside the chart's table (${e instanceof KubeClientError ? e.code : "bad"})`,
      );
      return issues;
    }
  }
  for (const ref of refs) {
    if (ref.namespace !== null && ref.namespace !== HANDS_NAMESPACE) {
      issues.push(`${ref.kind} ${ref.name} is outside the chart's namespace`);
    }
  }
  if (!refs.some((r) => r.kind === "Namespace" && r.name === HANDS_NAMESPACE)) {
    issues.push("the render holds no Namespace of its own");
  }
  const policy = (name: string) =>
    render.objects.filter((_, i) => refs[i]?.kind === "ValidatingAdmissionPolicy" && refs[i]?.name === name);
  const images = policy(IMAGES_POLICY);
  const bySa = images.length === 1 ? imagesBySa(images[0] as KubeObject) : null;
  if (bySa === null) {
    issues.push("the render holds no single images policy with lists");
    return issues;
  }
  for (const [sa, list] of Object.entries(bySa)) {
    if (list.length !== 1 || !(list[0] as string).endsWith(`@${imageIndex}`)) {
      issues.push(`the images policy's list for ${sa} is not the release's image index alone`);
    } else if (!isCachedRef(list[0] as string, imageRepository)) {
      issues.push(`the images policy's list for ${sa} names a different repository from the release's image source`);
    }
  }
  const guard = policy(GUARD_POLICY);
  const guardBySa = guard.length === 1 ? imagesBySa(guard[0] as KubeObject) : null;
  if (guardBySa === null || canonicalJson(guardBySa as Json) !== canonicalJson(bySa as Json)) {
    issues.push("the guard's image lists are not the images policy's");
  }
  const seen = new Set<string>();
  for (const [i, obj] of render.objects.entries()) {
    const ref = refs[i] as KubeRef;
    if (ref.kind !== "Deployment" && ref.kind !== "CronJob") continue;
    const pod = podSpecOf(obj, ref.kind);
    if (pod === null) {
      issues.push(`${ref.kind} ${ref.name} has no pod template`);
      continue;
    }
    const sa = typeof pod.serviceAccountName === "string" ? pod.serviceAccountName : null;
    const allowed = sa !== null && Object.hasOwn(bySa, sa) ? (bySa[sa] as string[]) : [];
    for (const listName of CONTAINER_LISTS) {
      const list = pod[listName];
      if (list === undefined) continue;
      if (!Array.isArray(list)) {
        issues.push(`${ref.kind} ${ref.name}: ${listName} is not a list`);
        continue;
      }
      for (const c of list) {
        const image = isRecord(c) && typeof c.image === "string" ? c.image : "";
        if (!IMAGE_REF.test(image) || !image.endsWith(`@${imageIndex}`)) {
          issues.push(`${ref.kind} ${ref.name} runs an image that is not the release's image index`);
        } else if (!isCachedRef(image, imageRepository)) {
          issues.push(
            `${ref.kind} ${ref.name} runs an image from a different repository from the release's image source`,
          );
        } else if (!allowed.includes(image)) {
          issues.push(`${ref.kind} ${ref.name} runs an image its ServiceAccount's list does not hold`);
        }
        if (IMAGE_REF.test(image)) seen.add(image);
      }
    }
  }
  if (seen.size > 1) issues.push("the render's workloads run more than one image");
  return issues;
}

// ---- answers ------------------------------------------------------------------------------------------------------

type Refusal = { code: KubeApplyCode; detail: string };

export type HandsDryRunAnswer =
  | { ok: true; op: "dryrun"; render_sha256: Hex64; kube_plan_sha256: Hex64; plan: KubePlan }
  | {
      ok: false;
      op: "dryrun";
      render_sha256: Hex64;
      kube_plan_sha256: Hex64 | null;
      plan: KubePlan | null;
      refusals: Refusal[];
      fenced: string[];
    };

/** The sweep's view of one live object: projections of the fields drift is judged on, nothing else. */
export type HandsReadObject =
  | { kind: string; name: string; present: false }
  | { kind: string; name: string; present: true; spec: unknown };

export type HandsReadAnswer =
  | { ok: true; op: "read"; what: KubeReadKey; objects: HandsReadObject[] }
  | { ok: false; op: "read"; what: KubeReadKey; refusals: Refusal[]; fenced: string[] };

export type HandsSettleAnswer =
  | { ok: true; op: "settle"; kube_plan_sha256: Hex64; controllers: ControllerMeasurement }
  | { ok: false; op: "settle"; kube_plan_sha256: Hex64; refusals: Refusal[]; fenced: string[] };

export type HandsAnswer =
  | HandsDryRunAnswer
  | HandsApplyAnswer
  | HandsReadAnswer
  | HandsSettleAnswer
  | ({ op: "ownership"; kube_plan_sha256: Hex64 } & ({ ok: true } | { ok: false; refusal: Refusal }))
  | RolloutAnswer
  | GateResponse;

// ---- the hands ----------------------------------------------------------------------------------------------------

/** The client calls the hands make: reads, dry runs and the gate's own apply. No delete exists on this path. */
export type HandsKube = Pick<
  KubeClient,
  "get" | "list" | "dryRunApply" | "apply" | "create" | "handoff" | "apiServerSlice"
> &
  Partial<Pick<KubeClient, "rolloutObjects">>;

export interface HandsDeps {
  /** The hands' own cluster (their CLUSTER_ARN). */
  readonly clusterArn: string;
  /** The original cache used by releases before installer import. */
  readonly imageRepository: string;
  readonly installId?: string;
  /** The release bucket, read only: `gate/`, `stock/` and `sha256/`. Null for an absent key; throws when unreadable. */
  readonly store: { get(key: string): Promise<Uint8Array | null> };
  /** `root-1.txt` as built into this code; null verifies nothing and so refuses everything. */
  readonly builtInRoot: Uint8Array | null;
  /** Only the suites accept a test root. */
  readonly allowTestRoots?: boolean;
  /** The client for the endpoint and CA read from `gate/cluster.json`. */
  readonly kube: (endpoint: KubeEndpoint) => HandsKube;
  /** The settle wait's clock; the wall clock and a timer when absent. */
  readonly clock?: { now(): number; sleep(ms: number): Promise<void> };
}

class Foreign extends Error {
  constructor(readonly refusal: Refusal) {
    super(refusal.detail);
  }
}
const foreign = (detail: string): never => {
  throw new Foreign({ code: "GATE_KUBE_PLAN_FOREIGN", detail });
};

async function readCapped(deps: HandsDeps, key: string, max: number): Promise<Uint8Array | null> {
  const bytes = await deps.store.get(key);
  if (bytes !== null && bytes.length > max)
    foreign(`the object at ${key.slice(0, key.lastIndexOf("/") + 1)} is too large`);
  return bytes;
}

async function rolloutTarget(deps: HandsDeps, release: Hex64) {
  if (deps.builtInRoot === null) return foreign("the executor holds no built-in root to verify the release with");
  const r = await verifyStocked(deps.store, release, deps.builtInRoot, deps.allowTestRoots === true);
  if (!r.ok) return foreign(`the release does not verify (${r.code})`);
  if (!usesInstallImage(r.release.text)) return { text: r.release.text, repository: deps.imageRepository };
  if (deps.installId === undefined) return foreign("the executor holds no InstallId for the release's image source");
  const { account, region } = clusterOfArn(deps.clusterArn);
  return { text: r.release.text, repository: installImageRepositoryUri(account, region, deps.installId) };
}

async function loadRender(deps: HandsDeps, render_sha256: Hex64) {
  const bytes = await readCapped(deps, renderKey(render_sha256), MAX_RENDER_BYTES);
  if (bytes === null) return foreign("the install service wrote no render by that hash");
  if (sha256(bytes) !== render_sha256) return foreign("the render does not hash to the name it was given");
  const render = parseRender(bytes);
  if (render === null) return foreign("the render is not one the install service writes");
  const target = await rolloutTarget(deps, render.release_sha256);
  const issues = renderIssues(render, target.text.image.index, deps.clusterArn, target.repository);
  if (issues.length > 0) return foreign(`the render breaks the manifest invariants: ${issues.slice(0, 4).join("; ")}`);
  const previous =
    render.previous_release_sha256 === undefined ? null : await rolloutTarget(deps, render.previous_release_sha256);
  return {
    render,
    target,
    predecessorRef: previous === null ? undefined : `${previous.repository}@${previous.text.image.index}`,
  };
}

async function connect(deps: HandsDeps): Promise<HandsKube> {
  const bytes = await readCapped(deps, CLUSTER_KEY, MAX_CLUSTER_BYTES);
  if (bytes === null) return foreign("the install service wrote no cluster endpoint");
  const rec = parseClusterRecord(bytes);
  if (rec === null) return foreign("the cluster endpoint record is not one the install service writes");
  if (rec.cluster_arn !== deps.clusterArn) return foreign("the cluster endpoint record names another cluster");
  let endpoint: KubeEndpoint;
  try {
    // EKS describes its endpoint host in upper-case hex; DNS and the certificate's name match without case.
    endpoint = endpointOf(rec.endpoint.toLowerCase(), rec.certificate_authority);
  } catch {
    return foreign("the cluster endpoint record holds no https endpoint and PEM CA");
  }
  return deps.kube(endpoint);
}

const dryInput = (render: GateRender, client: HandsKube): KubeDryRunInput => ({
  client,
  rendered: render.objects,
  ...(render.previous_release_sha256 ? { previousRelease: render.previous_release_sha256 } : {}),
  namespace: render.namespace,
  cluster_arn: render.cluster_arn,
  delivery: render.delivery,
  release_sha256: render.release_sha256,
  values_sha256: render.values_sha256,
  keeper_values: render.keeper_values,
});

/** Why a step stopped, in the hands' own words: a re-derivation difference, or the client's own code. */
function refusalOf(e: unknown): Refusal {
  if (e instanceof Foreign || e instanceof KubeCreatePreviewError) return e.refusal;
  if (e instanceof KubeClientError) return { code: "GATE_KUBE_REFUSED", detail: `the cluster: ${e.code}` };
  return {
    code: "GATE_KUBE_REFUSED",
    detail: "the executor could not read the install service's objects or reach the cluster",
  };
}

const sortedKeeper = (k: KubePlan["keeper_values"]) =>
  canonicalJson([...k].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)) as unknown as Json);

async function dryrun(deps: HandsDeps, render_sha256: Hex64): Promise<HandsDryRunAnswer> {
  try {
    const { render, predecessorRef } = await loadRender(deps, render_sha256);
    const r = await kubeDryRun({
      ...dryInput(render, await connect(deps)),
      ownershipLog: logOwnership,
      ...(predecessorRef ? { predecessorRef } : {}),
    });
    if (r.ok) return { ok: true, op: "dryrun", render_sha256, kube_plan_sha256: r.kube_plan_sha256, plan: r.plan };
    return {
      ok: false,
      op: "dryrun",
      render_sha256,
      kube_plan_sha256: r.kube_plan_sha256,
      plan: r.plan,
      refusals: r.refusals.slice(0, 64),
      fenced: r.fenced.slice(0, 64),
    };
  } catch (e) {
    const refusal = refusalOf(e);
    return {
      ok: false,
      op: "dryrun",
      render_sha256,
      kube_plan_sha256: null,
      plan: null,
      refusals: [refusal],
      fenced: [],
    };
  }
}

/** The plan the head wrote under its hash, held to that hash. */
async function loadPlan(deps: HandsDeps, kube_plan_sha256: Hex64): Promise<GateKubePlanRecord> {
  const bytes = await readCapped(deps, kubePlanKey(kube_plan_sha256), MAX_PLAN_BYTES);
  if (bytes === null) return foreign("the install service wrote no plan by that hash");
  const rec = parseKubePlanRecord(bytes);
  if (rec === null) return foreign("the plan is not one the install service writes");
  if (kubePlanSha256(rec.plan) !== kube_plan_sha256) return foreign("the plan does not hash to the name it was given");
  return rec;
}

async function apply(deps: HandsDeps, kube_plan_sha256: Hex64, phase: KubeApplyPhase): Promise<HandsApplyAnswer> {
  try {
    const rec = await loadPlan(deps, kube_plan_sha256);
    const { render, target, predecessorRef } = await loadRender(deps, rec.render_sha256);
    const p = rec.plan;
    if (
      p.cluster_arn !== render.cluster_arn ||
      p.release_sha256 !== render.release_sha256 ||
      p.values_sha256 !== render.values_sha256 ||
      p.delivery !== render.delivery ||
      sortedKeeper(p.keeper_values) !== sortedKeeper(render.keeper_values)
    ) {
      return foreign("the plan names another cluster, delivery or approver values than its render");
    }
    // A narrow follows only a union the head recorded as completed, read here too, so a same-account invoker cannot
    // send the hands a narrow the head never would.
    if (phase === "narrow") {
      const rec = await readCapped(deps, appliedKey(kube_plan_sha256), 1024);
      if (rec === null || !Buffer.from(rec).equals(Buffer.from(unionRecordBytes(kube_plan_sha256)))) {
        return foreign("no union of this plan completed: a narrow follows its own union only");
      }
    }
    const client = await connect(deps);
    const scannerWorkloads = client.rolloutObjects?.bind(client, HANDS_NAMESPACE);
    const r = await kubeApply({
      ...dryInput(render, client),
      client,
      plan: p,
      kube_plan_sha256,
      phase,
      ownershipLog: logOwnership,
      ...(scannerWorkloads === undefined ? {} : { scannerWorkloads }),
      ...(predecessorRef === undefined ? {} : { predecessorRef }),
      beforeNarrow: async () => {
        try {
          return narrowHold(await readRolloutObjects(client, target.repository, target.text.image));
        } catch {
          return {
            code: "GATE_KUBE_ROLLOUT_PENDING",
            detail:
              "could not check the live Deployments, pods, ReplicaSets and scan schedules; the images policy stays in place",
          };
        }
      },
      sleep: (deps.clock ?? wallClock).sleep,
    });
    const applied = r.applied.slice(0, 256);
    return r.ok
      ? { ...r, applied }
      : { ...r, refusals: r.refusals.slice(0, 64), fenced: r.fenced.slice(0, 64), applied };
  } catch (e) {
    return {
      ok: false,
      phase,
      kube_plan_sha256,
      applied: [],
      progress: { acknowledged: 0 },
      refusals: [refusalOf(e)],
      fenced: [],
    };
  }
}

const ADMISSION_API = "admissionregistration.k8s.io/v1";
/** Both admission objects: each policy with its binding. */
export const READ_ADMISSION: readonly KubeRef[] = Object.freeze([
  { apiVersion: "v1", kind: "Namespace", namespace: null, name: HANDS_NAMESPACE },
  ...[IMAGES_POLICY, GUARD_POLICY].flatMap((name) => [
    Object.freeze({ apiVersion: ADMISSION_API, kind: "ValidatingAdmissionPolicy" as const, namespace: null, name }),
    Object.freeze({
      apiVersion: ADMISSION_API,
      kind: "ValidatingAdmissionPolicyBinding" as const,
      namespace: null,
      name,
    }),
  ]),
] as KubeRef[]);

const pick = (o: unknown, keys: readonly string[]): Record<string, unknown> => {
  const out: Record<string, unknown> = {};
  if (!isRecord(o)) return out;
  for (const k of keys) if (Object.hasOwn(o, k)) out[k] = o[k];
  return out;
};
const CONTAINER_FIELDS = ["name", "image", "command", "args", "volumeMounts"] as const;

/** A workload's pod template as drift judges it: ServiceAccount, every container's image, command, args, mounts. */
export function workloadView(obj: KubeObject, kind: "Deployment" | "CronJob"): unknown {
  const pod = podSpecOf(obj, kind) ?? {};
  const view: Record<string, unknown> = { serviceAccountName: pod.serviceAccountName ?? null };
  for (const listName of CONTAINER_LISTS) {
    const list = pod[listName];
    view[listName] = Array.isArray(list) ? list.map((c) => pick(c, CONTAINER_FIELDS)) : [];
  }
  view.volumes = Array.isArray(pod.volumes) ? pod.volumes : [];
  return view;
}

/** The API server's Service in `default` (a chart kind in another namespace; the hands' ClusterRole names it). */
const API_SERVICE: KubeRef = Object.freeze({
  apiVersion: "v1",
  kind: "Service",
  namespace: "default",
  name: "kubernetes",
});
export const EGRESS_DEPLOYMENT: KubeRef = Object.freeze({
  apiVersion: "apps/v1",
  kind: "Deployment",
  namespace: HANDS_NAMESPACE,
  name: "wardensec-egress",
});
export const CONSOLE_DEPLOYMENT: KubeRef = Object.freeze({
  apiVersion: "apps/v1",
  kind: "Deployment",
  namespace: HANDS_NAMESPACE,
  name: "wardensec-console",
});
const LANE_DEPLOYMENT: KubeRef = Object.freeze({ ...CONSOLE_DEPLOYMENT, name: "wardensec-lane" });
const ROLLOUT_DEPLOYMENTS = {
  console: CONSOLE_DEPLOYMENT,
  egress: EGRESS_DEPLOYMENT,
  lane: LANE_DEPLOYMENT,
  preview: { ...CONSOLE_DEPLOYMENT, name: "wardensec-preview" },
};
/**
 * The rollout proof, with each real difference from the release the reads found, and, for each item still converging,
 * the first thing not ready yet.
 */
export interface RolloutReading {
  readonly proof: RolloutProof;
  readonly differences: readonly string[];
  readonly holding?: readonly string[];
}

async function measureRollout(
  client: HandsKube,
  repository: string,
  image: ReleaseText["image"],
): Promise<RolloutProof> {
  return (await readRolloutObjects(client, repository, image)).proof;
}

async function readRolloutObjects(
  client: HandsKube,
  repository: string,
  image: ReleaseText["image"],
): Promise<RolloutReading> {
  if (client.rolloutObjects === undefined) throw new Error("the executor cannot read rollout objects");
  const reads = () => Promise.all(ROLLOUT_COMPONENTS.map((what) => client.get(ROLLOUT_DEPLOYMENTS[what])));
  const schedule = () =>
    Promise.all(
      ROLLOUT_SCHEDULES.map((name) =>
        client.get({ apiVersion: "batch/v1", kind: "CronJob", namespace: HANDS_NAMESPACE, name }),
      ),
    );
  const schedulesBefore = await schedule();
  const before = await reads();
  const { pods, replicaSets, jobs } = await client.rolloutObjects(HANDS_NAMESPACE);
  const schedulesAfter = await schedule();
  const after = await reads();
  const version = (o: KubeObject | null) => (isRecord(o?.metadata) ? o.metadata.resourceVersion : null);
  const differences: string[] = [];
  const holding: string[] = [];
  let mismatch: RolloutProof["mismatch"];
  let egressConfigSha16: string | undefined;
  const deployments = Object.fromEntries(
    ROLLOUT_COMPONENTS.map((what, index) => {
      const first = before[index] ?? null;
      const live = after[index] ?? null;
      // The union wrote it: gone in either read is a difference, never a roll still under way.
      if (first === null || live === null) {
        if (first !== live) {
          holding.push(`${ROLLOUT_DEPLOYMENTS[what].name}: its Deployment changed while it was read`);
          return [what, "pending"];
        }
        differences.push(`${ROLLOUT_DEPLOYMENTS[what].name}: the Deployment is not in the namespace`);
        return [what, "pending"];
      }
      // An object that moved between the two reads is still being written: read again, judge nothing.
      if (typeof version(first) !== "string" || version(first) !== version(live)) {
        holding.push(`${ROLLOUT_DEPLOYMENTS[what].name}: its Deployment changed while it was read`);
        return [what, "pending"];
      }
      const census = rolloutCensus(what, live, replicaSets, pods, repository, image);
      if (what === "egress") egressConfigSha16 = census.egressConfigSha16;
      mismatch ??= census.mismatch;
      if (census.difference !== null) differences.push(census.difference);
      if (census.holding !== null) holding.push(census.holding);
      return [what, census.state];
    }),
  ) as Pick<RolloutProof, (typeof ROLLOUT_COMPONENTS)[number]>;
  const schedulesStill = schedulesBefore.every(
    (o, i) => typeof version(o) === "string" && version(o) === version(schedulesAfter[i] ?? null),
  );
  const scheduleDiffers = scheduleDifference(ROLLOUT_SCHEDULES, schedulesAfter, repository, image);
  if (scheduleDiffers !== null) differences.push(scheduleDiffers);
  const stray = strayScanWorkload(schedulesAfter, after, replicaSets, jobs, pods, repository, image);
  if (stray !== null) differences.push(stray);
  const workerPods = scannerWorkerPodUids(after, replicaSets, pods);
  const scheduled =
    stray === null && schedulesStill && scheduledAtRelease(schedulesAfter, jobs, pods, repository, image, workerPods);
  if (!scheduled) {
    holding.push(
      schedulesStill
        ? (scheduleHolding(schedulesAfter, jobs, pods, repository, image, workerPods) ??
            "scheduled workloads: the scan CronJobs and their Jobs are not all at this release yet")
        : "scheduled workloads: a scan CronJob changed while it was read",
    );
  }
  if (!mismatch && differences.length && schedulesStill)
    mismatch = { read: "pod census differences", expected: "0", observed: String(differences.length) };
  const proof = {
    ...deployments,
    scheduled,
    ...(mismatch ? { mismatch } : {}),
    ...(egressConfigSha16 ? { egressConfigSha16 } : {}),
  };
  return { proof, differences, holding };
}

/**
 * What holds the narrow while the live pods are not proved at the release, or null when they are: a real
 * difference is GATE_KUBE_DRIFT at once, in its own words; a Deployment whose roll stopped progressing is
 * GATE_KUBE_ROLLOUT_STALLED; a rollout still converging (pods starting or ready a moment after the Deployment's own
 * status, old pods stopping, a Job draining) is GATE_KUBE_ROLLOUT_PENDING, naming the first thing not ready yet for each,
 * which setup asks again until its wait is spent. The proof itself is unchanged: only a settled one narrows.
 */
export function narrowHold(reading: RolloutReading): KubeApplyRefusal | null {
  const { proof, differences } = reading;
  const both = "both images remain admitted";
  if (differences.length > 0) {
    return {
      code: "GATE_KUBE_DRIFT",
      ...(proof.mismatch ? { evidence: proof.mismatch } : {}),
      detail: `the live pods differ from the release: ${differences.slice(0, 3).join("; ")}; ${both}`.slice(0, 1024),
    };
  }
  const stalled = ROLLOUT_COMPONENTS.find((what) => proof[what] === "failed");
  if (stalled !== undefined) {
    const why = reading.holding?.find((detail) => detail.startsWith(`wardensec-${stalled}: `));
    return {
      code: "GATE_KUBE_ROLLOUT_STALLED",
      detail: `the ${stalled} rollout stalled: ${why ?? "its Deployment reports Progressing=False"}; ${both}. Read the cause: kubectl -n wardensec describe deployment wardensec-${stalled}, and kubectl -n wardensec get events --sort-by=.lastTimestamp`,
    };
  }
  const waiting = [
    ...ROLLOUT_COMPONENTS.filter((what) => proof[what] !== "settled"),
    ...(proof.scheduled ? [] : ["scheduled workloads"]),
  ];
  if (waiting.length === 0) return null;
  const still = (reading.holding ?? []).slice(0, 4);
  const named = still.length === 0 ? "not every pod is ready on this release's image yet" : still.join("; ");
  // The words that matter most come first and the cap keeps the end: what is still admitted.
  const head = `the live pod rollout is not finished for ${waiting.join(", ")}: `;
  const tail = `; ${both}`;
  const room = 1024 - head.length - tail.length;
  return {
    code: "GATE_KUBE_ROLLOUT_PENDING",
    detail: `${head}${named.length > room ? `${named.slice(0, room - 3)}...` : named}${tail}`,
  };
}

type RolloutAnswer =
  | { ok: true; op: "rollout"; release_sha256: Hex64; proof: RolloutProof }
  | { ok: true; op: "rollout.prepare"; render_sha256: Hex64 }
  | GateResponse;

const GATE_ROLE: KubeRef = {
  apiVersion: "rbac.authorization.k8s.io/v1",
  kind: "Role",
  namespace: HANDS_NAMESPACE,
  name: "gate",
};
export const ROLLOUT_READ_RULES = [
  { apiGroups: [""], resources: ["pods"], verbs: ["list"] },
  { apiGroups: ["apps"], resources: ["replicasets"], verbs: ["list"] },
  { apiGroups: ["batch"], resources: ["jobs"], verbs: ["list"] },
] as const;

export function rolloutRole(obj: KubeObject): KubeObject {
  if (
    obj.kind !== "Role" ||
    !isRecord(obj.metadata) ||
    obj.metadata.name !== GATE_ROLE.name ||
    obj.metadata.namespace !== HANDS_NAMESPACE ||
    !Array.isArray(obj.rules)
  )
    return obj;
  const has = new Set(obj.rules.map((rule) => canonicalJson(rule as Json)));
  return {
    ...obj,
    rules: [...obj.rules, ...ROLLOUT_READ_RULES.filter((rule) => !has.has(canonicalJson(rule as unknown as Json)))],
  };
}

/** Stage the read grants before any workload or image admission change. */
async function prepareRollout(deps: HandsDeps, render_sha256: Hex64): Promise<RolloutAnswer> {
  try {
    const { render } = await loadRender(deps, render_sha256);
    if (render.delivery !== "setup" && render.delivery !== "gitops") throw new Error("unknown rollout delivery");
    const client = await connect(deps);
    const live = await client.get(GATE_ROLE);
    // The cluster administrator's manifest made this Role with the rollout reads; the install service cannot write it.
    if (
      live === null ||
      !Array.isArray(live.rules) ||
      (rolloutRole(live).rules as unknown[]).length !== live.rules.length
    )
      throw new Error("the install service's Role does not hold the rollout reads");
    if (client.rolloutObjects === undefined) throw new Error("the rollout read grants could not be checked");
    await client.rolloutObjects(HANDS_NAMESPACE);
    return { ok: true, op: "rollout.prepare", render_sha256 };
  } catch {
    return refused(null, "GATE_KUBE_REFUSED", "could not stage the namespaced rollout read grants");
  }
}

async function readRollout(deps: HandsDeps, release_sha256: Hex64): Promise<RolloutAnswer> {
  try {
    const { text, repository } = await rolloutTarget(deps, release_sha256);
    const client = await connect(deps);
    const proof = await measureRollout(client, repository, text.image);
    const pin = proof.egressConfigSha16;
    if (pin) {
      const map = await client
        .get({
          apiVersion: "v1",
          kind: "ConfigMap",
          namespace: HANDS_NAMESPACE,
          name: `wardensec-egress-config-${pin}`,
        })
        .catch(() => null);
      if (
        map?.immutable !== true ||
        !isRecord(map.data) ||
        typeof map.data["egress.json"] !== "string" ||
        Object.keys(map.data).length !== 1 ||
        configSha16({ "egress.json": map.data["egress.json"] }) !== pin
      ) {
        // The image census still stands. A missing pin holds proxy changes and cannot attest their rollout.
        const { egressConfigSha16: _pin, ...images } = proof;
        return { ok: true, op: "rollout", release_sha256, proof: images };
      }
    }
    return { ok: true, op: "rollout", release_sha256, proof };
  } catch (e) {
    const r = refusalOf(e);
    return refused(null, r.code, r.detail);
  }
}

const specOf = (o: KubeObject): Record<string, unknown> => (isRecord(o.spec) ? o.spec : {});
const num = (v: unknown): number | null => (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 ? v : null);
const str = (v: unknown, re: RegExp): string | null => (typeof v === "string" && re.test(v) ? v : null);

/** The slice as the egress pins read it (values-sources.ts endpointSliceAddresses): its labels, type and addresses. */
export function sliceView(o: KubeObject): unknown {
  const meta = isRecord(o.metadata) ? o.metadata : {};
  const labels = isRecord(meta.labels) ? meta.labels : {};
  const endpoints = Array.isArray(o.endpoints) ? o.endpoints.slice(0, MAX_READ_OBJECTS) : [];
  return {
    metadata: {
      namespace: meta.namespace ?? null,
      labels: { "kubernetes.io/service-name": labels["kubernetes.io/service-name"] ?? null },
    },
    addressType: o.addressType ?? null,
    endpoints: endpoints.map((e) => ({
      addresses: isRecord(e) && Array.isArray(e.addresses) ? e.addresses.slice(0, MAX_READ_OBJECTS) : [],
    })),
  };
}

/** A Deployment's rollout as health reads it: generations, replica counts, and its two conditions' status words. */
export function rolloutView(o: KubeObject) {
  const meta = isRecord(o.metadata) ? o.metadata : {};
  const status = isRecord(o.status) ? o.status : {};
  const conditions = Array.isArray(status.conditions) ? status.conditions : [];
  const condition = (type: string) => {
    const c = conditions.find((x) => isRecord(x) && x.type === type) as Record<string, unknown> | undefined;
    return c === undefined
      ? null
      : { status: str(c.status, /^(True|False|Unknown)$/), reason: deploymentReason(c.reason) };
  };
  return {
    generation: num(meta.generation),
    observedGeneration: num(status.observedGeneration),
    replicas: num(specOf(o).replicas),
    updatedReplicas: num(status.updatedReplicas) ?? 0,
    availableReplicas: num(status.availableReplicas) ?? 0,
    unavailableReplicas: num(status.unavailableReplicas) ?? 0,
    available: condition("Available"),
    progressing: condition("Progressing"),
  };
}

async function read(deps: HandsDeps, what: KubeReadKey, release?: Hex64): Promise<HandsReadAnswer> {
  if (what === "lane.priority")
    return {
      ok: true,
      op: "read",
      what,
      objects: [{ kind: "SchedulingPolicy", name: "wardensec-lane", present: true, spec: { priority: "ordinary" } }],
    };
  try {
    const client = await connect(deps);
    const objects: HandsReadObject[] = [];
    if (what === "rollout.access") {
      if (client.rolloutObjects === undefined) throw new Error("the executor cannot read rollout objects");
      await client.rolloutObjects(HANDS_NAMESPACE);
    } else if (what === "admission") {
      for (const ref of READ_ADMISSION) {
        const live = await client.get(ref);
        objects.push(
          live === null
            ? { kind: ref.kind, name: ref.name, present: false }
            : {
                kind: ref.kind,
                name: ref.name,
                present: true,
                spec:
                  ref.kind === "Namespace"
                    ? pick(isRecord(live.metadata) ? live.metadata.annotations : null, [
                        "wardensec.ai/current-generation",
                        "wardensec.ai/leaving-generation",
                        "wardensec.ai/scanner-generation",
                      ])
                    : (live.spec ?? null),
              },
        );
      }
    } else if (what === "service.kubernetes") {
      const service = await client.get(API_SERVICE);
      objects.push(
        service === null
          ? { kind: "Service", name: "kubernetes", present: false }
          : {
              kind: "Service",
              name: "kubernetes",
              present: true,
              spec: { clusterIP: specOf(service).clusterIP ?? null },
            },
      );
      const slice = await client.apiServerSlice();
      objects.push(
        slice === null
          ? { kind: "EndpointSlice", name: "kubernetes", present: false }
          : { kind: "EndpointSlice", name: "kubernetes", present: true, spec: sliceView(slice) },
      );
    } else if (what === "console" || what === "egress" || what === "lane") {
      const ref = ROLLOUT_DEPLOYMENTS[what];
      const live = await client.get(ref);
      if (live === null) {
        objects.push({ kind: "Deployment", name: ref.name, present: false });
      } else {
        const view = rolloutView(live);
        const unsettled =
          view.progressing?.status === "False" ||
          view.observedGeneration !== view.generation ||
          view.availableReplicas !== view.replicas ||
          view.updatedReplicas !== view.replicas;
        let pullReason: "ErrImagePull" | "ImagePullBackOff" | undefined;
        if (release !== undefined && unsettled && client.rolloutObjects !== undefined) {
          try {
            const target = await rolloutTarget(deps, release);
            const { replicaSets, pods } = await client.rolloutObjects(HANDS_NAMESPACE);
            pullReason = deploymentPullFailure(
              live,
              replicaSets,
              pods,
              `${target.repository}@${target.text.image.index}`,
            )?.reason;
          } catch {
            // The Deployment status still decides whether setup stops or waits.
          }
        }
        objects.push({
          kind: "Deployment",
          name: ref.name,
          present: true,
          spec: { ...view, ...(pullReason === undefined ? {} : { pull_reason: pullReason }) },
        });
      }
    } else {
      for (const kind of ["Deployment", "CronJob"] as const) {
        const apiVersion = kind === "Deployment" ? "apps/v1" : "batch/v1";
        for (const { name } of await client.list(kind, HANDS_NAMESPACE)) {
          if (objects.length >= MAX_READ_OBJECTS) {
            throw new Foreign({
              code: "GATE_KUBE_DRIFT",
              detail: "the namespace holds more workloads than the chart's",
            });
          }
          const live = await client.get({ apiVersion, kind, namespace: HANDS_NAMESPACE, name });
          objects.push(
            live === null
              ? { kind, name, present: false }
              : { kind, name, present: true, spec: workloadView(live, kind) },
          );
        }
      }
    }
    return { ok: true, op: "read", what, objects };
  } catch (e) {
    return { ok: false, op: "read", what, refusals: [refusalOf(e)], fenced: [] };
  }
}

const wallClock = {
  now: () => Date.now(),
  sleep: (ms: number) => new Promise<void>((r) => setTimeout(r, ms)),
};

/**
 * What the union did to an object, from its plan. A custom resource's generation moves on a change to anything but
 * its metadata and status; a change the plan does not list by path is taken as metadata alone, which measures nothing.
 */
export function applyChangeOf(o: Pick<KubeObjectPlan, "action" | "changed_paths">): ApplyChange {
  if (o.action === "create") return "created";
  if (o.action === "unchanged" || o.action === "adopt") return "none";
  return o.changed_paths.some((p) => !/^metadata(\.|\[|$)/.test(p)) ? "generation" : "metadata";
}

async function settle(deps: HandsDeps, kube_plan_sha256: Hex64): Promise<HandsSettleAnswer> {
  try {
    const { plan } = await loadPlan(deps, kube_plan_sha256);
    const refs: MeasuredRef[] = plan.objects
      .filter((o) => o.namespace === HANDS_NAMESPACE)
      .map((o) => ({
        apiVersion: o.apiVersion,
        kind: o.kind as KubeRef["kind"],
        namespace: o.namespace,
        name: o.name,
        change: applyChangeOf(o),
      }));
    const client = await connect(deps);
    const clock = deps.clock ?? wallClock;
    const controllers = await measureControllers({ get: (ref) => client.get(ref), ...clock }, refs);
    return { ok: true, op: "settle", kube_plan_sha256, controllers };
  } catch (e) {
    return { ok: false, op: "settle", kube_plan_sha256, refusals: [refusalOf(e)], fenced: [] };
  }
}

async function ownership(deps: HandsDeps, sha: Hex64): Promise<HandsAnswer> {
  const base = { op: "ownership" as const, kube_plan_sha256: sha };
  const stop = (detail: string, pending = false): HandsAnswer => ({
    ...base,
    ok: false,
    refusal: { code: pending ? "GATE_KUBE_ROLLOUT_PENDING" : "GATE_KUBE_REFUSED", detail },
  });
  let object: KubeBirth | null = null;
  try {
    const journal = await readKubeBirths(deps.store, sha);
    if (!journal?.births) {
      logOwnership({ object: null, attempt: 0, outcome: "handoff_journal_unread" });
      return stop("No recorded Kubernetes creations belong to this plan.");
    }
    object = journal.births[0] ?? null;
    const rec = await loadPlan(deps, sha);
    const { render } = await loadRender(deps, rec.render_sha256);
    let pending = false;
    const failure = await ownCreatedObjects(await connect(deps), rec.plan, render.objects, journal.births, (entry) => {
      logOwnership(entry);
      pending =
        entry.outcome === "handoff_read_unavailable" ||
        entry.outcome === "handoff_write_unconfirmed" ||
        entry.outcome === "handoff_conflicts_exhausted";
    });
    return failure === null ? { ...base, ok: true } : stop(failure, pending);
  } catch {
    logOwnership({ object, attempt: 0, outcome: "handoff_journal_unread" });
    return stop(
      object === null
        ? "Kubernetes ownership handoff could not be verified. Run warden setup go again."
        : `${ownershipObjectName(object)} ownership handoff could not be verified. Run warden setup go again.`,
      true,
    );
  }
}

/** The hands' handler: an untrusted event in, a strict answer out. Nothing in the event but hashes is used. */
export function createHands(deps: HandsDeps): (event: unknown) => Promise<HandsAnswer> {
  return (event) => {
    const req = parseHandsRequest(event);
    if (req === null) {
      return Promise.resolve(refused(null, "GATE_REQUEST_INVALID", "the request is not one the executor take"));
    }
    if (req.op === "dryrun") return dryrun(deps, req.render_sha256);
    if (req.op === "apply") return apply(deps, req.kube_plan_sha256, req.phase);
    if (req.op === "ownership") return ownership(deps, req.kube_plan_sha256);
    if (req.op === "settle") return settle(deps, req.kube_plan_sha256);
    if (req.op === "rollout") return readRollout(deps, req.release_sha256);
    if (req.op === "rollout.prepare") return prepareRollout(deps, req.render_sha256);
    return read(deps, req.what, req.release_sha256);
  };
}

// ---- the production wiring ---------------------------------------------------------------------------------------

/** The only variables the hands read: a subset of the gate's closed list. */
export const HANDS_ENV = ["RELEASE_BUCKET", "CLUSTER_ARN", "INSTALL_ID"] as const;
const BUCKET = /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/;

export class HandsConfigError extends Error {}

/** Test seams for the production wiring: the transports alone. Everything else is what the Lambda runs. */
export interface HandsWiringOptions {
  readonly s3Transport?: Transport;
  readonly kubeTransport?: (endpoint: KubeEndpoint) => Transport;
  readonly builtInRoot?: Uint8Array | null;
  readonly allowTestRoots?: boolean;
  readonly now?: () => Date;
  readonly sleep?: (ms: number) => Promise<void>;
}

/**
 * The hands as the Lambda runs them: the release bucket through awslite with the role's credentials, the cluster's
 * endpoint and CA from `gate/cluster.json`, an EKS token minted from the same credentials for the hands' own cluster
 * (no AWS call: a presigned GetCallerIdentity), and the gate's Kubernetes client over a transport whose only root is
 * that CA.
 */
export function handsFromEnv(env: Readonly<Record<string, string | undefined>>, o: HandsWiringOptions = {}): HandsDeps {
  const bucket = env.RELEASE_BUCKET ?? "";
  if (!BUCKET.test(bucket)) throw new HandsConfigError("RELEASE_BUCKET is not well formed");
  const clusterArn = env.CLUSTER_ARN ?? "";
  const cluster = clusterOfArn(clusterArn);
  const imageRepository = cacheRepositoryOf(clusterArn);
  if (imageRepository === null) throw new HandsConfigError("CLUSTER_ARN is not well formed");
  const installId = env.INSTALL_ID;
  if (installId !== undefined && !/^[a-z2-7]{8}$/.test(installId))
    throw new HandsConfigError("INSTALL_ID is not well formed");
  const credentials = lambdaCredentialSource(env);
  const s3 = s3Client({ region: lambdaRegion(env), credentials, transport: o.s3Transport });
  const token = tokenSource(async () => credentials(), cluster, o.now);
  return {
    clusterArn,
    imageRepository,
    ...(installId === undefined ? {} : { installId }),
    builtInRoot: o.builtInRoot !== undefined ? o.builtInRoot : builtInRootBytes(),
    allowTestRoots: o.allowTestRoots === true,
    clock: {
      now: o.now === undefined ? wallClock.now : () => (o.now as () => Date)().getTime(),
      sleep: o.sleep ?? wallClock.sleep,
    },
    store: {
      async get(key) {
        try {
          return (await s3.getObject(bucket, key, { maxBytes: MAX_RENDER_BYTES })).body;
        } catch (e) {
          if (e instanceof AwsError && e.status === 404) return null;
          throw e;
        }
      },
    },
    kube: (endpoint) =>
      new KubeClient({
        transport: o.kubeTransport !== undefined ? o.kubeTransport(endpoint) : kubeTransport(endpoint, {}),
        host: endpoint.host,
        token,
      }),
  };
}

import { declaredImages, listOutgoingGeneration } from "../../install/kube/admission-generations.js";
import { appliedKey, unionRecordBytes } from "../../install/kube/chart-records.js";
import { type KubeClient, KubeClientError, type KubeObject, type KubeRef, refOf } from "../../install/kube/client.js";
import {
  CONTROLLER_CODES,
  type ControllerCode,
  type ControllerMeasurement,
  type ControllersSummary,
  controllerRefusals,
  isMeasurement,
  summaryOf,
} from "../../install/kube/controllers.js";
import { kubeDetail } from "../../install/kube/status-words.js";
import { type AdoptionMismatch, isAdoptionMismatch } from "../adoption-proof.js";
import { type GateCode, type GateIssue, isKubeApplyProgress, type KubeApplyProgress } from "../api.js";
import {
  type AdmissionClock,
  admissionDeadline,
  observedSelection,
  selectedGenerations,
} from "./admission-observed.js";
import { birthKey, birthOf, isBirths, type KubeBirth, renderedObjectSha256 } from "./ownership.js";
import { type CreationFields, creationFields, creationFieldsDigest } from "./ownership-fields.js";
import { logOwnership, type OwnershipOutcome, ownershipObjectName } from "./ownership-notice.js";
import {
  adoptionProof,
  findUndeclared,
  foreignManagerDetail,
  foreignManagers,
  type Hex64,
  IMAGES_POLICY,
  KubeCreatePreviewError,
  type KubeDryRunInput,
  type KubeDryRunResult,
  type KubePlan,
  kubeDryRun,
  kubePlanSha256,
  outcomeRefusal,
  type UndeclaredHeld,
  undeclaredDetail,
  unfinishedCreateUid,
  WORKLOAD_KINDS,
} from "./plan.js";
import { scannerDrained, scannerWorkerPodUids } from "./rollout.js";

// The hands' apply and the head-to-hands invoke.
//
// Union (`kube.apply phase: union`). The hands take a plan by its hash, never an object: the plan must hash to its
// name and agree with the render it is applied from, and the hands re-run the whole dry run (every admission
// controller, the NOT DECLARED gate, NOT OURS) and recompute kube_plan_sha256. Any difference is
// GATE_KUBE_PLAN_FOREIGN and nothing is written. Then they apply the render in plan order (Namespace;
// wardensec-images; wardensec-guard; RBAC; ServiceAccounts; ConfigMaps; NetworkPolicies; Services;
// TargetGroupBindings; Deployments; CronJobs). Creates use POST. Modifications use the version from the dry run.
// The head records the POST identities before the hands transfer ownership. The usual apply never uses force.
// An approved adoption writes nothing: the same UID and ownership proof are read again and join the recorded creations.
//
// The cluster administrator owns admission. Both phases verify the policies against the signed
// render. The gate changes only the selected generation on the Namespace using its live version.
// During cutover it closes scanner admission and waits for a refused dry-run CREATE. It rolls
// the workloads while the approved generations are listed, selects the target, and proves reopening.
// The head records a completed union before it may send a narrow.

// The apply path has no delete. Objects not in the render (NOT OURS) are never addressed. Every refusal detail is the
// gate's own words with the render's kinds and names; server text travels only as `fenced` (Principle 10).

export type KubeApplyPhase = "union" | "narrow";
export { IMAGES_POLICY };

export type KubeApplyCode = Extract<
  GateCode,
  | "GATE_KUBE_PLAN_FOREIGN"
  | "GATE_KUBE_UNDECLARED"
  | "GATE_KUBE_REFUSED"
  | "GATE_KUBE_DRIFT"
  | "GATE_KUBE_FOREIGN_MANAGER"
  | "GATE_KUBE_PREREQUISITE"
  | "GATE_KUBE_ROLLOUT_PENDING"
  | "GATE_KUBE_ROLLOUT_STALLED"
  | ControllerCode
>;
export interface KubeApplyRefusal {
  readonly evidence?: AdoptionMismatch;
  code: KubeApplyCode;
  detail: string;
}
export interface KubeApplied {
  kind: string;
  name: string;
  action: "create" | "modify";
}
type ApplyResult =
  | { ok: true; phase: KubeApplyPhase; kube_plan_sha256: Hex64; applied: KubeApplied[] }
  | {
      ok: false;
      phase: KubeApplyPhase;
      kube_plan_sha256: Hex64;
      /** What was written before the stop, in order: an interrupted union is resumed by planning again. */
      applied: KubeApplied[];
      refusals: KubeApplyRefusal[];
      fenced: string[];
    };

export type KubeApplyResult = ApplyResult & { progress: KubeApplyProgress; births?: KubeBirth[] };

export interface KubeApplyInput extends Omit<KubeDryRunInput, "client"> {
  readonly client: Pick<KubeClient, "get" | "list" | "dryRunApply" | "apply" | "create">;
  /** The plan the head wrote, and the hash the request named. */
  readonly plan: KubePlan;
  readonly kube_plan_sha256: Hex64;
  readonly phase: KubeApplyPhase;
  /** Exactly the second signed release verified from the immutable render, when present. */
  readonly predecessorRef?: string;
  /** What holds the narrow while the live pods are not proved at the release, or null (hands.ts narrowHold). */
  readonly beforeNarrow?: () => Promise<KubeApplyRefusal | null>;
  readonly scannerWorkloads?: () => Promise<{ jobs: KubeObject[]; pods: KubeObject[]; replicaSets: KubeObject[] }>;
  /** Waits between dry runs while a new images policy takes effect; a timer when absent. */
  readonly sleep?: (ms: number) => Promise<void>;
  /** The clock admission waits read; the system clock when absent. */
  readonly now?: () => number;
}

/**
 * Admission sees new policy only after the API server's cache refreshes. Use the same bound for workload and
 * namespace-transition dry runs.
 */
const POLICY_SETTLE_TRIES = 10;
const POLICY_SETTLE_MS = 1000;

/** true: a workload whose images policy may still be settling; "selection": the namespace's release selection. */
type AdmissionSettle = boolean | "selection";

// ---- the images policy's lists -----------------------------------------------------------------------------------

type BySa = Record<string, string[]>;

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function imagesBySa(policy: KubeObject): BySa | null {
  return declaredImages(policy.spec);
}

const metadataOf = (object: KubeObject) => (isObject(object.metadata) ? object.metadata : {});
const scannerSchedules: readonly KubeRef[] = ["wardensec"].map((name) => ({
  apiVersion: "batch/v1",
  kind: "CronJob",
  namespace: "wardensec",
  name,
}));

function scannerProbe(schedule: KubeObject): KubeObject {
  return {
    apiVersion: "batch/v1",
    kind: "CronJob",
    metadata: { name: "wardensec-writer-probe", namespace: "wardensec", labels: metadataOf(schedule).labels },
    spec: schedule.spec,
  };
}

// ---- the apply ---------------------------------------------------------------------------------------------------

const key = (r: { kind: string; namespace: string | null; name: string }) => `${r.kind}/${r.namespace ?? ""}/${r.name}`;

/** Applies a verified plan's render, in order (phase union), or narrows the images policy (phase narrow). */
export async function kubeApply(input: KubeApplyInput): Promise<KubeApplyResult> {
  const applied: KubeApplied[] = [];
  const progress: KubeApplyProgress = { acknowledged: 0 };
  const births: KubeBirth[] = [];
  try {
    const result = await applyObjects(input, applied, progress, births);
    return { ...result, progress, ...(births.length ? { births } : {}) };
  } catch (e) {
    return {
      ok: false,
      phase: input.phase,
      kube_plan_sha256: input.kube_plan_sha256,
      applied,
      progress,
      ...(births.length ? { births } : {}),
      refusals:
        e instanceof KubeCreatePreviewError
          ? [e.refusal]
          : [
              {
                code: "GATE_KUBE_REFUSED",
                detail:
                  e instanceof KubeClientError ? `the cluster: ${e.code}` : "the executor could not finish the apply",
              },
            ],
      fenced: [],
    };
  }
}

async function applyObjects(
  input: KubeApplyInput,
  applied: KubeApplied[],
  progress: KubeApplyProgress,
  births: KubeBirth[],
): Promise<ApplyResult> {
  const { client, plan, kube_plan_sha256, phase } = input;
  const stop = (code: KubeApplyCode, detail: string): ApplyResult => ({
    ok: false,
    phase,
    kube_plan_sha256,
    applied,
    refusals: [{ code, detail: kubeDetail(detail) }],
    fenced: [],
  });
  const foreign = (detail: string) => stop("GATE_KUBE_PLAN_FOREIGN", detail);

  // The plan names itself and binds the render: every object, by its canonical hash, and nothing else.
  if (kubePlanSha256(plan) !== kube_plan_sha256) return foreign("the plan does not hash to the name it was given");
  if (plan.release_sha256 !== input.release_sha256 || plan.values_sha256 !== input.values_sha256) {
    return foreign("the plan names another release or other values than the render");
  }
  if (plan.objects.some((o) => o.undeclared.length > 0)) {
    return stop("GATE_KUBE_UNDECLARED", "the plan holds fields NOT DECLARED and cannot be applied");
  }
  const rendered = new Map<string, KubeObject>();
  for (const obj of input.rendered) rendered.set(key(refOf(obj)), obj);
  if (rendered.size !== input.rendered.length || rendered.size !== plan.objects.length) {
    return foreign("the plan and the render do not hold the same objects");
  }
  for (const o of plan.objects) {
    const obj = rendered.get(key(o));
    const sha = obj === undefined ? null : renderedObjectSha256(obj);
    if (sha !== o.rendered_sha256) return foreign(`the render's ${o.kind} ${o.name} is not the one planned`);
  }

  const undeclared = (ref: KubeRef, und: UndeclaredHeld[]) => stop("GATE_KUBE_UNDECLARED", undeclaredDetail(ref, und));
  // Dry-run, gate, write, and gate the stored answer. Returns a stop, or null when the object is written cleanly.
  const sleep = input.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const clock: AdmissionClock = { now: input.now ?? (() => Date.now()), sleep };
  const admission = { clock, deadline: admissionDeadline(clock) };
  const write = async (
    obj: KubeObject,
    dryRunFirst: boolean,
    action: KubeApplied["action"],
    settle: AdmissionSettle = false,
    expectedOwnership?: string,
  ) => {
    const ref = refOf(obj);
    // resourceVersion is an apply precondition; the server allocates the result's next version.
    const declared = { ...obj, metadata: { ...metadataOf(obj) } };
    delete declared.metadata.resourceVersion;
    const identity = ownershipObjectName(ref);
    const createResult = (outcome: OwnershipOutcome, code: KubeApplyCode, detail: string) => {
      input.ownershipLog?.({ object: ref, attempt: 1, outcome });
      return stop(code, detail);
    };
    const createRefused = (outcome: OwnershipOutcome, code: KubeApplyCode, detail: string) =>
      createResult(outcome, code, `${identity} ${detail}`);
    const refusedAt = (step: "dry run" | "apply", out: Parameters<typeof outcomeRefusal>[2]) => {
      if (out.why === "conflict" && action === "create" && out.reason === "AlreadyExists")
        return createRefused(
          "create_already_exists",
          "GATE_KUBE_PLAN_FOREIGN",
          "already exists. Run warden setup go again.",
        );
      if (out.why === "conflict" && action === "modify" && step === "apply")
        return foreign(`${ref.kind} ${ref.name} changed after the final review. Run warden setup go again.`);
      const r = outcomeRefusal(ref, step, out);
      if (action !== "create") return stop(r.code, r.detail);
      const plain = `the ${step} of ${ref.kind} ${ref.name}:`;
      const detail = r.detail.startsWith(plain)
        ? `the ${step} of ${identity}:${r.detail.slice(plain.length)}`
        : `${r.detail} Object ${identity}.`;
      return createResult(step === "dry run" ? "create_preview_refused" : "create_write_refused", r.code, detail);
    };
    const previewManagers = (managers: string[]) =>
      action === "create"
        ? createRefused("create_preview_refused", "GATE_KUBE_FOREIGN_MANAGER", foreignManagerDetail(ref, managers))
        : stop("GATE_KUBE_FOREIGN_MANAGER", foreignManagerDetail(ref, managers));
    const createUndeclared = (findings: UndeclaredHeld[], afterWrite: boolean) =>
      action === "create"
        ? createRefused(
            afterWrite ? "create_readback_unproved" : "create_preview_refused",
            "GATE_KUBE_UNDECLARED",
            undeclaredDetail(ref, findings),
          )
        : undeclared(ref, findings);
    let creation: CreationFields | null = null;
    if (dryRunFirst || action === "create") {
      try {
        const dryRun = () => client.dryRunApply(obj, action === "create" ? "create" : "apply");
        const waiting = (answer: Awaited<ReturnType<KubeClient["dryRunApply"]>>) =>
          settle === true && !answer.ok && answer.why === "refused" && answer.status === 403;
        let dry: Awaited<ReturnType<KubeClient["dryRunApply"]>>;
        if (settle === "selection") {
          const observed = await observedSelection(client, clock, admission.deadline, selectedGenerations(obj), dryRun);
          if ("unobserved" in observed) return stop("GATE_KUBE_ROLLOUT_PENDING", observed.unobserved);
          dry = observed.answer;
        } else {
          dry = await dryRun();
          for (let attempt = 0; waiting(dry) && attempt < POLICY_SETTLE_TRIES; attempt++) {
            await sleep(POLICY_SETTLE_MS);
            dry = await dryRun();
          }
        }
        if (!dry.ok) return refusedAt("dry run", dry);
        // The dry run also returns the live object's managers.
        const others = foreignManagers(dry.object);
        if (others.length > 0) return previewManagers(others);
        const und = findUndeclared(ref.kind, declared, dry.object);
        if (und.length > 0) return createUndeclared(und, false);
        if (action === "create") {
          const apply = await client.dryRunApply(obj, "apply");
          if (!apply.ok) return refusedAt("dry run", apply);
          const foreign = foreignManagers(apply.object);
          if (foreign.length) return previewManagers(foreign);
          const issues = findUndeclared(ref.kind, declared, apply.object);
          if (issues.length) return createUndeclared(issues, false);
          creation = creationFields(obj, apply.object, dry.object);
          if (!creation || (expectedOwnership !== undefined && creationFieldsDigest(creation) !== expectedOwnership))
            return createRefused(
              "create_ownership_unproved",
              "GATE_KUBE_REFUSED",
              "creation ownership could not be verified. Run warden setup go again.",
            );
        }
      } catch (error) {
        if (action !== "create") throw error;
        return createRefused(
          "create_preview_unread",
          "GATE_KUBE_REFUSED",
          "the cluster did not confirm the create dry run. Run warden setup go again.",
        );
      }
    }
    progress.unconfirmed = true;
    const a = await (action === "create" ? client.create(obj) : client.apply(obj)).catch((e: unknown) => {
      if (action === "create") {
        const diagnostic = e instanceof KubeClientError ? `. Cluster error ${e.code}` : "";
        return createRefused(
          "create_write_unconfirmed",
          "GATE_KUBE_REFUSED",
          `the create request was not confirmed${diagnostic}`,
        );
      }
      if (!(e instanceof KubeClientError)) throw e;
      return stop("GATE_KUBE_REFUSED", `the write of ${ref.kind} ${ref.name} was not confirmed: ${e.code}`);
    });
    if ("phase" in a) return a;
    delete progress.unconfirmed;
    if (!a.ok) return refusedAt("apply", a);
    applied.push({ kind: ref.kind, name: ref.name, action });
    progress.acknowledged++;
    const und = findUndeclared(ref.kind, declared, a.object);
    if (und.length > 0) return createUndeclared(und, true);
    if (action === "create") {
      const birth = creation && birthOf(ref, a.object, creation);
      if (!birth)
        return createRefused(
          "create_readback_unproved",
          "GATE_KUBE_PLAN_FOREIGN",
          "create identity or ownership could not be verified. Run warden setup go again.",
        );
      births.push(birth);
    }
    return null;
  };

  async function verifyAdmission() {
    for (const object of input.rendered) {
      if (object.kind !== "ValidatingAdmissionPolicy" && object.kind !== "ValidatingAdmissionPolicyBinding") continue;
      const ref = refOf(object),
        live = await client.get(ref);
      const expected = listOutgoingGeneration(
        object,
        input.previousRelease && input.predecessorRef
          ? { sha256: input.previousRelease, image: input.predecessorRef }
          : undefined,
      );
      if (!live || foreignManagers(live).length || findUndeclared(ref.kind, expected, live).length)
        return foreign("the administrator-approved admission objects changed; plan again");
    }
    return null;
  }
  const namespace = input.rendered.find((o) => o.kind === "Namespace" && metadataOf(o).name === input.namespace);
  if (!namespace || input.namespace !== "wardensec") return foreign("the plan has no Warden namespace");
  const nsRef = refOf(namespace);
  const target = input.release_sha256;
  const previous = input.previousRelease;
  const currentKey = "wardensec.ai/current-generation";
  const scannerKey = "wardensec.ai/scanner-generation";
  const leavingKey = "wardensec.ai/leaving-generation";
  const readNamespace = () => client.get(nsRef);
  const plannedNamespace = plan.objects.find((row) => row.kind === "Namespace" && row.name === input.namespace);
  const namespaceIdentity = (live: KubeObject | null) =>
    plannedNamespace?.live_uid === undefined || (live !== null && metadataOf(live).uid === plannedNamespace.live_uid);
  const selection = (object: KubeObject) => {
    const annotations = metadataOf(object).annotations;
    return isObject(annotations) ? annotations : {};
  };
  const select = (live: KubeObject, scanner: string, leaving: string) => {
    const meta = metadataOf(namespace);
    const version = metadataOf(live).resourceVersion;
    if (!namespaceIdentity(live))
      return Promise.resolve(foreign("Namespace wardensec UID differs from the approved plan."));
    if (typeof version !== "string") return Promise.resolve(foreign("namespace resourceVersion is unreadable"));
    return write(
      {
        ...namespace,
        metadata: {
          ...meta,
          resourceVersion: version,
          annotations: {
            ...(isObject(meta.annotations) ? meta.annotations : {}),
            [currentKey]: target,
            [scannerKey]: scanner,
            [leavingKey]: leaving,
          },
        },
      },
      true,
      "modify",
      "selection",
    );
  };
  if (phase === "narrow") {
    const live = await readNamespace();
    if (!namespaceIdentity(live)) return foreign("Namespace wardensec UID differs from the approved plan.");
    const drift = await verifyAdmission();
    if (drift) return drift;
    if (
      !live ||
      selection(live)["wardensec.ai/console-target-arn"] !== selection(namespace)["wardensec.ai/console-target-arn"] ||
      selection(live)[currentKey] !== target ||
      selection(live)[scannerKey] !== target ||
      (selection(live)[leavingKey] !== "" && selection(live)[leavingKey] !== previous)
    ) {
      return foreign("the namespace no longer selects this approved release");
    }
    const blocked = await input.beforeNarrow?.();
    if (blocked)
      return {
        ok: false,
        phase,
        kube_plan_sha256,
        applied,
        refusals: [{ ...blocked, detail: kubeDetail(blocked.detail) }],
        fenced: [],
      };
    if (selection(live)[leavingKey] !== "") {
      const result = await select(live, target, "");
      if (result) return result;
    } else {
      const after = await readNamespace();
      if (!after || metadataOf(after).resourceVersion !== metadataOf(live).resourceVersion)
        return foreign("the namespace changed during narrow readback");
    }
    return { ok: true, phase, kube_plan_sha256, applied };
  }

  // Union: the plan must still be what the cluster gives.
  const versions = new Map<string, string>();
  const again: KubeDryRunResult = await kubeDryRun({
    ...input,
    admission,
    observeVersion: (ref, version) => versions.set(key(ref), version),
  });
  if (!again.ok) {
    return {
      ok: false,
      phase,
      kube_plan_sha256,
      applied,
      refusals: again.refusals.map((r) => ({ code: r.code, detail: r.detail })),
      fenced: [],
    };
  }
  if (again.kube_plan_sha256 !== kube_plan_sha256) {
    const expected = new Map(plan.objects.map((object) => [key(object), object]));
    const changed = again.plan.objects.find((object) => expected.get(key(object))?.live_uid !== object.live_uid);
    if (changed?.live_uid && expected.get(key(changed))?.action === "create") {
      input.ownershipLog?.({ object: changed, attempt: 0, outcome: "create_already_exists" });
      return foreign(
        `${ownershipObjectName(changed)} already exists. Observed UID ${changed.live_uid}. The approved plan expected no object. Run warden setup go again.`,
      );
    }
    if (changed)
      return foreign(
        `${changed.kind} ${changed.namespace ? `${changed.namespace}/` : ""}${changed.name} UID differs from the approved plan.`,
      );
    const actionChanged = again.plan.objects.find((object) => expected.get(key(object))?.action !== object.action);
    if (actionChanged)
      return foreign(
        `${actionChanged.kind} ${actionChanged.name} now requires ${actionChanged.action}. The approved action was ${expected.get(key(actionChanged))?.action}. Run warden setup go again.`,
      );
    return foreign("the cluster no longer gives this plan: plan again");
  }

  const drift = await verifyAdmission();
  if (drift) return drift;
  const origin = await readNamespace();
  if (!origin) return foreign("the administrator-created namespace is missing");
  if (!namespaceIdentity(origin) || versions.get(key(nsRef)) !== metadataOf(origin).resourceVersion)
    return foreign("Namespace wardensec changed during the final review. Run warden setup go again.");
  const held = selection(origin);
  const wantedArn = selection(namespace)["wardensec.ai/console-target-arn"];
  if (held["wardensec.ai/console-target-arn"] && held["wardensec.ai/console-target-arn"] !== wantedArn)
    return foreign("The recorded console target group changed; the namespace was left in place.");
  const binding = input.rendered.find(
    (o) => o.kind === "TargetGroupBinding" && metadataOf(o).name === "wardensec-console",
  );
  if (
    binding &&
    (!isObject(binding.spec) ||
      binding.spec.targetGroupARN !== wantedArn ||
      typeof wantedArn !== "string" ||
      !wantedArn)
  )
    return foreign("The namespace target ARN differs from the rendered console binding.");
  const firstInstall = previous === undefined && held[currentKey] === undefined && held[scannerKey] === undefined;
  const selected =
    held[currentKey] === target &&
    held[scannerKey] === target &&
    (held[leavingKey] === "" || (previous !== undefined && held[leavingKey] === previous));
  const resumeClosed = held[currentKey] === target && held[scannerKey] === "closed" && held[leavingKey] === previous;
  if (
    !firstInstall &&
    !selected &&
    !resumeClosed &&
    !(previous && held[currentKey] === previous && held[scannerKey] === previous)
  )
    return foreign("the namespace selection differs from the signed transition");
  let closed: KubeObject | null = null;
  if (firstInstall || (selected && wantedArn && !held["wardensec.ai/console-target-arn"])) {
    const issue = await select(origin, target, selected ? String(held[leavingKey]) : "");
    if (issue) return issue;
  } else if (!selected) {
    if (!previous || !input.scannerWorkloads)
      return foreign("the approved predecessor or the scanner census is missing");
    if (!resumeClosed) {
      const issue = await select(origin, "closed", previous);
      if (issue) return issue;
    }
    closed = await readNamespace();
    if (
      !closed ||
      selection(closed)[currentKey] !== target ||
      selection(closed)[scannerKey] !== "closed" ||
      selection(closed)[leavingKey] !== previous
    )
      return foreign("scanner admission is no longer closed on the approved namespace generation");
    const schedules = (await Promise.all(scannerSchedules.map((r) => client.get(r)))).filter((o) => o !== null);
    if (schedules.length === 0) return stop("GATE_KUBE_DRIFT", "the predecessor scanner schedules could not be read");
    for (const schedule of schedules) {
      const probe = scannerProbe(schedule);
      let denied = false;
      for (let i = 0; i < POLICY_SETTLE_TRIES; i++) {
        const answer = await client.dryRunApply(probe, "create");
        denied = !answer.ok && answer.status === 403 && answer.fenced.includes("wardensec-images");
        if (denied) break;
        if (!answer.ok) break;
        await sleep(POLICY_SETTLE_MS);
      }
      if (!denied) return stop("GATE_KUBE_ROLLOUT_PENDING", "scanner admission denial has not been verified");
    }
    const workers = await Promise.all(
      ["wardensec-lane", "wardensec-preview"].map((name) =>
        client.get({
          apiVersion: "apps/v1",
          kind: "Deployment",
          name,
          namespace: "wardensec",
        }),
      ),
    );
    const first = await input.scannerWorkloads().catch(() => null);
    if (first === null)
      return stop(
        "GATE_KUBE_ROLLOUT_PENDING",
        "scanner admission is closed while the predecessor workload census is unread",
      );
    if (
      !scannerDrained(first.jobs, first.pods, schedules, scannerWorkerPodUids(workers, first.replicaSets, first.pods))
    )
      return stop(
        "GATE_KUBE_ROLLOUT_PENDING",
        "scanner admission is closed while predecessor Jobs and pods drain; plan again after they finish",
      );
    const second = await input.scannerWorkloads().catch(() => null);
    if (
      second === null ||
      !scannerDrained(
        second.jobs,
        second.pods,
        schedules,
        scannerWorkerPodUids(workers, second.replicaSets, second.pods),
      )
    )
      return stop("GATE_KUBE_ROLLOUT_PENDING", "the scanner drain changed during readback; plan again");
  }
  for (const o of [...plan.objects].sort((a, b) => a.order - b.order)) {
    if (
      o.kind === "Namespace" ||
      o.kind === "ValidatingAdmissionPolicy" ||
      o.kind === "ValidatingAdmissionPolicyBinding" ||
      o.action === "unchanged"
    )
      continue;
    let obj = rendered.get(key(o)) as KubeObject;
    if (o.action === "adopt") {
      if (phase !== "union") continue;
      const ref = refOf(obj);
      const live = await client.get(ref);
      const held = live !== null && unfinishedCreateUid(ref, obj, live) === o.live_uid;
      const found = held ? await adoptionProof(client, ref, obj, live) : null;
      const birth =
        found && found.fields === o.creation_fields_sha256 ? birthOf(ref, live as KubeObject, found.proof) : null;
      if (!birth || birth.uid !== o.live_uid) {
        input.ownershipLog?.({ object: ref, attempt: 1, outcome: "handoff_unapproved" });
        return foreign(
          `${ownershipObjectName(ref)} differs from the approved adoption of UID ${o.live_uid}. Run warden setup go again.`,
        );
      }
      births.push(birth);
      continue;
    }
    if (o.action === "modify") {
      const version = versions.get(key(o));
      if (version === undefined)
        return foreign(`${o.kind} ${o.name} resource version is unreadable. Run warden setup go again.`);
      obj = { ...obj, metadata: { ...metadataOf(obj), resourceVersion: version } };
    }
    const result = await write(
      obj,
      o.dry_run_sha256 === null,
      o.action === "create" ? "create" : "modify",
      WORKLOAD_KINDS.has(o.kind) || (o.kind === "TargetGroupBinding" && o.name === "wardensec-console"),
      o.creation_fields_sha256,
    );
    if (result) return result;
  }
  if (closed && previous) {
    const issue = await select(closed, target, previous);
    if (issue) return issue;
  }
  {
    let schedule = input.rendered.find((o) => o.kind === "CronJob" && metadataOf(o).name === "wardensec");
    if (!schedule && input.delivery === "gitops") {
      const installed = await client.get(scannerSchedules[0] as KubeRef);
      const policy = input.rendered.find(
        (o) => o.kind === "ValidatingAdmissionPolicy" && metadataOf(o).name === IMAGES_POLICY,
      );
      const pins = policy && imagesBySa(policy)?.wardensec;
      if (installed && pins?.length === 1) {
        const probe = structuredClone(installed);
        const spec = (
          probe.spec as {
            jobTemplate?: {
              spec?: { template?: { spec?: { serviceAccountName?: string; containers?: Array<{ image: string }> } } };
            };
          }
        )?.jobTemplate?.spec?.template?.spec;
        if (spec?.serviceAccountName === "wardensec" && spec.containers?.length === 1 && spec.containers[0]) {
          spec.containers[0].image = pins[0] as string;
          schedule = probe;
        }
      }
    }
    if (!schedule) return foreign("the signed scanner schedule is missing");
    let open = false;
    for (let attempt = 0; attempt < POLICY_SETTLE_TRIES; attempt++) {
      const answer = await client.dryRunApply(scannerProbe(schedule), "create");
      if (answer.ok) {
        open = true;
        break;
      }
      if (answer.status !== 403 || !answer.fenced.includes("wardensec-images")) break;
      await sleep(POLICY_SETTLE_MS);
    }
    if (!open)
      return stop("GATE_KUBE_ROLLOUT_PENDING", "The selected scanner generation has not passed admission readback.");
  }
  return { ok: true, phase, kube_plan_sha256, applied };
}

// ---- the head-to-hands invoke ------------------------------------------------------------------------------------

// Hand-written strict shapes: the gate zip holds no package.
const HEX = /^[0-9a-f]{64}$/;
const NAME = /^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$/;
const KIND = /^[A-Z][A-Za-z]{0,63}$/;
const FENCED = /^[ -~]*$/;
const APPLY_CODES: readonly string[] = [
  "GATE_KUBE_FOREIGN_MANAGER",
  "GATE_KUBE_PREREQUISITE",
  "GATE_KUBE_PLAN_FOREIGN",
  "GATE_KUBE_UNDECLARED",
  "GATE_KUBE_REFUSED",
  "GATE_KUBE_DRIFT",
  "GATE_KUBE_ROLLOUT_PENDING",
  "GATE_KUBE_ROLLOUT_STALLED",
  ...CONTROLLER_CODES,
];

const isRecord = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const exactly = (o: Record<string, unknown>, keys: readonly string[]) =>
  Object.keys(o).length === keys.length && keys.every((k) => Object.hasOwn(o, k));
const isPhase = (v: unknown): v is KubeApplyPhase => v === "union" || v === "narrow";
const listOf = (v: unknown, max: number, ok: (x: unknown) => boolean, min = 0): boolean =>
  Array.isArray(v) && v.length >= min && v.length <= max && v.every(ok);
const isApplied = (x: unknown) =>
  isRecord(x) &&
  exactly(x, ["kind", "name", "action"]) &&
  typeof x.kind === "string" &&
  KIND.test(x.kind) &&
  typeof x.name === "string" &&
  NAME.test(x.name) &&
  (x.action === "create" || x.action === "modify");
const isRefusal = (x: unknown): x is KubeApplyRefusal =>
  isRecord(x) &&
  (exactly(x, ["code", "detail"]) ||
    (exactly(x, ["code", "detail", "evidence"]) &&
      x.code === "GATE_KUBE_DRIFT" &&
      isAdoptionMismatch(x.evidence) &&
      (x.evidence.read === "pod census" || x.evidence.read === "pod census differences"))) &&
  APPLY_CODES.includes(x.code as string) &&
  typeof x.detail === "string" &&
  x.detail.length <= 1024;

type Parser<T> = { safeParse(v: unknown): { success: true; data: T } | { success: false }; parse(v: unknown): T };
function parser<T>(check: (v: unknown) => boolean): Parser<T> {
  return Object.freeze({
    safeParse: (v: unknown) => (check(v) ? { success: true as const, data: v as T } : { success: false as const }),
    parse: (v: unknown) => {
      if (!check(v)) throw new Error("outside the strict shape");
      return v as T;
    },
  });
}

/** The one request the head sends the hands for an apply: a plan hash and a phase, nothing else. */
export type HandsApplyRequest = { op: "apply"; kube_plan_sha256: Hex64; phase: KubeApplyPhase };
export const HandsApplyRequest = parser<HandsApplyRequest>(
  (v) =>
    isRecord(v) &&
    exactly(v, ["op", "kube_plan_sha256", "phase"]) &&
    v.op === "apply" &&
    typeof v.kube_plan_sha256 === "string" &&
    HEX.test(v.kube_plan_sha256) &&
    isPhase(v.phase),
);

/** The hands' answer as the head takes it: strict, bounded, closed codes. */
export type HandsApplyAnswer = KubeApplyResult;
export const HandsApplyAnswer = parser<HandsApplyAnswer>((v) => {
  if (!isRecord(v) || !isPhase(v.phase) || typeof v.kube_plan_sha256 !== "string" || !HEX.test(v.kube_plan_sha256)) {
    return false;
  }
  if (!listOf(v.applied, 256, isApplied)) return false;
  if (!isKubeApplyProgress(v.progress)) return false;
  const keys = ["ok", "phase", "kube_plan_sha256", "applied", "progress"];
  if (Object.hasOwn(v, "births")) {
    if (v.phase !== "union" || !isBirths(v.births)) return false;
    keys.push("births");
  }
  if (v.ok === true) return exactly(v, keys) && !v.progress.unconfirmed;
  return (
    v.ok === false &&
    exactly(v, [...keys, "refusals", "fenced"]) &&
    listOf(v.refusals, 64, isRefusal, 1) &&
    listOf(v.fenced, 64, (f) => typeof f === "string" && f.length <= 1024 && FENCED.test(f))
  );
});

/** Invokes the hands function with one JSON payload and returns its JSON answer (Lambda Invoke, RequestResponse). */
export type HandsInvoke = (payload: string) => Promise<string>;

export type HeadKubeApplyResult =
  | {
      ok: true;
      phase: KubeApplyPhase;
      kube_plan_sha256: Hex64;
      applied: KubeApplied[];
      progress: KubeApplyProgress;
      /** What the controllers answered after a union; null for a narrow, which measures nothing. */
      controllers: ControllersSummary | null;
    }
  | ({
      ok: false;
      phase: KubeApplyPhase;
      refusals: { code: GateCode; detail: string; evidence?: AdoptionMismatch }[];
      fenced: string[];
    } & ({ applied: KubeApplied[]; progress: KubeApplyProgress } | { applied: null }));

/** The head's write-once record of the unions that completed; a narrow is sent only for one of them. */
export interface UnionRecords {
  record(kube_plan_sha256: Hex64): Promise<void>;
  completed(kube_plan_sha256: Hex64): Promise<boolean>;
  rememberBirths?(sha: Hex64, result: HandsApplyAnswer): Promise<void>;
  readBirths?(sha: Hex64): Promise<HandsApplyAnswer | null>;
}

export { APPLIED_PREFIX, appliedKey, unionRecordBytes } from "../../install/kube/chart-records.js";

/** UnionRecords over the release bucket's `gate/` prefix, which only the gate's role may write (GatePrefixByGate). */
export function bucketUnionRecords(store: {
  get(key: string): Promise<Uint8Array | null>;
  putIfAbsent(key: string, bytes: Uint8Array): Promise<"put" | "exists">;
}): UnionRecords {
  const bytesOf = unionRecordBytes;
  return {
    async record(sha) {
      if ((await store.putIfAbsent(appliedKey(sha), bytesOf(sha))) === "put") return;
      if (!(await this.completed(sha)))
        throw new Error("the union record holds bytes the install service did not write");
    },
    async completed(sha) {
      const there = await store.get(appliedKey(sha));
      return there !== null && Buffer.from(there).equals(Buffer.from(bytesOf(sha)));
    },
    async rememberBirths(sha, result) {
      // Store only the checkpoint needed to verify and finish these exact creations.
      const saved = result.ok
        ? result
        : {
            ...result,
            refusals: [{ code: "GATE_KUBE_REFUSED", detail: "The object pass stopped. Run warden setup go again." }],
            fenced: [],
          };
      const bytes = new TextEncoder().encode(JSON.stringify(saved));
      if ((await store.putIfAbsent(birthKey(sha), bytes)) === "exists") {
        const previous = await store.get(birthKey(sha));
        if (!previous || !Buffer.from(previous).equals(bytes))
          throw new Error("conflicting Kubernetes create receipts");
      }
    },
    readBirths: (sha) => readKubeBirths(store, sha),
  };
}

export async function readKubeBirths(
  store: { get(key: string): Promise<Uint8Array | null> },
  sha: Hex64,
): Promise<HandsApplyAnswer | null> {
  const bytes = await store.get(birthKey(sha));
  if (bytes === null) return null;
  if (bytes.length > 512 * 1024) throw new Error("Kubernetes create receipt is too large");
  const saved = HandsApplyAnswer.parse(JSON.parse(new TextDecoder().decode(bytes)) as unknown);
  if (saved.phase !== "union" || saved.kube_plan_sha256 !== sha || !saved.births)
    throw new Error("Kubernetes create receipt names a different plan");
  return saved;
}

/** What a re-plan answers the head: the plan's name, or why there is none. A KubeDryRunResult is one. */
export type Replanned =
  | { readonly ok: true; readonly kube_plan_sha256: Hex64 }
  | {
      readonly ok: false;
      readonly refusals: readonly { readonly code: GateCode; readonly detail: string }[];
      readonly fenced: readonly string[];
    };

export interface HeadKubeApplyDeps {
  readonly beforeInvoke?: () => Promise<GateIssue | null>;
  /** Re-renders and re-runs the dry run through the hands (3.14 step 6), as kube.plan does. */
  readonly replan: () => Promise<Replanned>;
  readonly invoke: HandsInvoke;
  readonly unions: UnionRecords;
  /** Keeps a union's measurement beside the cluster's endpoint (gate/cluster.json); never throws. */
  readonly controllers?: (kube_plan_sha256: Hex64, m: ControllerMeasurement) => Promise<void>;
}

const UNREAD_READING = { state: "unread", object: null, reason: null } as const;
/** What the head takes when the hands' settle answer is missing or outside its shape: nothing was read. */
export const UNREAD_MEASUREMENT: ControllerMeasurement = Object.freeze({
  waited_s: 0,
  eso: UNREAD_READING,
  lbc: UNREAD_READING,
});

/** Asks the hands to read the controllers' answer on a plan's objects, and takes it strictly. */
async function settleOf(invoke: HandsInvoke, kube_plan_sha256: Hex64): Promise<ControllerMeasurement> {
  try {
    const a = JSON.parse(await invoke(JSON.stringify({ op: "settle", kube_plan_sha256 }))) as unknown;
    if (
      isRecord(a) &&
      exactly(a, ["ok", "op", "kube_plan_sha256", "controllers"]) &&
      a.ok === true &&
      a.op === "settle" &&
      a.kube_plan_sha256 === kube_plan_sha256 &&
      isMeasurement(a.controllers)
    ) {
      return a.controllers;
    }
  } catch {
    // An invoke that failed read nothing: the same as an answer outside the shape.
  }
  return UNREAD_MEASUREMENT;
}

export async function settleAcknowledgedUnion(
  invoke: HandsInvoke,
  unions: UnionRecords,
  plan: Hex64,
  controllers?: HeadKubeApplyDeps["controllers"],
) {
  const measurement = await settleOf(invoke, plan);
  await controllers?.(plan, measurement);
  const refusals: { code: GateCode; detail: string }[] = [...controllerRefusals(measurement)];
  if (refusals.length === 0) {
    try {
      await unions.record(plan);
    } catch {
      refusals.push({ code: "GATE_EXECUTE_PENDING", detail: "Waiting to record the confirmed union." });
    }
  }
  return { controllers: summaryOf(measurement), refusals };
}

/**
 * The head's half of `kube.apply` (3.14 step 6): before a union it re-renders and re-runs the dry run and requires
 * the same plan hash (GATE_PLAN_STALE otherwise); a narrow it sends only for a plan whose union completed
 * (GATE_KUBE_PLAN_FOREIGN otherwise). It invokes the hands with the hash and the phase only, takes their answer
 * strictly, and records a union the hands answered ok. The hands re-verify everything themselves. After a union the
 * hands read the controllers' answer on the applied objects; it is kept whatever it says, and a controller that did not
 * act refuses the union with its code, so the union is not recorded and its narrow cannot follow until a later union
 * finds the controllers acting.
 */
export async function headKubeApply(
  deps: HeadKubeApplyDeps,
  request: { plan_sha256: Hex64; phase: KubeApplyPhase; resume_only?: true },
): Promise<HeadKubeApplyResult> {
  const { phase } = request;
  const fail = (code: GateCode, detail: string, applied: KubeApplied[] | null = []): HeadKubeApplyResult => ({
    ok: false,
    phase,
    refusals: [{ code, detail }],
    fenced: [],
    ...(applied === null ? { applied } : { applied, progress: { acknowledged: 0 } }),
  });
  let resumed: HandsApplyAnswer | null = null;
  if (phase === "union") {
    try {
      resumed = (await deps.unions.readBirths?.(request.plan_sha256)) ?? null;
    } catch {
      logOwnership({ object: null, attempt: 0, outcome: "handoff_journal_unread" });
      return fail(
        "GATE_KUBE_REFUSED",
        "The record of Kubernetes creations could not be read. Run warden setup go again.",
      );
    }
  }
  if (request.resume_only && resumed === null) {
    logOwnership({ object: null, attempt: 0, outcome: "create_receipt_missing" });
    return fail(
      "GATE_PLAN_STALE",
      "No Kubernetes creation receipt was recorded. Run warden setup go without the saved plan hash for a fresh review.",
    );
  }
  if (phase === "union" && resumed === null) {
    const now = await deps.replan();
    if (!now.ok) {
      return {
        ok: false,
        phase,
        refusals: now.refusals.slice(0, 64),
        applied: [],
        fenced: [],
        progress: { acknowledged: 0 },
      };
    }
    if (now.kube_plan_sha256 !== request.plan_sha256) {
      return fail("GATE_PLAN_STALE", "the cluster no longer gives this plan: plan again");
    }
  } else if (phase === "narrow" && !(await deps.unions.completed(request.plan_sha256))) {
    return fail("GATE_KUBE_PLAN_FOREIGN", "no union of this plan completed: a narrow follows its own union only");
  }
  const payload: HandsApplyRequest = HandsApplyRequest.parse({
    op: "apply",
    kube_plan_sha256: request.plan_sha256,
    phase,
  });
  const blocked = await deps.beforeInvoke?.();
  if (blocked) {
    const object = resumed?.births?.[0];
    if (object) {
      logOwnership({ object, attempt: 0, outcome: "handoff_dispatch_blocked" });
      return fail(blocked.code, `${ownershipObjectName(object)} ${blocked.detail}`);
    }
    return fail(blocked.code, blocked.detail);
  }
  let raw: unknown;
  try {
    raw = resumed ?? JSON.parse(await deps.invoke(JSON.stringify(payload)));
  } catch {
    return fail("GATE_KUBE_REFUSED", "the executor did not answer with JSON", null);
  }
  const answer = HandsApplyAnswer.safeParse(raw);
  if (!answer.success) return fail("GATE_KUBE_REFUSED", "the executor answered something the head does not take", null);
  const a = answer.data;
  if (a.phase !== phase || a.kube_plan_sha256 !== request.plan_sha256) {
    return fail("GATE_KUBE_REFUSED", "the executor answered for another plan or phase", null);
  }
  const { progress } = a;
  if (a.births) {
    try {
      if (!deps.unions.rememberBirths) throw new Error("no ownership journal");
      if (resumed === null) await deps.unions.rememberBirths(request.plan_sha256, a);
      const handoffBlocked = await deps.beforeInvoke?.();
      if (handoffBlocked) {
        const object = a.births[0] ?? null;
        logOwnership({ object, attempt: 0, outcome: "handoff_dispatch_blocked" });
        const refusal =
          object === null
            ? handoffBlocked
            : {
                ...handoffBlocked,
                detail: `${ownershipObjectName(object)} ${handoffBlocked.detail}`,
              };
        return { ok: false, phase, refusals: [refusal], applied: a.applied, progress, fenced: [] };
      }
      const answer = JSON.parse(
        await deps.invoke(
          JSON.stringify({
            op: "ownership",
            kube_plan_sha256: request.plan_sha256,
          }),
        ),
      ) as unknown;
      if (!isRecord(answer) || answer.kube_plan_sha256 !== request.plan_sha256 || answer.op !== "ownership")
        throw new Error("the executor did not confirm the handoff");
      if (answer.ok !== true) {
        if (
          answer.ok !== false ||
          !exactly(answer, ["ok", "op", "kube_plan_sha256", "refusal"]) ||
          !isRefusal(answer.refusal)
        )
          throw new Error("the executor returned an invalid refusal");
        return { ok: false, phase, refusals: [answer.refusal], applied: a.applied, progress, fenced: [] };
      }
      if (!exactly(answer, ["ok", "op", "kube_plan_sha256"])) throw new Error("invalid handoff answer");
    } catch {
      const object = a.births[0] ?? null;
      logOwnership({ object, attempt: 0, outcome: "handoff_dispatch_unconfirmed" });
      return {
        ok: false,
        phase,
        applied: a.applied,
        progress,
        fenced: [],
        refusals: [
          {
            code: "GATE_EXECUTE_PENDING",
            detail:
              object === null
                ? "Kubernetes ownership handoff could not be confirmed. Run warden setup go again."
                : `${ownershipObjectName(object)} ownership handoff could not be confirmed. Run warden setup go again.`,
          },
        ],
      };
    }
  }
  if (a.ok) {
    if (phase === "narrow")
      return {
        ok: true,
        phase,
        kube_plan_sha256: a.kube_plan_sha256,
        applied: a.applied,
        progress,
        controllers: null,
      };
    const { controllers, refusals } = await settleAcknowledgedUnion(
      deps.invoke,
      deps.unions,
      a.kube_plan_sha256,
      deps.controllers,
    );
    if (refusals.length > 0) return { ok: false, phase, refusals, applied: a.applied, progress, fenced: [] };
    return {
      ok: true,
      phase,
      kube_plan_sha256: a.kube_plan_sha256,
      applied: a.applied,
      progress,
      controllers,
    };
  }
  return { ok: false, phase, refusals: a.refusals, applied: a.applied, progress, fenced: [] };
}

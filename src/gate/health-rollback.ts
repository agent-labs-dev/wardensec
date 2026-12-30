import type { AdoptionView, InstallParamValue } from "../authority/kernel/fold.js";
import { CONSOLE_HEALTH_S } from "../authority/kernel/release-timings.js";
import { deploymentReason } from "../install/kube/status-words.js";
import { type AdoptDeps, deliveryOf, driveRelease, type EgressTarget, narrowRelease, syncEgress } from "./adopt.js";
import { adoptionAttempt } from "./adoption-attempt.js";
import { type AdoptionProof, mismatch, proven, unprovedGate, unread } from "./adoption-proof.js";
import type { GateCode } from "./api.js";
import { type BindingResult, bindingAdoption, type FloorFacts, judgeRollback } from "./apply/rollback.js";
import type { AdoptionJournal } from "./journal.js";
import type { Hex64 } from "./kube/plan.js";

// The adoption's watch and the automatic rollback. After the union of an adopted release the gate
// watches console health for HEALTH_WINDOW_MS. Healthy at the end: it narrows, so the images policy admits the new
// release alone, and the adoption is settled. Failed at any read inside the window: it puts the previous adopted
// release back by itself (its stacks, a union and a narrow, through the same hands) and says so on the owner address;
// the floors of still bind (judgeRollback against the failing release, which is the binding one), so a release that
// raised a schema or a floor is never undone this way: the gate then holds, says why, and keepers decide. Unproved at
// the end (no read): the gate neither narrows nor rolls back; it holds and says so, and a later read settles it either
// way (Principle 7: no proof of health is not health).
//
// The decision is the gate's own and acts only on what keepers signed: the rollback target is the release that ran
// before the adoption, which keepers had adopted. A rolled-back adoption is not tried again; a new `release.adopt` is.
// The state lives in the reconcile journal (journal.ts `adoption`), which Install › Version reads.

export const HEALTH_WINDOW_MS = CONSOLE_HEALTH_S * 1_000;

import { gateDecision, type RefusalAuthority, refusedRecord, writerPending } from "./record-refusal.js";

export { ADOPTION_PHASES, type AdoptionJournal, type AdoptionPhase } from "./journal.js";

export type HealthRead = "ok" | "failed" | null;

/** Keep publish results outside the adoption journal, which the restored release must still read. */
export function adoptionPager(
  publish: (subject: string, message: string) => Promise<{ readonly messageId: string }>,
  save: (code: GateCode, messageId: string | null) => Promise<void>,
): AdoptionStepDeps["tellOwner"] {
  return async (code, detail) => {
    let id: string | null = null;
    try {
      const accepted = await publish("Warden release health", `${code}\n\n${detail}`);
      id = accepted.messageId || null;
    } catch {
      // Only acceptance by the pager is evidence of a send.
    }
    await save(code, id);
    return id !== null;
  };
}

/** A release's standing now. `unread` says a read failed, which proves nothing about the release and is tried again. */
export type Deliverable =
  | { readonly ok: true }
  | { readonly ok: false; readonly unread: true }
  | { readonly ok: false; readonly unread: false; readonly why: string };

export interface AdoptionStepDeps extends AdoptDeps {
  /** A release's floor facts, verified by the gate itself (consent.ts `releaseFacts`); null when it cannot load it. */
  readonly facts: (release_sha256: Hex64) => FloorFacts | null;
  /** Whether the verified release carries the install image evidence the gate can measure. */
  readonly hasDigestEvidence: (release_sha256: Hex64) => boolean;
  /** Read the actual running release before the first union. */
  readonly running: (target: Hex64, record: Hex64 | null) => Promise<Hex64 | null | AdoptionProof>;
  /** ECS delivers the signed runtime stack without a chart or an admission policy. */
  readonly runtime?: (
    release_sha256: Hex64,
    previous?: Hex64,
  ) => Promise<{
    readonly plan_sha256: Hex64 | null;
    readonly executed: boolean;
    readonly refusal: GateCode | null;
    readonly decidedBy?: RefusalAuthority;
    readonly proof?: AdoptionProof;
  }>;
  /** The gate counts and vouches for this adopted release (rollback.ts `bindingAdoption`). */
  readonly vouched: (release_sha256: Hex64) => boolean;
  /** Whether the newest index still allows this release: only such a one is ever put back. */
  readonly deliverable: (release_sha256: Hex64) => Deliverable;
  /** The verified index's `minimum`. */
  readonly indexMinimum: () => number;
  /** Health of this release as the gate reads it now. Null keeps the union in place. */
  readonly health: (
    releaseSha256: Hex64,
    previous?: Hex64,
  ) => Promise<(AdoptionProof & { readonly egressConfigSha16?: string }) | "failed">;
  /** The settled hub must carry the exact host list derived from this fold. */
  readonly egressConfig?: (hosts: string, sha: Hex64) => Promise<EgressTarget | null>;
  /** One message on the owner address, by code; false when it could not be sent. */
  readonly tellOwner: (code: GateCode, detail: string) => Promise<boolean>;
}

export interface AdoptionInput {
  readonly adoptions: readonly AdoptionView[];
  readonly params: readonly InstallParamValue[];
  readonly now_ms: number;
  readonly last: AdoptionJournal | null;
  readonly webhookHosts?: string;
}

/** One kube step the run took, for the journal's plans. */
export interface AdoptionPlan {
  readonly kube_plan_sha256: Hex64 | null;
  readonly runtime_plan_sha256?: Hex64 | null;
  readonly executed: boolean;
  readonly refusals: readonly GateCode[];
}

export interface AdoptionOutcome {
  readonly adoption: AdoptionJournal | null;
  readonly plans: readonly AdoptionPlan[];
  readonly verified?: true;
  readonly floors?: readonly NonNullable<AdoptionOutcome["record"]>[];
  /** The adoption record's outcome this run, when there is one to report. */
  readonly record:
    | {
        readonly record_sha256: string;
        readonly refusal: GateCode | null;
        readonly decidedBy?: RefusalAuthority;
      }
    | { readonly record_sha256: string; readonly proof: AdoptionProof }
    | null;
}

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

const settledView = (v: Record<string, unknown>): boolean => {
  const n = (k: string) => (typeof v[k] === "number" ? (v[k] as number) : null);
  const available = isObj(v.available) ? v.available : null;
  return (
    n("generation") !== null &&
    n("observedGeneration") !== null &&
    (n("observedGeneration") as number) >= (n("generation") as number) &&
    (n("replicas") ?? 0) > 0 &&
    n("updatedReplicas") === n("replicas") &&
    n("availableReplicas") === n("replicas") &&
    n("unavailableReplicas") === 0 &&
    available?.status === "True"
  );
};

/** Where a long-running Deployment's rollout stands, from the hands' `console` read: what a narrow waits on. */
export type ConsoleRollout =
  | { state: "settled" }
  | { state: "absent" }
  | { state: "pending"; detail: string }
  | { state: "stalled"; detail: string };

/**
 * The console Deployment's rollout in words. settled: the newest generation is observed and every replica is updated
 * and available. stalled: the Deployment says Progressing=False, with the reason the controller gave. pending: anything
 * else, including a read that did not answer. absent: the Deployment is not there, so there is no rollout to wait on.
 * Only fixed words and the numbers and condition reasons the hands' projection already bounds.
 */
export function consoleRolloutOf(answer: unknown, what: "console" | "egress" | "lane" = "console"): ConsoleRollout {
  const name = `wardensec-${what}`;
  if (!isObj(answer) || answer.ok !== true || answer.op !== "read" || answer.what !== what) {
    return { state: "pending", detail: `the ${what} Deployment could not be read` };
  }
  const objects = Array.isArray(answer.objects) ? answer.objects : [];
  const d = objects.length === 1 ? objects[0] : undefined;
  if (!isObj(d) || d.kind !== "Deployment" || d.name !== name) {
    return { state: "pending", detail: `the ${what} Deployment could not be read` };
  }
  if (d.present !== true) return { state: "absent" };
  const v = isObj(d.spec) ? d.spec : {};
  const cond = (k: string) => (isObj(v[k]) ? (v[k] as Record<string, unknown>) : null);
  const n = (k: string) => (typeof v[k] === "number" ? (v[k] as number) : null);
  const counts = `${n("updatedReplicas") ?? 0} of ${n("replicas") ?? 0} replicas updated, ${n("availableReplicas") ?? 0} available, ${n("unavailableReplicas") ?? 0} unavailable`;
  const progressing = cond("progressing");
  const pull =
    v.pull_reason === "ErrImagePull" || v.pull_reason === "ImagePullBackOff"
      ? `; the runtime cannot pull the signed image (${v.pull_reason})`
      : "";
  if (progressing?.status === "False") {
    const reason = deploymentReason(progressing.reason) ?? "no reason given";
    return { state: "stalled", detail: `Progressing=False (${reason}); ${counts}${pull}` };
  }
  if (settledView(v)) return { state: "settled" };
  const generation = n("generation");
  const observed = n("observedGeneration");
  const behind = generation !== null && (observed === null || observed < generation);
  return {
    state: "pending",
    detail: `${behind ? "the controller has not seen the newest generation; " : ""}${counts}${pull}`,
  };
}

/** What to do with a watched adoption now. */
export function judgeHealth(
  j: AdoptionJournal,
  now_ms: number,
  health: HealthRead,
): "wait" | "narrow" | "rollback" | "hold" {
  if (health === "failed") return "rollback";
  if (j.phase === "held") return health === "ok" ? "narrow" : "wait";
  if (now_ms - j.since_ms < HEALTH_WINDOW_MS) return "wait";
  return health === "ok" ? "narrow" : "hold";
}

const version = (f: FloorFacts | null, sha: string) => f?.version ?? sha.slice(0, 12);

/** Keep completed journal entries readable by the release that the gate just restored. */
function complete(j: AdoptionJournal, phase: "settled" | "rolled_back", since_ms: number): AdoptionJournal {
  const { previous_proven: _previous, missing_read: _read, ...row } = j;
  return { ...row, phase, since_ms, code: phase === "rolled_back" ? "GATE_ADOPT_ROLLED_BACK" : null };
}

export function starting(target: AdoptionView, now: number): AdoptionJournal {
  return {
    record_sha256: target.body_sha256,
    release_sha256: target.release_sha256,
    previous_sha256: null,
    rolled_back_from: null,
    kube_plan_sha256: null,
    phase: "applying",
    since_ms: now,
    code: null,
  };
}

/** The bell's adoption step: start an effective adoption, watch it, narrow it, or roll it back. */
export async function adoptionStep(
  deps: AdoptionStepDeps,
  i: AdoptionInput,
  observe: (target: AdoptionView, measure: () => Promise<AdoptionOutcome>) => Promise<AdoptionOutcome> = (
    _target,
    measure,
  ) => measure(),
): Promise<AdoptionOutcome> {
  const binding = bindingAdoption(i.adoptions, deps.vouched, deps.facts);
  const floors: NonNullable<AdoptionOutcome["record"]>[] = [];
  if (binding.ok) {
    for (const { adoption, issues } of binding.void) {
      const sha = adoption.body_sha256;
      const floor = issues.find((issue) => issue.code === "ROLLBACK_BELOW_FLOOR");
      if (!sha || !floor) continue;
      const outcome = await observe(adoption, async () => ({
        adoption: i.last,
        plans: [],
        record: { record_sha256: sha, refusal: floor.code, decidedBy: gateDecision },
      }));
      if (outcome.record) floors.push(outcome.record);
    }
  }
  const target = binding.ok ? binding.binding?.adoption : i.adoptions.filter((a) => a.lane === "effective").at(-1);
  const measure = () => stepBinding(deps, i, binding);
  const result = target?.body_sha256 ? await observe(target, measure) : await measure();
  return floors.length ? { ...result, floors, record: result.record ?? floors.at(-1) ?? null } : result;
}

async function stepBinding(
  deps: AdoptionStepDeps,
  i: AdoptionInput,
  binding: BindingResult<FloorFacts>,
): Promise<AdoptionOutcome> {
  const last = i.last;
  if (!binding.ok) {
    const target = i.adoptions.filter((a) => a.lane === "effective").at(-1);
    const record = target?.body_sha256;
    return {
      adoption: last ?? (target ? starting(target, i.now_ms) : null),
      plans: [],
      record: record ? { record_sha256: record, proof: binding.proof } : null,
    };
  }
  if (binding.binding === null) return { adoption: last, plans: [], record: null };
  const target = binding.binding.adoption;
  const record = target.body_sha256;
  const prior = record === null ? null : await refusedRecord(deps.head.store, record);
  if (record !== null && prior?.refusal)
    return {
      adoption: last,
      plans: [],
      record: { record_sha256: record, refusal: prior.refusal },
    };
  const delivery = deliveryOf(i.params);

  const plans: AdoptionPlan[] = [];
  const reported = (refusal: GateCode | null, decidedBy: RefusalAuthority | undefined): AdoptionOutcome["record"] =>
    record === null ? null : { record_sha256: record, refusal, decidedBy };
  const measured = (proof: AdoptionProof) => (record === null ? null : { record_sha256: record, proof });
  const initial = starting(target, i.now_ms);
  const healthOf = (sha: Hex64, previous?: Hex64) => deps.health(sha, previous).catch(() => unread("workload listing"));
  const deliver = async (sha: Hex64, previous?: Hex64) => {
    if (deps.runtime !== undefined) {
      const result = await deps.runtime(sha, previous);
      plans.push({
        kube_plan_sha256: null,
        runtime_plan_sha256: result.plan_sha256,
        executed: result.executed,
        refusals: result.refusal === null ? [] : [result.refusal],
      });
      return {
        code: result.refusal,
        decidedBy: result.decidedBy,
        proof: result.proof,
        kube_plan_sha256: null,
      } as const;
    }
    const result = await adoptionAttempt(deps.head, record, `union-${sha}`, (head) =>
      driveRelease({ ...deps, head }, sha, delivery, previous),
    );
    const code = result.ok ? null : result.code;
    plans.push({
      kube_plan_sha256: result.kube_plan_sha256,
      executed: result.ok,
      refusals: code === null ? [] : [code],
    });
    return {
      code,
      decidedBy: gateDecision as typeof gateDecision,
      proof: result.ok ? undefined : result.proof,
      kube_plan_sha256: result.kube_plan_sha256,
    } as const;
  };

  // Genesis follows setup delivery. A bell can confirm it without redelivering it or changing admission.
  if ((last === null && record === null) || (last?.phase === "delivered" && last.record_sha256 === record)) {
    const supported = deps.hasDigestEvidence(target.release_sha256);
    const adoption: AdoptionJournal = last ?? {
      record_sha256: record,
      release_sha256: target.release_sha256,
      previous_sha256: null,
      rolled_back_from: null,
      kube_plan_sha256: null,
      phase: "delivered",
      since_ms: i.now_ms,
      code: supported ? "GATE_ADOPT_HEALTH_UNPROVEN" : "GATE_ADOPT_DIGEST_EVIDENCE_MISSING",
    };
    const health = supported ? await healthOf(target.release_sha256) : mismatch("release format", "present", "absent");
    if (health !== "failed" && health.kind === "proven")
      return { adoption: complete(adoption, "settled", i.now_ms), plans, record: null, verified: true };
    return {
      adoption: { ...adoption, ...(health !== "failed" ? { missing_read: health.read } : {}) },
      plans,
      record: null,
    };
  }

  if (!deps.hasDigestEvidence(target.release_sha256)) {
    return { adoption: initial, plans, record: measured(mismatch("release format", "present", "absent")) };
  }

  let j = last;
  // An explicit effective return can reuse the last rollout's measured baseline even when its pods are mixed.
  // Keep the prior union only when it already returned to this same release.
  if (last?.previous_proven === true && last.record_sha256 !== record) {
    if (last.phase === "rolling_back" && last.release_sha256 === target.release_sha256) {
      j = { ...last, record_sha256: record };
    } else if (last.previous_sha256 === target.release_sha256) {
      j = {
        ...last,
        record_sha256: record,
        phase: "rolling_back",
        release_sha256: target.release_sha256,
        previous_sha256: null,
        rolled_back_from: last.release_sha256,
        kube_plan_sha256: null,
        since_ms: i.now_ms,
        code: null,
      };
    }
  }
  const sameAdoption = j !== null && j.record_sha256 === record && j.phase !== "applying";
  if (!sameAdoption) {
    // A new adoption (or one whose delivery has not completed yet): deliver it, with the running release kept as the
    // rollback target.
    const retry = last?.phase === "applying" && last.record_sha256 === record;
    const previous =
      retry && last.previous_proven === true
        ? last.previous_sha256
        : await deps.running(target.release_sha256, record).catch(() => null);
    if (typeof previous !== "string") {
      return { adoption: retry ? last : initial, plans, record: measured(previous ?? unread("workload listing")) };
    }

    // A fresh approval of the already-running image still checks the administrator's two-generation manifest.
    // Recover its outgoing generation from the same release's journal without granting a new rollback target.
    const retained =
      !deps.runtime && previous === target.release_sha256 && last?.release_sha256 === previous
        ? (last.rolled_back_from ?? last.previous_sha256)
        : null;
    const d = await deliver(target.release_sha256, retained ?? previous);
    const adoption: AdoptionJournal = {
      record_sha256: record,
      release_sha256: target.release_sha256,
      previous_sha256: previous === target.release_sha256 ? retained : previous,
      ...(previous !== target.release_sha256 ? { previous_proven: true as const } : {}),
      rolled_back_from: null,
      kube_plan_sha256: d.kube_plan_sha256,
      phase: d.code === null ? "watching" : "applying",
      since_ms: i.now_ms,
      code: d.code,
    };
    if (d.proof)
      return { adoption, plans, record: measured(d.proof), ...(d.proof.kind === "proven" ? { verified: true } : {}) };
    if (d.code === "GATE_CODE_MISMATCH" || d.code === "GATE_ADOPT_HEALTH_UNPROVEN") {
      return {
        adoption: { ...adoption, phase: "applying", code: "GATE_ADOPT_HEALTH_UNPROVEN" },
        plans,
        record: record === null ? null : { record_sha256: record, proof: unprovedGate },
      };
    }
    if (
      d.code === null ||
      d.code === "GATE_KUBE_ROLLOUT_PENDING" ||
      d.code === "GATE_ATTEMPT_UNKNOWN" ||
      d.code === "GATE_ATTEMPT_UNRECORDED" ||
      d.code === "GATE_EXECUTE_PENDING" ||
      adoption.previous_proven !== true ||
      (await healthOf(target.release_sha256, previous)) !== "failed"
    ) {
      if (record !== null && d.code !== null && d.code !== "GATE_PARAM_NOT_READ" && !writerPending(d.code)) {
        return { adoption: { ...adoption, phase: "held" }, plans, record: reported(d.code, d.decidedBy) };
      }
      return { adoption, plans, record: null, ...(d.code === null ? { verified: true } : {}) };
    }
    j = adoption;
  }

  if (j === null) return { adoption: null, plans, record: null };
  if (j.phase === "settled" || j.phase === "rolled_back") {
    const health = await healthOf(j.release_sha256);
    if (
      j.phase === "settled" &&
      j.release_sha256 === target.release_sha256 &&
      delivery === "setup" &&
      !deps.runtime &&
      deps.egressConfig &&
      i.webhookHosts !== undefined
    ) {
      const wanted = await deps.egressConfig(i.webhookHosts, j.release_sha256).catch(() => null);
      const pin = health !== "failed" && health.kind === "proven" ? health.egressConfigSha16 : undefined;
      if (!wanted || !pin) {
        plans.push({
          kube_plan_sha256: null,
          executed: false,
          refusals: [wanted ? "GATE_KUBE_ROLLOUT_PENDING" : "GATE_PARAM_NOT_READ"],
        });
        return { adoption: j, plans, record: null };
      }
      if (pin !== wanted.pin || wanted.policies.size) {
        const result = await syncEgress(deps, j.release_sha256, wanted, pin !== wanted.pin);
        const fresh = result.ok ? await healthOf(j.release_sha256) : null;
        const ready = fresh && fresh !== "failed" && fresh.kind === "proven" && fresh.egressConfigSha16 === wanted.pin;
        plans.push({
          kube_plan_sha256: result.kube_plan_sha256,
          executed: !!ready,
          refusals: !result.ok ? [result.code] : ready ? [] : ["GATE_KUBE_ROLLOUT_PENDING"],
        });
        if (!ready) return { adoption: j, plans, record: null };
      }
    }
    return {
      adoption: j,
      plans,
      record: null,
      ...(health !== "failed" && health.kind === "proven" ? { verified: true } : {}),
    };
  }

  const finishingRollback = j.phase === "rolling_back";
  const observation = await healthOf(
    j.release_sha256,
    j.previous_proven ? ((finishingRollback ? j.rolled_back_from : j.previous_sha256) ?? undefined) : undefined,
  );
  const health: HealthRead = observation === "failed" ? "failed" : observation.kind === "proven" ? "ok" : null;
  if (!finishingRollback && observation !== "failed" && observation.kind === "mismatch")
    return { adoption: j, plans, record: measured(observation) };
  const pending = observation !== "failed" && observation.kind === "unread" ? measured(observation) : null;
  const action = finishingRollback ? "rollback" : judgeHealth(j, i.now_ms, health);
  if (action === "wait") return { adoption: j, plans, record: pending };

  if (action === "hold") {
    const detail = `${version(deps.facts(j.release_sha256), j.release_sha256)}: workload health was unproved in the 30 minutes after adoption; neither narrowed nor rolled back`;
    await deps.tellOwner("GATE_ADOPT_HEALTH_UNPROVEN", detail).catch(() => false);
    return {
      adoption: { ...j, phase: "held", since_ms: i.now_ms, code: "GATE_ADOPT_HEALTH_UNPROVEN" },
      plans,
      record: pending,
    };
  }

  if (action === "narrow") {
    if (j.kube_plan_sha256 === null)
      return {
        adoption: complete(j, "settled", i.now_ms),
        plans,
        record: measured(proven),
      };
    const plan = j.kube_plan_sha256;
    const n = await adoptionAttempt(deps.head, record, `narrow-${plan}`, (head) =>
      narrowRelease({ ...deps, head }, plan),
    );
    plans.push({ kube_plan_sha256: j.kube_plan_sha256, executed: n.ok, refusals: n.ok ? [] : [n.code] });
    return {
      adoption: n.ok
        ? complete(j, "settled", i.now_ms)
        : { ...j, phase: writerPending(n.code) ? j.phase : "held", code: n.code },
      plans,
      record: n.ok ? measured(proven) : n.proof ? measured(n.proof) : reported(n.code, gateDecision),
    };
  }

  // Roll back: to the adopted release that ran before, within the floors the failing release binds.
  const failedSha = finishingRollback ? j.rolled_back_from : j.release_sha256;
  const failing = failedSha === null ? null : deps.facts(failedSha);
  const prev = finishingRollback ? j.release_sha256 : j.previous_sha256;
  const prevFacts = prev === null ? null : deps.facts(prev);
  const hold = async (
    code: GateCode,
    why: string,
    decidedBy: RefusalAuthority | undefined,
  ): Promise<AdoptionOutcome> => {
    const detail = `${version(failing, j.release_sha256)} failed workload health and was not rolled back: ${why}`;
    await deps.tellOwner("GATE_ADOPT_UNHEALTHY", detail.slice(0, 1024)).catch(() => false);
    return { adoption: { ...j, phase: "held", since_ms: i.now_ms, code }, plans, record: reported(code, decidedBy) };
  };
  if (prev !== null && (prevFacts === null || failing === null))
    return { adoption: j, plans, record: measured(unread("release history")) };
  if (prev !== null && !deps.hasDigestEvidence(prev))
    return { adoption: j, plans, record: measured(mismatch("release format", "present", "absent")) };
  if (prev === null || prevFacts === null || failing === null || j.previous_proven !== true) {
    return hold("GATE_ADOPT_UNHEALTHY", "no previous adopted release the install service can load", gateDecision);
  }
  const standing = deps.deliverable(prev);
  if (!standing.ok && standing.unread) {
    // Say so once, then try again on each bell: a failed read must not settle that the release cannot come back.
    const told =
      j.missing_read === "release history" ||
      (await deps
        .tellOwner(
          "GATE_ADOPT_UNHEALTHY",
          `${version(failing, j.release_sha256)} failed workload health and is not rolled back yet: ${version(prevFacts, prev)}, which ran before, or the release index could not be read. The install service tries again on its next check`,
        )
        .catch(() => false));
    return {
      adoption: told ? { ...j, missing_read: "release history" } : j,
      plans,
      record: measured(unread("release history")),
    };
  }
  if (!standing.ok) {
    return hold(
      "GATE_ADOPT_UNHEALTHY",
      `${version(prevFacts, prev)}, which ran before, cannot be put back (${standing.why}); approve a newer release`,
      gateDecision,
    );
  }
  const judged = judgeRollback({
    target: prevFacts,
    binding: failing,
    index_minimum: deps.indexMinimum(),
    below_floor: target.release_sha256 === prev && target.below_floor,
  });
  const issue = judged.issues[0];
  if (issue !== undefined) return hold(issue.code, issue.detail, gateDecision);
  const back =
    finishingRollback && j.kube_plan_sha256 !== null
      ? { code: null, kube_plan_sha256: j.kube_plan_sha256 }
      : await deliver(prev, failedSha ?? undefined);
  const returning: AdoptionJournal = {
    ...j,
    release_sha256: prev,
    previous_sha256: null,
    rolled_back_from: failedSha,
    kube_plan_sha256: back.code === null ? back.kube_plan_sha256 : null,
    phase: "rolling_back",
    code: back.code,
  };
  if (back.code !== null) {
    if ("proof" in back && back.proof) return { adoption: returning, plans, record: measured(back.proof) };
    if (back.code === "GATE_CODE_MISMATCH")
      return {
        adoption: { ...returning, code: "GATE_ADOPT_HEALTH_UNPROVEN" },
        plans,
        record: record === null ? null : { record_sha256: record, proof: unprovedGate },
      };
    if (writerPending(back.code) || back.code === "GATE_PARAM_NOT_READ")
      return { adoption: returning, plans, record: null };
    return hold(back.code, "the install service could not return to the previous release", back.decidedBy);
  }
  if (back.kube_plan_sha256 === null) {
    const restored = await healthOf(prev, failedSha ?? undefined);
    if (restored === "failed" || restored.kind !== "proven") {
      return {
        adoption: returning,
        plans,
        record: measured(restored === "failed" ? unread("workload listing") : restored),
      };
    }
  } else {
    const plan = back.kube_plan_sha256;
    const narrowed = await adoptionAttempt(deps.head, record, `narrow-${plan}`, (head) =>
      narrowRelease({ ...deps, head }, plan),
    );
    plans.push({
      kube_plan_sha256: back.kube_plan_sha256,
      executed: narrowed.ok,
      refusals: narrowed.ok ? [] : [narrowed.code],
    });
    if (!narrowed.ok) {
      if (narrowed.proof) return { adoption: returning, plans, record: measured(narrowed.proof) };
      if (!writerPending(narrowed.code))
        return hold(
          narrowed.code,
          "the install service could not finish returning to the previous release",
          gateDecision,
        );
      return { adoption: { ...returning, code: narrowed.code }, plans, record: reported(narrowed.code, gateDecision) };
    }
  }
  const detail = `${version(failing, failing.release_sha256)} failed workload health during the adoption watch; the install service put ${version(prevFacts, prev)} back`;
  await deps.tellOwner("GATE_ADOPT_ROLLED_BACK", detail.slice(0, 1024)).catch(() => false);
  return {
    adoption: complete(returning, "rolled_back", i.now_ms),
    plans,
    verified: true,
    record: target.release_sha256 === prev ? measured(proven) : reported("GATE_ADOPT_ROLLED_BACK", gateDecision),
  };
}

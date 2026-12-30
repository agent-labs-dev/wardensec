import { FACT_PARAMETERS, type KubeApplyProgress } from "../gate/api.js";
import {
  BOOTSTRAP_CLOSE_COMMAND,
  type BootstrapWindowState,
  bootstrapExpiredLine,
  bootstrapRoleProof,
  bootstrapWindowState,
  CLOSE_PROOF_NEXT,
  narrowingChanges,
} from "../gate/mode.js";
import type { AwsCaller } from "../install/aws-call.js";
import { bootstrapCloseProof, type EcsBootstrapProof } from "../install/bootstrap-proof.js";
import type { ChartRelease } from "../install/context.js";
import { R11 } from "../install/copy.js";
import { ECS_R11 } from "../install/ecs-copy.js";
import {
  ECS_CLUSTER,
  ECS_SERVICES,
  type EcsReadiness,
  familyOf,
  guarded,
  imagePullReason,
  readTasks,
} from "../install/ecs-ready.js";
import { CONTROLLER_COMMANDS, type ControllerCode, type ControllersSummary } from "../install/kube/controllers.js";
import type { ReleaseImage as PolicyImage } from "../install/kube/images-policy.js";
import { CLUSTER_PREREQUISITES } from "../install/kube/prerequisites.js";
import { kubeDetail } from "../install/kube/status-words.js";
import { sha256Hex } from "../model/primitives.js";
import { recordedReleaseCommand, releaseCommand, shortCommand } from "../release/command.js";
import { usesInstallImage } from "../release/image-source.js";
import {
  applyBootstrapStackChange,
  bootstrapChangeAttempt,
  type InitialGateDeployment,
  readStack,
  type StackRead,
  stuckGateLines,
} from "./a06c.js";
import { awsReadFailure } from "./aws-failure-words.js";
import { allRefusals, type GateClient, type HeadKubePlanView, type Ledger, readImagesPolicy } from "./gate-client.js";
import { performedDoLine } from "./performed.js";
import { fieldName, type GateReview, gateParameterChanges, gateReview } from "./plan.js";
import { raiseSetupRefusal } from "./refusal.js";

// Act A11 (wiring audit 2 B4, B9): the chart's first deploy, through the gate's bootstrap window.

export async function bootstrapStackFailure(
  ecs: { reads: EcsReadiness; image: string | null; stack: string } | null,
  applyStarted: Date,
  failure: string,
): Promise<string> {
  if (ecs === null) return `${failure}.`;
  const events = ECS_R11.stackEventsFix(ecs.stack);
  if (ecs.image === null) return `${failure}. ${ECS_R11.pullImageUnread} ${events}`;
  let unread = false;
  for (const serviceName of ECS_SERVICES) {
    const stopped = await guarded(() => readTasks(ecs.reads, ECS_CLUSTER, { desired: "STOPPED", serviceName }));
    if (!stopped.read) {
      unread = true;
      continue;
    }
    for (const task of stopped.value) {
      if (
        familyOf(task.taskDefinition) !== serviceName ||
        task.lastStatus !== "STOPPED" ||
        task.startedAt !== null ||
        task.createdAt === null ||
        task.createdAt < applyStarted ||
        task.containers.length !== 1 ||
        task.containers[0]?.image !== ecs.image
      )
        continue;
      const reason = imagePullReason(task);
      if (reason !== null) return `${failure}. ${ECS_R11.pullFailed(serviceName, reason)} ${ECS_R11.pullFix}`;
    }
  }
  return [`${failure}.`, ...(unread ? [ECS_R11.pullUnread] : []), events].join(" ");
}

const STACK_POLLS = 360;
/**
 * The narrow's wait for the console and egress rollouts. The 600 s progress deadline restarts each step and a roll is
 * two steps (2 replicas, maxSurge 0), so a progressing roll can take two deadlines; a failed one reports at once.
 */
export const ROLLOUT_WAIT_MS = 2 * 600_000 + 60_000;
export const ROLLOUT_POLL_MS = 10_000;
// The gate caps detail at 1024 characters; a prerequisite's sentence exceeds 300.
const printable = (s: string) => (/^[ -~]{0,1024}$/.test(s) ? s : "(unprintable)");

/**
 * Where A11 stopped, from what it did: before anything was applied (`plan`), in the apply that writes the objects
 * (`union`), or in the last pass that narrows the images policy to this release once the pods are proved (`narrow`).
 */
export type A11Stage = "plan" | "union" | "narrow";

export type A11Result =
  | {
      state: "applied";
      plan_sha256: string;
      objects: number;
      policyWrites: number;
      controllers: ControllersSummary | null;
    }
  | { state: "not_executed" }
  /**
   * `applied`: the objects this run's completed passes applied, as the install service counted them. `waitedMs`: how
   * long A11 waited for the rollout, when it stopped because that wait was spent. `phaseApplied` counts confirmed
   * writes in the refused pass, when the service could account for them.
   */
  | {
      state: "refused";
      code: string;
      detail: string;
      stage: A11Stage;
      applied: number;
      phaseApplied?: number;
      phaseUnknown?: true;
      waitedMs?: number;
    };

export interface A11Deps {
  /** The gate's bootstrap transport (gate-client.ts transportFor); null otherwise. */
  readonly gate: GateClient | null;
  readonly releaseSha256: string;
  /** Nothing is applied unless it answers yes. */
  confirm(plan: HeadKubePlanView): Promise<boolean>;
  readonly resumePlan?: string;
  /** A timer when absent. */
  readonly sleep?: (ms: number) => Promise<void>;
  /** The wall clock when absent. */
  readonly now?: () => number;
  readonly pollMs?: number;
}

/** The gate's plan of the verified chart, the typed act id, then union and narrow. */
export async function runA11(deps: A11Deps): Promise<A11Result> {
  let stage: A11Stage = "plan";
  let applied = 0;
  let policyWrites = 0;
  const stop = (code: string, detail: string, progress?: KubeApplyProgress, waitedMs?: number): A11Result => ({
    state: "refused",
    code,
    detail: kubeDetail(detail),
    stage,
    applied,
    ...(progress === undefined ? {} : { phaseApplied: progress.acknowledged }),
    ...(progress?.unconfirmed === true ? { phaseUnknown: true } : {}),
    ...(waitedMs === undefined ? {} : { waitedMs }),
  });
  if (deps.gate === null) {
    return stop(
      raiseSetupRefusal("GATE_OP_UNAVAILABLE", "APPROVED"),
      "the chart is deployed by the install service in its bootstrap window before the first signature; after the first signature a release moves only by release.adopt",
    );
  }
  let planSha = deps.resumePlan;
  if (planSha === undefined) {
    const planned = await deps.gate.send({ op: "kube.plan", release_sha256: deps.releaseSha256, index_chain: [] });
    if (!planned.ok) return stop(planned.code, planned.detail);
    if (planned.op !== "kube.plan" || planned.plan.executor !== "gate") {
      return stop(
        raiseSetupRefusal("GATE_ANSWER_INVALID", "APPROVED"),
        "the install service did not answer a chart plan",
      );
    }
    const plan = planned.plan;
    if (plan.release_sha256 !== deps.releaseSha256) {
      return stop(
        raiseSetupRefusal("GATE_ANSWER_INVALID", "APPROVED"),
        "the install service planned another release than the one this workstation verified",
      );
    }
    if (plan.delivery !== "setup")
      return stop(
        raiseSetupRefusal("GATE_ANSWER_INVALID", "APPROVED"),
        "a first install's chart is delivered by setup",
      );
    if (!(await deps.confirm(plan))) return { state: "not_executed" };
    planSha = plan.plan_sha256;
  }
  let controllers: ControllersSummary | null = null;
  const sleep = deps.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const now = deps.now ?? Date.now;
  for (const phase of ["union", "narrow"] as const) {
    stage = phase;
    let out = await deps.gate.send({
      op: "kube.apply",
      plan_sha256: planSha,
      phase,
      ...(deps.resumePlan !== undefined && phase === "union" ? { resume_only: true } : {}),
    });
    // Keep the rollout's images admitted until the service confirms that every pod uses the release image.
    if (phase === "narrow") {
      const from = now();
      while (!out.ok && out.code === "GATE_KUBE_ROLLOUT_PENDING" && now() - from < ROLLOUT_WAIT_MS) {
        await sleep(deps.pollMs ?? ROLLOUT_POLL_MS);
        out = await deps.gate.send({ op: "kube.apply", plan_sha256: planSha, phase });
      }
      if (!out.ok && out.code === "GATE_KUBE_ROLLOUT_PENDING") {
        return stop(out.code, out.detail.replace(/;? ask again\.?$/, ""), out.progress, now() - from);
      }
    }
    if (!out.ok) return stop(out.code, out.detail, out.progress);
    if (out.op !== "kube.apply" || out.phase !== phase) {
      return stop(
        raiseSetupRefusal("GATE_ANSWER_INVALID", "APPROVED"),
        "the install service did not confirm this apply pass",
      );
    }
    if (phase === "union") {
      applied = out.progress.acknowledged;
      controllers = out.controllers ?? null;
    } else {
      policyWrites = out.progress.acknowledged;
    }
  }
  return { state: "applied", plan_sha256: planSha, objects: applied, policyWrites, controllers };
}

const CONTROLLERS_SAID: Readonly<Record<ControllersSummary, string>> = Object.freeze({
  settled:
    "Both cluster controllers answered: the External Secrets controller (ESO) marked Warden's secrets Ready and the AWS Load Balancer Controller reconciled the console's binding.",
  absent:
    "The install service found none of the SecretStore, ExternalSecrets or TargetGroupBinding it had just applied, so R11 says nothing is applied yet.",
  unread:
    "The install service could not read whether the External Secrets controller (ESO) and the AWS Load Balancer Controller act on Warden's objects: the cluster refused the read. R11 says not read until a later apply measures them.",
  unmeasured:
    "The install service did not measure whether both cluster controllers still act on Warden's objects: its apply left the SecretStore, ExternalSecrets or TargetGroupBinding as they were, so their status is from an earlier apply.",
});

/** The count, and what the controllers were measured to do. */
export function a11AppliedLines(out: Extract<A11Result, { state: "applied" }>): string[] {
  return [
    "",
    `A11 finished. Apply requests acknowledged: ${out.objects} in the object pass, ${out.policyWrites} in the policy pass. R11 answers whether the console is up.`,
    ...(out.controllers === null ? [] : [CONTROLLERS_SAID[out.controllers]]),
  ];
}

/**
 * The gate's refusal describes the fault. Setup chooses the next command and reports what the gate confirmed.
 */
export function a11RefusalLines(
  out: Extract<A11Result, { state: "refused" }>,
  cluster: string,
  release?: string,
): string[] {
  const { code } = out;
  let detail = out.detail;
  if (out.stage === "plan" && code === "GATE_KUBE_REFUSED" && /Namespace|ClusterRole|AdmissionPolicy/.test(detail)) {
    detail += `. Run ${recordedReleaseCommand("setup", "eks-access", [], release)} and have your cluster administrator review and apply the manifest it saves`;
  }
  if (code === "GATE_TRANSPORT_ABSENT") {
    detail =
      out.stage === "plan"
        ? "the install service did not return a usable plan"
        : "the install service did not confirm the apply result";
  } else if (code === "GATE_KUBE_ROLLOUT_STALLED") {
    detail = detail.split(". Read the cause:", 1)[0] ?? detail;
  }
  if (out.stage === "narrow") {
    detail = detail.replace(
      /[.;] (?:both images remain admitted|The images policy still admits both releases)\.?$/,
      "",
    );
  }
  const prerequisite =
    code === "GATE_KUBE_PREREQUISITE"
      ? CLUSTER_PREREQUISITES.find(({ sentence }) => detail === sentence || detail.startsWith(`${sentence} Object `))
      : undefined;
  const controller = Object.hasOwn(CONTROLLER_COMMANDS, code) ? CONTROLLER_COMMANDS[code as ControllerCode] : undefined;
  const diagnosis = prerequisite?.command(cluster) ?? controller;
  const reason =
    prerequisite !== undefined || controller !== undefined
      ? detail
      : out.waitedMs !== undefined
        ? `${code}: A11 waited ${minutes(out.waitedMs)} for the rollout, and it is still not finished: ${detail}.`
        : `${code}: ${detail}.`;
  return [`A11 stopped: ${reason}`, ...a11AppliedSoFar(out), ...a11NextStep(code, detail, diagnosis)];
}

const minutes = (ms: number) => {
  const n = Math.max(1, Math.round(ms / 60_000));
  return `${n} ${n === 1 ? "minute" : "minutes"}`;
};

function a11AppliedSoFar(out: Extract<A11Result, { state: "refused" }>): string[] {
  const count = `Apply requests acknowledged: ${out.phaseApplied ?? "unknown"}.`;
  const unknown = out.phaseUnknown === true ? ["The result of the last apply request is unknown."] : [];
  switch (out.stage) {
    case "plan":
      return ["A11 stopped at planning. Nothing was applied."];
    case "union":
      return [
        `A11 stopped during the object apply. ${count}`,
        ...unknown,
        "A11 did not start narrowing the images policy.",
      ];
    case "narrow":
      return [
        `A11 finished the object apply. Apply requests acknowledged: ${out.applied}.`,
        ...(out.waitedMs !== undefined && out.phaseApplied === 0 && out.phaseUnknown !== true
          ? [`A11 was waiting for the rollout before the first policy write. ${count}`]
          : [`Policy pass. ${count}`, ...unknown, "A11 did not confirm the images policy was narrowed."]),
      ];
  }
}

const EXPIRY_RECOVERY =
  "If bootstrap access expired 72 hours after A02 and the install is unfinished, the account administrator runs warden uninstall and starts again from A02.";

function a11RetryLines(when: string): string[] {
  return [
    `${when} Setup reads the current step and asks you to approve a fresh plan if another apply is needed. ${EXPIRY_RECOVERY}`,
    `  ${shortCommand("setup")}`,
  ];
}

function a11NextStep(code: string, detail: string, diagnosis: string | undefined): string[] {
  if (code === "GATE_DEPLOY_WINDOW_BUSY") {
    return a11RetryLines("Rerun setup after the wait.");
  }
  if (code === "GATE_TRANSPORT_ABSENT" || code === "GATE_BOOTSTRAP_CLOSED" || code === "GATE_OP_UNAVAILABLE") {
    return a11RetryLines("Rerun setup to check where the install stopped.");
  }
  if (code === "RELEASE_IMAGE_MISSING") {
    return [
      "Review the image import step first:",
      `  ${shortCommand("setup", "show", ["--step", "A03"])}`,
      ...a11RetryLines("Rerun setup once the signed image is available."),
    ];
  }
  if (diagnosis !== undefined) {
    return [
      "Check the prerequisite or controller first:",
      `  ${diagnosis}`,
      ...a11RetryLines("Rerun setup once the prerequisite or controller is ready."),
    ];
  }
  let blocker = "";
  if (code === "GATE_KUBE_ROLLOUT_PENDING" || code === "GATE_KUBE_ROLLOUT_STALLED") {
    blocker = detail.includes("cannot pull the signed image")
      ? " once the runtime can pull the signed image"
      : " once the rollout is healthy";
  } else if (code === "GATE_KUBE_DRIFT") {
    blocker = " after checking the reported difference";
  } else if (code === "GATE_KUBE_REFUSED") {
    blocker = detail.endsWith("KUBE_UNAVAILABLE")
      ? " once the cluster API is reachable"
      : " after resolving the reported fault";
  }
  return a11RetryLines(`It is safe to rerun setup${blocker}.`);
}

/** Drawn from the plan alone. */
export function a11PlanLines(plan: HeadKubePlanView): string[] {
  const count = (action: string) => plan.objects.filter((o) => o.action === action).length;
  return [
    "",
    `The install service rendered release ${plan.release_sha256.slice(0, 16)} with its own reads and planned it:`,
    `  values sha256:${plan.values_sha256.slice(0, 16)}, delivery ${plan.delivery}, plan ${plan.plan_sha256.slice(0, 16)}`,
    `  ${plan.objects.length} objects: ${count("create")} to create, ${count("modify")} to change, ${count("unchanged")} unchanged${count("adopt") ? `, ${count("adopt")} to adopt` : ""}`,
    ...[...plan.objects]
      .sort((a, b) => Number(a.namespace !== null) - Number(b.namespace !== null))
      .map(
        (o) =>
          `  ${o.action} ${o.kind} ${o.namespace === null ? `${o.name} (cluster-wide)` : `${o.namespace}/${o.name}`}${o.action === "adopt" ? ` UID ${o.live_uid}` : ""}`,
      ),
    ...(plan.objects.some((o) => o.kind === "ValidatingAdmissionPolicy" && o.name === "wardensec-guard")
      ? [
          "  Outside wardensec, the guard protects Warden cluster roles and bindings, Warden service accounts, secret paths and target groups.",
        ]
      : []),
  ];
}

type CloseOutcome =
  | { state: "closed" }
  | { state: "already" }
  | { state: "not_executed" }
  | { state: "expired"; detail: string }
  /** The host's workload proof has not settled. */
  | { state: "not_narrowed" | "not_proven"; detail: string }
  | { state: "closed_unverified" | "unread"; detail: string }
  | { state: "refused"; detail: string };

export type CloseResult = CloseOutcome & { readonly window?: BootstrapWindowState | null };

export type CloseRow = { action: string; logicalId: string; resourceType: string; replacement: string };

export interface CloseDeps {
  readonly aws: AwsCaller;
  readonly gate: GateClient | null;
  readonly releaseSha256: string;
  readonly image: PolicyImage;
  readonly ecs?: EcsBootstrapProof;
  readonly initial?: InitialGateDeployment;
  /** Nothing executes unless it answers yes. */
  readonly approvedGateHash?: string;
  readonly unknownChangeField?: (name: string) => void;
  readonly refusedChangeRows?: (changeSetId: string, rows: readonly unknown[]) => void;
  confirm(rows: readonly CloseRow[], review: GateReview, changed: Record<string, string>): Promise<boolean>;
  sleep(ms: number): Promise<void>;
  readonly pollMs?: number;
  readonly now?: () => number;
}

/** The close changes the condition on the install service role. */
export async function closeBootstrap(deps: CloseDeps): Promise<CloseResult> {
  let live: StackRead | null;
  try {
    live = await readStack(deps.aws, "wardensec-gate", { conclusive: true });
  } catch (error) {
    return {
      state: "unread",
      detail: `a settled wardensec-gate stack could not be verified. ${awsReadFailure("cloudformation", "DescribeStacks", error)}`,
      window: null,
    };
  }
  const out = await closeBootstrapFromRead(deps, live);
  return out.state === "closed" || out.state === "already"
    ? out
    : { ...out, window: setupBootstrapState(live, (deps.now ?? Date.now)()) };
}

async function closeBootstrapFromRead(deps: CloseDeps, live: StackRead | null): Promise<CloseOutcome> {
  const stack = "wardensec-gate";
  const act = deps.ecs === undefined ? "a11" : "a11e";
  const set = { GateBootstrap: "no" };
  const attempt = live === null ? null : await bootstrapChangeAttempt(deps.aws, live, act, deps.initial, set);
  if (live === null || attempt === null) {
    return {
      state: "unread",
      detail: [`a settled ${stack} stack could not be verified`, ...stuckGateLines(live, deps.initial?.region)].join(
        "\n",
      ),
    };
  }
  if (!["yes", "no"].includes(live.parameters.GateBootstrap ?? ""))
    return { state: "unread", detail: "GateBootstrap could not be read as yes or no" };
  const closed = live.parameters.GateBootstrap === "no";
  if (deps.gate === null)
    return { state: "refused", detail: "the install service's bootstrap window is not reachable from here" };
  const gate = deps.gate;
  const ecs = deps.ecs;
  const proof = () =>
    bootstrapCloseProof(
      ecs === undefined
        ? { hosting: "eks", readPolicy: () => readImagesPolicy(gate, deps.releaseSha256), image: deps.image }
        : {
            hosting: "ecs",
            ...ecs,
            ...(ecs.sleep === undefined ? { sleep: deps.sleep } : {}),
            ...(ecs.pollMs === undefined && deps.pollMs !== undefined ? { pollMs: deps.pollMs } : {}),
          },
    );
  const why = await proof();
  if (why !== null) {
    return { state: closed ? "closed_unverified" : ecs === undefined ? "not_narrowed" : "not_proven", detail: why };
  }
  if (closed) return { state: "already" };
  if (deps.initial !== undefined) {
    let changedProof: string | null = null;
    const result = await applyBootstrapStackChange(
      {
        ...deps,
        checkClose(rows) {
          const role = rows.find(({ logicalId }) => logicalId === "GateRole");
          const reduction = bootstrapRoleProof(role);
          const issues = narrowingChanges(
            rows.map((row) => ({
              action: row.action,
              logical_id: row.logicalId,
              resource_type: row.resourceType,
              replacement: row.replacement,
            })),
            ecs !== undefined,
            reduction ?? undefined,
          );
          if (issues.length > 0) return issues[0]?.detail ?? "The bootstrap change would reach another resource.";
          return undefined;
        },
      },
      deps.initial,
      act,
      live.parameters,
      set,
      async (rows, token) => {
        const detail = await proof();
        if (detail !== null) return detail;
        const changed = { GateBootstrap: sha256Hex(set.GateBootstrap) };
        const approved = await deps.confirm(
          rows,
          { gateHash: token, fields: { "parameter GateBootstrap": changed.GateBootstrap } },
          changed,
        );
        if (!approved) return false;
        changedProof = await proof();
        return changedProof ?? true;
      },
      { stack, type: "UPDATE", attempt },
    );
    if (changedProof !== null) return { state: ecs === undefined ? "not_narrowed" : "not_proven", detail: result };
    return result === "done"
      ? { state: "closed" }
      : result === "stopped"
        ? { state: "not_executed" }
        : { state: "refused", detail: result };
  }
  const keeper = Object.fromEntries(
    Object.entries({ ...live.parameters, GateBootstrap: "no" }).filter(([key]) => !FACT_PARAMETERS.includes(key)),
  );
  const planned = await deps.gate.send({
    op: "plan",
    release_sha256: deps.releaseSha256,
    index_chain: [],
    stack,
    keeper_params: keeper,
    ...(deps.approvedGateHash === undefined ? {} : { preview: true }),
  });
  if (!planned.ok) {
    const detail = `${planned.code}: ${printable(planned.detail)}`;
    return planned.code === "GATE_BOOTSTRAP_CLOSED" ? { state: "expired", detail } : { state: "refused", detail };
  }
  if (planned.op !== "plan") return { state: "refused", detail: "the install service did not answer a plan" };
  const plan = planned.plan;
  const replacement = plan.changes.find((row) => row.replacement !== "False");
  if (replacement !== undefined) {
    return {
      state: "refused",
      detail: `replacement for ${fieldName(replacement.logical_id)} is ${fieldName(replacement.replacement)}. Expected False. ${CLOSE_PROOF_NEXT}`,
    };
  }
  const all = allRefusals(plan.refusals);
  if (all !== null) return { state: "refused", detail: `${all.code}: ${all.detail}` };
  if (
    plan.stack !== stack ||
    plan.release_sha256 !== deps.releaseSha256 ||
    plan.recovery !== undefined ||
    !plan.params.some((p) => p.name === "GateBootstrap" && p.value_sha256 === sha256Hex("no"))
  ) {
    return {
      state: "refused",
      detail: "the plan must set GateBootstrap=no on wardensec-gate. Read that stack and run setup show again",
    };
  }
  const bad = plan.changes.find((r) => r.action === "Remove" && !/AccessEntry|AccessPolicy/.test(r.resource_type));
  if (bad !== undefined)
    return { state: "refused", detail: `AWS would remove ${fieldName(bad.logical_id)} outside the bootstrap access` };
  const changed = gateParameterChanges(plan, live.parameters);
  const rows = plan.changes.map((c) => ({
    action: c.action,
    logicalId: fieldName(c.logical_id),
    resourceType: c.resource_type,
    replacement: c.replacement,
  }));
  const review = gateReview(plan, keeper, deps.approvedGateHash);
  for (const [name, value] of Object.entries(changed)) review.fields[`change to ${name}`] = sha256Hex(value);
  if (!(await deps.confirm(rows, review, changed))) return { state: "not_executed" };
  const applied = await deps.gate.send({ op: "apply", plan_sha256: review.gateHash });
  if (!applied.ok) {
    const detail = printable(applied.detail);
    if (ecs !== undefined && applied.code === "GATE_DRIFT") return { state: "not_proven", detail };
    return applied.code === "GATE_KUBE_DRIFT"
      ? { state: "not_narrowed", detail }
      : { state: "refused", detail: `${applied.code}: ${detail}` };
  }
  for (let i = 0; i < STACK_POLLS; i++) {
    const s = await readStack(deps.aws, stack);
    const status = s?.status ?? "";
    if (/_COMPLETE$/.test(status) && !/ROLLBACK/.test(status)) {
      return s?.parameters.GateBootstrap === "no"
        ? { state: "closed" }
        : { state: "refused", detail: `${stack} does not read back GateBootstrap=no` };
    }
    if (/(FAILED|ROLLBACK)/.test(status)) return { state: "refused", detail: `${stack} did not settle` };
    await deps.sleep(deps.pollMs ?? 5000);
  }
  return { state: "refused", detail: `${stack} did not settle within half an hour` };
}

export const BOOTSTRAP_CLOSE_EFFECT =
  "The close sets GateBootstrap=no on wardensec-gate and sets the wardensec:gate-bootstrap tag on GateRole to no. The install service uses this marker to refuse unsigned bootstrap operations. GateRole’s attached policy statements stay in place.";
const SETUP_CLOSE = `Run ${BOOTSTRAP_CLOSE_COMMAND} to close the stack with an approved setup session. Approve a fresh plan if the approval expired.`;

export function setupBootstrapState(live: StackRead | null, nowMs: number): BootstrapWindowState | null {
  return bootstrapWindowState({
    marker: live?.parameters.GateBootstrap,
    stackCreatedAtMs: live?.created_ms,
    nowMs,
  });
}

export function setupBootstrapLine(window: BootstrapWindowState | null | undefined): string {
  switch (window?.kind) {
    case "open":
      return `The install window is open until ${new Date(window.expiresMs).toISOString()} unless you close it first.`;
    case "expired_marker_unclosed":
      return bootstrapExpiredLine(window.expiresMs);
    case "closed":
      return window.expiresMs === null
        ? "The stack reads GateBootstrap=no."
        : `The stack reads GateBootstrap=no. Its 72-hour deadline is ${new Date(window.expiresMs).toISOString()}.`;
    default:
      return "Setup could not verify the install window's UTC deadline.";
  }
}

export function closeChangeLines(
  rows: readonly CloseRow[],
  hosting: "eks" | "ecs" = "eks",
  changed: Record<string, string> = {},
): string[] {
  return [
    "",
    `R11 reads ${hosting === "ecs" ? "A11e" : "A11"} done. ${BOOTSTRAP_CLOSE_EFFECT}`,
    ...Object.entries(changed)
      .filter(([k]) => k !== "GateBootstrap")
      .map(([name, digest]) => `  ${name}: ${digest === "removed" ? "removed" : `new value sha256 ${digest}`}`),
    "AWS's change list for wardensec-gate:",
    ...rows.map((r) => `  ${r.action} ${r.logicalId} (${r.resourceType}) replacement ${r.replacement}`),
  ];
}

export const CLOSED_LINES: readonly string[] = [
  "A11 is done and the install service's bootstrap window is closed (GateBootstrap=no). Nothing is left to approve.",
];

export function closeDueLines(
  hosting: "eks" | "ecs",
  release?: string,
  window?: BootstrapWindowState | null,
): readonly string[] {
  return [
    window == null ? `The stack reads GateBootstrap=yes. ${setupBootstrapLine(window)}` : setupBootstrapLine(window),
    ...(hosting === "ecs"
      ? [
          "A11e is done. Review and approve the setup plan to close the stack marker.",
          `  ${releaseCommand("setup", "go", [], release)}`,
        ]
      : [
          "Close the stack marker through the approved setup session.",
          `  read it:     ${releaseCommand("setup", "show", ["--step", "A11"], release)}`,
          `  approve it:  ${performedDoLine("A11", null, release)}`,
        ]),
    "",
  ];
}

type ReleaseImage = {
  readonly index: string;
  readonly platforms: Readonly<Record<string, { readonly manifest: string; readonly config: string }>>;
};
type Compare = ChartRelease | null | { readonly unread: string };

/** R11 holds the pods to the verified release in the open window, and after genesis too, reporting adoption state. */
export function chartReleaseBefore(
  verified: {
    readonly release_sha256?: string;
    readonly text: { readonly release: string; readonly image: ReleaseImage; readonly min_launcher?: number };
  } | null,
  ledger: () => Promise<Ledger>,
  aws: AwsCaller,
  adopted?: () => Promise<string | null>,
  repository?: string,
): (() => Promise<Compare>) | null {
  if (verified === null) return null;
  const local = usesInstallImage({ min_launcher: verified.text.min_launcher ?? 0 });
  const images = (): ChartRelease => {
    const platforms = Object.values(verified.text.image.platforms);
    return {
      name: verified.text.release,
      index: verified.text.image.index,
      platforms: platforms.map((p) => p.manifest),
      configs: platforms.map((p) => p.config),
      ...(local ? { imageRef: `${repository}@${verified.text.image.index}` } : {}),
    };
  };
  return async () => {
    if (local && repository === undefined) return { unread: "the install-owned image repository" };
    const at = await ledger();
    if (typeof at === "object") return { unread: `the ledger: ${at.unread}` };
    if (at !== "pre_genesis") {
      if (adopted === undefined || verified.release_sha256 === undefined) return null;
      const sha = await adopted().catch(() => null);
      return { ...images(), adopted: sha === null ? null : sha === verified.release_sha256 };
    }
    try {
      const state = (await readStack(aws, "wardensec-gate"))?.parameters.GateBootstrap;
      if (state === "yes") return images();
      if (state === "no") return { ...images(), bootstrapClosed: true };
      return null;
    } catch {
      return { unread: "wardensec-gate" };
    }
  };
}

/** After genesis the signed applier owns closure of a marker left at yes. */
const SIGNED_DOOR = `Run ${releaseCommand("upgrade")} with a release that supports the close. Approve the deployment so the signed applier can set the marker to no.`;

/** A failure's first line starts with FAILED. */
export function closeBootstrapLines(out: CloseResult, hosting: "eks" | "ecs" = "eks"): string[] {
  const held = setupBootstrapLine(out.window);
  switch (out.state) {
    case "closed":
      return ["", "The bootstrap window is closed. The stack reads GateBootstrap=no."];

    case "already":
      return [];
    case "not_executed":
      return ["", held, SETUP_CLOSE];
    case "expired":
      return ["", `FAILED: the stack marker could not be closed. ${out.detail.replace(/\.$/, "")}.`, held, SETUP_CLOSE];
    case "refused":
      if (out.detail.includes(CLOSE_PROOF_NEXT))
        return [
          "",
          `FAILED: the bootstrap window was not closed: ${out.detail.replace(CLOSE_PROOF_NEXT, "").trim()}`,
          held,
          CLOSE_PROOF_NEXT,
        ];
      return ["", `FAILED: the bootstrap window was not closed: ${out.detail.replace(/\.$/, "")}.`, held, SETUP_CLOSE];
    case "unread":
      return ["", `FAILED: ${out.detail}. Check the install service stack (wardensec-gate) and run setup show again.`];
    case "closed_unverified":
      return hosting === "ecs"
        ? ["", `FAILED: the bootstrap window is closed, but A11e could not be verified: ${out.detail}.`]
        : ["", `FAILED: ${R11.narrowClosed(out.detail)}`, R11.narrowClosedFix];
    case "not_proven":
      return [
        "",
        `FAILED: the bootstrap window was not closed, because A11e is not proved: ${out.detail}`,
        held,
        SETUP_CLOSE,
      ];
    case "not_narrowed":
      return [
        "",
        `FAILED: the bootstrap window was not closed, because A11 is not finished: ${out.detail}.`,
        ...(out.window?.kind === "expired_marker_unclosed"
          ? [held, SETUP_CLOSE]
          : [
              ...a11RetryLines("Rerun setup once the pods are ready so A11 can finish narrowing the images policy."),
              held,
            ]),
      ];
  }
}

/** After genesis GateBootstrap=yes is reported, not passed. */
export async function bootstrapHeldAfterGenesis(aws: AwsCaller, nowMs = Date.now()): Promise<string[]> {
  const live = await readStack(aws, "wardensec-gate").catch(() => null);
  const value = live?.parameters.GateBootstrap;
  if (value === "no" && /^(CREATE|UPDATE|IMPORT)_COMPLETE$/.test(live?.status ?? "")) return [];
  if (value !== "yes")
    return [
      "FAILED: GateBootstrap could not be read as yes or no. Check the install service stack (wardensec-gate) before continuing.",
    ];
  const window = setupBootstrapState(live, nowMs);
  return [
    "",
    "FAILED: the install has a first signature and the install service stack still reads GateBootstrap=yes.",
    "Unsigned bootstrap work ended at the first signature.",
    ...(window?.kind === "expired_marker_unclosed" ? [setupBootstrapLine(window)] : []),
    SIGNED_DOOR,
  ];
}
